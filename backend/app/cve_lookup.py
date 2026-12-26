"""
CVE correlation engine.

Matches a detected service name + version string against known
vulnerabilities, using two layers:

  1. A small curated **offline fallback table** of well-known, widely-cited
     CVEs for commonly-seen outdated services (e.g. the vsftpd 2.3.4 backdoor,
     old Samba/OpenSSH issues, unauthenticated Redis). This guarantees the
     feature works immediately in a demo, with no internet access required.

  2. A **live lookup against the NVD (National Vulnerability Database) REST
     API** (https://services.nvd.nist.gov/rest/json/cves/2.0), used as a
     best-effort enrichment on top of the offline table. NVD's keyword search
     only finds CVEs that *mention* the words, so a result is kept only if its
     affected-product data covers the detected software and version. Software
     with no detected version is not looked up. Results are cached
     in SQLite (`cve_cache`) so we don't hammer NVD's rate limits on every
     page load. If the network call fails (offline machine, NVD rate limit,
     timeout), we silently fall back to the offline table only - the feature
     never blocks or errors out the host detail page.

This mirrors how a real vulnerability-management tool works: a fast local
signature check backed by an external, authoritative feed.
"""
import logging
import re

import requests

from app import database as db

logger = logging.getLogger("netguard.cve")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT_SECONDS = 4
NVD_RESULTS_PER_PAGE = 50  # candidates to check
MAX_NVD_MATCHES = 5  # matches to show per service

# Detected software name -> CPE product name, where the two differ.
CPE_PRODUCT_ALIASES = {
    "apache httpd": "apache http_server",
    "microsoft iis httpd": "microsoft internet_information_services",
}

# Words nmap adds to a product name that do not identify the product.
GENERIC_NAME_WORDS = {
    "httpd", "smbd", "sshd", "ftpd", "telnetd", "server", "service", "daemon",
    "db", "key", "value", "store",
}

# ---------------------------------------------------------------------------
# Offline fallback table: (service_name_lower, version_prefix) -> [CVEs]
# Deliberately small and curated to widely-known, high-confidence matches
# rather than attempting to be a full vulnerability database.
# ---------------------------------------------------------------------------
KNOWN_VULNERABLE_SERVICES = {
    ("vsftpd", "2.3.4"): [
        {"cve_id": "CVE-2011-2523", "severity": "CRITICAL", "cvss_score": 10.0,
         "description": "vsftpd 2.3.4 contains a backdoor that grants a remote root shell "
                         "via a crafted username during login."},
    ],
    ("telnet", ""): [
        {"cve_id": "CVE-1999-0619", "severity": "HIGH", "cvss_score": 7.5,
         "description": "Telnet transmits credentials and session data unencrypted, "
                         "allowing trivial credential interception."},
    ],
    ("samba", "3."): [
        {"cve_id": "CVE-2017-7494", "severity": "CRITICAL", "cvss_score": 9.8,
         "description": "Samba versions 3.5.0 through 4.6.4/4.5.10/4.4.14 allow remote code "
                         "execution via a malicious shared library upload (\"SambaCry\")."},
    ],
    ("mysql", "8.0.1"): [
        {"cve_id": "CVE-2021-2154", "severity": "MEDIUM", "cvss_score": 6.6,
         "description": "MySQL Server component vulnerability allowing high-privileged "
                         "attackers to compromise availability via the Optimizer subcomponent."},
    ],
    ("redis", ""): [
        {"cve_id": "CVE-2022-0543", "severity": "CRITICAL", "cvss_score": 10.0,
         "description": "Redis on Debian-based systems is vulnerable to Lua sandbox escape "
                         "leading to remote code execution."},
        {"cve_id": "ADVISORY-NOAUTH", "severity": "HIGH", "cvss_score": 8.0,
         "description": "Redis has no authentication enabled by default; an exposed instance "
                         "allows unauthenticated data read/write and potential RCE via module loading."},
    ],
    ("openssh", "7.2"): [
        {"cve_id": "CVE-2016-6210", "severity": "MEDIUM", "cvss_score": 5.9,
         "description": "OpenSSH before 7.3 allows remote user enumeration via a timing "
                         "side-channel during password authentication."},
    ],
    ("mongodb", ""): [
        {"cve_id": "ADVISORY-NOAUTH", "severity": "HIGH", "cvss_score": 8.0,
         "description": "MongoDB instances are frequently deployed without authentication "
                         "enabled, exposing all data to any network client."},
    ],
    ("microsoft-ds", ""): [
        {"cve_id": "CVE-2017-0144", "severity": "MEDIUM", "cvss_score": 8.1,
         "description": "SMB is exposed (port 445). If SMBv1 is still enabled, this host is "
                         "susceptible to the WannaCry/EternalBlue RCE (\"MS17-010\"). Verify "
                         "SMBv1 is disabled regardless of the SMB version detected."},
    ],
}


def _normalize(text: str) -> str:
    return (text or "").strip().lower()


def _offline_matches(service_name: str, version: str) -> list:
    # Search across both fields combined: nmap often reports the generic
    # protocol as service_name (e.g. "ftp", "netbios-ssn") while the actual
    # software name/version (e.g. "vsftpd 2.3.4", "Samba 3.6") only appears
    # in the version string.
    combined = f"{_normalize(service_name)} {_normalize(version)}".strip()
    matches = []
    for (svc, ver_prefix), cves in KNOWN_VULNERABLE_SERVICES.items():
        # Require the specific software name to appear in the combined text.
        # (One-directional: "vsftpd" must appear in "ftp vsftpd 2.3.4", but a
        # generic detected name like "ftp" must NOT match the "vsftpd" rule.)
        if svc and svc not in combined:
            continue
        # The version must start with the prefix: "3." must match "samba 3.6"
        # but not "samba 4.3.1".
        if ver_prefix and not re.search(rf"(?<![\w.]){re.escape(ver_prefix)}", combined):
            continue
        # Samba also listens on port 445, but EternalBlue only affects Windows.
        if svc == "microsoft-ds" and "samba" in combined:
            continue
        for cve in cves:
            matches.append({**cve, "source": "offline"})
    return matches


def _split_software(version: str):
    """
    Split nmap's "<product> <version>" text, e.g. "OpenSSH 8.9p1 Ubuntu" ->
    ("openssh", "8.9p1"). Returns None if there is no product or no version.
    """
    match = re.match(r"(.*?[a-z].*?)\s+v?(\d[\w.]*)", _normalize(version))
    return match.groups() if match else None


def _version_key(version: str) -> list:
    """Sortable key: 1.0rc1 < 1.0 == 1.0.0 < 1.0p1 < 1.0.1 < 1.10."""
    key = []
    for token in re.findall(r"\d+|[a-z]+", version.lower()):
        if token.isdigit():
            key.append((3, int(token), ""))
        else:
            while key and key[-1] == (3, 0, ""):  # 1.0rc1 == 1.0.0rc1
                key.pop()
            rank = 0 if token in ("alpha", "beta", "rc", "pre", "dev") else 2
            key.append((rank, 0, token))
    while key and key[-1] == (3, 0, ""):
        key.pop()
    return key + [(1, 0, "")]


def _is_same_product(name: str, vendor: str, product: str) -> bool:
    """True if every word of the detected name is explained by the CPE."""
    def words(text):
        return set(re.findall(r"[a-z0-9]+", text))

    name_words = words(CPE_PRODUCT_ALIASES.get(name, name))
    product_words = words(product)
    unexplained = name_words - product_words - words(vendor) - GENERIC_NAME_WORDS
    return bool(product_words) and product_words <= name_words and not unexplained


def _cpe_match_covers(cpe_match: dict, name: str, version: str) -> bool:
    """True if one NVD `cpeMatch` entry covers the detected product and version."""
    if not cpe_match.get("vulnerable"):
        return False
    # cpe:2.3:part:vendor:product:version:update:edition:lang:sw_edition:target_sw:...
    fields = re.split(r"(?<!\\):", cpe_match.get("criteria", "").lower())
    if len(fields) < 11:
        return False
    vendor, product, cpe_version, update = (f.replace("\\", "") for f in fields[3:7])
    # A target such as "node.js" or "wordpress" means an add-on, not the service.
    if fields[10] not in ("*", "-") or not _is_same_product(name, vendor, product):
        return False

    detected = _version_key(version)
    if cpe_version == "-":
        return False
    if cpe_version != "*":
        if update == "*":  # any patch level of this version
            detected = _version_key(re.match(r"[\d.]+", version).group())
        elif update != "-":
            cpe_version += update
        return detected == _version_key(cpe_version)

    limits = (
        ("versionStartIncluding", lambda limit: detected >= limit),
        ("versionStartExcluding", lambda limit: detected > limit),
        ("versionEndIncluding", lambda limit: detected <= limit),
        ("versionEndExcluding", lambda limit: detected < limit),
    )
    return all(ok(_version_key(cpe_match[k])) for k, ok in limits if cpe_match.get(k))


def _cve_affects(cve: dict, name: str, version: str) -> bool:
    """
    True if NVD lists the detected product and version as affected. CVEs that
    also need a second condition (e.g. a specific OS) are skipped, because a
    port scan cannot confirm it.
    """
    if cve.get("vulnStatus") == "Rejected":
        return False
    for config in cve.get("configurations", []):
        if config.get("operator") == "AND" or config.get("negate"):
            continue
        for node in config.get("nodes", []):
            if node.get("operator") == "AND" or node.get("negate"):
                continue
            if any(_cpe_match_covers(m, name, version) for m in node.get("cpeMatch", [])):
                return True
    return False


def _cvss_rating(metrics: dict) -> tuple:
    """
    Return (severity, score) from a CVE's CVSS metrics. NVD's own ("Primary")
    rating is preferred. A CVE with no rating is "UNRATED", not a guess.
    """
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        ratings = metrics.get(key)
        if ratings:
            rating = next((r for r in ratings if r.get("type") == "Primary"), ratings[0])
            data = rating.get("cvssData", {})
            # CVSS v3 and v4 keep the severity inside cvssData, v2 beside it.
            severity = data.get("baseSeverity") or rating.get("baseSeverity") or "UNRATED"
            return severity.upper(), data.get("baseScore")
    return "UNRATED", None


def _query_nvd(version: str) -> list:
    """Best-effort live NVD lookup. Returns [] on any failure (never raises)."""
    software = _split_software(version)
    if not software:
        return []
    name, number = software
    search_name = CPE_PRODUCT_ALIASES.get(name, name).replace("_", " ")
    keyword = f"{search_name} {number}"
    try:
        resp = requests.get(
            NVD_API_URL,
            params={"keywordSearch": keyword, "resultsPerPage": NVD_RESULTS_PER_PAGE},
            timeout=NVD_TIMEOUT_SECONDS,
            headers={"User-Agent": "NetGuard-Scanner/1.0"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        results = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            if not cve_id or not _cve_affects(cve, name, number):
                continue
            descriptions = cve.get("descriptions", [])
            description = next((d["value"] for d in descriptions if d.get("lang") == "en"), None)
            severity, cvss_score = _cvss_rating(cve.get("metrics", {}))
            results.append({
                "cve_id": cve_id,
                "description": description,
                "severity": severity,
                "cvss_score": cvss_score,
                "source": "nvd",
            })
            if len(results) == MAX_NVD_MATCHES:
                break
        return results
    except Exception as exc:
        # Network unavailable, rate-limited, malformed response, etc.
        # This is expected/normal in sandboxed or offline environments, so
        # it's logged at debug level rather than a warning - the caller
        # falls back to the offline curated table transparently.
        logger.debug("NVD lookup for %r failed (falling back to offline data): %s", keyword, exc)
        return []


def get_cves_for_service(service_name: str, version: str) -> list:
    """
    Returns a de-duplicated list of CVE matches for a service+version,
    combining cached results, the offline curated table, and (if not
    already cached) a best-effort live NVD lookup.
    """
    if not service_name:
        return []

    version = version or ""
    cache_key_version = version or "unknown"

    cached = db.get_cached_cves(_normalize(service_name), cache_key_version)
    if cached:
        return [dict(c) for c in cached]

    matches = _offline_matches(service_name, version)

    # Only attempt a live network call if we don't already have an offline
    # match, to keep host-detail page loads fast and avoid unnecessary
    # external calls once we have high-confidence local data.
    if not matches:
        matches = _query_nvd(version)

    for cve in matches:
        db.cache_cve(_normalize(service_name), cache_key_version, cve)

    return matches
