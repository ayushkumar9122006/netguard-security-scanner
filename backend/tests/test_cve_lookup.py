"""
Unit tests for app.cve_lookup's offline matching logic.

Several of these are direct regression tests for real bugs found and fixed
during development:
  - a generic service name ("ftp") was falsely matching a specific
    software rule ("vsftpd"), and
  - a rule keyed on the actual software name ("samba") failed to match
    when that name only appeared in the version string, not service_name.

The live-lookup tests replay real NVD records (trimmed) from
fixtures/nvd_response.json. Every record is returned for every search, as if
the keyword search had matched them all.
"""
import json
from pathlib import Path

import pytest

from app import cve_lookup
from app import database as db
from app.cve_lookup import _offline_matches, _query_nvd, _split_software, _version_key

NVD_RESPONSE = json.loads((Path(__file__).parent / "fixtures" / "nvd_response.json").read_text(encoding="utf-8"))


def test_generic_ftp_does_not_match_vsftpd_rule():
    # Regression: a bidirectional substring check previously let the
    # generic "ftp" service name incorrectly match the specific vsftpd CVE.
    assert _offline_matches("ftp", "2.3.4") == []


def test_vsftpd_version_string_matches_backdoor_cve():
    matches = _offline_matches("ftp", "vsftpd 2.3.4")
    ids = [m["cve_id"] for m in matches]
    assert "CVE-2011-2523" in ids


def test_samba_matches_even_when_only_in_version_field():
    # Regression: nmap reports the generic "netbios-ssn"/"microsoft-ds" as
    # service_name; "Samba" only appears in the version string.
    matches = _offline_matches("netbios-ssn", "Samba 3.6")
    ids = [m["cve_id"] for m in matches]
    assert "CVE-2017-7494" in ids


def test_telnet_always_flagged():
    matches = _offline_matches("telnet", "BusyBox telnetd")
    assert any(m["cve_id"] == "CVE-1999-0619" for m in matches)


def test_unrelated_service_has_no_matches():
    assert _offline_matches("http", "nginx 1.25.0") == []


def test_mysql_version_prefix_is_specific_not_generic():
    # Only the curated 8.0.1x rule should match - a newer, unrelated
    # MySQL version should not be flagged by this offline heuristic.
    assert _offline_matches("mysql", "MySQL 8.0.34") == []
    matches = _offline_matches("mysql", "MySQL 8.0.15")
    assert any(m["cve_id"] == "CVE-2021-2154" for m in matches)


@pytest.mark.parametrize("service, version", [
    ("netbios-ssn", "Samba 4.3.1"),
    ("ssh", "OpenSSH 17.2"),
    ("mysql", "MySQL 5.8.0.1"),
])
def test_version_prefix_does_not_match_mid_version(service, version):
    assert _offline_matches(service, version) == []


def test_eternalblue_is_windows_only():
    assert _offline_matches("microsoft-ds", "Samba 4.15") == []
    matches = _offline_matches("microsoft-ds", "Windows 11")
    assert [m["cve_id"] for m in matches] == ["CVE-2017-0144"]


@pytest.fixture()
def nvd(monkeypatch):
    """Replace the network call with the recorded response; returns the searches made."""
    searches = []

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return NVD_RESPONSE

    def fake_get(url, params, **kwargs):
        searches.append(params["keywordSearch"])
        return Response()

    monkeypatch.setattr("app.cve_lookup.requests.get", fake_get)
    return searches


@pytest.mark.parametrize("version, expected", [
    ("OpenSSH 9.2", ["CVE-2023-38408"]),
    ("OpenSSH 8.9p1 Ubuntu 3ubuntu0.1", ["CVE-2023-38408"]),
    ("OpenSSH 9.3p1", ["CVE-2023-38408"]),
    ("OpenSSH 9.3p2", []),  # the fixed release
    ("OpenSSH 9.6", []),
    ("Redis key-value store 7.0.11", ["CVE-2023-41053"]),  # CVE-2022-0543 needs Debian/Ubuntu
    ("Redis 7.0.13", []),
    ("dnsmasq 2.85", ["CVE-2023-28450"]),
    ("dnsmasq 2.90", []),
    ("lighttpd 1.4.53", ["CVE-2019-11072"]),
    ("lighttpd 1.4.55", []),
    ("Cisco SSH 1.99", []),
])
def test_nvd_results_must_affect_detected_version(nvd, version, expected):
    assert [m["cve_id"] for m in _query_nvd(version)] == expected
    assert len(nvd) == 1


@pytest.mark.parametrize("version", ["AirPlay", "Synology DSM", "SNMPv2c", "-", "", "1.2.3"])
def test_no_nvd_search_without_product_and_version(nvd, version):
    # Regression: "airplay AirPlay" returned CVEs for unrelated Apple products.
    assert _query_nvd(version) == []
    assert nvd == []


def _cve(criteria, **limits):
    match = {"vulnerable": True, "criteria": criteria, **limits}
    return {"id": "CVE-0000-0000", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}]}


@pytest.mark.parametrize("detected, criteria, expected", [
    ("Apache httpd 2.4.41", "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*", True),
    ("Apache Tomcat 9.0.1", "cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*", True),
    ("Apache Tomcat 9.0.1", "cpe:2.3:a:apache:http_server:9.0.1:*:*:*:*:*:*:*", False),
    ("Samba smbd 4.15.13", "cpe:2.3:a:samba:samba:4.15.13:*:*:*:*:*:*:*", True),
    ("MySQL 8.0.34", "cpe:2.3:a:oracle:mysql_connector:8.0.34:*:*:*:*:*:*:*", False),
    ("Redis 4.0.0", "cpe:2.3:a:redis:redis:4.0.0:*:*:*:*:node.js:*:*", False),
    ("OpenSSH 9.3", "cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*", False),
    ("OpenSSH 9.3p1", "cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*", True),
    ("OpenSSH 9.3", "cpe:2.3:a:openbsd:openssh:-:*:*:*:*:*:*:*", False),
])
def test_cpe_product_and_version_matching(detected, criteria, expected):
    assert cve_lookup._cve_affects(_cve(criteria), *_split_software(detected)) is expected


def test_version_range_limits():
    criteria = "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*"
    including = _cve(criteria, versionStartIncluding="4.9", versionEndIncluding="4.10.2")
    excluding = _cve(criteria, versionStartExcluding="4.9", versionEndExcluding="4.10.2")
    versions = ["4.8.9", "4.9.0", "4.10.1", "4.10.2", "4.10.3"]
    assert [cve_lookup._cve_affects(including, "samba", v) for v in versions] == [False, True, True, True, False]
    assert [cve_lookup._cve_affects(excluding, "samba", v) for v in versions] == [False, False, True, False, False]


def test_rejected_cve_is_ignored():
    cve = {**_cve("cpe:2.3:a:samba:samba:4.15:*:*:*:*:*:*:*"), "vulnStatus": "Rejected"}
    assert not cve_lookup._cve_affects(cve, "samba", "4.15")


def test_version_ordering():
    assert _version_key("1.0") == _version_key("1.0.0")
    ordered = ["1.0rc1", "1.0", "1.0p1", "1.0.1", "1.2", "1.10"]
    assert sorted(reversed(ordered), key=_version_key) == ordered


@pytest.mark.parametrize("version, expected", [
    ("OpenSSH 9.2", ("CRITICAL", 9.8)),
    ("dnsmasq 2.85", ("HIGH", 7.5)),
    ("Redis 7.0.11", ("LOW", 3.3)),
    ("lighttpd 1.4.53", ("CRITICAL", 9.8)),  # CVSS v3.0
])
def test_nvd_severity_matches_the_published_rating(nvd, version, expected):
    # Regression: every CVSS v3 result was labelled MEDIUM.
    (match,) = _query_nvd(version)
    assert (match["severity"], match["cvss_score"]) == expected


def _rating(severity, score, **extra):
    return {"cvssData": {"baseSeverity": severity, "baseScore": score}, **extra}


@pytest.mark.parametrize("metrics, expected", [
    ({"cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]}, ("HIGH", 7.5)),
    ({"cvssMetricV40": [_rating("CRITICAL", 9.4, type="Secondary")]}, ("CRITICAL", 9.4)),
    ({"cvssMetricV31": [_rating("LOW", 3.1, type="Secondary"), _rating("HIGH", 8.1, type="Primary")]}, ("HIGH", 8.1)),
    ({}, ("UNRATED", None)),
])
def test_cvss_rating_sources(metrics, expected):
    assert cve_lookup._cvss_rating(metrics) == expected


@pytest.mark.parametrize("old_version", [0, 1])
def test_old_cached_matches_are_cleared_once(old_version):
    false_match = {"cve_id": "CVE-2025-30422", "severity": "MEDIUM", "source": "nvd"}
    db.cache_cve("airplay", "AirPlay", false_match)
    db.init_db()  # already up to date: cache is kept
    assert db.get_cached_cves("airplay", "AirPlay")

    with db.get_conn() as conn:
        conn.execute(f"PRAGMA user_version = {old_version}")  # a database from before the change
    db.init_db()
    assert not db.get_cached_cves("airplay", "AirPlay")
