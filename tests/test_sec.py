
"""Assessment tests: helper fixes plus smoke tests for the four analysis modules."""
from datetime import datetime, timedelta
import csv
import pytest

import detections
import phishing
import sec_utils
import triage
import vulnreview


# BUG 1: Syslog timestamp parsing tests
def test_parse_syslog_single_digit_day():
    assert sec_utils.parse_syslog_ts("Nov 8 02:10:03", 2026) == datetime(2026, 11, 8, 2, 10, 3)


def test_parse_syslog_multiple_spaces():
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026) == datetime(2026, 11, 8, 2, 10, 3)


# BUG 2: Private IP validation
def test_private_ip_exact_ranges():
    assert sec_utils.is_private_ip("10.20.0.31") is True
    assert sec_utils.is_private_ip("172.31.5.1") is True
    assert sec_utils.is_private_ip("192.168.1.2") is True
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("203.0.113.45") is False


# BUG 3: Defang every dot
def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


# BUG 4: Shannon entropy uses base 2
def test_shannon_entropy_uses_bits():
    assert sec_utils.shannon_entropy("") == 0.0
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0


# BUG 5: CVSS roundup
def test_cvss_roundup_always_up():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6


# BUG 6: CVSS severity boundaries
def test_cvss_severity_boundaries():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"


def test_url_domain_and_levenshtein():
    assert sec_utils.url_domain("http://Sembaruth1-Portal.example:8080/login") == "sembaruth1-portal.example"
    assert sec_utils.levenshtein("sembaruthi", "sembaruthl") == 1


def test_parse_auth_line_invalid_user():
    row = triage.parse_auth_line(
        "Nov 18 02:10:03 pharm-web01 sshd[2101]: Failed password for invalid user admin from 203.0.113.45 port 40130 ssh2"
    )
    assert row["event"] == "failed" and row["user"] == "admin" and row["invalid_user"] is True


def test_load_auth_counts():
    events = triage.load_auth()
    summary = triage.auth_summary(events)
    assert summary["failed"] == 162
    assert summary["accepted"] == 64
    assert summary["invalid_user"] == 93


def test_load_access_status_counts():
    summary = triage.web_summary(triage.load_access())
    assert summary["requests"] == 6294
    assert summary["unique_ips"] == 313
    assert summary["status_counts"][500] == 14


def test_write_timeline_uses_tmp_path(tmp_path):
    rows = [{
        "first": datetime(2026, 1, 1),
        "last": datetime(2026, 1, 1),
        "source": "auth",
        "ip": "-",
        "activity": "sudo",
        "count": 1,
        "detail": "restart"
    }]
    target = tmp_path / "nested" / "timeline.csv"
    assert triage.write_timeline(rows, str(target)) == str(target)
    with target.open(encoding="utf-8") as f:
        saved = list(csv.DictReader(f))
    assert saved[0]["activity"] == "sudo"


def test_max_in_window_unsorted():
    base = datetime(2026, 1, 1)
    assert detections.max_in_window(
        [base + timedelta(minutes=5, seconds=1), base, base + timedelta(minutes=5)], 5
    ) == 2


def test_evaluate_metrics():
    assert detections.evaluate(["a", "b"], ["b", "c"]) == {
        "tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5
    }


def test_lookalike_domain_detection():
    assert phishing.is_lookalike("sembaruthl.example") is True
    assert phishing.is_lookalike("shop.sembaruthi.example") is False


def test_email_authentication_results():
    msg = phishing.load_email("data/emails/mail1.eml")
    result = phishing.auth_results(msg)
    assert result["spf"] == "fail" and result["dmarc"] == "fail"


def test_cvss_known_vector():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert vulnreview.cvss31_base_score(vector) == 9.8


def test_parse_vector_rejects_missing_metric():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")


def test_parse_sshd_config_first_value_wins():
    parsed = vulnreview.parse_sshd_config(
        "PasswordAuthentication yes\nPasswordAuthentication no\n"
    )
    assert parsed["passwordauthentication"] == "yes"


def test_cli_triage_main_prints_expected_summary(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    # Use absolute paths for the supplied evidence while keeping output isolated.
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)

    assert triage.main([]) == 0
    captured = capsys.readouterr()
    assert "Auth events: 231" in captured.out
    assert "Timeline: 11 rows" in captured.out
