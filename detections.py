"""Behaviour-based detection rules mapped to MITRE ATT&CK."""
# AI-assisted (ChatGPT); review the implementation and verify every result before submission.
import csv
import os
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from urllib.parse import unquote
import triage

RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}
WEB_PATTERNS = ["../", "/etc/passwd", "' or '1'='1", "union select", "<script",
                "/.env", "/.git/", "/wp-admin", "/wp-login", "/backup/"]


def _alert(rule, ip, user, times, count):
    technique, severity = RULES[rule]
    times = list(times)
    return {"rule": rule, "technique": technique, "severity": severity, "ip": ip, "user": user,
            "first": min(times) if times else None, "last": max(times) if times else None, "count": count}


def max_in_window(times, minutes):
    vals = sorted(times)
    left = best = 0
    for right, t in enumerate(vals):
        while t - vals[left] > timedelta(minutes=minutes):
            left += 1
        best = max(best, right - left + 1)
    return best


def detect_bruteforce(events, threshold=10, minutes=5):
    groups = defaultdict(list)
    for e in events:
        if e.get("event") == "failed" and e.get("ip"):
            groups[e["ip"]].append(e["ts"])
    out = []
    for ip in sorted(groups):
        times = groups[ip]
        if max_in_window(times, minutes) >= threshold:
            out.append(_alert("SSH_BRUTE_FORCE", ip, None, times, len(times)))
    return out


def detect_password_spray(events, min_users=10, minutes=60):
    groups = defaultdict(list)
    for e in events:
        if e.get("event") == "failed" and e.get("ip") and e.get("user"):
            groups[e["ip"]].append((e["ts"], e["user"]))
    out = []
    for ip in sorted(groups):
        rows = sorted(groups[ip])
        hit = False
        for start, _ in rows:
            users = {u for ts, u in rows if start <= ts <= start + timedelta(minutes=minutes)}
            if len(users) >= min_users:
                hit = True; break
        if hit:
            out.append(_alert("SSH_PASSWORD_SPRAY", ip, None, [t for t, _ in rows], len({u for _, u in rows})))
    return out


def detect_login_after_bruteforce(events, min_failures=5):
    return [_alert("LOGIN_AFTER_BRUTE_FORCE", x["ip"], x["user"], [x["ts"]], x["failures_before"])
            for x in triage.compromised_logins(events, min_failures)]


def detect_new_account(events):
    return [_alert("NEW_LOCAL_ACCOUNT", None, e.get("user"), [e["ts"]], 1)
            for e in events if e.get("event") == "new_user"]


def detect_credential_stuffing(requests, threshold=10, minutes=10):
    groups = defaultdict(list)
    for r in requests:
        if r.get("method") == "POST" and r.get("path", "").split("?", 1)[0] == "/api/login" and r.get("status") == 401:
            groups[r["ip"]].append(r["ts"])
    out = []
    for ip in sorted(groups):
        times = groups[ip]
        if max_in_window(times, minutes) >= threshold:
            out.append(_alert("WEB_CREDENTIAL_STUFFING", ip, None, times, len(times)))
    return out


def stuffing_successes(requests, ips):
    ips = set(ips)
    return sorted([(r["ts"], r["ip"]) for r in requests
                   if r.get("ip") in ips and r.get("method") == "POST"
                   and r.get("path", "").split("?", 1)[0] == "/api/login" and r.get("status") == 200])


def is_attack_path(path):
    decoded = unquote(path).lower()
    return any(pattern in decoded for pattern in WEB_PATTERNS)


def detect_web_attacks(requests):
    groups = defaultdict(list)
    for r in requests:
        if is_attack_path(r.get("path", "")):
            groups[r["ip"]].append(r)
    return [_alert("WEB_ATTACK_PATTERN", ip, None, [r["ts"] for r in rows], len(rows))
            for ip, rows in sorted(groups.items())]


def run_all(auth_events, web_requests):
    alerts = (detect_bruteforce(auth_events) + detect_password_spray(auth_events) +
              detect_login_after_bruteforce(auth_events) + detect_new_account(auth_events) +
              detect_credential_stuffing(web_requests) + detect_web_attacks(web_requests))
    return sorted(alerts, key=lambda a: (a["first"] or triage.datetime.min, a["rule"]))


def load_truth(path="data/ground_truth.csv"):
    result = defaultdict(set)
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            result[row["activity"]].add(row["ip"])
    return dict(result)


def evaluate(alert_ips, truth_ips):
    a, t = set(alert_ips), set(truth_ips)
    tp, fp, fn = len(a & t), len(a - t), len(t - a)
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(tp / (tp + fp), 2) if tp + fp else 0.0,
            "recall": round(tp / (tp + fn), 2) if tp + fn else 0.0}


def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    rows = []
    for t in thresholds:
        alerts = detect_bruteforce(events, threshold=t)
        rows.append({"threshold": t, **evaluate([a["ip"] for a in alerts], truth_ips)})
    return rows


def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fields = ["first", "last", "rule", "technique", "severity", "ip", "user", "count"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader()
        for a in alerts:
            row = dict(a)
            for k in ("first", "last"):
                row[k] = row[k].strftime("%Y-%m-%d %H:%M:%S") if row[k] else "-"
            if row["count"] is None: row["count"] = "-"
            w.writerow(row)
    return path


def main(argv=None):
    auth, web = triage.load_auth(), triage.load_access()
    alerts = run_all(auth, web)
    by = defaultdict(list)
    for a in alerts: by[a["rule"]].append(a)
    print(f"Alerts: {len(alerts)}")
    for rule in RULES:
        rows = by[rule]
        names = ([a["user"] for a in rows] if rule in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT")
                 else [a["ip"] for a in rows])
        suffix = " - " + ", ".join(str(x) for x in names) if len(rows) in (1, 2) else ""
        print(f"  {rule} ({RULES[rule][0]}): {len(rows)}{suffix}")
    truth = load_truth()
    brute_truth = truth.get("brute_force", set())
    print("Brute-force threshold (5 min): TP FP FN precision recall")
    for row in threshold_table(auth, brute_truth):
        print(f'  {row["threshold"]:>2}: {row["tp"]} {row["fp"]} {row["fn"]} {row["precision"]:.2f} {row["recall"]:.2f}')
    stuffing_ips = [a["ip"] for a in by["WEB_CREDENTIAL_STUFFING"]]
    stuffing_truth = truth.get("credential_stuffing", set())
    metrics = evaluate(stuffing_ips, stuffing_truth)
    successes = stuffing_successes(web, stuffing_ips)
    print(f'Credential stuffing: {len(stuffing_ips)} IPs (precision {metrics["precision"]:.2f}, recall {metrics["recall"]:.2f}), {len(successes)} logins succeeded: ' + ", ".join(sorted({ip for _, ip in successes})))
    path = write_alerts(alerts); print(f"Saved {path}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
