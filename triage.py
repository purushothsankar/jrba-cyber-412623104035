"""Parse Sembaruthi server logs and produce an incident timeline."""
# AI-assisted (ChatGPT); review the implementation and verify every result before submission.
import csv
import ipaddress
import os
import re
import sys
from collections import Counter
from datetime import datetime
import sec_utils

AUTH_RE = re.compile(r'^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$')
ACCESS_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')


def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")
    m = AUTH_RE.match(line)
    if not m:
        return None
    stamp, host, process, pid, message = m.groups()
    event = user = ip = port = method = command = None
    invalid_user = False
    failed = re.search(r'Failed password for (invalid user )?(\S+) from ([\d.]+) port (\d+)', message)
    accepted = re.search(r'Accepted (password|publickey) for (\S+) from ([\d.]+) port (\d+)', message)
    sudo = re.search(r'^\s*(.*?)\s*:\s+.*?COMMAND=(.+)$', message)
    new_user = re.search(r'new user: name=([^,]+)', message)
    if failed:
        event = "failed"
        invalid_user = bool(failed.group(1))
        user, ip, port = failed.group(2), failed.group(3), int(failed.group(4))
        method = "password"
    elif accepted:
        event = "accepted"
        method, user, ip, port = accepted.group(1), accepted.group(2), accepted.group(3), int(accepted.group(4))
    elif process == "sudo" and sudo:
        event, user, command = "sudo", sudo.group(1), sudo.group(2).strip()
    elif process == "useradd" and new_user:
        event, user = "new_user", new_user.group(1)
    else:
        return None
    return {"ts": sec_utils.parse_syslog_ts(stamp, year), "host": host, "process": process,
            "event": event, "user": user, "ip": ip, "port": port, "method": method,
            "invalid_user": invalid_user, "command": command}


def load_auth(path="data/auth.log", year=2026):
    with open(path, encoding="utf-8") as f:
        return [x for line in f if (x := parse_auth_line(line, year)) is not None]


def parse_access_line(line):
    m = ACCESS_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    ip, stamp, method, path, status, size, referrer, agent = m.groups()
    try:
        ts = datetime.strptime(stamp.split()[0], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None
    return {"ts": ts, "ip": ip, "method": method, "path": path, "status": int(status),
            "size": 0 if size == "-" else int(size), "referrer": referrer, "agent": agent}


def load_access(path="data/access.log"):
    with open(path, encoding="utf-8") as f:
        return [x for line in f if (x := parse_access_line(line)) is not None]


def _top(counter, n):
    return sorted(counter.items(), key=lambda x: (-x[1], x[0]))[:n]


def auth_summary(events):
    failed = [e for e in events if e["event"] == "failed"]
    return {"failed": len(failed), "accepted": sum(e["event"] == "accepted" for e in events),
            "invalid_user": sum(e.get("invalid_user", False) for e in failed),
            "failed_ips": len({e["ip"] for e in failed if e.get("ip")}),
            "top_failed_ips": _top(Counter(e["ip"] for e in failed if e.get("ip")), 5)}


def compromised_logins(events, min_failures=5):
    failures = Counter()
    result = []
    for e in sorted(events, key=lambda x: x["ts"]):
        ip = e.get("ip")
        if not ip or ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue
        if e["event"] == "failed":
            failures[ip] += 1
        elif e["event"] == "accepted" and e.get("method") == "password" and failures[ip] >= min_failures:
            result.append({"ts": e["ts"], "ip": ip, "user": e["user"], "failures_before": failures[ip]})
    return result


def web_summary(requests):
    statuses = Counter(r["status"] for r in requests)
    return {"requests": len(requests), "unique_ips": len({r["ip"] for r in requests}),
            "status_counts": dict(sorted(statuses.items())),
            "client_errors": sum(n for s, n in statuses.items() if 400 <= s <= 499),
            "server_errors": sum(n for s, n in statuses.items() if s >= 500),
            "top_404_ips": _top(Counter(r["ip"] for r in requests if r["status"] == 404), 3)}


def incident_timeline(auth_events, web_requests, ips):
    rows = []
    for e in auth_events:
        if e.get("ip") in ips or e["event"] in ("sudo", "new_user"):
            rows.append({"time": e["ts"], "source": "auth", "ip": e.get("ip") or "-",
                         "activity": e["event"], "detail": e.get("command") if e["event"] == "sudo" else e.get("user")})
    for r in web_requests:
        if r["ip"] in ips:
            rows.append({"time": r["ts"], "source": "web", "ip": r["ip"],
                         "activity": f'{r["method"]} {r["status"]}', "detail": r["path"]})
    rows.sort(key=lambda x: (x["time"], 0 if x["source"] == "auth" else 1))
    grouped = []
    for r in rows:
        if grouped and all(grouped[-1][k] == r[k] for k in ("source", "ip", "activity")):
            grouped[-1]["last"] = r["time"]
            grouped[-1]["count"] += 1
        else:
            grouped.append({"first": r["time"], "last": r["time"], "source": r["source"], "ip": r["ip"],
                            "activity": r["activity"], "count": 1, "detail": r["detail"]})
    return grouped


def write_timeline(rows, path="out/timeline.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fields = ["first", "last", "source", "ip", "activity", "count", "detail"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader()
        for row in rows:
            d = dict(row)
            for k in ("first", "last"):
                d[k] = d[k].strftime("%Y-%m-%d %H:%M:%S")
            w.writerow(d)
    return path


def main(argv=None):
    auth, web = load_auth(), load_access()
    a, w = auth_summary(auth), web_summary(web)
    print(f'Auth events: {len(auth)} (failed {a["failed"]}, accepted {a["accepted"]}, invalid-user tries {a["invalid_user"]})')
    print("Top failed IPs: " + ", ".join(f"{ip} ({n})" for ip, n in a["top_failed_ips"][:3]))
    for c in compromised_logins(auth):
        print(f'Compromised: {c["user"]} from {c["ip"]} at {c["ts"]:%Y-%m-%d %H:%M:%S} (after {c["failures_before"]} failures)')
    print(f'Web requests: {w["requests"]} from {w["unique_ips"]} IPs; 4xx {w["client_errors"]}, 5xx {w["server_errors"]}')
    if w["top_404_ips"]:
        ip, n = w["top_404_ips"][0]; print(f"Top 404 IP: {ip} ({n})")
    rows = incident_timeline(auth, web, ["203.0.113.45", "203.0.113.77"])
    path = write_timeline(rows)
    print(f"Timeline: {len(rows)} rows saved to {path}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
