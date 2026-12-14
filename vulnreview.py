"""CVSS v3.1 scoring and SSH/Nginx configuration review."""
# AI-assisted (ChatGPT); review the implementation and verify every result before submission.
import csv
import os
import re
import sys
import sec_utils

AV = {"N": .85, "A": .62, "L": .55, "P": .2}
AC = {"L": .77, "H": .44}
UI = {"N": .85, "R": .62}
CIA = {"H": .56, "L": .22, "N": 0}
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("CVSS vector must start with CVSS:3.1/")
    values = {}
    for item in vector[len("CVSS:3.1/"):].split("/"):
        if ":" not in item: raise ValueError("Invalid CVSS metric")
        k, v = item.split(":", 1)
        if k in values: raise ValueError("Duplicate CVSS metric")
        values[k] = v
    if any(k not in values for k in METRICS): raise ValueError("CVSS vector is missing a required metric")
    if set(values) != set(METRICS): raise ValueError("Unexpected CVSS metric")
    if values["AV"] not in AV or values["AC"] not in AC or values["UI"] not in UI or values["S"] not in ("U", "C") or any(values[k] not in CIA for k in ("C", "I", "A")):
        raise ValueError("Invalid CVSS metric value")
    pr_allowed = {"N": .85, "L": .62, "H": .27} if values["S"] == "U" else {"N": .85, "L": .68, "H": .50}
    if values["PR"] not in pr_allowed: raise ValueError("Invalid PR metric")
    return values


def cvss31_base_score(vector):
    v = parse_vector(vector)
    pr = ({"N": .85, "L": .62, "H": .27} if v["S"] == "U" else {"N": .85, "L": .68, "H": .50})[v["PR"]]
    iss = 1 - (1-CIA[v["C"]]) * (1-CIA[v["I"]]) * (1-CIA[v["A"]])
    impact = 6.42 * iss if v["S"] == "U" else 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15
    if impact <= 0: return 0.0
    exploit = 8.22 * AV[v["AV"]] * AC[v["AC"]] * pr * UI[v["UI"]]
    score = min(impact + exploit, 10) if v["S"] == "U" else min(1.08 * (impact + exploit), 10)
    return sec_utils.roundup(score)


def parse_sshd_config(text):
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        parts = line.split(None, 1)
        if len(parts) == 2: result.setdefault(parts[0].lower(), parts[1].strip())
    return result


def nginx_directives(text):
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.endswith(";"):
            parts = line[:-1].strip().split(None, 1)
            if len(parts) == 2: out.append((parts[0].lower(), parts[1].strip()))
    return out


def _finding(fid, asset, setting, found, recommended, vector):
    score = cvss31_base_score("CVSS:3.1/" + vector)
    return {"id": fid, "asset": asset, "setting": setting, "found": found,
            "recommended": recommended, "vector": "CVSS:3.1/" + vector,
            "score": score, "severity": sec_utils.cvss_severity(score)}

SSH_CHECKS = [
 ("SSH-1", "permitrootlogin", "prohibit-password", lambda x: x.lower() not in ("no", "prohibit-password"), "no", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
 ("SSH-2", "passwordauthentication", "yes", lambda x: x.lower() != "no", "no (keys only)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
 ("SSH-3", "maxauthtries", "6", lambda x: int(x) > 4, "4 or less", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
 ("SSH-4", "permitemptypasswords", "no", lambda x: x.lower() != "no", "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
 ("SSH-5", "x11forwarding", "no", lambda x: x.lower() != "no", "no", "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"),
 ("SSH-6", "allowusers", None, lambda x: False, "AllowUsers with the named admin accounts", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"),
]


def audit_sshd(text):
    cfg = parse_sshd_config(text); findings = []
    for fid, key, default, weak, recommended, vector in SSH_CHECKS:
        if key == "allowusers":
            if key not in cfg:
                findings.append(_finding(fid, "sshd", key, "(not set)", recommended, vector))
            continue
        found = cfg.get(key, default)
        try: is_weak = weak(found)
        except ValueError: is_weak = True
        if is_weak: findings.append(_finding(fid, "sshd", key, found, recommended, vector))
    return findings


def audit_nginx(text):
    dirs = nginx_directives(text); findings = []
    def add(fid, setting, found, recommended, vector):
        findings.append(_finding(fid, "nginx", setting, found, recommended, vector))
    if any(n == "autoindex" and v.lower() == "on" for n, v in dirs):
        add("WEB-1", "autoindex", "on", "off (never list folders)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    server_tokens = next((v for n, v in dirs if n == "server_tokens"), "on")
    if server_tokens.lower() != "off":
        add("WEB-2", "server_tokens", "(not set = on)" if not any(n == "server_tokens" for n, _ in dirs) else server_tokens,
            "off", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    if not any(n == "limit_req" for n, _ in dirs):
        add("WEB-3", "limit_req", "(not set)", "limit_req on /api/login", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N")
    protocols = next((v for n, v in dirs if n == "ssl_protocols"), "")
    if any(x in protocols.split() for x in ("TLSv1", "TLSv1.1")):
        add("WEB-4", "ssl_protocols", protocols, "TLSv1.2 TLSv1.3", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N")
    hsts = [v for n, v in dirs if n == "add_header" and v.lower().startswith("strict-transport-security")]
    if not hsts:
        add("WEB-5", "add_header Strict-Transport-Security", "(not set)", "max-age=31536000", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N")
    return findings


def risk_register(sshd_text, nginx_text):
    rows = audit_sshd(sshd_text) + audit_nginx(nginx_text)
    rows += [
      _finding("APP-1", "shop web app", "/search?q=", "<script> reflected in page (HTTP 200)", "Encode output; add a Content-Security-Policy", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
      _finding("APP-2", "shop web app", "/product?id=", "SQL text in id gives HTTP 500", "Use parameterised SQL queries; validate id as a number", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ]
    return sorted(rows, key=lambda r: (-r["score"], r["id"]))


def write_register(rows, path="out/risk_register.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fields = ["id", "asset", "setting", "found", "recommended", "vector", "score", "severity"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
    return path


def main(argv=None):
    with open("config/sshd_config", encoding="utf-8") as f: sshd = f.read()
    with open("config/nginx.conf", encoding="utf-8") as f: nginx = f.read()
    rows = risk_register(sshd, nginx)
    from collections import Counter
    counts = Counter(r["severity"] for r in rows)
    print(f'Findings: {len(rows)} (Critical {counts["Critical"]}, High {counts["High"]}, Medium {counts["Medium"]}, Low {counts["Low"]})')
    for r in rows[:3]:
        print(f'{r["id"]} {r["setting"]} = {r["found"]}: {r["score"]:.1f} {r["severity"]}')
    write_register(rows)
    return 0

if __name__ == "__main__":
    sys.exit(main())
