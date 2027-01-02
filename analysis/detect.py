#!/usr/bin/env python3
"""Detection rules for Cowrie JSON logs. Log text is untrusted: never executed."""
import argparse, csv, html, json, os, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

DISCOVERY = re.compile(r"\b(whoami|uname|id|ifconfig|ps|netstat)\b|/etc/passwd|/proc/cpuinfo")
DOWNLOAD = re.compile(r"\b(wget|curl|tftp|ftpget)\b")
KEEP = ("eventid", "timestamp", "session", "src_ip", "username", "password", "input")


def load(lines):
    events, session_ip = [], {}
    for line in lines:
        try:
            raw = json.loads(line)
            e = {k: raw[k] for k in KEEP if k in raw}
            e["time"] = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # skip damaged lines
        if "src_ip" in e:
            session_ip[e.get("session")] = e["src_ip"]
        events.append(e)
    for e in events:
        e.setdefault("src_ip", session_ip.get(e.get("session"), "unknown"))
    return sorted(events, key=lambda e: e["time"])


DEFAULTS = {"fast_failures": 5, "failures_before_success": 3, "discovery_items": 3, "spray_sources": 3}


def detect(events, config=None):
    cfg = {**DEFAULTS, **(config or {})}
    alerts, seen, failed, discovery = [], set(), defaultdict(list), defaultdict(list)
    sprayed = defaultdict(list)

    def alert(rule, name, technique, severity, e, key):
        if (rule, key) not in seen:
            seen.add((rule, key))
            alerts.append({"rule": rule, "name": name, "technique": technique,
                           "severity": severity, "src_ip": e["src_ip"], "time": e["timestamp"],
                           "evidence": e.get("input") or e.get("eventid", "")})

    for e in events:
        ip, kind = e["src_ip"], e.get("eventid", "")
        if kind == "cowrie.login.failed" and "password" in e:
            failed[ip].append(e["time"])
            if sum(e["time"] - t <= timedelta(seconds=60) for t in failed[ip]) >= cfg["fast_failures"]:
                alert("R1", "Password guessing", "T1110.001", "Medium", e, ip)
            elif ("R1", ip) not in seen and sum(e["time"] - t <= timedelta(hours=1) for t in failed[ip]) >= 5:
                alert("R5", "Slow password guessing", "T1110.001", "Low", e, ip)
            password = e["password"]
            sprayed[password].append((e["time"], ip))
            if len({a for t, a in sprayed[password] if e["time"] - t <= timedelta(minutes=10)}) >= cfg["spray_sources"]:
                alert("R6", "Same password from many sources", "T1110.003", "Medium", e, password)
        elif kind == "cowrie.login.success":
            if sum(e["time"] - t <= timedelta(minutes=5) for t in failed[ip]) >= cfg["failures_before_success"]:
                alert("R2", "Login success after failures", "T1110", "High", e, ip)
        elif kind == "cowrie.command.input":
            command, session = e.get("input", ""), e.get("session")
            discovery[ip] += [(e["time"], m.group(0)) for m in DISCOVERY.finditer(command)]
            if len({item for t, item in discovery[ip] if e["time"] - t <= timedelta(minutes=5)}) >= cfg["discovery_items"]:
                alert("R3", "System discovery", "T1082 / T1033", "Medium", e, ip)
            if DOWNLOAD.search(command):
                alert("R4", "Tool download attempt", "T1105", "High", e, session)
    return alerts


def summary(events):
    logins = [e for e in events if e.get("eventid", "").startswith("cowrie.login.") and "password" in e]
    return {
        "Sessions": len({e.get("session") for e in events}),
        "Failed logins": sum(e["eventid"].endswith("failed") for e in logins),
        "Successful logins": sum(e["eventid"].endswith("success") for e in logins),
        "Commands": sum(e.get("eventid") == "cowrie.command.input" for e in events),
    }, Counter(e["password"] for e in logins).most_common(5)


def table(head, rows):
    cells = lambda tag, r: "".join(f"<{tag}>{html.escape(str(c))}</{tag}>" for c in r)
    return "<table><tr>" + cells("th", head) + "</tr>" + "".join(
        "<tr>" + cells("td", r) + "</tr>" for r in rows) + "</table>"


def dashboard(totals, passwords, alerts):
    return ("<!doctype html><meta charset='utf-8'><title>Honeypot detections</title>"
            "<style>body{background:#07110f;color:#e6f1ee;font-family:monospace;max-width:900px;margin:40px auto}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #1f3d36;padding:8px;text-align:left}"
            "h1,h2{color:#34d399}</style><h1>Honeypot detections</h1><p>Simulated lab data.</p>"
            "<h2>Totals</h2>" + table(["Measure", "Count"], totals.items())
            + "<h2>Alerts</h2>" + table(["Rule", "Detection", "ATT&CK", "Severity", "Source"],
                [(a["rule"], a["name"], a["technique"], a["severity"], a["src_ip"]) for a in alerts])
            + "<h2>Alerts by source</h2>" + table(["Source", "Alerts"], Counter(a["src_ip"] for a in alerts).most_common())
            + "<h2>Top passwords</h2>" + table(["Password", "Tries"], passwords))


def safe_cell(value):
    """Stop spreadsheet programs from running attacker text as a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def write_csv(path, alerts):
    fields = ["time", "rule", "name", "technique", "severity", "src_ip", "evidence"]
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows([safe_cell(a.get(k, "")) for k in fields] for a in alerts)


def arguments(argv):
    p = argparse.ArgumentParser(description="Run detection rules on a Cowrie JSON log.")
    p.add_argument("log")
    p.add_argument("--rules", default="rules.json", help="threshold file")
    p.add_argument("--out", default="results", help="output folder")
    return p.parse_args(argv)


def main(argv):
    args = arguments(argv)
    path, out = args.log, args.out
    config = {}
    if os.path.exists(args.rules):
        with open(args.rules) as f:
            config = json.load(f)
    os.makedirs(out, exist_ok=True)
    with open(path, errors="replace") as f:
        events = load(f)
    alerts, (totals, passwords) = detect(events, config), summary(events)
    for k, v in totals.items():
        print(f"{k}: {v}")
    for a in alerts:
        print(f"ALERT {a['rule']} {a['severity']:6} {a['name']} ({a['technique']})")
    with open(os.path.join(out, "dashboard.html"), "w") as f:
        f.write(dashboard(totals, passwords, alerts))
    with open(os.path.join(out, "alerts.json"), "w") as f:
        json.dump(alerts, f, indent=2)
    write_csv(os.path.join(out, "alerts.csv"), alerts)
    with open(os.path.join(out, "events-clean.jsonl"), "w") as f:
        for e in events:
            f.write(json.dumps({k: e[k] for k in KEEP if k in e}) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
