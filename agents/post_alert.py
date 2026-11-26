#!/usr/bin/env python3
"""Send one alert from a VPS or laptop to the Security Companion feed (stdlib only).

  export AGENT_TOKEN=...   # same value as AGENT_TOKEN on the server
  python3 post_alert.py --url https://sec.example.com --source vps --severity high \
      --title "SSH brute force" --detail "52 failed logins from 203.0.113.50"

Example cron entry (every 10 min) that reports many failed SSH logins:
  */10 * * * * n=$(journalctl -u ssh --since "-10min" 2>/dev/null | grep -c "Failed password"); \
     [ "$n" -gt 20 ] && /usr/bin/python3 /opt/agents/post_alert.py --url https://sec.example.com \
     --source vps --severity high --title "SSH brute force" --detail "$n failed logins in 10 min"
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True, help="base URL of the server, e.g. https://sec.example.com")
ap.add_argument("--source", required=True)
ap.add_argument("--severity", default="info", choices=["info", "low", "medium", "high", "critical"])
ap.add_argument("--title", required=True)
ap.add_argument("--detail", default="")
a = ap.parse_args()

token = os.environ.get("AGENT_TOKEN", "")
if not token:
    sys.exit("Set AGENT_TOKEN in the environment (never put it on the command line: it shows up in `ps`).")
req = urllib.request.Request(
    a.url.rstrip("/") + "/api/alerts",
    data=json.dumps({"source": a.source, "severity": a.severity, "title": a.title, "detail": a.detail}).encode(),
    headers={"Content-Type": "application/json", "X-Agent-Token": token}, method="POST")
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print("sent:", r.status, r.read().decode())
except urllib.error.HTTPError as e:
    sys.exit(f"server said HTTP {e.code}: {e.read().decode()[:200]}")
