#!/usr/bin/env python3
"""Simulate a live PORT_OPENED (or PORT_CLOSED with --cleanup) drift event on lab-web.

Usage:
    python scripts/simulate_drift.py            # Open temporary port 8080 on asm-lab-web and scan
    python scripts/simulate_drift.py --cleanup  # Remove temporary port 8080 and scan
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request

DEFAULT_API_URL = "http://localhost:8000"
CONTAINER_NAME = "asm-lab-web"
DRIFT_CONF_PATH = "/etc/nginx/conf.d/drift-demo.conf"
DRIFT_PORT = 8080

NGINX_DRIFT_CONF = f"""server {{
    listen {DRIFT_PORT};
    server_name _;
    location / {{
        return 200 "temporary drift demo service on port {DRIFT_PORT}\\n";
    }}
}}
"""


def api_request(base_url: str, method: str, path: str) -> dict | list:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_docker_exec(sh_command: str) -> None:
    cmd = ["docker", "exec", CONTAINER_NAME, "sh", "-c", sh_command]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"docker exec failed ({result.returncode}): {result.stderr.strip() or result.stdout.strip()}"
        )


def find_lab_web(base_url: str) -> dict:
    targets = api_request(base_url, "GET", "/api/targets")
    for target in targets:
        if target.get("name") == "lab-web" or target.get("host") == "lab-web":
            return target
    raise RuntimeError("Target 'lab-web' not found in monitor-api.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulate a live drift event on lab-web.")
    parser.add_argument(
        "--api-url",
        default=DEFAULT_API_URL,
        help=f"monitor-api base URL (default: {DEFAULT_API_URL})",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Remove the temporary port 8080 listener and trigger a scan (fires PORT_CLOSED).",
    )
    args = parser.parse_args()

    try:
        target = find_lab_web(args.api_url)
        target_id = target["id"]
        print(f"Found target lab-web ({target_id})")

        if args.cleanup:
            print(f"Removing temporary port {DRIFT_PORT} listener from {CONTAINER_NAME}...")
            run_docker_exec(f"rm -f {DRIFT_CONF_PATH} && nginx -s reload")
        else:
            existing_scans = api_request(args.api_url, "GET", f"/api/scans?target_id={target_id}")
            if not existing_scans:
                print("No baseline scan found yet — running initial baseline scan on lab-web...")
                api_request(args.api_url, "POST", f"/api/targets/{target_id}/scan")

            print(f"Opening temporary port {DRIFT_PORT}/tcp on {CONTAINER_NAME}...")
            escaped = NGINX_DRIFT_CONF.replace("'", "'\"'\"'")
            run_docker_exec(f"printf '%s' '{escaped}' > {DRIFT_CONF_PATH} && nginx -s reload")

        print("Triggering immediate scan on lab-web via monitor-api...")
        scan_result = api_request(args.api_url, "POST", f"/api/targets/{target_id}/scan")
        events = scan_result.get("drift_events", [])
        print(f"Scan status: {scan_result['scan']['status']} | Open ports: {scan_result['scan']['open_ports_count']}")
        print(f"Drift events detected ({len(events)}):")
        for ev in events:
            print(f"  - [{ev['severity']}] {ev['event_type']}: {ev['summary']}")
        return 0
    except (RuntimeError, urllib.error.URLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
