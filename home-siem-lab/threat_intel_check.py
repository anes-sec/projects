#!/usr/bin/env python3
"""
threat_intel_check.py

Part of the Home SIEM Lab project.

Takes one or more IP addresses (e.g. flagged by a Kibana detection rule
for repeated SSH authentication failures) and checks each one against
the AbuseIPDB threat intelligence API. Prints a clean report showing
whether each IP has a history of reported malicious activity.

Usage:
    python3 threat_intel_check.py 1.2.3.4 5.6.7.8
    python3 threat_intel_check.py --file suspicious_ips.txt

Setup:
    1. Sign up for a free API key at https://www.abuseipdb.com/register
    2. Paste your key into API_KEY below, OR set it as an environment
       variable: export ABUSEIPDB_API_KEY="your-key-here"
"""

import argparse
import os
import sys
import requests

# ---- Configuration ----
# Prefer an environment variable so the real key never has to be
# committed to GitHub. Falls back to the placeholder below.
API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "PASTE_YOUR_API_KEY_HERE")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def check_ip(ip_address: str) -> dict:
    """Query AbuseIPDB for a single IP address and return the parsed result."""
    headers = {
        "Key": API_KEY,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
    }

    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)

    if response.status_code != 200:
        return {
            "ip": ip_address,
            "error": f"API returned status {response.status_code}: {response.text[:200]}",
        }

    data = response.json().get("data", {})
    return {
        "ip": ip_address,
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "is_public": data.get("isPublic"),
        "last_reported": data.get("lastReportedAt"),
    }


def print_report(result: dict) -> None:
    """Pretty-print one IP's threat intel result."""
    print(f"\n{'='*50}")
    print(f"IP Address: {result['ip']}")
    print(f"{'='*50}")

    if "error" in result:
        print(f"  Could not retrieve data: {result['error']}")
        return

    if result["is_public"] is False:
        print("  This is a private/internal IP address (e.g. RFC1918 range).")
        print("  Public threat intelligence services do not track private IPs.")
        print("  This is expected for lab/home-network attacker addresses.")
        return

    score = result["abuse_score"]
    verdict = "CLEAN" if score == 0 else "SUSPICIOUS" if score < 50 else "MALICIOUS"

    print(f"  Abuse Confidence Score : {score}/100  [{verdict}]")
    print(f"  Total Reports          : {result['total_reports']}")
    print(f"  Country                : {result['country']}")
    print(f"  ISP                    : {result['isp']}")
    print(f"  Last Reported          : {result['last_reported'] or 'Never'}")


def main():
    parser = argparse.ArgumentParser(
        description="Check IP addresses against the AbuseIPDB threat intel API."
    )
    parser.add_argument("ips", nargs="*", help="IP addresses to check")
    parser.add_argument(
        "--file", help="Path to a text file with one IP address per line"
    )
    args = parser.parse_args()

    if API_KEY == "PASTE_YOUR_API_KEY_HERE":
        print("ERROR: No API key set.")
        print("Set the ABUSEIPDB_API_KEY environment variable, or edit this script.")
        sys.exit(1)

    ip_list = list(args.ips)
    if args.file:
        with open(args.file) as f:
            ip_list += [line.strip() for line in f if line.strip()]

    if not ip_list:
        print("No IP addresses provided. Use: python3 threat_intel_check.py <ip> [<ip> ...]")
        sys.exit(1)

    print(f"Checking {len(ip_list)} IP address(es) against AbuseIPDB...")

    for ip in ip_list:
        result = check_ip(ip)
        print_report(result)


if __name__ == "__main__":
    main()
