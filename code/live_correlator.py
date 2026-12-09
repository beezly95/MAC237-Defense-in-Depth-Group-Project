import csv
import subprocess
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
from parse_live_logs import parse_firewall, parse_suricata

BASE_DIR = Path(__file__).resolve().parent
TIME_WINDOW = 60


def load_logs(filename):
    with open(BASE_DIR / filename, newline="") as file:
        return list(csv.DictReader(file))


def time_difference(first, second):
    first_time = datetime.fromisoformat(first)
    second_time = datetime.fromisoformat(second)
    return abs((first_time - second_time).total_seconds())


def correlate_logs(firewall_logs, ids_logs):
    firewall_alerts = [
        log for log in firewall_logs
        if log["action"].upper() == "LOG"
    ]

    ids_alerts = [
        log for log in ids_logs
        if log["alert"].upper() != "NONE"
    ]

    sources = sorted(
        {log["source_ip"] for log in firewall_logs + ids_logs}
    )

    print("=" * 55)
    print("MAC237 - Defense-in-Depth Security Tool")
    print("=" * 55)

    for ip in sources:
        fw = [
            log for log in firewall_alerts
            if log["source_ip"] == ip
        ]

        ids = [
            log for log in ids_alerts
            if log["source_ip"] == ip
        ]

        correlated = any(
            time_difference(f["timestamp"], i["timestamp"])
            <= TIME_WINDOW
            for f in fw
            for i in ids
        )

        if correlated:
            status = "HIGH - Correlated security alerts"
        elif fw or ids:
            status = "MEDIUM - Uncorrelated security alerts"
        else:
            status = "LOW - No security alerts"

        print(f"\nSource IP: {ip}")
        print(f"Firewall alerts: {len(fw)}")
        print(f"IDS alerts: {len(ids)}")
        print(f"Risk level: {status}")

    print("\nAnalysis complete.")
    print("=" * 55)


if __name__ == "__main__":
    local_tz = ZoneInfo("America/New_York")

    firewall_text = subprocess.check_output(
        ["sudo", "journalctl", "-k", "-o",
         "short-iso", "--no-pager"],
        text=True
    )

    ids_text = subprocess.check_output(
        ["sudo", "cat", "/var/log/suricata/fast.log"],
        text=True
    )

    firewall_logs = parse_firewall(firewall_text)
    ids_logs = parse_suricata(ids_text, local_tz)

    correlate_logs(firewall_logs, ids_logs)
