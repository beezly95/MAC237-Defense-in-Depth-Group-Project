import re
from datetime import datetime, timezone
from pathlib import Path


def parse_firewall(text):
    records = []

    for line in text.splitlines():
        if "MAC237-SUSPICIOUS:" not in line:
            continue

        source = re.search(r"\bSRC=(\S+)", line)

        if source:
            timestamp = datetime.fromisoformat(
                line.split()[0]
            ).astimezone(timezone.utc)

            records.append({
                "timestamp": timestamp.isoformat(),
                "source_ip": source.group(1),
                "action": "LOG"
            })

    return records


def parse_suricata(text, local_tz):
    records = []

    for line in text.splitlines():
        match = re.search(
            r"\{[^}]+\}\s+(\d+\.\d+\.\d+\.\d+)",
            line
        )

        if match:
            timestamp = datetime.strptime(
                line.split()[0],
                "%m/%d/%Y-%H:%M:%S.%f"
            ).replace(tzinfo=local_tz)

            records.append({
                "timestamp": timestamp.astimezone(
                    timezone.utc
                ).isoformat(),
                "source_ip": match.group(1),
                "alert": line.split("[**]")[1].strip()
            })

    return records
