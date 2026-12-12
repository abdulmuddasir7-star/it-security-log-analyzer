import re
import json
from collections import Counter
from datetime import datetime

# Sample server authentication log entries (SSH / VPN / Admin Portal)
SAMPLE_LOGS = """
2026-12-10 08:14:02 Failed password for invalid user admin from 185.220.101.45 port 51234
2026-12-10 08:14:05 Failed password for invalid user root from 185.220.101.45 port 51238
2026-12-10 08:14:09 Failed password for invalid user test from 185.220.101.45 port 51242
2026-12-10 08:14:12 Failed password for root from 185.220.101.45 port 51249
2026-12-10 08:15:30 Accepted publickey for ops_admin from 10.20.4.18 port 60112
2026-12-10 09:02:11 Failed password for user sales_lead from 91.240.118.12 port 44120
2026-12-10 09:02:15 Failed password for user sales_lead from 91.240.118.12 port 44125
2026-12-10 09:02:18 Failed password for user sales_lead from 91.240.118.12 port 44131
2026-12-10 09:02:22 Failed password for user sales_lead from 91.240.118.12 port 44139
2026-12-10 09:02:26 Failed password for user sales_lead from 91.240.118.12 port 44144
2026-12-10 09:45:10 Accepted password for net_eng from 10.20.4.22 port 55210
2026-12-10 10:11:04 Failed password for invalid user oracle from 203.0.113.77 port 33890
"""

LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<status>Failed|Accepted)\s+\w+\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def analyze_logs(log_text: str, brute_force_threshold: int = 3) -> dict:
    failed_ips = Counter()
    targeted_users = Counter()
    successful_logins = []
    total_events = 0

    for line in log_text.strip().splitlines():
        match = LOG_PATTERN.search(line)
        if not match:
            continue
        total_events += 1
        data = match.groupdict()

        if data["status"] == "Failed":
            failed_ips[data["ip"]] += 1
            targeted_users[data["user"]] += 1
        else:
            successful_logins.append({
                "timestamp": data["timestamp"],
                "user": data["user"],
                "ip": data["ip"]
            })

    flagged_ips = [
        {"ip_address": ip, "failed_attempts": count, "severity": "HIGH"}
        for ip, count in failed_ips.items()
        if count >= brute_force_threshold
    ]

    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "total_events_parsed": total_events,
        "total_failed_attempts": sum(failed_ips.values()),
        "flagged_brute_force_sources": flagged_ips,
        "most_targeted_accounts": dict(targeted_users.most_common(5)),
        "authorized_logins": successful_logins
    }


if __name__ == "__main__":
    report = analyze_logs(SAMPLE_LOGS, brute_force_threshold=3)
    print("=== SECURITY LOG AUDIT SUMMARY ===")
    print(json.dumps(report, indent=2))
