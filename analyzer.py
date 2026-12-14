import argparse
import csv
import os
import re
from collections import defaultdict

THRESHOLD = 3
LOG_PATTERN = re.compile(
    r"(Failed|Accepted) password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)"
)
TIME_PATTERN = re.compile(
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|"
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
)


def parse_logs(lines):
    events = []
    users = defaultdict(lambda: {"failed": 0, "successful": 0})
    ips = defaultdict(lambda: {"failed": 0, "successful": 0})

    for line in lines:
        match = LOG_PATTERN.search(line)
        if not match:
            continue
        status_raw, username, ip = match.groups()
        status = "FAILED" if status_raw == "Failed" else "SUCCESSFUL"
        time_match = TIME_PATTERN.search(line)
        timestamp = time_match.group() if time_match else "Not available"

        events.append({"user": username, "ip": ip, "status": status, "time": timestamp})
        key = "failed" if status == "FAILED" else "successful"
        users[username][key] += 1
        ips[ip][key] += 1

    return events, users, ips


def detect_alerts(events, ips, threshold=THRESHOLD):
    suspicious_ips = [ip for ip, data in ips.items() if data["failed"] >= threshold]
    failed_by_ip = defaultdict(int)
    success_after_failures = []

    for event in events:
        ip = event["ip"]
        if event["status"] == "FAILED":
            failed_by_ip[ip] += 1
        elif failed_by_ip[ip] >= threshold:
            success_after_failures.append(
                {
                    "ip": ip,
                    "user": event["user"],
                    "failed_before": failed_by_ip[ip],
                    "time": event["time"],
                }
            )

    return suspicious_ips, success_after_failures


def build_report(events, users, ips, suspicious_ips, success_after_failures, threshold=THRESHOLD):
    total = len(events)
    failed = sum(1 for e in events if e["status"] == "FAILED")
    successful = total - failed
    lines = []
    lines.append("=" * 65)
    lines.append("       LOGIN ATTEMPT ANALYZER REPORT")
    lines.append("=" * 65)
    lines.append("")
    lines.append(f"Total Logs       : {total}")
    lines.append(f"Failed Attempts  : {failed}")
    lines.append(f"Successful Login : {successful}")
    lines.append(f"Unique Users     : {len(users)}")
    lines.append(f"Unique IPs       : {len(ips)}")
    lines.append(f"Suspicious IPs   : {len(suspicious_ips)}")
    lines.append(f"Success After Failures Alerts: {len(success_after_failures)}")
    lines.append(f"Detection Limit  : {threshold}")
    lines.append("")
    lines.append("USER REPORTS")
    lines.append("-" * 65)
    for username, data in users.items():
        lines.append(f"{username}: Failed={data['failed']}, Successful={data['successful']}")
    lines.append("")
    lines.append("IP ANALYSIS")
    lines.append("-" * 65)
    for ip, data in ips.items():
        status = "SUSPICIOUS" if ip in suspicious_ips else "NORMAL"
        lines.append(
            f"{ip}: Failed={data['failed']}, Successful={data['successful']}, Status={status}"
        )
    lines.append("")
    lines.append("SUCCESS AFTER FAILURES ALERTS")
    lines.append("-" * 65)
    if success_after_failures:
        for item in success_after_failures:
            lines.append(
                f"IP: {item['ip']} | User: {item['user']} | "
                f"Previous failures: {item['failed_before']} | Time: {item['time']}"
            )
    else:
        lines.append("No matching activity detected.")
    lines.append("")
    lines.append("SECURITY ALERTS")
    lines.append("-" * 65)
    if suspicious_ips:
        for ip in suspicious_ips:
            lines.append(f"ALERT: {ip} has {ips[ip]['failed']} failed attempts")
    else:
        lines.append("No suspicious IP detected.")
    lines.append("")
    lines.append("COMPLETE LOGIN EVENTS")
    lines.append("-" * 65)
    for event in events:
        lines.append(
            f"User: {event['user']} | IP: {event['ip']} | Status: {event['status']} | Time: {event['time']}"
        )
    lines.append("")
    lines.append("END OF REPORT")
    return "\n".join(lines) + "\n"


def write_csv(events, path):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Username", "IP Address", "Status", "Timestamp"])
        for event in events:
            writer.writerow([event["user"], event["ip"], event["status"], event["time"]])


def main():
    parser = argparse.ArgumentParser(description="Analyze SSH login logs for suspicious activity.")
    parser.add_argument("logfile", nargs="?", default="sample_logs.txt", help="Path to log file")
    parser.add_argument("--threshold", type=int, default=THRESHOLD, help="Failed-attempt alert threshold")
    parser.add_argument("--report", default="login_report.txt", help="Output text report path")
    parser.add_argument("--csv", default="login_analysis.csv", help="Output CSV path")
    args = parser.parse_args()

    log_path = args.logfile
    if not os.path.isabs(log_path):
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), log_path)

    if not os.path.exists(log_path):
        raise SystemExit(f"Log file not found: {log_path}")

    with open(log_path, "r", encoding="utf-8", errors="ignore") as file:
        events, users, ips = parse_logs(file.readlines())

    if not events:
        raise SystemExit("No valid SSH login records found.")

    suspicious_ips, success_after_failures = detect_alerts(events, ips, args.threshold)
    report = build_report(events, users, ips, suspicious_ips, success_after_failures, args.threshold)

    report_path = args.report if os.path.isabs(args.report) else os.path.join(os.path.dirname(os.path.abspath(__file__)), args.report)
    csv_path = args.csv if os.path.isabs(args.csv) else os.path.join(os.path.dirname(os.path.abspath(__file__)), args.csv)

    with open(report_path, "w", encoding="utf-8") as file:
        file.write(report)
    write_csv(events, csv_path)

    failed = sum(1 for e in events if e["status"] == "FAILED")
    successful = len(events) - failed
    print("===== LOGIN ANALYSIS =====")
    print(f"Total logs: {len(events)}")
    print(f"Failed logins: {failed}")
    print(f"Successful logins: {successful}")
    print(f"Suspicious IPs: {len(suspicious_ips)}")
    print(f"Report saved: {report_path}")
    print(f"CSV saved: {csv_path}")


if __name__ == "__main__":
    main()
