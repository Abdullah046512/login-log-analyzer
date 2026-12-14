# Login Log Analyzer

A Python-based defensive security tool that analyzes SSH authentication logs, detects suspicious login patterns, and generates actionable reports.

Built as a hands-on cybersecurity project to practice log analysis, brute-force detection logic, and security reporting.

## Features

- Parses SSH login events from log files (`Failed` / `Accepted` password attempts)
- Extracts username, source IP, status, and timestamp for each event
- Detects suspicious IPs based on a configurable failed-attempt threshold
- Flags successful logins that occur after repeated failures (possible compromise indicator)
- Generates a structured text report (`login_report.txt`)
- Exports results to CSV (`login_analysis.csv`)
- Includes a Tkinter GUI dashboard for visual analysis
- Includes a CLI for quick terminal-based analysis

## Project Structure

```text
login-log-analyzer/
├── analyzer.py          # CLI analyzer (report + CSV export)
├── gui.py               # Tkinter GUI dashboard
├── sample_logs.txt      # Sample SSH log input
├── login_report.txt     # Generated text report (sample output)
├── login_analysis.csv   # Generated CSV export (sample output)
├── requirements.txt     # Dependency notes
├── LICENSE              # MIT license
└── README.md
```

## Requirements

- Python 3.8+
- Tkinter (included with most Python installations) for the GUI

No third-party packages are required.

## Usage

### CLI

Run the analyzer against the included sample log:

```bash
python3 analyzer.py sample_logs.txt
```

Custom options:

```bash
python3 analyzer.py /path/to/auth.log --threshold 5 --report report.txt --csv results.csv
```

### GUI

Launch the dashboard:

```bash
python3 gui.py
```

Then click **ANALYZE LOGS** to load and analyze `sample_logs.txt` from the project folder. You can export the current results to CSV from the dashboard.

## Detection Logic

- **Suspicious IP**: an IP is flagged when failed login attempts reach the threshold (default: `3`).
- **Success After Failures**: a successful login is flagged when it occurs after the same IP has already crossed the failed-attempt threshold. This can indicate a brute-force compromise and should be investigated.

> Note: These alerts are indicators for investigation, not proof of an attack.

## Sample Output

```text
===== LOGIN ANALYSIS =====
Total logs: 6
Failed logins: 5
Successful logins: 1
Suspicious IPs: 1
```

## Security & Ethics

This project is for defensive learning and log-monitoring practice. Use it only on systems and logs you own or are authorized to analyze.

## Author

**Abdullah Bashir**  
Cybersecurity student focused on detection, networking, and Linux.
