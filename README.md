# SentinelLog - Log-Based Intrusion Detection System (LIDS)

**Log-Based Intrusion Detection System (LIDS)** built in Python using internal module(`tkinter`, `re`, `collections`, `csv`, `datetime`). No external `pip` packages are required, making it effortless to run on any computer or personal laptop.

## 1. Project Overview & Objective

Web servers and Linux systems record every user request and login attempt in log files (`access.log`, `auth.log`). Manually inspecting thousands of log lines to spot cyber attacks is slow and error-prone.

**SentinelLog** automates this process using two foundational Intrusion Detection techniques taught in Computer Networks and Cyber Security courses:
1. **Signature-Based Detection (Pattern Matching)**: Uses Regular Expressions (`re`) to detect known attack payloads in real time.
2. **Threshold / Anomaly Heuristics (Stateful Counting)**: Tracks per-IP activity using hash maps (`collections.defaultdict`) to detect Brute-Force password attacks and Denial-of-Service (DoS) request floods.

## 2. Project Directory Structure

Log_Based_IDS_Project/
├── main.py                  # Main Desktop GUI Application (Tkinter)
├── log_analyzer.py          # Core log parsing & intrusion detection engine
├── rules.py                 # Signature regex rules & threshold constants
├── log_generator.py         # Generates realistic web & SSH sample logs
├── cli_runner.py            # Optional terminal/command-line report runner
├── sample_logs/
│   ├── web_access.log       # Pre-generated Apache/Nginx web server log
│   └── ssh_auth.log         # Pre-generated Linux SSH authentication log
└── reports/                 # Default folder for exported CSV security reports

## 3. Supported Detection Rules

| Rule ID | Attack / Threat Name | Severity | Detection Method |
| :--- | :--- | :--- | :--- |
| `RULE-101` | SQL Injection Attempt | High | Regex matching (`UNION SELECT`, `OR 1=1`, `DROP TABLE`, `--`) |
| `RULE-102` | Cross-Site Scripting (XSS) | Medium | Regex matching (`<script>`, `javascript:`, `onerror=`, `alert()`) |
| `RULE-103` | Directory Traversal Attempt | High | Regex matching (`../../`, `/etc/passwd`, `/etc/shadow`) |
| `RULE-104` | Sensitive File / Admin Probe | Low | Regex matching (`/.env`, `/phpmyadmin`, `/wp-admin`, `/.git`) |
| `RULE-105` | Suspicious Scanner / Tool | Low | Regex matching (`sqlmap`, `nikto`, `nmap`, `gobuster`) |
| `RULE-106` | Root / Invalid User SSH Login | Medium | Regex matching (`Failed password for root`, `invalid user`) |
| `RULE-201` | Brute-Force Login Attack | High | Threshold counter (`>= 5` failed logins from the same IP) |
| `RULE-202` | Potential DoS / Request Flood | Medium | Threshold counter (`>= 15` rapid requests from the same IP) |

## 4. How to Run the Project

### Prerequisites
- **Python 3.8+** installed (uses standard library only).

### Launching the Graphical User Interface (GUI)
Open a terminal or command prompt inside the `Log_Based_IDS_Project` folder and run:

python main.py

### Running in Command-Line (CLI) Mode (Optional)
To view a formatted summary table in the terminal:

python cli_runner.py
python cli_runner.py sample_logs/ssh_auth.log


## 5. Key UI Features for Live Project Demonstration

1. **Color-Coded Alert Table**: Highlights **High** severity alerts in soft crimson, **Medium** in amber, and **Low** in sky blue.
2. **Interactive Filter & Search Bar**: Filter alerts by severity level or search instantaneously by IP address, rule ID, or payload keyword.
3. **Raw Log Inspector Panel**: Click any alert row to inspect the exact line number, rule explanation, and raw log payload at the bottom of the window.
4. **CSV Report Export**: Export detected incidents to a `.csv` spreadsheet for documentation.
