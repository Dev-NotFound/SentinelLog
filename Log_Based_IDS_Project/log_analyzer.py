"""
log_analyzer.py
---------------
Core log parsing and intrusion detection engine.
"""

import re
from collections import defaultdict
from datetime import datetime
from rules import SIGNATURE_RULES, BRUTE_FORCE_THRESHOLD, DOS_REQUEST_THRESHOLD

# Regex pattern to extract IP address from any log line
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Regex pattern to extract timestamp from Apache/Nginx or Syslog lines
WEB_TIME_REGEX = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}[^\]]*)\]")
SYSLOG_TIME_REGEX = re.compile(r"^([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")


class LogAnalyzer:
    """Analyzes log files using signature matching and threshold heuristics."""

    def __init__(self):
        self.reset()

    def reset(self):
        """Resets current analysis state."""
        self.alerts = []
        self.total_lines = 0
        self.ip_request_counts = defaultdict(int)
        self.ip_failed_logins = defaultdict(int)
        self.ip_first_seen_line = {}

    def extract_timestamp(self, line):
        """Extracts a readable timestamp from a log line if present."""
        web_match = WEB_TIME_REGEX.search(line)
        if web_match:
            return web_match.group(1)
        sys_match = SYSLOG_TIME_REGEX.search(line)
        if sys_match:
            return sys_match.group(1)
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def extract_ip(self, line):
        """Extracts the first IPv4 address found in a log line."""
        match = IP_REGEX.search(line)
        return match.group(0) if match else "Unknown"

    def analyze_file(self, filepath):
        """
        Reads a log file line by line, applies signature rules and threshold counters,
        and returns a list of alert dictionaries.
        """
        self.reset()

        with open(filepath, "r", encoding="utf-8", errors="replace") as file:
            for line_num, raw_line in enumerate(file, start=1):
                line = raw_line.strip()
                if not line:
                    continue

                self.total_lines += 1
                ip_addr = self.extract_ip(line)
                timestamp = self.extract_timestamp(line)

                if ip_addr != "Unknown":
                    self.ip_request_counts[ip_addr] += 1
                    if ip_addr not in self.ip_first_seen_line:
                        self.ip_first_seen_line[ip_addr] = (line_num, timestamp)

                # Track failed login attempts for Brute-Force threshold detection
                if "failed password" in line.lower() or " 401 " in line or "authentication failure" in line.lower():
                    if ip_addr != "Unknown":
                        self.ip_failed_logins[ip_addr] += 1

                # Check each signature rule against the current log line
                for rule in SIGNATURE_RULES:
                    if rule["pattern"].search(line):
                        self.alerts.append({
                            "id": len(self.alerts) + 1,
                            "line_number": line_num,
                            "timestamp": timestamp,
                            "source_ip": ip_addr,
                            "rule_id": rule["rule_id"],
                            "attack_type": rule["name"],
                            "severity": rule["severity"],
                            "description": rule["description"],
                            "raw_log": line,
                        })

        # Post-processing: Check Brute-Force Login Thresholds
        for ip_addr, fail_count in self.ip_failed_logins.items():
            if fail_count >= BRUTE_FORCE_THRESHOLD:
                first_line, first_time = self.ip_first_seen_line.get(ip_addr, (1, "N/A"))
                self.alerts.append({
                    "id": len(self.alerts) + 1,
                    "line_number": first_line,
                    "timestamp": first_time,
                    "source_ip": ip_addr,
                    "rule_id": "RULE-201",
                    "attack_type": f"Brute-Force Attack ({fail_count} Failed Logins)",
                    "severity": "High",
                    "description": (
                        f"IP {ip_addr} exceeded the failed login threshold "
                        f"({fail_count} failed attempts >= {BRUTE_FORCE_THRESHOLD})."
                    ),
                    "raw_log": f"[Threshold Summary] {fail_count} failed authentication attempts detected from {ip_addr}.",
                })

        # Post-processing: Check High Request Rate / DoS Thresholds
        for ip_addr, req_count in self.ip_request_counts.items():
            if req_count >= DOS_REQUEST_THRESHOLD:
                first_line, first_time = self.ip_first_seen_line.get(ip_addr, (1, "N/A"))
                self.alerts.append({
                    "id": len(self.alerts) + 1,
                    "line_number": first_line,
                    "timestamp": first_time,
                    "source_ip": ip_addr,
                    "rule_id": "RULE-202",
                    "attack_type": f"Potential DoS / Flood ({req_count} Requests)",
                    "severity": "Medium",
                    "description": (
                        f"IP {ip_addr} sent {req_count} requests in a single log capture "
                        f"(threshold: {DOS_REQUEST_THRESHOLD})."
                    ),
                    "raw_log": f"[Threshold Summary] {req_count} total requests recorded from {ip_addr}.",
                })

        return self.alerts

    def get_summary_stats(self):
        """Returns summary counts for the UI metric cards."""
        high_count = sum(1 for a in self.alerts if a["severity"] == "High")
        medium_count = sum(1 for a in self.alerts if a["severity"] == "Medium")
        low_count = sum(1 for a in self.alerts if a["severity"] == "Low")
        suspicious_ips = len(set(a["source_ip"] for a in self.alerts if a["source_ip"] != "Unknown"))

        return {
            "total_lines": self.total_lines,
            "total_alerts": len(self.alerts),
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "suspicious_ips": suspicious_ips,
        }
