"""
rules.py
--------
Defines signature patterns and threshold rules for the Log-Based Intrusion Detection System (LIDS).
Designed to be clear, readable, and easy to explain during a college project viva.
"""

import re

# Threshold settings for brute-force / flood detection
BRUTE_FORCE_THRESHOLD = 5     # Number of failed logins from the same IP to trigger an alert
DOS_REQUEST_THRESHOLD = 15    # Number of rapid requests from the same IP to trigger a DoS alert

# Signature-based detection rules using regular expressions
SIGNATURE_RULES = [
    {
        "rule_id": "RULE-101",
        "name": "SQL Injection Attempt",
        "severity": "High",
        "description": "Detects common SQL injection keywords (UNION SELECT, OR 1=1, DROP TABLE, comment injection).",
        "pattern": re.compile(
            r"(union[\s+]+select|or[\s+]+1\s*=\s*1|drop[\s+]+table|--\s*$|'\s*or\s*'1'\s*=\s*'1|sleep\(\d+\))",
            re.IGNORECASE
        ),
    },
    {
        "rule_id": "RULE-102",
        "name": "Cross-Site Scripting (XSS)",
        "severity": "Medium",
        "description": "Detects script tags, javascript: URIs, or inline event handlers in web requests.",
        "pattern": re.compile(
            r"(<script.*?>|javascript:|onerror\s*=|onload\s*=|alert\(.*?\))",
            re.IGNORECASE
        ),
    },
    {
        "rule_id": "RULE-103",
        "name": "Directory Traversal Attempt",
        "severity": "High",
        "description": "Detects path traversal sequences (../) attempting to access restricted system files.",
        "pattern": re.compile(
            r"(\.\./\.\./|/etc/passwd|/etc/shadow|boot\.ini|windows\\system32)",
            re.IGNORECASE
        ),
    },
    {
        "rule_id": "RULE-104",
        "name": "Sensitive File / Admin Probe",
        "severity": "Low",
        "description": "Detects unauthorized probing for hidden configuration files or admin panels.",
        "pattern": re.compile(
            r"(/\.env|/\.git|/wp-admin|/phpmyadmin|/config\.php|/backup\.zip)",
            re.IGNORECASE
        ),
    },
    {
        "rule_id": "RULE-105",
        "name": "Suspicious Scanner / Automated Tool",
        "severity": "Low",
        "description": "Detects known vulnerability scanners or offensive security tools in User-Agent strings.",
        "pattern": re.compile(
            r"(sqlmap|nikto|nmap|dirbuster|gobuster|nessus|acunetix)",
            re.IGNORECASE
        ),
    },
    {
        "rule_id": "RULE-106",
        "name": "Root / Invalid User Login Attempt",
        "severity": "Medium",
        "description": "Detects direct SSH or authentication attempts against root or non-existent user accounts.",
        "pattern": re.compile(
            r"(Failed password for invalid user|Failed password for root|PAM: authentication error)",
            re.IGNORECASE
        ),
    },
]
