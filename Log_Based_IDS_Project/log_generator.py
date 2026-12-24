"""
log_generator.py
----------------
Generates realistic sample log files containing both normal traffic and simulated attacks

"""

import os
import random


def generate_web_access_log(filepath):
    """Creates a realistic Apache/Nginx access log with normal and malicious entries."""
    lines = [
        '192.168.1.10 - - [09/Nov/2026:10:01:12 +0530] "GET /index.html HTTP/1.1" 200 4520 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"',
        '192.168.1.14 - - [09/Nov/2026:10:01:45 +0530] "GET /assets/css/style.css HTTP/1.1" 200 1890 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X)"',
        '192.168.1.19 - - [09/Nov/2026:10:02:10 +0530] "GET /products?category=books HTTP/1.1" 200 6120 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64)"',
        '10.0.2.55 - - [09/Nov/2026:10:03:05 +0530] "GET /login.php?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200 1420 "-" "Mozilla/5.0"',
        '192.168.1.25 - - [09/Nov/2026:10:03:40 +0530] "GET /about.html HTTP/1.1" 200 3100 "-" "Mozilla/5.0"',
        '45.33.32.156 - - [09/Nov/2026:10:04:11 +0530] "GET /search.php?q=<script>alert(\'XSS\')</script> HTTP/1.1" 200 2150 "-" "Mozilla/5.0"',
        '198.51.100.42 - - [09/Nov/2026:10:05:00 +0530] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403 412 "-" "curl/7.88.1"',
        '203.0.113.88 - - [09/Nov/2026:10:05:22 +0530] "GET /.env HTTP/1.1" 404 210 "-" "Mozilla/5.0"',
        '203.0.113.88 - - [09/Nov/2026:10:05:25 +0530] "GET /phpmyadmin/index.php HTTP/1.1" 404 210 "-" "Nikto/2.1.6"',
        '10.0.2.55 - - [09/Nov/2026:10:06:01 +0530] "GET /items.php?id=5 UNION SELECT username, password FROM users-- HTTP/1.1" 500 812 "-" "sqlmap/1.7.2"',
        '192.168.1.30 - - [09/Nov/2026:10:06:30 +0530] "POST /contact.php HTTP/1.1" 200 980 "-" "Mozilla/5.0"',
    ]

    # Add simulated brute-force HTTP 401 login failures from 172.16.0.99
    for i in range(6):
        lines.append(
            f'172.16.0.99 - - [09/Nov/2026:10:07:{10 + i:02d} +0530] "POST /api/login HTTP/1.1" 401 340 "-" "Mozilla/5.0"'
        )

    # Add simulated DoS / rapid request burst from 185.220.101.7
    for i in range(16):
        lines.append(
            f'185.220.101.7 - - [09/Nov/2026:10:08:{10 + i:02d} +0530] "GET /index.html?burst={i} HTTP/1.1" 200 4520 "-" "Mozilla/5.0"'
        )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def generate_ssh_auth_log(filepath):
    """Creates a realistic Linux SSH auth.log with normal logins and brute-force attacks."""
    lines = [
        "Nov  9 09:15:02 college-server sshd[1021]: Accepted publickey for student from 192.168.1.50 port 51234 ssh2",
        "Nov  9 09:18:40 college-server sshd[1045]: pam_unix(sshd:session): session opened for user student by (uid=0)",
        "Nov  9 09:22:11 college-server sshd[1102]: Failed password for invalid user admin from 103.45.67.89 port 39102 ssh2",
        "Nov  9 09:22:14 college-server sshd[1104]: Failed password for root from 103.45.67.89 port 39108 ssh2",
        "Nov  9 09:22:18 college-server sshd[1106]: Failed password for root from 103.45.67.89 port 39115 ssh2",
        "Nov  9 09:22:21 college-server sshd[1109]: Failed password for invalid user test from 103.45.67.89 port 39120 ssh2",
        "Nov  9 09:22:25 college-server sshd[1112]: Failed password for root from 103.45.67.89 port 39129 ssh2",
        "Nov  9 09:22:29 college-server sshd[1115]: Failed password for invalid user oracle from 103.45.67.89 port 39140 ssh2",
        "Nov  9 09:30:05 college-server sshd[1201]: Accepted password for faculty from 192.168.1.12 port 49811 ssh2",
    ]

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def generate_random_demo_log(filepath):
    """Generates a fresh randomized mixed log file when the user clicks 'Generate Demo Log' in the UI."""
    normal_ips = ["192.168.1.11", "192.168.1.22", "192.168.1.35", "10.10.1.15"]
    attacker_ips = ["45.83.64.12", "103.21.244.8", "198.51.100.77", "91.240.118.172"]
    normal_paths = ["/index.html", "/courses.html", "/timetable.pdf", "/assets/logo.png", "/contact.html"]

    attack_payloads = [
        'GET /student_portal.php?id=101\' OR 1=1-- HTTP/1.1" 200 1820 "-" "Mozilla/5.0"',
        'GET /results.php?roll=1 UNION SELECT user,password FROM admin-- HTTP/1.1" 500 620 "-" "sqlmap/1.7"',
        'GET /feedback.php?msg=<script>alert(document.cookie)</script> HTTP/1.1" 200 1400 "-" "Mozilla/5.0"',
        'GET /view.php?doc=../../../etc/passwd HTTP/1.1" 403 310 "-" "curl/7.81.0"',
        'GET /.env HTTP/1.1" 404 190 "-" "Nikto/2.1.6"',
        'GET /wp-admin/setup-config.php HTTP/1.1" 404 210 "-" "gobuster/3.5"',
    ]

    lines = []
    for minute in range(10, 35):
        if random.random() < 0.65:
            ip = random.choice(normal_ips)
            path = random.choice(normal_paths)
            lines.append(
                f'{ip} - - [09/Nov/2026:11:{minute:02d}:15 +0530] "GET {path} HTTP/1.1" 200 3200 "-" "Mozilla/5.0"'
            )
        else:
            ip = random.choice(attacker_ips)
            payload = random.choice(attack_payloads)
            lines.append(
                f'{ip} - - [09/Nov/2026:11:{minute:02d}:42 +0530] "{payload}'
            )

    # Guarantee a Brute-Force burst so threshold detection always triggers in demo
    bf_ip = random.choice(attacker_ips)
    for sec in range(10, 17):
        lines.append(
            f'Nov  9 11:40:{sec:02d} college-server sshd[2410]: Failed password for root from {bf_ip} port {42000 + sec} ssh2'
        )

    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    base = os.path.join(os.path.dirname(__file__), "sample_logs")
    os.makedirs(base, exist_ok=True)
    generate_web_access_log(os.path.join(base, "web_access.log"))
    generate_ssh_auth_log(os.path.join(base, "ssh_auth.log"))
    print("Sample logs generated successfully in sample_logs/")
