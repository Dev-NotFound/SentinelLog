"""
cli_runner.py
-------------
Command-Line Interface (CLI) runner for SentinelLog IDS.
Allows running log analysis directly in the terminal if desired during viva/testing.
"""

import os
import sys
from log_analyzer import LogAnalyzer


def run_cli(filepath):
    analyzer = LogAnalyzer()
    alerts = analyzer.analyze_file(filepath)
    stats = analyzer.get_summary_stats()

    print("=" * 78)
    print(f" SentinelLog IDS - CLI Report for: {os.path.basename(filepath)}")
    print("=" * 78)
    print(
        f" Lines Scanned : {stats['total_lines']}\n"
        f" Total Alerts  : {stats['total_alerts']} "
        f"(High: {stats['high']}, Medium: {stats['medium']}, Low: {stats['low']})\n"
        f" Suspicious IPs: {stats['suspicious_ips']}"
    )
    print("-" * 78)
    print(f"{'ID':<4} {'SEV':<8} {'RULE':<10} {'SOURCE IP':<16} {'LINE':<6} {'ATTACK TYPE'}")
    print("-" * 78)
    for a in alerts:
        print(
            f"{a['id']:<4} {a['severity']:<8} {a['rule_id']:<10} "
            f"{a['source_ip']:<16} {a['line_number']:<6} {a['attack_type']}"
        )
    print("=" * 78)


if __name__ == "__main__":
    default_log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_logs", "web_access.log")
    target = sys.argv[1] if len(sys.argv) > 1 else default_log
    run_cli(target)
