"""
main.py
-------
SentinelLog - Log-Based Intrusion Detection System 
"""

import csv
import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from log_analyzer import LogAnalyzer
from log_generator import (
    generate_web_access_log,
    generate_ssh_auth_log,
    generate_random_demo_log,
)



COLORS = {
    "bg_main": "#F4F6F9",       
    "bg_header": "#1E293B",     
    "fg_header": "#FFFFFF",     
    "fg_sub": "#94A3B8",        
    "card_bg": "#FFFFFF",       
    "card_border": "#E2E8F0",   
    "text_primary": "#0F172A",  
    "text_muted": "#64748B",    
    "accent": "#2563EB",        
    "accent_hover": "#1D4ED8",
    "high_bg": "#FEE2E2",       
    "high_fg": "#DC2626",       
    "med_bg": "#FEF3C7",        
    "med_fg": "#D97706",        
    "low_bg": "#E0F2FE",        
    "low_fg": "#0284C7",        
}


class IntrusionDetectionApp:
    """Main Tkinter GUI Application for the Log-Based Intrusion Detection System."""

    def __init__(self, root):
        self.root = root
        self.root.title("SentinelLog")
        self.root.geometry("1120x720")
        self.root.minsize(960, 620)
        self.root.configure(bg=COLORS["bg_main"])

        self.analyzer = LogAnalyzer()
        self.current_file = None
        self.all_alerts = []

        # Ensure sample logs exist on startup
        self.sample_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_logs")
        os.makedirs(self.sample_dir, exist_ok=True)
        web_sample = os.path.join(self.sample_dir, "web_access.log")
        ssh_sample = os.path.join(self.sample_dir, "ssh_auth.log")
        if not os.path.exists(web_sample):
            generate_web_access_log(web_sample)
        if not os.path.exists(ssh_sample):
            generate_ssh_auth_log(ssh_sample)

        self._configure_styles()
        self._build_header()
        self._build_toolbar()
        self._build_summary_cards()
        self._build_filter_bar()
        self._build_alerts_table()
        self._build_detail_panel()
        self._build_statusbar()

        # Automatically load the sample web access log on launch for immediate preview
        self.load_and_analyze(web_sample)

    def _configure_styles(self):
        """Sets up clean ttk styles for tables and widgets."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#FFFFFF",
            foreground=COLORS["text_primary"],
            rowheight=30,
            fieldbackground="#FFFFFF",
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        style.configure(
            "Treeview.Heading",
            background="#E2E8F0",
            foreground=COLORS["text_primary"],
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padding=(8, 6),
        )
        style.map(
            "Treeview",
            background=[("selected", "#DBEAFE")],
            foreground=[("selected", "#1E3A8A")],
        )

    def _build_header(self):
        """Builds the top dark-slate banner."""
        header = tk.Frame(self.root, bg=COLORS["bg_header"], padx=24, pady=16)
        header.pack(fill="x")

        title_box = tk.Frame(header, bg=COLORS["bg_header"])
        title_box.pack(side="left")

        tk.Label(
            title_box,
            text="SentinelLog Intrusion Detection System",
            font=("Segoe UI", 18, "bold"),
            bg=COLORS["bg_header"],
            fg=COLORS["fg_header"],
        ).pack(anchor="w")

        tk.Label(
            title_box,
            text="Signature & Threshold Log-Based Intrusion Detection System",
            font=("Segoe UI", 10),
            bg=COLORS["bg_header"],
            fg=COLORS["fg_sub"],
        ).pack(anchor="w", pady=(2, 0))

        # Quick rules info button on the right
        info_btn = tk.Button(
            header,
            text="Rules Info",
            command=self.show_rules_dialog,
            bg="#334155",
            fg="#FFFFFF",
            activebackground="#475569",
            activeforeground="#FFFFFF",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
        )
        info_btn.pack(side="right")

    def _build_toolbar(self):
        """Builds the action bar for loading logs, generating demo data, and exporting reports."""
        toolbar = tk.Frame(self.root, bg=COLORS["bg_main"], padx=24, pady=12)
        toolbar.pack(fill="x")

        btn_style = {
            "relief": "flat",
            "font": ("Segoe UI", 10, "bold"),
            "padx": 14,
            "pady": 6,
            "cursor": "hand2",
        }

        tk.Button(
            toolbar,
            text="Open Log File...",
            command=self.browse_log_file,
            bg=COLORS["accent"],
            fg="#FFFFFF",
            activebackground=COLORS["accent_hover"],
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            toolbar,
            text="Load Web Sample",
            command=lambda: self.load_and_analyze(os.path.join(self.sample_dir, "web_access.log")),
            bg="#FFFFFF",
            fg=COLORS["text_primary"],
            activebackground="#E2E8F0",
            **btn_style,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            toolbar,
            text="Load SSH Sample",
            command=lambda: self.load_and_analyze(os.path.join(self.sample_dir, "ssh_auth.log")),
            bg="#FFFFFF",
            fg=COLORS["text_primary"],
            activebackground="#E2E8F0",
            **btn_style,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            toolbar,
            text="Generate New Demo Log",
            command=self.create_and_load_demo_log,
            bg="#0F766E",
            fg="#FFFFFF",
            activebackground="#115E59",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            toolbar,
            text="Export CSV Report",
            command=self.export_csv_report,
            bg="#334155",
            fg="#FFFFFF",
            activebackground="#1E293B",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side="right")

    def _build_summary_cards(self):
        """Builds 5 clean KPI summary cards for real-time statistics."""
        cards_frame = tk.Frame(self.root, bg=COLORS["bg_main"], padx=24, pady=4)
        cards_frame.pack(fill="x")

        self.card_vars = {
            "total_lines": tk.StringVar(value="0"),
            "total_alerts": tk.StringVar(value="0"),
            "high": tk.StringVar(value="0"),
            "medium": tk.StringVar(value="0"),
            "suspicious_ips": tk.StringVar(value="0"),
        }

        card_configs = [
            ("Lines Scanned", "total_lines", COLORS["text_primary"]),
            ("Total Alerts", "total_alerts", COLORS["accent"]),
            ("High Severity", "high", COLORS["high_fg"]),
            ("Medium Severity", "medium", COLORS["med_fg"]),
            ("Suspicious IPs", "suspicious_ips", "#7C3AED"),
        ]

        for idx, (label, key, color) in enumerate(card_configs):
            card = tk.Frame(
                cards_frame,
                bg=COLORS["card_bg"],
                highlightbackground=COLORS["card_border"],
                highlightthickness=1,
                padx=16,
                pady=10,
            )
            card.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 10, 0))
            cards_frame.grid_columnconfigure(idx, weight=1)

            tk.Label(
                card,
                text=label.upper(),
                font=("Segoe UI", 8, "bold"),
                bg=COLORS["card_bg"],
                fg=COLORS["text_muted"],
            ).pack(anchor="w")

            tk.Label(
                card,
                textvariable=self.card_vars[key],
                font=("Segoe UI", 20, "bold"),
                bg=COLORS["card_bg"],
                fg=color,
            ).pack(anchor="w", pady=(2, 0))

    def _build_filter_bar(self):
        """Builds the severity filter and IP/keyword search bar."""
        filter_frame = tk.Frame(self.root, bg=COLORS["bg_main"], padx=24, pady=10)
        filter_frame.pack(fill="x")

        tk.Label(
            filter_frame,
            text="Filter by Severity:",
            font=("Segoe UI", 10, "bold"),
            bg=COLORS["bg_main"],
            fg=COLORS["text_primary"],
        ).pack(side="left", padx=(0, 8))

        self.severity_var = tk.StringVar(value="All")
        severity_combo = ttk.Combobox(
            filter_frame,
            textvariable=self.severity_var,
            values=["All", "High", "Medium", "Low"],
            state="readonly",
            width=12,
            font=("Segoe UI", 10),
        )
        severity_combo.pack(side="left", padx=(0, 20))
        severity_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filters())

        tk.Label(
            filter_frame,
            text="Search IP / Attack:",
            font=("Segoe UI", 10, "bold"),
            bg=COLORS["bg_main"],
            fg=COLORS["text_primary"],
        ).pack(side="left", padx=(0, 8))

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.apply_filters())
        search_entry = ttk.Entry(
            filter_frame,
            textvariable=self.search_var,
            width=30,
            font=("Segoe UI", 10),
        )
        search_entry.pack(side="left", padx=(0, 10))

        tk.Button(
            filter_frame,
            text="Reset Filters",
            command=self.reset_filters,
            bg="#E2E8F0",
            fg=COLORS["text_primary"],
            relief="flat",
            font=("Segoe UI", 9),
            padx=10,
            pady=3,
            cursor="hand2",
        ).pack(side="left")

    def _build_alerts_table(self):
        """Builds the main Treeview table displaying detected intrusion alerts."""
        table_container = tk.Frame(
            self.root,
            bg=COLORS["card_bg"],
            highlightbackground=COLORS["card_border"],
            highlightthickness=1,
        )
        table_container.pack(fill="both", expand=True, padx=24, pady=(0, 10))

        columns = ("id", "severity", "rule_id", "attack_type", "source_ip", "line_number", "timestamp")
        self.tree = ttk.Treeview(table_container, columns=columns, show="headings", selectmode="browse")

        headings = [
            ("id", "#", 50, "center"),
            ("severity", "Severity", 95, "center"),
            ("rule_id", "Rule ID", 95, "center"),
            ("attack_type", "Detected Attack / Threat", 280, "w"),
            ("source_ip", "Source IP", 140, "center"),
            ("line_number", "Log Line", 80, "center"),
            ("timestamp", "Timestamp", 190, "center"),
        ]

        for col, text, width, anchor in headings:
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor=anchor)

        # Configure color-coded severity tags
        self.tree.tag_configure("High", background=COLORS["high_bg"], foreground="#7F1D1D")
        self.tree.tag_configure("Medium", background=COLORS["med_bg"], foreground="#78350F")
        self.tree.tag_configure("Low", background=COLORS["low_bg"], foreground="#0C4A6E")

        scrollbar = ttk.Scrollbar(table_container, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self.on_alert_selected)

    def _build_detail_panel(self):
        """Builds the bottom inspector panel showing the full raw log and rule explanation."""
        detail_frame = tk.Frame(
            self.root,
            bg=COLORS["card_bg"],
            highlightbackground=COLORS["card_border"],
            highlightthickness=1,
            padx=16,
            pady=10,
        )
        detail_frame.pack(fill="x", padx=24, pady=(0, 10))

        tk.Label(
            detail_frame,
            text="SELECTED ALERT INSPECTOR (CLICK ANY ROW ABOVE)",
            font=("Segoe UI", 8, "bold"),
            bg=COLORS["card_bg"],
            fg=COLORS["text_muted"],
        ).pack(anchor="w")

        self.detail_desc_var = tk.StringVar(
            value="Select an alert from the table above to inspect its rule explanation and raw log payload."
        )
        tk.Label(
            detail_frame,
            textvariable=self.detail_desc_var,
            font=("Segoe UI", 10, "bold"),
            bg=COLORS["card_bg"],
            fg=COLORS["text_primary"],
            anchor="w",
            justify="left",
        ).pack(fill="x", pady=(4, 2))

        self.detail_raw_var = tk.StringVar(value="Raw Log: —")
        tk.Label(
            detail_frame,
            textvariable=self.detail_raw_var,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg="#334155",
            anchor="w",
            justify="left",
            padx=8,
            pady=6,
        ).pack(fill="x", pady=(2, 0))

    def _build_statusbar(self):
        """Builds the bottom status bar."""
        self.status_var = tk.StringVar(value="Ready.")
        status_bar = tk.Label(
            self.root,
            textvariable=self.status_var,
            bg="#E2E8F0",
            fg=COLORS["text_primary"],
            anchor="w",
            font=("Segoe UI", 9),
            padx=24,
            pady=5,
        )
        status_bar.pack(fill="x", side="bottom")

    # -------------------- Core Actions --------------------

    def browse_log_file(self):
        """Opens a file dialog to select any .log or .txt file."""
        filepath = filedialog.askopenfilename(
            title="Select Server Log File",
            initialdir=self.sample_dir,
            filetypes=[("Log Files", "*.log *.txt"), ("All Files", "*.*")],
        )
        if filepath:
            self.load_and_analyze(filepath)

    def create_and_load_demo_log(self):
        """Generates a fresh random attack log and immediately analyzes it."""
        demo_path = os.path.join(self.sample_dir, "generated_demo.log")
        generate_random_demo_log(demo_path)
        self.load_and_analyze(demo_path)
        messagebox.showinfo(
            "Demo Log Generated",
            f"Created a new randomized log file with simulated attacks:\n{demo_path}",
        )

    def load_and_analyze(self, filepath):
        """Runs the LogAnalyzer on the chosen file and updates the UI."""
        if not os.path.exists(filepath):
            messagebox.showerror("File Not Found", f"Could not find file:\n{filepath}")
            return

        self.current_file = filepath
        self.all_alerts = self.analyzer.analyze_file(filepath)
        stats = self.analyzer.get_summary_stats()

        for key, val in stats.items():
            if key in self.card_vars:
                self.card_vars[key].set(str(val))

        self.apply_filters()
        filename = os.path.basename(filepath)
        self.status_var.set(
            f"Analyzed '{filename}'  |  Scanned {stats['total_lines']} lines  |  "
            f"Found {stats['total_alerts']} security alerts ({stats['high']} High, {stats['medium']} Medium, {stats['low']} Low)"
        )

    def apply_filters(self):
        """Filters the Treeview rows based on severity dropdown and search keyword."""
        for item in self.tree.get_children():
            self.tree.delete(item)

        sev_filter = self.severity_var.get()
        keyword = self.search_var.get().strip().lower()

        for alert in self.all_alerts:
            if sev_filter != "All" and alert["severity"] != sev_filter:
                continue
            if keyword:
                searchable = f"{alert['source_ip']} {alert['attack_type']} {alert['rule_id']} {alert['raw_log']}".lower()
                if keyword not in searchable:
                    continue

            self.tree.insert(
                "",
                "end",
                iid=str(alert["id"]),
                values=(
                    alert["id"],
                    alert["severity"],
                    alert["rule_id"],
                    alert["attack_type"],
                    alert["source_ip"],
                    alert["line_number"],
                    alert["timestamp"],
                ),
                tags=(alert["severity"],),
            )

    def reset_filters(self):
        """Clears search and severity filters."""
        self.severity_var.set("All")
        self.search_var.set("")
        self.apply_filters()

    def on_alert_selected(self, _event):
        """Displays full details of the selected alert in the bottom inspector panel."""
        selected = self.tree.selection()
        if not selected:
            return
        alert_id = int(selected[0])
        for alert in self.all_alerts:
            if alert["id"] == alert_id:
                self.detail_desc_var.set(
                    f"[{alert['rule_id']} | {alert['severity']} Severity] {alert['attack_type']}: {alert['description']}"
                )
                self.detail_raw_var.set(f"Raw Log (Line {alert['line_number']}):  {alert['raw_log']}")
                break

    def export_csv_report(self):
        """Exports the currently detected alerts to a CSV file."""
        if not self.all_alerts:
            messagebox.showwarning("No Alerts", "There are no alerts to export.")
            return

        reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
        os.makedirs(reports_dir, exist_ok=True)
        save_path = filedialog.asksaveasfilename(
            title="Export Intrusion Report as CSV",
            initialdir=reports_dir,
            initialfile="intrusion_report.csv",
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
        )
        if not save_path:
            return

        with open(save_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "id",
                    "severity",
                    "rule_id",
                    "attack_type",
                    "source_ip",
                    "line_number",
                    "timestamp",
                    "description",
                    "raw_log",
                ],
            )
            writer.writeheader()
            writer.writerows(self.all_alerts)

        messagebox.showinfo("Export Complete", f"Intrusion report exported successfully to:\n{save_path}")

    def show_rules_dialog(self):
        """Shows a clean pop-up summary of all configured detection rules."""
        rules_text = (
            "Configured Detection Rules:\n\n"
            "• RULE-101 (High): SQL Injection Attempt (UNION SELECT, OR 1=1, DROP TABLE)\n"
            "• RULE-102 (Medium): Cross-Site Scripting / XSS (<script>, alert(), onerror=)\n"
            "• RULE-103 (High): Directory Traversal (../../, /etc/passwd, /etc/shadow)\n"
            "• RULE-104 (Low): Sensitive File / Admin Probe (/.env, /phpmyadmin, /wp-admin)\n"
            "• RULE-105 (Low): Automated Security Scanner (sqlmap, Nikto, Nmap, Gobuster)\n"
            "• RULE-106 (Medium): Root / Invalid User SSH Login Attempt\n"
            "• RULE-201 (High): Brute-Force Threshold (>= 5 Failed Logins from same IP)\n"
            "• RULE-202 (Medium): DoS / Request Flood Threshold (>= 15 Requests from same IP)"
        )
        messagebox.showinfo("SentinelLog Detection Rules", rules_text)


if __name__ == "__main__":
    root = tk.Tk()
    app = IntrusionDetectionApp(root)
    root.mainloop()
