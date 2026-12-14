import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import os
import csv
import re
from collections import defaultdict

# ================ SETTINGS ================

APP_TITLE = "LOGIN ATTEMPT ANALYZER"
THRESHOLD = 3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "sample_logs.txt")
REPORT_PATH = os.path.join(BASE_DIR, "login_report.txt")

BG = "#080F1D"
PANEL = "#111D30"
CARD = "#17263D"
BLUE = "#2684FF"
GREEN = "#20C997"
RED = "#FF5C70"
YELLOW = "#FFBD4A"
WHITE = "#EAF1FF"
MUTED = "#91A3BD"

events = []
users = {}
ips = {}
suspicious_ips = []
successful_after_failures = []

total_logs = 0
failed = 0
successful = 0
timestamp_count = 0

# ================ WINDOW ================

root = tk.Tk()
root.title(APP_TITLE)
root.geometry("1200x760")
root.minsize(950, 650)
root.configure(bg=BG)

style = ttk.Style()
style.theme_use("clam")
style.configure(
    "Vertical.TScrollbar",
    background="#304663",
    troughcolor=BG,
    bordercolor=BG,
    arrowcolor=WHITE
)

# ================ HELPERS ================

def make_label(parent, text, size=11, color=WHITE, bold=False):
    return tk.Label(
        parent,
        text=text,
        bg=parent.cget("bg"),
        fg=color,
        font=("Segoe UI", size, "bold" if bold else "normal")
    )


def clear_content():
    for widget in content.winfo_children():
        widget.destroy()


def add_button(parent, text, command, color=BLUE):
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=color,
        fg=WHITE,
        activebackground=color,
        activeforeground=WHITE,
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=16,
        pady=10,
        cursor="hand2"
    )


def make_scroll_text(parent, height=20):
    frame = tk.Frame(parent, bg=PANEL)

    output = tk.Text(
        frame,
        height=height,
        bg="#0B1526",
        fg=WHITE,
        insertbackground=WHITE,
        font=("Consolas", 10),
        wrap="none",
        relief="flat",
        padx=12,
        pady=12
    )

    vertical = ttk.Scrollbar(
        frame,
        orient="vertical",
        command=output.yview
    )

    horizontal = ttk.Scrollbar(
        frame,
        orient="horizontal",
        command=output.xview
    )

    output.configure(
        yscrollcommand=vertical.set,
        xscrollcommand=horizontal.set
    )

    vertical.pack(side="right", fill="y")
    horizontal.pack(side="bottom", fill="x")
    output.pack(side="left", fill="both", expand=True)

    return frame, output


def make_card(parent, title, value, color):
    card = tk.Frame(parent, bg=CARD, padx=18, pady=15)

    make_label(
        card, title, 10, MUTED, True
    ).pack(anchor="w")

    make_label(
        card, str(value), 23, color, True
    ).pack(anchor="w", pady=(8, 0))

    return card


def finish_output(output):
    output.configure(state="disabled")


# ================ ANALYSIS ================

def analyze_logs():
    global events, users, ips
    global suspicious_ips, successful_after_failures
    global total_logs, failed, successful, timestamp_count

    if not os.path.exists(LOG_FILE):
        messagebox.showerror(
            "File Missing",
            f"sample_logs.txt was not found.\n\nFolder:\n{BASE_DIR}"
        )
        return

    try:
        with open(
            LOG_FILE, "r", encoding="utf-8", errors="ignore"
        ) as file:
            logs = file.readlines()

        events = []
        users = defaultdict(
            lambda: {"failed": 0, "successful": 0}
        )
        ips = defaultdict(
            lambda: {"failed": 0, "successful": 0}
        )

        failed = 0
        successful = 0
        timestamp_count = 0

        pattern = re.compile(
            r"(Failed|Accepted) password for "
            r"(?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)"
        )

        time_pattern = re.compile(
            r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|"
            r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
            r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
        )

        for line in logs:
            match = pattern.search(line)

            if not match:
                continue

            status, username, ip = match.groups()

            if status == "Failed":
                failed += 1
                users[username]["failed"] += 1
                ips[ip]["failed"] += 1
                status_text = "FAILED"
            else:
                successful += 1
                users[username]["successful"] += 1
                ips[ip]["successful"] += 1
                status_text = "SUCCESSFUL"

            timestamp_match = time_pattern.search(line)

            if timestamp_match:
                timestamp_count += 1
                timestamp = timestamp_match.group()
            else:
                timestamp = "Not available"

            events.append({
                "user": username,
                "ip": ip,
                "status": status_text,
                "time": timestamp
            })

        total_logs = len(events)

        if total_logs == 0:
            messagebox.showwarning(
                "No Records",
                "No valid SSH login records were found in the selected log file."
            )
            return

        # BRUTE FORCE DETECTION

        suspicious_ips = [
            ip for ip, data in ips.items()
            if data["failed"] >= THRESHOLD
        ]

        # SUCCESS AFTER MULTIPLE FAILURES

        successful_after_failures = []
        failed_by_ip = defaultdict(int)

        for event in events:

            ip = event["ip"]

            if event["status"] == "FAILED":
                failed_by_ip[ip] += 1

            elif (
                event["status"] == "SUCCESSFUL"
                and failed_by_ip[ip] >= THRESHOLD
            ):
                successful_after_failures.append({
                    "ip": ip,
                    "user": event["user"],
                    "failed_before": failed_by_ip[ip],
                    "time": event["time"]
                })

        if not save_txt_report():
            return

        show_page("Dashboard")

        if successful_after_failures:
            messagebox.showwarning(
                "Critical Security Alert",
                "Successful login detected after repeated failures!\n\n"
                + "\n".join(
                    f"IP: {item['ip']} | "
                    f"User: {item['user']} | "
                    f"Previous failures: {item['failed_before']}"
                    for item in successful_after_failures
                )
            )

        elif suspicious_ips:
            messagebox.showwarning(
                "Security Alert",
                "Suspicious IP detected!\n\n"
                + "\n".join(suspicious_ips)
            )

        else:
            messagebox.showinfo(
                "Analysis Complete",
                "Analysis complete!\nNo suspicious activity reached the threshold."
            )

    except Exception as error:
        messagebox.showerror("Analysis Error", str(error))


# ================ TXT REPORT ================

def save_txt_report():
    try:
        with open(REPORT_PATH, "w", encoding="utf-8") as file:

            file.write("=" * 65 + "\n")
            file.write("       LOGIN ATTEMPT ANALYZER REPORT\n")
            file.write("=" * 65 + "\n\n")

            file.write(f"Total Logs       : {total_logs}\n")
            file.write(f"Failed Attempts  : {failed}\n")
            file.write(f"Successful Login : {successful}\n")
            file.write(f"Unique Users     : {len(users)}\n")
            file.write(f"Unique IPs       : {len(ips)}\n")
            file.write(f"Suspicious IPs   : {len(suspicious_ips)}\n")
            file.write(
                f"Success After Failures Alerts: "
                f"{len(successful_after_failures)}\n"
            )
            file.write(f"Detection Limit  : {THRESHOLD}\n")

            file.write("\nUSER REPORTS\n")
            file.write("-" * 65 + "\n")

            for username, data in users.items():
                file.write(
                    f"{username}: Failed={data['failed']}, "
                    f"Successful={data['successful']}\n"
                )

            file.write("\nIP ANALYSIS\n")
            file.write("-" * 65 + "\n")

            for ip, data in ips.items():
                status = (
                    "SUSPICIOUS"
                    if ip in suspicious_ips else "NORMAL"
                )

                file.write(
                    f"{ip}: Failed={data['failed']}, "
                    f"Successful={data['successful']}, "
                    f"Status={status}\n"
                )

            file.write("\nSUCCESS AFTER FAILURES ALERTS\n")
            file.write("-" * 65 + "\n")

            if successful_after_failures:
                for item in successful_after_failures:
                    file.write(
                        f"IP: {item['ip']} | "
                        f"User: {item['user']} | "
                        f"Previous failures: {item['failed_before']} | "
                        f"Time: {item['time']}\n"
                    )
            else:
                file.write("No matching activity detected.\n")

            file.write("\nSECURITY ALERTS\n")
            file.write("-" * 65 + "\n")

            if suspicious_ips:
                for ip in suspicious_ips:
                    file.write(
                        f"ALERT: {ip} has "
                        f"{ips[ip]['failed']} failed attempts\n"
                    )
            else:
                file.write("No suspicious IP detected.\n")

            file.write("\nCOMPLETE LOGIN EVENTS\n")
            file.write("-" * 65 + "\n")

            for event in events:
                file.write(
                    f"User: {event['user']} | "
                    f"IP: {event['ip']} | "
                    f"Status: {event['status']} | "
                    f"Time: {event['time']}\n"
                )

            file.write("\nEND OF REPORT\n")

        return True

    except Exception as error:
        messagebox.showerror("TXT Export Error", str(error))
        return False


# ================ CSV EXPORT ================

def export_csv():
    if not events:
        messagebox.showwarning(
            "No Data", "Analyze logs first."
        )
        return

    path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV Files", "*.csv")],
        initialfile="login_report.csv"
    )

    if not path:
        return

    try:
        with open(
            path, "w", newline="", encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Username", "IP Address", "Status", "Timestamp"
            ])

            for event in events:
                writer.writerow([
                    event["user"],
                    event["ip"],
                    event["status"],
                    event["time"]
                ])

        messagebox.showinfo(
            "CSV Exported", f"Saved here:\n{path}"
        )

    except Exception as error:
        messagebox.showerror("CSV Error", str(error))


# ================ DASHBOARD ================

def dashboard_page():

    make_label(
        content, "SECURITY DASHBOARD", 21, WHITE, True
    ).pack(anchor="w", pady=(0, 5))

    make_label(
        content,
        "Overview of SSH login activity and security events",
        10, MUTED
    ).pack(anchor="w", pady=(0, 15))

    # ACTION BUTTONS AT TOP

    action_bar = tk.Frame(content, bg=BG)
    action_bar.pack(fill="x", pady=(0, 18))

    add_button(
        action_bar, "ANALYZE LOGS", analyze_logs, BLUE
    ).pack(side="left", padx=(0, 8))

    add_button(
        action_bar, "EXPORT CSV", export_csv, GREEN
    ).pack(side="left", padx=8)

    add_button(
        action_bar,
        "SECURITY ALERTS",
        lambda: show_page("Security Alerts"),
        RED
    ).pack(side="left", padx=8)

    add_button(
        action_bar,
        "TXT REPORT LOCATION",
        lambda: messagebox.showinfo(
            "Report Location", REPORT_PATH
        ),
        "#526782"
    ).pack(side="left", padx=8)

    # STATISTICS

    cards = tk.Frame(content, bg=BG)
    cards.pack(fill="x")

    values = [
        ("TOTAL LOGS", total_logs, BLUE),
        ("FAILED LOGINS", failed, RED),
        ("SUCCESSFUL", successful, GREEN),
        ("SUSPICIOUS IPs", len(suspicious_ips), YELLOW),
        ("POST-FAILURE SUCCESS", len(successful_after_failures), RED)
    ]

    for i, (title, value, color) in enumerate(values):
        card = make_card(cards, title, value, color)
        card.grid(
            row=0, column=i, padx=4, pady=6, sticky="nsew"
        )
        cards.columnconfigure(i, weight=1)

    # SECURITY STATUS

    status_card = tk.Frame(
        content, bg=CARD, padx=18, pady=15
    )
    status_card.pack(fill="x", pady=15)

    make_label(
        status_card, "SECURITY STATUS", 12, WHITE, True
    ).pack(anchor="w")

    if successful_after_failures:
        status = "CRITICAL - Successful login after repeated failures"
        color = RED
    elif suspicious_ips:
        status = "WARNING - Suspicious login activity"
        color = YELLOW
    elif total_logs:
        status = "NORMAL - No IP reached alert threshold"
        color = GREEN
    else:
        status = "WAITING - Analyze logs to begin"
        color = YELLOW

    make_label(
        status_card, status, 11, color, True
    ).pack(anchor="w", pady=(10, 0))

    # SUMMARY

    make_label(
        content, "LOGIN ACTIVITY SUMMARY", 13, WHITE, True
    ).pack(anchor="w", pady=(10, 10))

    summary, output = make_scroll_text(content, 12)
    summary.pack(fill="both", expand=True)

    output.insert("end", f"Total records          : {total_logs}\n")
    output.insert("end", f"Failed attempts        : {failed}\n")
    output.insert("end", f"Successful logins      : {successful}\n")
    output.insert("end", f"Unique users           : {len(users)}\n")
    output.insert("end", f"Unique IP addresses    : {len(ips)}\n")
    output.insert("end", f"Timestamp records      : {timestamp_count}\n")
    output.insert("end", f"Detection threshold    : {THRESHOLD}\n")
    output.insert(
        "end",
        f"Post-failure successes : {len(successful_after_failures)}\n\n"
    )

    output.insert("end", "SUSPICIOUS IP ADDRESSES\n")
    output.insert("end", "-" * 45 + "\n")

    if suspicious_ips:
        for ip in suspicious_ips:
            output.insert(
                "end",
                f"{ip} | {ips[ip]['failed']} failed attempts\n"
            )
    else:
        output.insert("end", "No suspicious IP found.\n")

    output.insert("end", "\nSUCCESS AFTER FAILURES\n")
    output.insert("end", "-" * 45 + "\n")

    if successful_after_failures:
        for item in successful_after_failures:
            output.insert(
                "end",
                f"{item['ip']} | User: {item['user']} | "
                f"Previous failures: {item['failed_before']}\n"
            )
    else:
        output.insert("end", "No matching activity detected.\n")

    finish_output(output)


# ================ USER REPORTS ================

def user_reports_page():

    make_label(
        content, "USER LOGIN REPORTS", 21, WHITE, True
    ).pack(anchor="w", pady=(0, 5))

    make_label(
        content,
        "Complete login activity for every detected username",
        10, MUTED
    ).pack(anchor="w", pady=(0, 15))

    frame, output = make_scroll_text(content, 28)
    frame.pack(fill="both", expand=True)

    output.insert(
        "end",
        "USERNAME              FAILED       SUCCESSFUL\n"
    )
    output.insert("end", "=" * 65 + "\n")

    if not users:
        output.insert(
            "end", "No user records available. Analyze logs first."
        )
    else:
        for username, data in users.items():
            output.insert(
                "end",
                f"{username:<22} {data['failed']:<12} "
                f"{data['successful']}\n"
            )

    output.insert(
        "end", "\n\nCOMPLETE LOGIN EVENT HISTORY\n"
    )
    output.insert("end", "=" * 65 + "\n")

    for index, event in enumerate(events, 1):
        output.insert(
            "end",
            f"{index}. USER: {event['user']}\n"
            f"   IP: {event['ip']}\n"
            f"   STATUS: {event['status']}\n"
            f"   TIME: {event['time']}\n\n"
        )

    finish_output(output)


# ================ IP ANALYSIS ================

def ip_analysis_page():

    make_label(
        content, "IP ADDRESS ANALYSIS", 21, WHITE, True
    ).pack(anchor="w", pady=(0, 5))

    make_label(
        content,
        f"Suspicious activity threshold: {THRESHOLD}",
        10, MUTED
    ).pack(anchor="w", pady=(0, 15))

    frame, output = make_scroll_text(content, 28)
    frame.pack(fill="both", expand=True)

    output.insert(
        "end",
        "IP ADDRESS                 FAILED       SUCCESSFUL       STATUS\n"
    )
    output.insert("end", "=" * 78 + "\n")

    if not ips:
        output.insert(
            "end", "No IP records available. Analyze logs first."
        )
    else:
        for ip, data in ips.items():

            if any(
                item["ip"] == ip
                for item in successful_after_failures
            ):
                status = "SUCCESS AFTER FAILURES"
            elif ip in suspicious_ips:
                status = "SUSPICIOUS"
            else:
                status = "NORMAL"

            output.insert(
                "end",
                f"{ip:<27} {data['failed']:<12} "
                f"{data['successful']:<17} {status}\n"
            )

    finish_output(output)


# ================ SECURITY ALERTS ================

def security_page():

    make_label(
        content, "SECURITY ALERT CENTER", 21, WHITE, True
    ).pack(anchor="w", pady=(0, 5))

    make_label(
        content,
        "Detection results based on failed login attempts",
        10, MUTED
    ).pack(anchor="w", pady=(0, 15))

    frame, output = make_scroll_text(content, 28)
    frame.pack(fill="both", expand=True)

    output.insert(
        "end", f"Detection threshold: {THRESHOLD}\n"
    )
    output.insert("end", "=" * 65 + "\n\n")

    if suspicious_ips:
        output.insert("end", "BRUTE FORCE ALERTS\n")
        output.insert("end", "-" * 65 + "\n")

        for ip in suspicious_ips:
            output.insert(
                "end",
                f"IP Address: {ip}\n"
                f"Failed Attempts: {ips[ip]['failed']}\n"
                f"Status: Suspicious\n\n"
            )

    if successful_after_failures:
        output.insert(
            "end",
            "\nSUCCESSFUL LOGIN AFTER MULTIPLE FAILURES\n"
        )
        output.insert("end", "-" * 65 + "\n")

        for item in successful_after_failures:
            output.insert(
                "end",
                f"IP Address: {item['ip']}\n"
                f"Username: {item['user']}\n"
                f"Previous Failed Attempts: {item['failed_before']}\n"
                f"Successful Login Time: {item['time']}\n"
                f"Status: Requires Investigation\n\n"
            )

    if not suspicious_ips and not successful_after_failures:
        output.insert(
            "end",
            "No matching suspicious activity detected.\n"
            if total_logs else
            "Analyze logs to generate security alerts.\n"
        )

    output.insert(
        "end",
        "\nNote: These alerts are indicators, "
        "not proof of an attack."
    )

    finish_output(output)


# ================ NAVIGATION ================

def show_page(page):

    clear_content()

    for name, button in nav_buttons.items():
        button.configure(
            bg=BLUE if name == page else PANEL,
            fg=WHITE if name == page else MUTED
        )

    if page == "Dashboard":
        dashboard_page()
    elif page == "User Reports":
        user_reports_page()
    elif page == "IP Analysis":
        ip_analysis_page()
    elif page == "Security Alerts":
        security_page()

    canvas.yview_moveto(0)


# ================ SIDEBAR ================

sidebar = tk.Frame(root, bg=PANEL, width=225)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

make_label(
    sidebar, "LOGIN ANALYZER", 17, BLUE, True
).pack(anchor="w", padx=18, pady=(28, 4))

make_label(
    sidebar, "CYBER SECURITY TOOL", 9, MUTED, True
).pack(anchor="w", padx=18, pady=(0, 30))

nav_buttons = {}

for page in [
    "Dashboard",
    "User Reports",
    "IP Analysis",
    "Security Alerts"
]:

    button = tk.Button(
        sidebar,
        text="   " + page,
        command=lambda p=page: show_page(p),
        bg=PANEL,
        fg=MUTED,
        activebackground=BLUE,
        activeforeground=WHITE,
        font=("Segoe UI", 11, "bold"),
        relief="flat",
        anchor="w",
        padx=12,
        pady=13,
        cursor="hand2"
    )

    button.pack(fill="x", padx=10, pady=4)
    nav_buttons[page] = button

tk.Frame(
    sidebar, bg="#26364D", height=1
).pack(fill="x", padx=15, pady=20)

make_label(
    sidebar, "ANALYZER VERSION 5.3", 9, MUTED, True
).pack(anchor="w", padx=18)

make_label(
    sidebar, "Defensive Log Monitoring", 9, MUTED
).pack(anchor="w", padx=18, pady=5)


# ================ MAIN CONTENT ================

main = tk.Frame(root, bg=BG)
main.pack(side="right", fill="both", expand=True)

topbar = tk.Frame(main, bg=PANEL, height=55)
topbar.pack(fill="x")
topbar.pack_propagate(False)

make_label(
    topbar,
    "SECURITY MONITORING SYSTEM",
    11, WHITE, True
).pack(side="left", padx=22, pady=17)

make_label(
    topbar,
    "LOCAL LOG ANALYSIS",
    9, GREEN, True
).pack(side="right", padx=22)

container = tk.Frame(main, bg=BG)
container.pack(fill="both", expand=True)

canvas = tk.Canvas(
    container,
    bg=BG,
    highlightthickness=0
)

scrollbar = ttk.Scrollbar(
    container,
    orient="vertical",
    command=canvas.yview
)

canvas.configure(yscrollcommand=scrollbar.set)

scrollbar.pack(side="right", fill="y")
canvas.pack(side="left", fill="both", expand=True)

content = tk.Frame(
    canvas, bg=BG, padx=25, pady=22
)

window_id = canvas.create_window(
    (0, 0),
    window=content,
    anchor="nw"
)


def update_scroll_region(event=None):
    canvas.configure(
        scrollregion=canvas.bbox("all")
    )


def update_content_width(event):
    canvas.itemconfigure(
        window_id, width=event.width
    )


content.bind(
    "<Configure>", update_scroll_region
)

canvas.bind(
    "<Configure>", update_content_width
)


# ================ START ================

show_page("Dashboard")
root.mainloop()