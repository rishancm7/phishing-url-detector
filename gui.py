import tkinter as tk
from tkinter import messagebox
import main
import io
from contextlib import redirect_stdout


# ---------------- FUNCTIONS ----------------

def scan_url():
    url = url_entry.get().strip()

    if not url:
        messagebox.showwarning("Warning", "Enter a URL")
        return

    checker = main.URLchecker(url)

    output = io.StringIO()

    with redirect_stdout(output):
        checker.check_url()

    result_text.delete("1.0", tk.END)
    result_text.insert(tk.END, output.getvalue())


def show_history():
    result_text.delete("1.0", tk.END)

    try:
        with open("results.txt", "r") as file:
            data = file.read()

        if data:
            result_text.insert(tk.END, data)
        else:
            result_text.insert(tk.END, "No scan history")

    except FileNotFoundError:
        result_text.insert(tk.END, "No scan history")


def clear_history():
    answer = messagebox.askyesno(
        "Confirm",
        "Delete all scan history?"
    )

    if answer:
        main.delete_history()
        result_text.delete("1.0", tk.END)
        result_text.insert(tk.END, "History deleted")


def show_suspicious():
    result_text.delete("1.0", tk.END)

    try:
        with open("results.txt", "r") as file:
            lines = file.readlines()

        found = False

        for line in lines:
            parts = line.strip().split("|")

            if len(parts) >= 3:
                if parts[2] in ["Suspicious", "POTENTIALLY PHISHING"]:
                    result_text.insert(tk.END, line)
                    found = True

        if not found:
            result_text.insert(
                tk.END,
                "No suspicious URLs found"
            )

    except FileNotFoundError:
        result_text.insert(tk.END, "No scan history")


def show_stats():
    try:
        with open("results.txt", "r") as file:
            lines = file.readlines()

        total = len(lines)
        safe = 0
        suspicious = 0
        phishing = 0

        for line in lines:
            parts = line.strip().split("|")

            if len(parts) >= 3:

                if parts[2] == "SAFE":
                    safe += 1

                elif parts[2] == "Suspicious":
                    suspicious += 1

                elif parts[2] == "POTENTIALLY PHISHING":
                    phishing += 1

        result_text.delete("1.0", tk.END)

        result_text.insert(
            tk.END,
            f"Total Scans : {total}\n"
            f"Safe        : {safe}\n"
            f"Suspicious  : {suspicious}\n"
            f"Phishing    : {phishing}"
        )

    except FileNotFoundError:
        result_text.delete("1.0", tk.END)
        result_text.insert(tk.END, "No scans yet")


# ---------------- WINDOW ----------------

root = tk.Tk()

root.title("Phishing URL Detector")
root.geometry("800x550")

# ---------------- TITLE ----------------

title = tk.Label(
    root,
    text="Phishing URL Detector",
    font=("Arial", 22, "bold")
)

title.pack(pady=20)


# ---------------- URL ENTRY ----------------

url_entry = tk.Entry(
    root,
    width=70,
    font=("Arial", 12)
)

url_entry.pack(pady=10)


# ---------------- SCAN BUTTON ----------------

scan_button = tk.Button(
    root,
    text="SCAN URL",
    command=scan_url,
    width=15
)

scan_button.pack(pady=10)


# ---------------- OTHER BUTTONS ----------------

button_frame = tk.Frame(root)

button_frame.pack(pady=10)


tk.Button(
    button_frame,
    text="History",
    command=show_history,
    width=12
).grid(row=0, column=0, padx=5)


tk.Button(
    button_frame,
    text="Suspicious",
    command=show_suspicious,
    width=12
).grid(row=0, column=1, padx=5)


tk.Button(
    button_frame,
    text="Stats",
    command=show_stats,
    width=12
).grid(row=0, column=2, padx=5)


tk.Button(
    button_frame,
    text="Clear History",
    command=clear_history,
    width=12
).grid(row=0, column=3, padx=5)


# ---------------- RESULT AREA ----------------

result_text = tk.Text(
    root,
    width=85,
    height=18,
    font=("Consolas", 10)
)

result_text.pack(
    padx=20,
    pady=20
)


# ---------------- START ----------------

root.mainloop()
