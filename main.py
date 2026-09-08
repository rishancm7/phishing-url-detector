import tkinter as tk
from tkinter import messagebox
import ipaddress 

import io
from contextlib import redirect_stdout


class URLchecker:
   def __init__(self,url):
      self.__url=url

   def check_length(self):
      url_length=len(self.__url)
      print("URL length:",url_length)

      if url_length>75:
        print("Warning URL is unusually long")
        return 1
      else:
        print("URL length looks normal")
        return 0 


   def check_https(self):
     if self.__url.lower().startswith("https://"):
        print("HTTPS: present")
        return 0
     else:
        print("HTTPS: Not present")
        return 1
   def check_ip(self):
    try:
    
         domain = self.__url.split("//")[1].split("/")[0]
         domain = domain.split(":")[0]
         domain = domain.split("@")[-1] 
         ipaddress.ip_address(domain)
         print("IP Address: Detected")
         return 2
    except ValueError:
     print("IP Address:Not detected")
     return 0

   def check_keywords(self):

    keyword_score=0
    suspicious_keywords=["login"
                     ,"update"
                     ,"bank"
                     ,"secure"
                     ,"password"
                     ,"account"
                     ,"verify"]

    for keyword in suspicious_keywords:
      if keyword in self.__url.lower():
        print("Suspicious keyword detected:",keyword)
        keyword_score+=1
    keyword_score=min(keyword_score,2)
    return keyword_score

   def check_at_symbol(self):

     if "@" in self.__url:
      print("suspicious symbol detected:@")
      return 2
     else:
      print("suspicious symbol @:not detected")
      return 0



   def check_subdomain(self):
     domain=self.__url.split("//")[1].split("/")[0]
     domain=domain.split(":")[0]
     domain = domain.split("@")[-1]
     print("Domain:",domain)
  
     domain_parts=domain.split(".")

     print("Domain_parts:",len(domain_parts))
  
     try:
       ipaddress.ip_address(domain)
       print("IP address detected,skipping subdomain check")
       return 0
     except ValueError:
       if len(domain_parts)>3:
        print("Warning:Unusual number of subdomains")
        return 1
       else:
        print("subdomain looks normal")
        return 0
       
   def check_suspicious_pattern(self):
    if self.__url.count("//")>1:
        print("Suspicious pattern detected://")
        return 1 
    else:
        print("No Suspicious pattern detected")
        return 0
   
   

   def check_url(self):
       print("Checking URL:",self.__url)
       if self.__url.lower().startswith("http://") or self.__url.lower().startswith("https://"):
             domain = self.__url.split("//")[1].split("/")[0]
             if domain:
               print("Valid URL format")
             else:
               print("Invalid URL format")
               return  
       else:
         print("Invalid URL format")
         return 
      
       risk_score = 0
       risk_score += self.check_length()
       risk_score += self.check_https()
       risk_score += self.check_ip()
       risk_score += self.check_keywords()
       risk_score += self.check_at_symbol()
       risk_score += self.check_subdomain()
       risk_score += self.check_suspicious_pattern()
      
       print("Risk score:", risk_score)
       result = classify_url(risk_score)
      
       print("Result:", result)
       with open("results.txt", "a") as file:
        file.write(self.__url+"|"+str(risk_score)+"|"+result+"\n")
        
       print("data added successfully")
      
 







def classify_url(risk_score):
  
  if risk_score <= 1:
   return "SAFE"
  elif risk_score <= 4:
      return "Suspicious"
  else:
    return "POTENTIALLY PHISHING" 



def view_history():
    try:
        with open("results.txt", "r") as file:
           lines = file.readlines()
        if lines:
            for line in lines:
                print(format_scan_line(line))
        else:
            print("No scan history yet.")
    except FileNotFoundError:
        print("No scan history yet. Scan a URL first.")


def format_scan_line(line):
    parts = line.strip().split("|")
 
    if len(parts) < 3:
        return line.strip()
 
    url, score, result = parts[0], parts[1], parts[2]
 
    return (
        f"URL    : {url}\n"
        f"Score  : {score}\n"
        f"Result : {result}\n"
        + ("-" * 40)
    )






def delete_history():
   with open("results.txt","w") as file:
      pass
   print("History deleted Successfully")


def total_scan():
   try:
      with open("results.txt","r") as file:
        lines = file.readlines()
        count=len(lines)
      print("Total Scan Done:",count)
   except FileNotFoundError:
      print("No Scan History Yet.")


def show_suspicious():
   try:
      with open("results.txt","r") as file:
       lines=file.readlines()
      Found=False
      for line in lines:
         part=line.split("|")
         result=part[2].strip()
         if result == "Suspicious" or result == "POTENTIALLY PHISHING":
            print(line.strip())
            Found=True
      if not Found:
         print("No suspicious URLs found.")

   except FileNotFoundError:
      print("No Scan History Yet.")






import tkinter as tk
from tkinter import ttk, messagebox
import ipaddress
from datetime import datetime

import io
from contextlib import redirect_stdout


class URLchecker:
   def __init__(self,url):
      self.__url=url

   def check_length(self):
      url_length=len(self.__url)
      print("URL length:",url_length)

      if url_length>75:
        print("Warning URL is unusually long")
        return 1
      else:
        print("URL length looks normal")
        return 0 


   def check_https(self):
     if self.__url.lower().startswith("https://"):
        print("HTTPS: present")
        return 0
     else:
        print("HTTPS: Not present")
        return 1
   def check_ip(self):
    try:
    
         domain = self.__url.split("//")[1].split("/")[0]
         domain = domain.split(":")[0]
         domain = domain.split("@")[-1] 
         ipaddress.ip_address(domain)
         print("IP Address: Detected")
         return 2
    except ValueError:
     print("IP Address:Not detected")
     return 0

   def check_keywords(self):

    keyword_score=0
    suspicious_keywords=["login"
                     ,"update"
                     ,"bank"
                     ,"secure"
                     ,"password"
                     ,"account"
                     ,"verify"]

    for keyword in suspicious_keywords:
      if keyword in self.__url.lower():
        print("Suspicious keyword detected:",keyword)
        keyword_score+=1
    keyword_score=min(keyword_score,2)
    return keyword_score

   def check_at_symbol(self):

     if "@" in self.__url:
      print("suspicious symbol detected:@")
      return 2
     else:
      print("suspicious symbol @:not detected")
      return 0



   def check_subdomain(self):
     domain=self.__url.split("//")[1].split("/")[0]
     domain=domain.split(":")[0]
     domain = domain.split("@")[-1]
     print("Domain:",domain)
  
     domain_parts=domain.split(".")

     print("Domain_parts:",len(domain_parts))
  
     try:
       ipaddress.ip_address(domain)
       print("IP address detected,skipping subdomain check")
       return 0
     except ValueError:
       if len(domain_parts)>3:
        print("Warning:Unusual number of subdomains")
        return 1
       else:
        print("subdomain looks normal")
        return 0
       
   def check_suspicious_pattern(self):
    if self.__url.count("//")>1:
        print("Suspicious pattern detected://")
        return 1 
    else:
        print("No Suspicious pattern detected")
        return 0
   
   

   def check_url(self):
       print("Checking URL:",self.__url)
       if self.__url.lower().startswith("http://") or self.__url.lower().startswith("https://"):
             domain = self.__url.split("//")[1].split("/")[0]
             if domain:
               print("Valid URL format")
             else:
               print("Invalid URL format")
               return  
       else:
         print("Invalid URL format")
         return 
      
       risk_score = 0
       risk_score += self.check_length()
       risk_score += self.check_https()
       risk_score += self.check_ip()
       risk_score += self.check_keywords()
       risk_score += self.check_at_symbol()
       risk_score += self.check_subdomain()
       risk_score += self.check_suspicious_pattern()
      
       print("Risk score:", risk_score)
       result = classify_url(risk_score)
      
       print("Result:", result)

       timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

       with open("results.txt", "a") as file:
        file.write(self.__url+"|"+str(risk_score)+"|"+result+"|"+timestamp+"\n")
        
       print("data added successfully")


def classify_url(risk_score):
  
  if risk_score <= 1:
   return "SAFE"
  elif risk_score <= 4:
      return "Suspicious"
  else:
    return "POTENTIALLY PHISHING" 


def format_scan_line(line):
    parts = line.strip().split("|")

    if len(parts) < 3:
        return line.strip()

    url, score, result = parts[0], parts[1], parts[2]

    output = (
        f"URL    : {url}\n"
        f"Score  : {score}\n"
        f"Result : {result}\n"
    )

    if len(parts) >= 4:
        timestamp = parts[3]
        output += f"Scanned: {timestamp}\n"

    output += ("-" * 40)
    return output


def view_history():
    try:
        with open("results.txt", "r") as file:
           lines = file.readlines()
        if lines:
            for line in lines:
                print(format_scan_line(line))
        else:
            print("No scan history yet.")
    except FileNotFoundError:
        print("No scan history yet. Scan a URL first.")


def delete_history():
   with open("results.txt","w") as file:
      pass
   print("History deleted Successfully")


def total_scan():
   try:
      with open("results.txt","r") as file:
        lines = file.readlines()
        count=len(lines)
      print("Total Scan Done:",count)
   except FileNotFoundError:
      print("No Scan History Yet.")


def show_suspicious():
   try:
      with open("results.txt","r") as file:
       lines=file.readlines()
      Found=False
      for line in lines:
         part=line.split("|")
         result=part[2].strip()
         if result == "Suspicious" or result == "POTENTIALLY PHISHING":
            print(format_scan_line(line))
            Found=True
      if not Found:
         print("No suspicious URLs found.")

   except FileNotFoundError:
      print("No Scan History Yet.")


def read_all_scans():
    scans = []
    try:
        with open("results.txt", "r") as file:
            lines = file.readlines()
    except FileNotFoundError:
        return scans

    for line in lines:
        parts = line.strip().split("|")
        if len(parts) < 3:
            continue
        url, score, result = parts[0], parts[1], parts[2]
        timestamp = parts[3] if len(parts) >= 4 else "-"
        scans.append({"url": url, "score": score, "result": result, "timestamp": timestamp})
    return scans


def run_captured(func, *args):
    output = io.StringIO()
    with redirect_stdout(output):
        func(*args)
    return output.getvalue()


def tag_for_result(result):
    if result == "SAFE":
        return "safe"
    elif result == "Suspicious":
        return "warn"
    else:
        return "danger"


COLORS = {
    "sidebar": "#12172b",
    "sidebar_active": "#4f5bff",
    "sidebar_text": "#c3c9e0",
    "bg": "#eef1f8",
    "card": "#ffffff",
    "border": "#dde2ee",
    "accent": "#4f5bff",
    "accent_hover": "#3a45e0",
    "danger": "#e0342a",
    "danger_hover": "#c92920",
    "text": "#20233a",
    "muted": "#6b7280",
    "safe": "#12a150",
    "warn": "#e08c00",
}

MAX_RISK_SCORE = 10 


def set_status(message):
    status_var.set(message)


def navigate(name):
    PAGES[name].tkraise()
    for key, btn in NAV_BUTTONS.items():
        btn.config(bg=COLORS["sidebar_active"] if key == name else COLORS["sidebar"])

    if name == "history":
        refresh_history_table()
    elif name == "suspicious":
        refresh_suspicious_table()
    elif name == "stats":
        refresh_stats()

    set_status(f"Viewing: {name.capitalize()}")


def scan_url():
    url = url_entry.get().strip()

    if url == "":
        messagebox.showwarning("Warning", "Please enter a URL.")
        return

    checker = URLchecker(url)
    output = run_captured(checker.check_url)

    detail_text.config(state="normal")
    detail_text.delete("1.0", tk.END)
    detail_text.insert(tk.END, output if output else "(no output)")
    detail_text.config(state="disabled")

    if "Invalid URL format" in output and "Result:" not in output:
        verdict_label.config(text="INVALID URL", fg=COLORS["warn"])
        score_bar["value"] = 0
        score_text_label.config(text="Score: -")
        set_status("Invalid URL — must start with http:// or https://")
        return

    score = None
    result = None
    for line in output.splitlines():
        if line.startswith("Risk score:"):
            score = int(line.split(":", 1)[1].strip())
        if line.startswith("Result:"):
            result = line.split(":", 1)[1].strip()

    color = COLORS.get(
        {"SAFE": "safe", "Suspicious": "warn"}.get(result, "danger")
    )
    verdict_label.config(text=result or "-", fg=color)
    score_bar["value"] = score if score is not None else 0
    score_text_label.config(text=f"Score: {score}/{MAX_RISK_SCORE}")

    refresh_history_table()
    refresh_suspicious_table()
    refresh_stats()
    set_status(f"Scan complete for: {url}")


def refresh_history_table():
    for row in history_tree.get_children():
        history_tree.delete(row)

    scans = read_all_scans()
    if not scans:
        history_tree.insert("", "end", values=("No scan history yet.", "", "", ""))
        return

    for scan in reversed(scans):
        tag = tag_for_result(scan["result"])
        history_tree.insert(
            "", "end",
            values=(scan["url"], scan["score"], scan["result"], scan["timestamp"]),
            tags=(tag,)
        )


def refresh_suspicious_table():
    for row in suspicious_tree.get_children():
        suspicious_tree.delete(row)

    scans = read_all_scans()
    found = False
    for scan in reversed(scans):
        if scan["result"] in ("Suspicious", "POTENTIALLY PHISHING"):
            tag = tag_for_result(scan["result"])
            suspicious_tree.insert(
                "", "end",
                values=(scan["url"], scan["score"], scan["result"], scan["timestamp"]),
                tags=(tag,)
            )
            found = True

    if not found:
        suspicious_tree.insert("", "end", values=("No suspicious URLs found.", "", "", ""))


def refresh_stats():
    scans = read_all_scans()
    total_value.config(text=str(len(scans)))
    safe_value.config(text=str(sum(1 for s in scans if s["result"] == "SAFE")))
    warn_value.config(text=str(sum(1 for s in scans if s["result"] == "Suspicious")))
    danger_value.config(text=str(sum(1 for s in scans if s["result"] == "POTENTIALLY PHISHING")))


def confirm_delete_history():
    if not messagebox.askyesno("Confirm", "Delete all scan history? This cannot be undone."):
        return
    delete_history()
    refresh_history_table()
    refresh_suspicious_table()
    refresh_stats()
    set_status("Scan history cleared")


def refresh_all():
    refresh_history_table()
    refresh_suspicious_table()
    refresh_stats()
    set_status("Refreshed")


def show_about():
    messagebox.showinfo(
        "About",
        "Phishing URL Detector\n\n"
        "A lightweight tool that flags risky-looking links using simple,\n"
        "transparent heuristics (HTTPS, IP addresses, keywords, and more).\n\n"
        "Built as a learning project in Python + Tkinter."
    )


root = tk.Tk()
root.title("Phishing URL Detector")
root.geometry("1080x680")
root.minsize(920, 600)
root.configure(bg=COLORS["bg"])

style = ttk.Style(root)
try:
    style.theme_use("clam")
except tk.TclError:
    pass

style.configure(
    "TProgressbar",
    troughcolor=COLORS["border"],
    background=COLORS["accent"],
    thickness=14
)

style.configure(
    "Treeview",
    background=COLORS["card"],
    fieldbackground=COLORS["card"],
    foreground=COLORS["text"],
    rowheight=28,
    borderwidth=0,
    font=("Segoe UI", 10)
)
style.configure(
    "Treeview.Heading",
    background="#F3F6Fa",
    foreground=COLORS["muted"],
    font=("Segoe UI", 9, "bold"),
    relief="flat"
)
style.map("Treeview", background=[("selected", COLORS["accent"])])

menu_bar = tk.Menu(root)

file_menu = tk.Menu(menu_bar, tearoff=0)
file_menu.add_command(label="Refresh", command=lambda: refresh_all())
file_menu.add_command(label="Clear History", command=lambda: confirm_delete_history())
file_menu.add_separator()
file_menu.add_command(label="Exit", command=root.quit)
menu_bar.add_cascade(label="File", menu=file_menu)

view_menu = tk.Menu(menu_bar, tearoff=0)
view_menu.add_command(label="Scan", command=lambda: navigate("scan"))
view_menu.add_command(label="History", command=lambda: navigate("history"))
view_menu.add_command(label="Suspicious", command=lambda: navigate("suspicious"))
view_menu.add_command(label="Stats", command=lambda: navigate("stats"))
menu_bar.add_cascade(label="View", menu=view_menu)

help_menu = tk.Menu(menu_bar, tearoff=0)
help_menu.add_command(label="About", command=show_about)
menu_bar.add_cascade(label="Help", menu=help_menu)

root.config(menu=menu_bar)


status_var = tk.StringVar(value="Ready")
status_bar = tk.Label(
    root, textvariable=status_var, font=("Segoe UI", 9),
    bg="#1b2140", fg="#9aa3c4", anchor="w", padx=14, pady=6
)
status_bar.pack(fill="x", side="bottom")

main_container = tk.Frame(root, bg=COLORS["bg"])
main_container.pack(fill="both", expand=True)

sidebar = tk.Frame(main_container, bg=COLORS["sidebar"], width=210)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

content_area = tk.Frame(main_container, bg=COLORS["bg"])
content_area.pack(side="left", fill="both", expand=True)


brand_frame = tk.Frame(sidebar, bg=COLORS["sidebar"], height=90)
brand_frame.pack(fill="x")
brand_frame.pack_propagate(False)

tk.Label(
    brand_frame, text="🛡  URL Guard", font=("Segoe UI", 14, "bold"),
    bg=COLORS["sidebar"], fg="white"
).pack(pady=(24, 0))

tk.Frame(sidebar, bg="#2a3050", height=1).pack(fill="x", pady=(0, 12))


def make_nav_button(parent, key, text, icon):
    btn = tk.Button(
        parent,
        text=f"  {icon}   {text}",
        font=("Segoe UI", 10, "bold"),
        bg=COLORS["sidebar"],
        fg=COLORS["sidebar_text"],
        activebackground=COLORS["sidebar_active"],
        activeforeground="white",
        bd=0,
        relief="flat",
        anchor="w",
        padx=14,
        pady=12,
        cursor="hand2",
        command=lambda: navigate(key)
    )
    btn.pack(fill="x", padx=10, pady=2)
    return btn


NAV_BUTTONS = {}
NAV_BUTTONS["scan"] = make_nav_button(sidebar, "scan", "Scan URL", "🔍")
NAV_BUTTONS["history"] = make_nav_button(sidebar, "history", "History", "📜")
NAV_BUTTONS["suspicious"] = make_nav_button(sidebar, "suspicious", "Suspicious", "⚠")
NAV_BUTTONS["stats"] = make_nav_button(sidebar, "stats", "Stats", "📊")


scan_page = tk.Frame(content_area, bg=COLORS["bg"])

tk.Label(
    scan_page, text="Scan a URL", font=("Segoe UI", 18, "bold"),
    bg=COLORS["bg"], fg=COLORS["text"]
).pack(anchor="w", padx=28, pady=(28, 12))

entry_card = tk.Frame(scan_page, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
entry_card.pack(fill="x", padx=28, pady=(0, 16))

url_entry = tk.Entry(
    entry_card, font=("Segoe UI", 12), relief="flat",
    bg=COLORS["card"], fg=COLORS["text"], insertbackground=COLORS["accent"]
)
url_entry.pack(side="left", fill="x", expand=True, ipady=10, padx=(14, 8), pady=10)


def make_button(parent, text, bg, hover_bg, command, fg="white", icon=""):
    label = f"{icon}  {text}" if icon else text
    btn = tk.Button(
        parent, text=label, command=command, bg=bg, fg=fg,
        activebackground=hover_bg, activeforeground="white",
        font=("Segoe UI", 10, "bold"), relief="flat", bd=0,
        padx=18, pady=10, cursor="hand2"
    )
    btn.bind("<Enter>", lambda e: btn.config(bg=hover_bg))
    btn.bind("<Leave>", lambda e: btn.config(bg=bg))
    return btn


scan_button = make_button(entry_card, "SCAN", COLORS["accent"], COLORS["accent_hover"], scan_url, icon="🔍")
scan_button.pack(side="left", padx=(0, 12), pady=10)

url_entry.bind("<Return>", lambda event: scan_url())

result_card = tk.Frame(scan_page, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
result_card.pack(fill="x", padx=28, pady=(0, 16))

verdict_label = tk.Label(
    result_card, text="—", font=("Segoe UI", 22, "bold"),
    bg=COLORS["card"], fg=COLORS["muted"]
)
verdict_label.pack(pady=(18, 6))

score_bar = ttk.Progressbar(result_card, maximum=MAX_RISK_SCORE, length=420, style="TProgressbar")
score_bar.pack(pady=(0, 6))

score_text_label = tk.Label(
    result_card, text="Score: -", font=("Segoe UI", 9),
    bg=COLORS["card"], fg=COLORS["muted"]
)
score_text_label.pack(pady=(0, 18))

detail_card = tk.Frame(scan_page, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
detail_card.pack(fill="both", expand=True, padx=28, pady=(0, 28))

tk.Label(
    detail_card, text="CHECK DETAILS", font=("Segoe UI", 9, "bold"),
    bg=COLORS["card"], fg=COLORS["muted"]
).pack(anchor="w", padx=16, pady=(12, 0))

detail_body = tk.Frame(detail_card, bg=COLORS["card"])
detail_body.pack(fill="both", expand=True, padx=16, pady=12)

detail_scrollbar = tk.Scrollbar(detail_body)
detail_scrollbar.pack(side="right", fill="y")

detail_text = tk.Text(
    detail_body, font=("Consolas", 10), bg=COLORS["card"], fg=COLORS["text"],
    relief="flat", bd=0, wrap="word", yscrollcommand=detail_scrollbar.set, state="disabled"
)
detail_text.pack(fill="both", expand=True)
detail_scrollbar.config(command=detail_text.yview)




def make_table_page(title, show_clear_button=False):
    page = tk.Frame(content_area, bg=COLORS["bg"])

    header_row = tk.Frame(page, bg=COLORS["bg"])
    header_row.pack(fill="x", padx=28, pady=(28, 12))

    tk.Label(
        header_row, text=title, font=("Segoe UI", 18, "bold"),
        bg=COLORS["bg"], fg=COLORS["text"]
    ).pack(side="left")

    if show_clear_button:
        clear_btn = make_button(
            header_row, "CLEAR HISTORY", COLORS["danger"], COLORS["danger_hover"],
            confirm_delete_history, icon="🗑"
        )
        clear_btn.pack(side="right")

    table_card = tk.Frame(page, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
    table_card.pack(fill="both", expand=True, padx=28, pady=(0, 28))

    columns = ("url", "score", "result", "timestamp")
    tree = ttk.Treeview(table_card, columns=columns, show="headings")
    tree.heading("url", text="URL")
    tree.heading("score", text="Score")
    tree.heading("result", text="Result")
    tree.heading("timestamp", text="Scanned At")
    tree.column("url", width=400, anchor="w")
    tree.column("score", width=70, anchor="center")
    tree.column("result", width=170, anchor="center")
    tree.column("timestamp", width=170, anchor="center")

    tree.tag_configure("safe", foreground=COLORS["safe"])
    tree.tag_configure("warn", foreground=COLORS["warn"])
    tree.tag_configure("danger", foreground=COLORS["danger"])

    vsb = ttk.Scrollbar(table_card, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)

    tree.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=12)
    vsb.pack(side="right", fill="y", pady=12)

    return page, tree


history_page, history_tree = make_table_page("Scan History", show_clear_button=True)
suspicious_page, suspicious_tree = make_table_page("Suspicious & Phishing URLs")



stats_page = tk.Frame(content_area, bg=COLORS["bg"])

tk.Label(
    stats_page, text="Statistics", font=("Segoe UI", 18, "bold"),
    bg=COLORS["bg"], fg=COLORS["text"]
).pack(anchor="w", padx=28, pady=(28, 16))

stats_grid = tk.Frame(stats_page, bg=COLORS["bg"])
stats_grid.pack(fill="x", padx=28)


def make_stat_card(parent, label_text, value_color):
    card = tk.Frame(parent, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
    value_label = tk.Label(card, text="0", font=("Segoe UI", 30, "bold"), bg=COLORS["card"], fg=value_color)
    value_label.pack(pady=(20, 2))
    tk.Label(card, text=label_text, font=("Segoe UI", 10), bg=COLORS["card"], fg=COLORS["muted"]).pack(pady=(0, 20))
    return card, value_label


total_card, total_value = make_stat_card(stats_grid, "Total Scans", COLORS["accent"])
safe_card, safe_value = make_stat_card(stats_grid, "Safe", COLORS["safe"])
warn_card, warn_value = make_stat_card(stats_grid, "Suspicious", COLORS["warn"])
danger_card, danger_value = make_stat_card(stats_grid, "Phishing", COLORS["danger"])

for i, card in enumerate((total_card, safe_card, warn_card, danger_card)):
    card.grid(row=0, column=i, padx=8, sticky="nsew")
    stats_grid.columnconfigure(i, weight=1)



PAGES = {
    "scan": scan_page,
    "history": history_page,
    "suspicious": suspicious_page,
    "stats": stats_page,
}

for page in PAGES.values():
    page.place(relx=0, rely=0, relwidth=1, relheight=1)




navigate("scan")
url_entry.focus_set()
root.mainloop()