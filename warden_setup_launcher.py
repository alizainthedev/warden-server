"""
Warden — Unified Windows Launcher (compiles to Warden.exe via build_warden_exe.bat)

First launch:
  - Pick ONE permanent role:
      * Admin (Office / Owner)  -> Enter Name + Admin Setup Code
      * Authority (Council)     -> Enter Name + Subject Group (ICS/Bio/Eng) + Council Code
      * Student (User)          -> Single searchable box of UNCLAIMED XI/XII names + Subject Group + Student Code
  - Server URL is tucked cleanly behind an "Advanced ▾" link (defaults to http://127.0.0.1:8000).
  - Once confirmed, writes a signed role.lock file (no Undo / Switch Role button).

Demo setup codes (CHANGE before real hostel rollout!):
  - Admin (Office / Owner): WDN-ADMIN-2026
  - Authority (Council):    WDN-AUTH-2026
  - Student (User):         WDN-STUD-2026
"""

import ctypes
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
import webbrowser
import tkinter as tk
from tkinter import messagebox, ttk

# ---------------------------------------------------------------------------
# Sharp High-DPI rendering on Windows 10/11
# ---------------------------------------------------------------------------
if os.name == "nt":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def resource_path(filename: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, filename)


def get_data_dir() -> str:
    if os.name == "nt":
        root = os.environ.get("PROGRAMDATA", os.path.expanduser("~"))
    else:
        root = os.path.expanduser("~")
    path = os.path.join(root, "Warden")
    os.makedirs(path, exist_ok=True)
    return path


DATA_DIR = get_data_dir()
LOCK_FILE = os.path.join(DATA_DIR, "role.lock")
LOG_FILE = os.path.join(DATA_DIR, "server.log")
LOCK_SECRET = b"warden-local-lock-v1-change-before-deploy"

if sys.stdout is None or sys.stderr is None:
    try:
        _log_fh = open(LOG_FILE, "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = _log_fh
        if sys.stderr is None:
            sys.stderr = _log_fh
    except Exception:
        pass

ROLE_CODE_HASHES = {
    "admin": hashlib.sha256(b"WDN-ADMIN-2026").hexdigest(),
    "authority": hashlib.sha256(b"WDN-AUTH-2026").hexdigest(),
    "student": hashlib.sha256(b"WDN-STUD-2026").hexdigest(),
}

ROLE_LABELS = {
    "admin": "Admin (Office / Owner)",
    "authority": "Authority (Council)",
    "student": "Student (User)",
}

SUBJECT_GROUPS = ["ICS", "Bio", "Eng"]

# Offline fallback sample placeholders (replace via live server roster in production)
FALLBACK_STUDENTS = [
    {"id": -1, "name": "Sample Student 1", "room": "XI", "roll_no": "XI-01"},
    {"id": -2, "name": "Sample Student 2", "room": "XI", "roll_no": "XI-02"},
    {"id": -3, "name": "Sample Student 3", "room": "XI", "roll_no": "XI-03"},
    {"id": -4, "name": "Sample Student 4", "room": "XII", "roll_no": "XII-01"},
    {"id": -5, "name": "Sample Student 5", "room": "XII", "roll_no": "XII-02"},
    {"id": -6, "name": "Sample Student 6", "room": "XII", "roll_no": "XII-03"},
]

def center_and_fit(win: tk.Tk, min_w: int = 500) -> None:
    win.update_idletasks()
    w = max(win.winfo_reqwidth(), min_w)
    h = win.winfo_reqheight()
    x = max((win.winfo_screenwidth() - w) // 2, 0)
    y = max((win.winfo_screenheight() - h) // 2, 0)
    win.geometry(f"{w}x{h}+{x}+{y}")
    win.minsize(w, h)


def log_line(msg: str) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %I:%M:%S %p')}] {msg}\n")
    except Exception:
        pass


def http_json(url: str, method: str = "GET", payload: dict | None = None, timeout: float = 3.0):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Signed Role Lock
# ---------------------------------------------------------------------------
def sign_payload(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(LOCK_SECRET, canonical, hashlib.sha256).hexdigest()


def load_locked_role() -> tuple[dict | None, bool]:
    if not os.path.isfile(LOCK_FILE):
        return None, False
    try:
        with open(LOCK_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        sig = data.pop("sig", "")
        if not hmac.compare_digest(sig, sign_payload(data)):
            return None, True
        if data.get("role") not in ROLE_LABELS:
            return None, True
        return data, False
    except Exception:
        return None, True


def save_locked_role(payload: dict) -> None:
    payload = dict(payload)
    payload["locked_at"] = time.strftime("%Y-%m-%d %I:%M %p")
    record = dict(payload)
    record["sig"] = sign_payload(payload)
    with open(LOCK_FILE, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    if os.name == "nt":
        try:
            subprocess.run(["attrib", "+h", "+s", LOCK_FILE], check=False, creationflags=0x08000000)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Role Runners
# ---------------------------------------------------------------------------
def run_admin_mode(cfg: dict) -> None:
    server_error = {"msg": ""}
    display_name = cfg.get("name") or "Office Admin"

    def start_server():
        try:
            res_dir = resource_path("")
            if res_dir not in sys.path:
                sys.path.insert(0, res_dir)
            os.environ["WARDEN_DB"] = os.path.join(DATA_DIR, "warden.db")
            log_line(f"Starting server... db={os.environ['WARDEN_DB']} admin={display_name}")

            import asyncio
            import uvicorn
            import warden_backend

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            config = uvicorn.Config(
                warden_backend.app,
                host="0.0.0.0",
                port=8000,
                log_config=None,
                access_log=False,
                loop="asyncio",
            )
            server = uvicorn.Server(config)
            loop.run_until_complete(server.serve())
        except Exception as exc:
            server_error["msg"] = f"{type(exc).__name__}: {exc}"
            log_line("SERVER CRASH:\n" + traceback.format_exc())

    threading.Thread(target=start_server, daemon=True).start()

    root = tk.Tk()
    root.title("Warden — Admin Server")
    root.configure(bg="#0a0a0a")
    root.resizable(False, False)

    wrap = tk.Frame(root, bg="#0a0a0a", padx=32, pady=24)
    wrap.pack(fill="both", expand=True)

    tk.Label(wrap, text="WARDEN", fg="#e5e5e5", bg="#0a0a0a", font=("Segoe UI", 16, "bold")).pack()
    tk.Label(wrap, text=f"{display_name} · Admin (Office / Owner)", fg="#9ca3af", bg="#0a0a0a", font=("Segoe UI", 9)).pack(pady=(2, 12))

    status_var = tk.StringVar(value="Starting local server on port 8000...")
    status_lbl = tk.Label(wrap, textvariable=status_var, fg="#d4d4d4", bg="#0a0a0a", font=("Segoe UI", 10), justify="center", wraplength=400)
    status_lbl.pack(pady=(0, 18))

    btn_row = tk.Frame(wrap, bg="#0a0a0a")
    btn_row.pack()
    tk.Button(btn_row, text="Open Dashboard", command=lambda: webbrowser.open("http://127.0.0.1:8000"), bg="#e5e5e5", fg="#0a0a0a", relief="flat", padx=16, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2").pack(side="left", padx=6)
    tk.Button(btn_row, text="Stop Server & Exit", command=root.destroy, bg="#1f1f1f", fg="#d4d4d4", relief="flat", padx=16, pady=7, font=("Segoe UI", 9), cursor="hand2").pack(side="left", padx=6)

    def poll_health(attempt: int = 0):
        if server_error["msg"]:
            status_lbl.config(fg="#f87171")
            status_var.set(f"Server failed to start:\n{server_error['msg']}\nLog: {LOG_FILE}")
            center_and_fit(root, min_w=460)
            return
        try:
            with urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=0.6):
                status_lbl.config(fg="#4ade80")
                status_var.set("Server LIVE on http://127.0.0.1:8000\nKeep this window open while monitoring.")
                webbrowser.open("http://127.0.0.1:8000")
                return
        except Exception:
            if attempt < 40:
                root.after(250, lambda: poll_health(attempt + 1))
            else:
                status_lbl.config(fg="#f87171")
                status_var.set(f"Server did not respond on port 8000.\nCheck log: {LOG_FILE}")

    center_and_fit(root, min_w=440)
    root.after(300, poll_health)
    root.mainloop()


def run_authority_mode(cfg: dict) -> None:
    url = cfg.get("server_url") or "http://127.0.0.1:8000"
    name = cfg.get("name") or "Council Member"
    grp = cfg.get("subject_group") or ""
    webbrowser.open(url)

    root = tk.Tk()
    root.title("Warden — Council Console")
    root.configure(bg="#0a0a0a")
    root.resizable(False, False)

    wrap = tk.Frame(root, bg="#0a0a0a", padx=32, pady=24)
    wrap.pack(fill="both", expand=True)

    tk.Label(wrap, text="WARDEN", fg="#e5e5e5", bg="#0a0a0a", font=("Segoe UI", 16, "bold")).pack()
    subtitle = f"{name} · Council" + (f" ({grp})" if grp else "")
    tk.Label(wrap, text=subtitle, fg="#9ca3af", bg="#0a0a0a", font=("Segoe UI", 9)).pack(pady=(2, 12))
    tk.Label(wrap, text=f"Server: {url}", fg="#d4d4d4", bg="#0a0a0a", font=("Segoe UI", 10)).pack(pady=(0, 16))
    tk.Button(wrap, text="Open Dashboard Again", command=lambda: webbrowser.open(url), bg="#e5e5e5", fg="#0a0a0a", relief="flat", padx=18, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2").pack()

    center_and_fit(root, min_w=420)
    root.mainloop()


def run_student_mode(cfg: dict) -> None:
    os.environ["WARDEN_SERVER_URL"] = cfg.get("server_url") or "http://127.0.0.1:8000"
    if cfg.get("device_key"):
        os.environ["WARDEN_DEVICE_KEY"] = cfg["device_key"]

    sys.path.insert(0, resource_path(""))
    try:
        import warden_agent
        warden_agent.main()
    except Exception as exc:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Warden Agent", f"Could not start monitoring agent:\n{exc}")
        root.destroy()


# ---------------------------------------------------------------------------
# First-Launch One-Time Setup UI (Single Searchable Box + Hidden Advanced URL)
# ---------------------------------------------------------------------------
def show_first_launch_setup(tampered: bool = False) -> None:
    root = tk.Tk()
    root.title("Warden — First-Time Setup")
    root.configure(bg="#0a0a0a")
    root.resizable(False, False)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(
        "Warden.TCombobox",
        fieldbackground="#0a0a0a",
        background="#1a1a1a",
        foreground="#e5e5e5",
        arrowcolor="#e5e5e5",
        bordercolor="#2e2e2e",
        lightcolor="#2e2e2e",
        darkcolor="#2e2e2e",
        padding=6,
    )
    style.map("Warden.TCombobox", fieldbackground=[("readonly", "#0a0a0a")], foreground=[("readonly", "#e5e5e5")])
    root.option_add("*TCombobox*Listbox.background", "#141414")
    root.option_add("*TCombobox*Listbox.foreground", "#e5e5e5")
    root.option_add("*TCombobox*Listbox.selectBackground", "#e5e5e5")
    root.option_add("*TCombobox*Listbox.selectForeground", "#0a0a0a")

    outer = tk.Frame(root, bg="#0a0a0a", padx=28, pady=22)
    outer.pack(fill="both", expand=True)

    tk.Label(outer, text="WARDEN", fg="#e5e5e5", bg="#0a0a0a", font=("Segoe UI", 20, "bold")).pack()
    tk.Label(
        outer,
        text="Office & Council monitor. Choose this laptop's role once (permanent).",
        fg="#9ca3af",
        bg="#0a0a0a",
        font=("Segoe UI", 9),
    ).pack(pady=(3, 14))

    if tampered:
        tk.Label(
            outer,
            text="Warning: Previous role lock file was modified or removed.",
            fg="#f87171",
            bg="#1a1111",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
        ).pack(fill="x", pady=(0, 12))

    card = tk.Frame(outer, bg="#141414", highlightbackground="#2a2a2a", highlightthickness=1, padx=22, pady=18)
    card.pack(fill="both", expand=True)

    role_var = tk.StringVar(value="student")
    tk.Label(card, text="1. Select Role (Permanent)", fg="#e5e5e5", bg="#141414", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 6))

    role_frame = tk.Frame(card, bg="#141414")
    role_frame.pack(fill="x")

    tk.Frame(card, bg="#262626", height=1).pack(fill="x", pady=(12, 0))

    dyn = tk.Frame(card, bg="#141414")
    dyn.pack(fill="x", pady=(12, 0))

    # Shared state
    students_cache: list[dict] = []
    display_map: dict[str, dict] = {}
    server_url_var = tk.StringVar(value="http://127.0.0.1:8000")
    name_var = tk.StringVar()
    group_var = tk.StringVar(value="ICS")
    student_text_var = tk.StringVar()
    code_var = tk.StringVar()
    source_note_var = tk.StringVar(value="")
    selected_student: dict = {"item": None}
    suppress_trace = {"flag": False}

    status_label = tk.Label(card, text="", fg="#f87171", bg="#141414", font=("Segoe UI", 9), wraplength=420, justify="left")
    status_label.pack(anchor="w", pady=(10, 4))

    def make_label(parent, text, muted=False, top=10):
        lbl = tk.Label(
            parent,
            text=text,
            fg="#9ca3af" if muted else "#e5e5e5",
            bg="#141414",
            font=("Segoe UI", 9 if muted else 10, "normal" if muted else "bold"),
        )
        lbl.pack(anchor="w", pady=(top, 4))
        return lbl

    def make_entry(parent, var, show=""):
        ent = tk.Entry(
            parent,
            textvariable=var,
            show=show,
            bg="#0a0a0a",
            fg="#e5e5e5",
            insertbackground="#e5e5e5",
            relief="flat",
            highlightbackground="#2e2e2e",
            highlightthickness=1,
            font=("Segoe UI", 10),
        )
        ent.pack(fill="x", ipady=6)
        return ent

    def student_label(s: dict) -> str:
        return f"{s['room']} · {s['name']} ({s['roll_no']})"

    def make_advanced_url(parent, on_reload=None):
        """Compact collapsible Server URL tucked behind 'Advanced ▾'."""
        is_open = {"val": False}
        toggle_btn = tk.Button(
            parent,
            text="Advanced: Server URL ▸",
            bg="#141414",
            fg="#737373",
            activebackground="#141414",
            activeforeground="#d4d4d4",
            relief="flat",
            bd=0,
            font=("Segoe UI", 8),
            cursor="hand2",
            anchor="w",
        )
        toggle_btn.pack(anchor="w", pady=(10, 0))

        box = tk.Frame(parent, bg="#141414")
        url_row = tk.Frame(box, bg="#141414")
        url_row.pack(fill="x", pady=(4, 0))
        tk.Entry(
            url_row,
            textvariable=server_url_var,
            bg="#0a0a0a",
            fg="#e5e5e5",
            insertbackground="#e5e5e5",
            relief="flat",
            highlightbackground="#2e2e2e",
            highlightthickness=1,
            font=("Segoe UI", 9),
        ).pack(side="left", fill="x", expand=True, ipady=5)

        if on_reload is not None:
            tk.Button(
                url_row,
                text="Reload",
                command=on_reload,
                bg="#262626",
                fg="#e5e5e5",
                relief="flat",
                padx=10,
                pady=5,
                font=("Segoe UI", 8),
                cursor="hand2",
            ).pack(side="left", padx=(6, 0))

        def toggle():
            is_open["val"] = not is_open["val"]
            if is_open["val"]:
                toggle_btn.config(text="Advanced: Server URL ▾")
                box.pack(fill="x")
            else:
                toggle_btn.config(text="Advanced: Server URL ▸")
                box.pack_forget()
            center_and_fit(root, min_w=490)

        toggle_btn.config(command=toggle)

    def render_role_fields():
        for w in dyn.winfo_children():
            w.destroy()
        status_label.config(text="")
        role = role_var.get()

        if role == "admin":
            make_label(dyn, "2. Your Name (Admin / Office)", top=0)
            ent = make_entry(dyn, name_var)
            make_label(dyn, "3. Admin Setup Code", top=12)
            make_entry(dyn, code_var, show="*")
            ent.focus_set()

        elif role == "authority":
            make_label(dyn, "2. Your Name (Council Member)", top=0)
            ent = make_entry(dyn, name_var)
            make_label(dyn, "3. Subject Group", top=12)
            ttk.Combobox(dyn, textvariable=group_var, values=SUBJECT_GROUPS, state="readonly", style="Warden.TCombobox", font=("Segoe UI", 10)).pack(fill="x")
            make_label(dyn, "4. Authority Setup Code", top=12)
            make_entry(dyn, code_var, show="*")
            make_advanced_url(dyn)
            ent.focus_set()

        else:  # student — SINGLE searchable box!
            make_label(dyn, "2. Your Name (type to search & click)", top=0)
            stu_entry = make_entry(dyn, student_text_var)

            # Inline matching dropdown list right below the single search box
            list_wrap = tk.Frame(dyn, bg="#0a0a0a", highlightbackground="#2e2e2e", highlightthickness=1)
            lb = tk.Listbox(
                list_wrap,
                height=1,
                bg="#0e0e0e",
                fg="#e5e5e5",
                selectbackground="#e5e5e5",
                selectforeground="#0a0a0a",
                activestyle="none",
                relief="flat",
                borderwidth=0,
                highlightthickness=0,
                font=("Segoe UI", 9),
                exportselection=False,
            )
            lb.pack(fill="x", padx=4, pady=3)
            list_visible = {"val": False}

            def show_list():
                if not list_visible["val"]:
                    list_wrap.pack(fill="x", after=stu_entry)
                    list_visible["val"] = True
                    center_and_fit(root, min_w=490)

            def hide_list():
                if list_visible["val"]:
                    list_wrap.pack_forget()
                    list_visible["val"] = False
                    center_and_fit(root, min_w=490)

            def populate_list(force_open=False):
                q = student_text_var.get().strip().lower()
                display_map.clear()
                lb.delete(0, tk.END)
                matches = [
                    s for s in students_cache
                    if not q or q in s["name"].lower() or q in s["room"].lower() or q in s["roll_no"].lower()
                ]
                for s in matches:
                    lbl = student_label(s)
                    display_map[lbl] = s
                    lb.insert(tk.END, lbl)
                # Shrink dropdown height to fit exact matches (1..5 rows, zero empty space)
                if matches:
                    lb.config(height=min(len(matches), 5))
                if q:
                    if matches:
                        source_note_var.set(f"{len(matches)} matching {'name' if len(matches) == 1 else 'names'}")
                    else:
                        source_note_var.set("No matching unclaimed name.")
                elif students_cache:
                    source_note_var.set(f"{len(students_cache)} unclaimed names ready.")
                if force_open and matches:
                    show_list()
                    center_and_fit(root, min_w=490)
                elif not matches:
                    hide_list()

            def pick_from_list(event=None):
                sel = lb.curselection()
                if not sel:
                    return
                lbl = lb.get(sel[0])
                selected_student["item"] = display_map.get(lbl)
                suppress_trace["flag"] = True
                student_text_var.set(lbl)
                suppress_trace["flag"] = False
                hide_list()
                stu_entry.icursor(tk.END)

            def on_text_change(*_):
                if suppress_trace["flag"]:
                    return
                # Clear previously locked pick if user edits text
                txt = student_text_var.get().strip()
                selected_student["item"] = display_map.get(txt)
                populate_list(force_open=True)

            def on_focus_in(_e):
                if not selected_student["item"]:
                    populate_list(force_open=True)

            def on_down(_e):
                if lb.size() > 0:
                    show_list()
                    lb.focus_set()
                    lb.selection_clear(0, tk.END)
                    lb.selection_set(0)
                    lb.activate(0)

            def fetch_students():
                url = server_url_var.get().strip().rstrip("/") or "http://127.0.0.1:8000"
                try:
                    rows = http_json(f"{url}/api/setup/unclaimed-students", timeout=2.5)
                    students_cache[:] = rows
                    source_note_var.set(f"{len(rows)} unclaimed names ready.")
                except Exception:
                    students_cache[:] = list(FALLBACK_STUDENTS)
                    source_note_var.set("Offline preview (connect to hostel server to claim live).")
                populate_list(force_open=False)

            lb.bind("<<ListboxSelect>>", pick_from_list)
            lb.bind("<Return>", pick_from_list)
            stu_entry.bind("<FocusIn>", on_focus_in)
            stu_entry.bind("<Down>", on_down)
            student_text_var.trace_add("write", on_text_change)

            tk.Label(dyn, textvariable=source_note_var, fg="#737373", bg="#141414", font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))

            make_label(dyn, "3. Subject Group", top=12)
            ttk.Combobox(dyn, textvariable=group_var, values=SUBJECT_GROUPS, state="readonly", style="Warden.TCombobox", font=("Segoe UI", 10)).pack(fill="x")

            make_label(dyn, "4. Student Setup Code", top=12)
            make_entry(dyn, code_var, show="*")

            make_advanced_url(dyn, on_reload=fetch_students)
            fetch_students()
            stu_entry.focus_set()

        center_and_fit(root, min_w=490)

    for key, label in [
        ("student", "Student (User) — Monitored laptop"),
        ("authority", "Authority (Council) — Monitor alerts & PINs"),
        ("admin", "Admin (Office / Owner) — Main hostel server"),
    ]:
        tk.Radiobutton(
            role_frame,
            text=label,
            variable=role_var,
            value=key,
            command=render_role_fields,
            fg="#d4d4d4",
            bg="#141414",
            activebackground="#141414",
            activeforeground="#e5e5e5",
            selectcolor="#0a0a0a",
            font=("Segoe UI", 10),
            anchor="w",
        ).pack(fill="x", pady=2)

    def confirm(event=None):
        role = role_var.get()
        entered_code = code_var.get().strip()
        if not entered_code:
            status_label.config(text="Enter the setup code for this role.")
            return
        entered_hash = hashlib.sha256(entered_code.encode()).hexdigest()
        if not hmac.compare_digest(entered_hash, ROLE_CODE_HASHES[role]):
            status_label.config(text="Wrong setup code for the selected role.")
            return

        if role == "admin":
            my_name = name_var.get().strip()
            if not my_name:
                status_label.config(text="Enter your name.")
                return
            summary = f"{ROLE_LABELS[role]}\nName: {my_name}"
            if not messagebox.askyesno("Lock Role Permanently?", f"Lock this laptop as:\n\n{summary}\n\nYou cannot undo this from the app.", parent=root):
                return
            save_locked_role({"role": "admin", "name": my_name, "server_url": "http://127.0.0.1:8000"})

        elif role == "authority":
            my_name = name_var.get().strip()
            grp = group_var.get().strip()
            srv = server_url_var.get().strip().rstrip("/") or "http://127.0.0.1:8000"
            if not my_name:
                status_label.config(text="Enter your name.")
                return
            summary = f"{ROLE_LABELS[role]}\nName: {my_name}\nSubject Group: {grp}"
            if not messagebox.askyesno("Lock Role Permanently?", f"Lock this laptop as:\n\n{summary}\n\nYou cannot undo this from the app.", parent=root):
                return
            try:
                http_json(f"{srv}/api/setup/register-council", method="POST", payload={"name": my_name, "subject_group": grp, "setup_code": entered_code}, timeout=3.0)
            except Exception:
                pass
            save_locked_role({"role": "authority", "name": my_name, "subject_group": grp, "server_url": srv})

        else:  # student
            student = selected_student.get("item")
            if not student:
                # Also allow exact label match if typed fully
                txt = student_text_var.get().strip()
                student = display_map.get(txt)
            if not student:
                status_label.config(text="Type and click your name from the matching list.")
                return
            grp = group_var.get().strip()
            srv = server_url_var.get().strip().rstrip("/") or "http://127.0.0.1:8000"
            summary = f"{ROLE_LABELS[role]}\nName: {student['name']} ({student['room']})\nSubject Group: {grp}"
            if not messagebox.askyesno("Lock Role Permanently?", f"Lock this laptop as:\n\n{summary}\n\nOnce claimed, this name cannot be picked again.", parent=root):
                return

            device_key = ""
            device_id = student["id"]
            if device_id > 0:
                try:
                    res = http_json(
                        f"{srv}/api/setup/claim-student",
                        method="POST",
                        payload={"device_id": device_id, "subject_group": grp, "setup_code": entered_code},
                        timeout=4.0,
                    )
                    device_key = res.get("device_key", "")
                except urllib.error.HTTPError as e:
                    try:
                        msg = json.loads(e.read().decode()).get("detail", str(e))
                    except Exception:
                        msg = str(e)
                    status_label.config(text=f"Could not claim name: {msg}")
                    return
                except Exception:
                    status_label.config(text="Cannot reach the hostel server to claim your name. Click Advanced to check Server URL.")
                    return

            save_locked_role({
                "role": "student",
                "name": student["name"],
                "room": student["room"],
                "roll_no": student["roll_no"],
                "subject_group": grp,
                "device_id": device_id,
                "device_key": device_key,
                "server_url": srv,
            })

        root.destroy()
        launch_role(load_locked_role()[0])

    confirm_btn = tk.Button(
        card,
        text="Confirm & Lock Role",
        command=confirm,
        bg="#e5e5e5",
        fg="#0a0a0a",
        activebackground="#ffffff",
        activeforeground="#0a0a0a",
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        pady=9,
        cursor="hand2",
    )
    confirm_btn.bind("<Enter>", lambda _e: confirm_btn.config(bg="#ffffff"))
    confirm_btn.bind("<Leave>", lambda _e: confirm_btn.config(bg="#e5e5e5"))
    confirm_btn.pack(fill="x", pady=(6, 0))

    root.bind("<Return>", confirm)
    render_role_fields()
    root.mainloop()


def launch_role(cfg: dict | None) -> None:
    if not cfg:
        return
    role = cfg["role"]
    if role == "admin":
        run_admin_mode(cfg)
    elif role == "authority":
        run_authority_mode(cfg)
    else:
        run_student_mode(cfg)


if __name__ == "__main__":
    locked, is_tampered = load_locked_role()
    if locked:
        launch_role(locked)
    else:
        show_first_launch_setup(tampered=is_tampered)