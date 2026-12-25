"""
Warden — Hostel Laptop Monitoring & Enforcement Backend (Step 2)
Stack: Python FastAPI + SQLite (zero external database server needed)

Run locally:
    pip install -r warden_requirements.txt
    uvicorn warden_backend:app --host 0.0.0.0 --port 8000 --reload

Then open: http://localhost:8000/docs  (interactive API tester)
Default demo logins (CHANGE THESE before real hostel use!):
    Admin:   admin   / warden-admin-123
    Council: council / warden-council-123
"""

import asyncio
import csv
import hashlib
import hmac
import io
import math
import os
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

DB_PATH = os.environ.get("WARDEN_DB", "warden.db")
HEARTBEAT_TIMEOUT_SEC = 60
ALERT_COOLDOWN_SEC = 600  # 10 minutes
PKT = timezone(timedelta(hours=5))  # Asia/Karachi UTC+5


# ---------------------------------------------------------------------------
# Security Helpers (PBKDF2 password hashing + SHA-256 token/key hashing)
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
    return hmac.compare_digest(digest, check)


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_12h_pkt(iso_ts: Optional[str] = None) -> str:
    if iso_ts:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00")).astimezone(PKT)
    else:
        dt = datetime.now(PKT)
    return dt.strftime("%I:%M %p").lstrip("0")


# ---------------------------------------------------------------------------
# Karachi Daily Prayer Times (lightweight offline solar approximation)
# Latitude 24.8607 N, Longitude 67.0011 E (Karachi)
# ---------------------------------------------------------------------------
def get_karachi_prayer_times(dt: Optional[datetime] = None) -> dict:
    dt = (dt or datetime.now(PKT)).astimezone(PKT)
    doy = dt.timetuple().tm_yday
    lat = math.radians(24.8607)
    lon = 67.0011
    tz = 5.0

    # Equation of time & solar declination
    b = math.radians((360.0 / 365.0) * (doy - 81))
    eot = 9.87 * math.sin(2 * b) - 7.53 * math.cos(b) - 1.5 * math.sin(b)
    decl = math.radians(23.45 * math.sin(math.radians((360.0 / 365.0) * (doy - 81))))

    solar_noon = 12.0 + tz - (lon / 15.0) - (eot / 60.0)

    def hour_angle(angle_deg: float) -> float:
        a = math.radians(angle_deg)
        cos_h = (math.sin(a) - math.sin(lat) * math.sin(decl)) / (math.cos(lat) * math.cos(decl))
        cos_h = max(-1.0, min(1.0, cos_h))
        return math.degrees(math.acos(cos_h)) / 15.0

    # Shia (Jafari / Leva Institute Qum) angles: Fajr -16°, Maghrib -4°
    fajr_hr = solar_noon - hour_angle(-16.0)
    maghrib_hr = solar_noon + hour_angle(-4.0)

    def to_hhmm(hr: float) -> tuple[int, int, str]:
        total_min = int(round(hr * 60)) % (24 * 60)
        h, m = divmod(total_min, 60)
        t_str = datetime(dt.year, dt.month, dt.day, h, m).strftime("%I:%M %p").lstrip("0")
        return h, m, t_str

    fh, fm, f_str = to_hhmm(fajr_hr)
    mh, mm, m_str = to_hhmm(maghrib_hr)
    return {
        "date": dt.strftime("%Y-%m-%d"),
        "fajr_24": f"{fh:02d}:{fm:02d}",
        "fajr_12": f_str,
        "fajr_min": fh * 60 + fm,
        "maghrib_24": f"{mh:02d}:{mm:02d}",
        "maghrib_12": m_str,
        "maghrib_min": mh * 60 + mm,
    }


def get_current_mode(dt: Optional[datetime] = None) -> dict:
    dt = (dt or datetime.now(PKT)).astimezone(PKT)
    pt = get_karachi_prayer_times(dt)
    cur_min = dt.hour * 60 + dt.minute
    weekday = dt.weekday()  # Mon=0 ... Fri=4, Sat=5, Sun=6

    if weekday == 6:  # Sunday full free day
        mode = "FREE_TIME"
    elif cur_min >= 23 * 60 or cur_min < pt["fajr_min"]:
        mode = "SUBMITTED"
    elif cur_min >= 20 * 60 + 40:
        mode = "ACADEMIC_ONLY"
    elif cur_min >= pt["maghrib_min"]:
        mode = "FREE_TIME"
    elif weekday == 4 and (14 * 60 <= cur_min < 16 * 60 + 30):
        mode = "PROJECTS_STUDY"
    elif pt["fajr_min"] <= cur_min < 12 * 60:
        mode = "PROJECTS_STUDY"
    else:
        mode = "CONFIGURABLE_GAP"  # 12:00 PM -> Maghrib placeholder

    return {"mode": mode, "time_pkt": format_12h_pkt(), "prayer_times": pt}


# ---------------------------------------------------------------------------
# Database Layer
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'council')),
            display_name TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            room TEXT NOT NULL,
            roll_no TEXT UNIQUE NOT NULL,
            os TEXT NOT NULL CHECK(os IN ('Windows', 'ChromeOS')),
            laptop_model TEXT DEFAULT '',
            mac_address TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            subject_group TEXT DEFAULT '',
            claimed INTEGER NOT NULL DEFAULT 0,
            api_key_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'offline',
            clean_shutdown INTEGER NOT NULL DEFAULT 1,
            last_seen REAL DEFAULT 0,
            last_window TEXT DEFAULT 'Enrolled',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL,
            type TEXT NOT NULL CHECK(type IN ('tamper', 'misuse', 'offline_media')),
            title TEXT NOT NULL,
            detail TEXT NOT NULL,
            mode TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'resolved')),
            created_at REAL NOT NULL,
            created_str TEXT NOT NULL,
            FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS pins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash TEXT NOT NULL,
            code_hint TEXT NOT NULL,
            device_id INTEGER NOT NULL,
            duration_min INTEGER NOT NULL,
            reason TEXT NOT NULL,
            issued_by TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active', 'Used', 'Expired')),
            expires_at REAL NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            pattern TEXT NOT NULL,
            action TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time_str TEXT NOT NULL,
            actor TEXT NOT NULL,
            event TEXT NOT NULL,
            target TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    # Seed default Admin & Council users if empty
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        now = now_utc_iso()
        conn.execute(
            "INSERT INTO users (username, password_hash, role, display_name, created_at) VALUES (?, ?, ?, ?, ?)",
            ("admin", hash_password("warden-admin-123"), "admin", "Admin (Owner)", now),
        )
        conn.execute(
            "INSERT INTO users (username, password_hash, role, display_name, created_at) VALUES (?, ?, ?, ?, ?)",
            ("council", hash_password("warden-council-123"), "council", "Council / Warden", now),
        )

    # Seed starter rules if empty
    if conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0:
        starter_rules = [
            ("Social & Shorts", "instagram.com, tiktok.com, snapchat.com, youtube.com/shorts/", "Flag + Telegram"),
            ("Offline Players", "vlc.exe, PotPlayerMini64.exe, mpc-hc64.exe, Video.UI.exe", "Flag for check"),
            ("Games", "steam.exe, EpicGamesLauncher.exe, RiotClient", "Flag + GPU heuristic"),
            ("Renamed Media", "fullscreen + audio + low input", "Heuristic flag"),
            ("Unknown Window", "<blank / unreadable title>", "Flag (not hidden)"),
        ]
        conn.executemany("INSERT INTO rules (category, pattern, action) VALUES (?, ?, ?)", starter_rules)

    # Seed sample placeholder students for public/demo deployments.
    # For real deployments, import your private roster CSV via /api/devices/import-csv
    # or replace this list privately (never commit real student names publicly).
    if conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0:
        now_iso = now_utc_iso()
        xi_names = ["Sample Student 1", "Sample Student 2", "Sample Student 3"]
        xii_names = ["Sample Student 4", "Sample Student 5", "Sample Student 6"]
        for idx, student_name in enumerate(xi_names, start=1):
            conn.execute(
                """INSERT INTO devices
                   (name, room, roll_no, os, laptop_model, mac_address, phone, api_key_hash,
                    status, clean_shutdown, last_seen, last_window, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (student_name, "XI", f"XI-{idx:02d}", "Windows", "", "", "",
                 hash_secret(secrets.token_hex(16)), "offline", 1, 0,
                 "Pending setup", now_iso),
            )
        for idx, student_name in enumerate(xii_names, start=1):
            conn.execute(
                """INSERT INTO devices
                   (name, room, roll_no, os, laptop_model, mac_address, phone, api_key_hash,
                    status, clean_shutdown, last_seen, last_window, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (student_name, "XII", f"XII-{idx:02d}", "Windows", "", "", "",
                 hash_secret(secrets.token_hex(16)), "offline", 1, 0,
                 "Pending setup", now_iso),
            )

    # Safe migration for existing warden.db files
    cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
    if "subject_group" not in cols:
        conn.execute("ALTER TABLE devices ADD COLUMN subject_group TEXT DEFAULT ''")
    if "claimed" not in cols:
        conn.execute("ALTER TABLE devices ADD COLUMN claimed INTEGER NOT NULL DEFAULT 0")

    conn.commit()
    conn.close()


def write_audit(conn: sqlite3.Connection, actor: str, event: str, target: str, note: str) -> None:
    conn.execute(
        "INSERT INTO audit_log (time_str, actor, event, target, note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (format_12h_pkt(), actor, event, target, note, now_utc_iso()),
    )


def create_alert_with_cooldown(
    conn: sqlite3.Connection,
    device_id: int,
    alert_type: str,
    title: str,
    detail: str,
    mode: str,
) -> bool:
    cutoff = time.time() - ALERT_COOLDOWN_SEC
    existing = conn.execute(
        """SELECT id FROM alerts
           WHERE device_id = ? AND type = ? AND title = ? AND created_at > ?""",
        (device_id, alert_type, title, cutoff),
    ).fetchone()
    if existing:
        return False

    conn.execute(
        """INSERT INTO alerts (device_id, type, title, detail, mode, status, created_at, created_str)
           VALUES (?, ?, ?, ?, ?, 'open', ?, ?)""",
        (device_id, alert_type, title, detail, mode, time.time(), format_12h_pkt()),
    )
    return True


# ---------------------------------------------------------------------------
# Background Tamper / Dead-Man's Switch Watcher (every 15 seconds)
# ---------------------------------------------------------------------------
async def heartbeat_watcher() -> None:
    while True:
        await asyncio.sleep(15)
        try:
            conn = get_db()
            cutoff = time.time() - HEARTBEAT_TIMEOUT_SEC
            mode_info = get_current_mode()
            stale = conn.execute(
                """SELECT * FROM devices
                   WHERE status = 'online' AND clean_shutdown = 0 AND last_seen < ?""",
                (cutoff,),
            ).fetchall()

            for d in stale:
                conn.execute("UPDATE devices SET status = 'tamper' WHERE id = ?", (d["id"],))
                created = create_alert_with_cooldown(
                    conn,
                    d["id"],
                    "tamper",
                    "App stopped unexpectedly",
                    f"No heartbeat for >{HEARTBEAT_TIMEOUT_SEC}s without clean shutdown. Last window: {d['last_window']}",
                    mode_info["mode"],
                )
                if created:
                    write_audit(
                        conn,
                        "System",
                        "TAMPER_ALERT",
                        f"{d['name']} (Rm {d['room']})",
                        f"Missing heartbeat >{HEARTBEAT_TIMEOUT_SEC}s — last: {d['last_window']}",
                    )
            conn.commit()
            conn.close()
        except Exception as exc:
            print(f"[watcher error] {exc}")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    task = asyncio.create_task(heartbeat_watcher())
    yield
    task.cancel()


# ---------------------------------------------------------------------------
# App & Middleware
# ---------------------------------------------------------------------------
app = FastAPI(title="Warden API", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Auth Dependencies
# ---------------------------------------------------------------------------
def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")
    token = authorization.split(" ", 1)[1].strip()
    token_hash = hash_secret(token)

    conn = get_db()
    row = conn.execute(
        """SELECT u.id, u.username, u.role, u.display_name, s.expires_at
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?""",
        (token_hash,),
    ).fetchone()
    conn.close()

    if not row or row["expires_at"] < time.time():
        raise HTTPException(status_code=401, detail="Session expired or invalid")
    return dict(row)


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


def get_device_by_key(x_device_key: Optional[str] = Header(default=None)) -> dict:
    if not x_device_key:
        raise HTTPException(status_code=401, detail="Missing X-Device-Key header")
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM devices WHERE api_key_hash = ?", (hash_secret(x_device_key),)
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid or revoked device key")
    return dict(row)


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class LoginReq(BaseModel):
    username: str
    password: str


class DeviceCreateReq(BaseModel):
    name: str
    room: str
    roll_no: str
    os: str  # Windows | ChromeOS
    laptop_model: str = ""
    mac_address: str = ""
    phone: str = ""


class HeartbeatReq(BaseModel):
    active_window: str = ""
    process_name: str = ""


class PowerEventReq(BaseModel):
    event: str  # SLEEPING | SHUTTING_DOWN


class FlagReq(BaseModel):
    type: str = "misuse"  # misuse | offline_media
    title: str
    detail: str


class PinCreateReq(BaseModel):
    device_id: int
    duration_min: int = 30
    reason: str = "Authority extension"


class PinVerifyReq(BaseModel):
    code: str


class RuleCreateReq(BaseModel):
    category: str
    pattern: str
    action: str = "Flag for check"


# ---------------------------------------------------------------------------
# Staff Auth Routes
# ---------------------------------------------------------------------------
@app.post("/api/login")
def login(req: LoginReq):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (req.username.strip(),)).fetchone()
    if not user or not verify_password(req.password, user["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid username or password")

    raw_token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (hash_secret(raw_token), user["id"], time.time() + 86400 * 7),
    )
    write_audit(conn, user["display_name"], "LOGIN", user["username"], "Dashboard login")
    conn.commit()
    conn.close()
    return {
        "token": raw_token,
        "user": {"username": user["username"], "role": user["role"], "display_name": user["display_name"]},
    }


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_secret(token),))
        conn.commit()
        conn.close()
    return {"ok": True}


@app.get("/api/me")
def me(user: dict = Depends(get_current_user)):
    return user


# ---------------------------------------------------------------------------
# Overview & Schedule
# ---------------------------------------------------------------------------
@app.get("/api/overview")
def overview(_user: dict = Depends(get_current_user)):
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    online = conn.execute("SELECT COUNT(*) FROM devices WHERE status = 'online'").fetchone()[0]
    tamper = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open' AND type = 'tamper'").fetchone()[0]
    misuse = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open' AND type != 'tamper'").fetchone()[0]
    active_pins = conn.execute(
        "SELECT COUNT(*) FROM pins WHERE status = 'Active' AND expires_at > ?", (time.time(),)
    ).fetchone()[0]
    conn.close()
    return {
        "devices_total": total,
        "devices_online": online,
        "open_tamper": tamper,
        "open_misuse": misuse,
        "active_pins": active_pins,
        **get_current_mode(),
    }


@app.get("/api/schedule")
def schedule(_user: dict = Depends(get_current_user)):
    pt = get_karachi_prayer_times()
    return {
        "prayer_times": pt,
        "current": get_current_mode(),
        "weekly": [
            {"days": "Mon–Thu, Sat", "window": f"{pt['fajr_12']} – 12:00 PM", "mode": "PROJECTS_STUDY", "policy": "Projects, skills, study"},
            {"days": "Mon–Thu, Sat", "window": f"12:00 PM – {pt['maghrib_12']}", "mode": "CONFIGURABLE_GAP", "policy": "To be finalized"},
            {"days": "Friday", "window": f"{pt['fajr_12']} – 12:00 PM, 2:00 – 4:30 PM", "mode": "PROJECTS_STUDY", "policy": "Projects, skills, study"},
            {"days": "Mon–Sat", "window": f"{pt['maghrib_12']} – 8:40 PM", "mode": "FREE_TIME", "policy": "Unrestricted"},
            {"days": "Mon–Sat", "window": "8:40 PM – 11:00 PM", "mode": "ACADEMIC_ONLY", "policy": "Study only"},
            {"days": "Mon–Sat", "window": f"11:00 PM – {pt['fajr_12']}", "mode": "SUBMITTED", "policy": "Lock, PIN, or shutdown"},
            {"days": "Sunday", "window": "All Day", "mode": "FREE_TIME", "policy": "Full free day"},
        ],
    }


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
@app.get("/api/alerts")
def list_alerts(
    alert_type: Optional[str] = Query(default=None, alias="type"),
    _user: dict = Depends(get_current_user),
):
    conn = get_db()
    query = """
        SELECT a.*, d.name, d.room, d.roll_no, d.os, d.laptop_model
        FROM alerts a JOIN devices d ON d.id = a.device_id
    """
    params = []
    if alert_type and alert_type != "all":
        query += " WHERE a.type = ?"
        params.append(alert_type)
    query += " ORDER BY a.created_at DESC LIMIT 200"
    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    conn.close()
    return rows


@app.post("/api/alerts/{alert_id}/dismiss")
def dismiss_alert(alert_id: int, user: dict = Depends(get_current_user)):
    conn = get_db()
    row = conn.execute(
        "SELECT a.title, d.name, d.room FROM alerts a JOIN devices d ON d.id = a.device_id WHERE a.id = ?",
        (alert_id,),
    ).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Alert not found")
    conn.execute("UPDATE alerts SET status = 'resolved' WHERE id = ?", (alert_id,))
    write_audit(conn, user["display_name"], "DISMISSED", f"{row['name']} (Rm {row['room']})", row["title"])
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Devices (Admin-managed registry + CSV import)
# ---------------------------------------------------------------------------
@app.get("/api/devices")
def list_devices(_user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute(
        """SELECT id, name, room, roll_no, os, laptop_model, mac_address, phone,
                  subject_group, claimed, status, clean_shutdown, last_seen, last_window, created_at
           FROM devices ORDER BY room, name"""
    ).fetchall()
    conn.close()
    now = time.time()
    out = []
    for r in rows:
        item = dict(r)
        elapsed = int(max(0, now - (item["last_seen"] or 0)))
        if elapsed < 60:
            item["seen_label"] = f"{elapsed}s ago"
        elif elapsed < 3600:
            item["seen_label"] = f"{elapsed // 60}m ago"
        else:
            item["seen_label"] = f"{elapsed // 3600}h ago"
        out.append(item)
    return out


@app.post("/api/devices")
def create_device(req: DeviceCreateReq, admin: dict = Depends(require_admin)):
    if req.os not in ("Windows", "ChromeOS"):
        raise HTTPException(status_code=400, detail="os must be 'Windows' or 'ChromeOS'")
    raw_key = f"wdn_{secrets.token_urlsafe(24)}"
    conn = get_db()
    try:
        cur = conn.execute(
            """INSERT INTO devices
               (name, room, roll_no, os, laptop_model, mac_address, phone, api_key_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                req.name.strip(),
                req.room.strip(),
                req.roll_no.strip(),
                req.os,
                req.laptop_model.strip(),
                req.mac_address.strip(),
                req.phone.strip(),
                hash_secret(raw_key),
                now_utc_iso(),
            ),
        )
        write_audit(conn, admin["display_name"], "DEVICE_ENROLLED", f"{req.name} (Rm {req.room})", f"{req.os} {req.laptop_model}")
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=409, detail="roll_no already exists")
    conn.close()
    # raw_key is returned ONCE — copy it into the student's agent config
    return {"id": cur.lastrowid, "roll_no": req.roll_no, "device_api_key": raw_key}


@app.post("/api/devices/import-csv")
async def import_devices_csv(file: UploadFile = File(...), admin: dict = Depends(require_admin)):
    """Expected columns: name,room,roll_no,os,laptop_model,mac_address,phone"""
    raw = (await file.read()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(raw))
    conn = get_db()
    imported = []
    skipped = []
    for row in reader:
        name = (row.get("name") or "").strip()
        room = (row.get("room") or "").strip()
        roll_no = (row.get("roll_no") or "").strip()
        os_name = (row.get("os") or "Windows").strip()
        if not name or not room or not roll_no or os_name not in ("Windows", "ChromeOS"):
            skipped.append(roll_no or name or "empty-row")
            continue
        raw_key = f"wdn_{secrets.token_urlsafe(24)}"
        try:
            conn.execute(
                """INSERT INTO devices
                   (name, room, roll_no, os, laptop_model, mac_address, phone, api_key_hash, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    name, room, roll_no, os_name,
                    (row.get("laptop_model") or "").strip(),
                    (row.get("mac_address") or "").strip(),
                    (row.get("phone") or "").strip(),
                    hash_secret(raw_key),
                    now_utc_iso(),
                ),
            )
            imported.append({"name": name, "roll_no": roll_no, "device_api_key": raw_key})
        except sqlite3.IntegrityError:
            skipped.append(roll_no)
    write_audit(conn, admin["display_name"], "CSV_IMPORT", f"{len(imported)} devices", f"Skipped: {len(skipped)}")
    conn.commit()
    conn.close()
    return {"imported_count": len(imported), "skipped": skipped, "devices": imported}


@app.delete("/api/devices/{device_id}")
def delete_device(device_id: int, admin: dict = Depends(require_admin)):
    conn = get_db()
    row = conn.execute("SELECT name, room FROM devices WHERE id = ?", (device_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")
    conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    write_audit(conn, admin["display_name"], "DEVICE_REMOVED", f"{row['name']} (Rm {row['room']})", "Key revoked")
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Agent Endpoints (called by Windows Python Agent / ChromeOS Extension)
# ---------------------------------------------------------------------------
@app.post("/api/agent/heartbeat")
def agent_heartbeat(req: HeartbeatReq, device: dict = Depends(get_device_by_key)):
    label = f"{req.process_name} — {req.active_window}".strip(" —") if req.process_name else req.active_window
    label = label[:200] or "<unknown window>"
    conn = get_db()
    conn.execute(
        """UPDATE devices
           SET status = 'online', clean_shutdown = 0, last_seen = ?, last_window = ?
           WHERE id = ?""",
        (time.time(), label, device["id"]),
    )
    conn.commit()
    conn.close()
    return {"ok": True, **get_current_mode()}


@app.post("/api/agent/power-event")
def agent_power_event(req: PowerEventReq, device: dict = Depends(get_device_by_key)):
    if req.event not in ("SLEEPING", "SHUTTING_DOWN"):
        raise HTTPException(status_code=400, detail="event must be SLEEPING or SHUTTING_DOWN")
    conn = get_db()
    conn.execute(
        "UPDATE devices SET status = 'offline', clean_shutdown = 1, last_window = ? WHERE id = ?",
        (f"Clean {req.event.lower()}", device["id"]),
    )
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/agent/flag")
def agent_flag(req: FlagReq, device: dict = Depends(get_device_by_key)):
    if req.type not in ("misuse", "offline_media"):
        raise HTTPException(status_code=400, detail="type must be misuse or offline_media")
    mode = get_current_mode()["mode"]
    conn = get_db()
    created = create_alert_with_cooldown(conn, device["id"], req.type, req.title, req.detail, mode)
    if created:
        write_audit(conn, "System", "FLAG_CREATED", f"{device['name']} (Rm {device['room']})", req.title)
    conn.commit()
    conn.close()
    return {"ok": True, "alert_created": created}


@app.post("/api/agent/verify-pin")
def agent_verify_pin(req: PinVerifyReq, device: dict = Depends(get_device_by_key)):
    conn = get_db()
    row = conn.execute(
        """SELECT * FROM pins
           WHERE device_id = ? AND code_hash = ? AND status = 'Active' AND expires_at > ?""",
        (device["id"], hash_secret(req.code.strip()), time.time()),
    ).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid or expired PIN")
    conn.execute("UPDATE pins SET status = 'Used' WHERE id = ?", (row["id"],))
    write_audit(conn, device["name"], "PIN_USED", f"Rm {device['room']}", f"Extended +{row['duration_min']} min")
    conn.commit()
    conn.close()
    return {"ok": True, "duration_min": row["duration_min"], "warn_after_min": max(1, row["duration_min"] - 5)}


# ---------------------------------------------------------------------------
# PIN Management (Admin & Council)
# ---------------------------------------------------------------------------
@app.get("/api/pins")
def list_pins(_user: dict = Depends(get_current_user)):
    conn = get_db()
    # Expire old pins automatically
    conn.execute("UPDATE pins SET status = 'Expired' WHERE status = 'Active' AND expires_at < ?", (time.time(),))
    conn.commit()
    rows = conn.execute(
        """SELECT p.id, p.code_hint, p.duration_min, p.reason, p.issued_by, p.status,
                  p.created_at, d.name, d.room
           FROM pins p JOIN devices d ON d.id = p.device_id
           ORDER BY p.id DESC LIMIT 100"""
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/pins")
def create_pin(req: PinCreateReq, user: dict = Depends(get_current_user)):
    conn = get_db()
    dev = conn.execute("SELECT name, room FROM devices WHERE id = ?", (req.device_id,)).fetchone()
    if not dev:
        conn.close()
        raise HTTPException(status_code=404, detail="Device not found")
    code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = time.time() + req.duration_min * 60
    conn.execute(
        """INSERT INTO pins (code_hash, code_hint, device_id, duration_min, reason, issued_by, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            hash_secret(code),
            f"••{code[-4:]}",
            req.device_id,
            req.duration_min,
            req.reason.strip() or "Authority extension",
            user["display_name"],
            expires_at,
            now_utc_iso(),
        ),
    )
    write_audit(conn, user["display_name"], "PIN_ISSUED", f"{dev['name']} (Rm {dev['room']})", f"+{req.duration_min} min ({req.reason})")
    conn.commit()
    conn.close()
    return {"code": code, "duration_min": req.duration_min, "student": f"{dev['name']} (Rm {dev['room']})"}


# ---------------------------------------------------------------------------
# Rules (Admin write, Council read)
# ---------------------------------------------------------------------------
@app.get("/api/rules")
def list_rules(_user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM rules ORDER BY id").fetchall()]
    conn.close()
    return rows


@app.post("/api/rules")
def add_rule(req: RuleCreateReq, admin: dict = Depends(require_admin)):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO rules (category, pattern, action) VALUES (?, ?, ?)",
        (req.category.strip(), req.pattern.strip(), req.action.strip()),
    )
    write_audit(conn, admin["display_name"], "RULE_ADDED", req.category, req.pattern)
    conn.commit()
    conn.close()
    return {"id": cur.lastrowid}


@app.delete("/api/rules/{rule_id}")
def remove_rule(rule_id: int, admin: dict = Depends(require_admin)):
    conn = get_db()
    row = conn.execute("SELECT category, pattern FROM rules WHERE id = ?", (rule_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Rule not found")
    conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
    write_audit(conn, admin["display_name"], "RULE_REMOVED", row["category"], row["pattern"])
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Immutable Audit Log (no DELETE endpoint)
# ---------------------------------------------------------------------------
@app.get("/api/audit")
def list_audit(_user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 300").fetchall()]
    conn.close()
    return rows


@app.get("/api/audit/export")
def export_audit_csv(_user: dict = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute("SELECT time_str, actor, event, target, note FROM audit_log ORDER BY id DESC").fetchall()
    conn.close()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time", "Actor", "Event", "Target", "Note"])
    for r in rows:
        w.writerow([r["time_str"], r["actor"], r["event"], r["target"], r["note"]])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=warden_audit_log.csv"},
    )


# ---------------------------------------------------------------------------
# First-Launch Setup Endpoints (Searchable Unclaimed Student Dropdown + Council)
# ---------------------------------------------------------------------------
SETUP_CODE_HASHES = {
    "student": hashlib.sha256(os.environ.get("WARDEN_STUD_CODE", "WDN-STUD-2026").encode()).hexdigest(),
    "authority": hashlib.sha256(os.environ.get("WARDEN_AUTH_CODE", "WDN-AUTH-2026").encode()).hexdigest(),
}


class ClaimStudentReq(BaseModel):
    device_id: int
    subject_group: str
    setup_code: str


class RegisterCouncilReq(BaseModel):
    name: str
    subject_group: str
    setup_code: str


@app.get("/api/setup/unclaimed-students")
def list_unclaimed_students():
    conn = get_db()
    rows = conn.execute(
        """SELECT id, name, room, roll_no
           FROM devices
           WHERE claimed = 0
           ORDER BY room, name"""
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/setup/claim-student")
def claim_student(req: ClaimStudentReq):
    if req.subject_group not in ("ICS", "Bio", "Eng"):
        raise HTTPException(status_code=400, detail="Subject group must be ICS, Bio, or Eng")
    code_hash = hashlib.sha256(req.setup_code.strip().encode()).hexdigest()
    if not hmac.compare_digest(code_hash, SETUP_CODE_HASHES["student"]):
        raise HTTPException(status_code=403, detail="Invalid student setup code")

    conn = get_db()
    row = conn.execute(
        "SELECT id, name, room, roll_no, claimed FROM devices WHERE id = ?",
        (req.device_id,),
    ).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Student not found")
    if row["claimed"]:
        conn.close()
        raise HTTPException(status_code=409, detail="This name is already claimed on another laptop")

    raw_key = secrets.token_urlsafe(24)
    conn.execute(
        """UPDATE devices
           SET subject_group = ?, claimed = 1, api_key_hash = ?, status = 'online',
               clean_shutdown = 0, last_seen = ?, last_window = 'Setup complete'
           WHERE id = ?""",
        (req.subject_group, hash_secret(raw_key), time.time(), req.device_id),
    )
    write_audit(conn, row["name"], "CLAIMED", f"{row['name']} ({row['room']})", f"Group: {req.subject_group}")
    conn.commit()
    conn.close()
    return {
        "ok": True,
        "device_id": row["id"],
        "name": row["name"],
        "room": row["room"],
        "roll_no": row["roll_no"],
        "subject_group": req.subject_group,
        "device_key": raw_key,
    }


@app.post("/api/setup/register-council")
def register_council(req: RegisterCouncilReq):
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name is required")
    if req.subject_group not in ("ICS", "Bio", "Eng"):
        raise HTTPException(status_code=400, detail="Subject group must be ICS, Bio, or Eng")
    code_hash = hashlib.sha256(req.setup_code.strip().encode()).hexdigest()
    if not hmac.compare_digest(code_hash, SETUP_CODE_HASHES["authority"]):
        raise HTTPException(status_code=403, detail="Invalid authority setup code")

    conn = get_db()
    write_audit(conn, name, "COUNCIL_REGISTERED", f"{name} (Council)", f"Group: {req.subject_group}")
    conn.commit()
    conn.close()
    return {"ok": True, "name": name, "subject_group": req.subject_group}


# ---------------------------------------------------------------------------
# Health & Serve Frontend
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "ok", "app": "Warden", "time_pkt": format_12h_pkt()}


@app.get("/")
def serve_ui():
    ui_path = os.path.join(os.path.dirname(__file__), "alhadi_dashboard_v5.html")
    if os.path.isfile(ui_path):
        return FileResponse(ui_path)
    return {"app": "Warden API", "docs": "/docs"}