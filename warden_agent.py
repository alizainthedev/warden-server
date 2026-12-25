"""
Warden — Lightweight Windows Client Agent (Step 3)
Tracks active window/process, sends 20s heartbeats, detects clean shutdown/sleep,
and flags misuse + unknown windows + offline media/games with minimal CPU/RAM.

Install (Windows):
    pip install -r warden_agent_requirements.txt

Configure via environment variables (or edit the defaults below):
    WARDEN_SERVER=http://localhost:8000
    WARDEN_DEVICE_KEY=wdn_your_unique_device_key_here

Run:
    python warden_agent.py
"""

import atexit
import os
import re
import signal
import sys
import threading
import time
from typing import Optional

import psutil
import requests

try:
    import win32con
    import win32gui
    import win32process
    import win32api
    IS_WINDOWS = True
except ImportError:
    IS_WINDOWS = False


SERVER_URL = (os.environ.get("WARDEN_SERVER_URL") or os.environ.get("WARDEN_SERVER") or "http://localhost:8000").rstrip("/")
DEVICE_KEY = os.environ.get("WARDEN_DEVICE_KEY", "REPLACE_WITH_DEVICE_KEY")
HEARTBEAT_SEC = 20
POLL_SEC = 1
WINDOW_PUSH_COOLDOWN_SEC = 1.0  # Instant window-switch update (min 1s gap)
LOCAL_FLAG_COOLDOWN_SEC = 60  # 1 minute per site/keyword locally
FLAG_PERSIST_SEC = 3  # Flag after 3s on a suspicious window

# Comprehensive suspicious / distracting / bypass rule lists
SOCIAL_KEYWORDS = [
    # Short-form & social media
    "youtube shorts", "/shorts/", "#shorts", "#short", "shorts", "reels",
    "instagram", "tiktok", "snapchat", "facebook", "fb.com", "twitter",
    "x.com", "reddit", "pinterest", "threads", "tumblr", "quora",
    "discord", "telegram", "whatsapp", "twitch", "kick.com",
    "omegle", "ometv", "monkey.app",
    # Streaming, anime, movies & piracy
    "netflix", "prime video", "amazon prime", "disney+", "hotstar",
    "hulu", "hbo max", "crunchyroll", "aniwatch", "hianime", "9anime",
    "fmovies", "123movies", "soap2day", "putlocker", "yts.", "1337x",
    "pirate bay", "thepiratebay", "qbittorrent", "utorrent", "bittorrent",
    "torrent", "stremio", "popcorntime", "dailymotion", "spotify",
    "soundcloud", "full movie", "official music video", "episode",
    "prank", "roast", "vlog", "reaction", "trailer", "meme", "funny video",
    # Gaming sites & emulators
    "poki", "crazygames", "roblox", "minecraft", "miniclip",
    "coolmathgames", "chess.com", "lichess", "valorant", "fortnite",
    "pubg", "free fire", "call of duty", "gta", "epic games",
    "bluestacks", "ldplayer", "noxplayer", "gameloop",
    # Adult / NSFW
    "pornhub", "xvideos", "xnxx", "xhamster", "redtube", "onlyfans",
    "chaturbate", "stripchat", "bongacams", "rule34", "nhentai",
    "hentai", "nsfw", "18+", "xxx",
    # VPN / Proxy / Bypass tools
    "protonvpn", "nordvpn", "windscribe", "psiphon", "tor browser",
    "ultrasurf", "hotspot shield", "tunnelbear", "mullvad", "expressvpn",
    "surfshark", "croxyproxy", "proxysite", "hidemyass", " vpn",
]
MEDIA_PLAYERS = {
    "vlc.exe", "potplayermini64.exe", "potplayer.exe", "mpc-hc64.exe",
    "mpc-hc.exe", "wmplayer.exe", "video.ui.exe", "kmplayer.exe", "mpv.exe",
}
GAME_EXES = {
    "steam.exe", "epicgameslauncher.exe", "riotclientservices.exe",
    "valorant.exe", "cs2.exe", "gta5.exe", "minecraft.exe", "robloxplayerbeta.exe",
    "bluestacks.exe", "hd-player.exe", "ldplayer.exe", "dnplayer.exe",
    "gameloop.exe", "nox.exe",
}
SUSPICIOUS_EXES = {
    "discord.exe", "telegram.exe", "whatsapp.exe",
    "qbittorrent.exe", "utorrent.exe", "bittorrent.exe",
    "tor.exe", "protonvpn.exe", "nordvpn.exe", "windscribe.exe",
    "psiphon3.exe", "expressvpn.exe", "surfshark.exe", "mullvad-vpn.exe",
    "hotspotshield.exe", "tunnelbear.exe",
}
PROJECT_EXES = {
    "code.exe", "pycharm64.exe", "idea64.exe", "devenv.exe",
    "sublime_text.exe", "webstorm64.exe", "androidstudio.exe",
}

HEADERS = {"X-Device-Key": DEVICE_KEY, "Content-Type": "application/json"}
SESSION = requests.Session()
_shutdown_sent = False
_stop_event = threading.Event()
_current_mode = "ACADEMIC_ONLY"
_last_sent_flags: dict[str, float] = {}
_pending_flag: Optional[tuple[str, str, float]] = None  # (key, title, first_seen_ts)


AGENT_LOG = os.path.join(
    os.environ.get("PROGRAMDATA", os.path.expanduser("~")) if os.name == "nt" else os.path.expanduser("~"),
    "Warden",
    "agent.log",
)


def _log(msg: str) -> None:
    try:
        os.makedirs(os.path.dirname(AGENT_LOG), exist_ok=True)
        with open(AGENT_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %I:%M:%S %p')}] {msg}\n")
    except Exception:
        pass


def get_active_window_info() -> tuple[str, str, bool]:
    """Returns (process_name, window_title, is_fullscreen)."""
    if not IS_WINDOWS:
        return ("demo.exe", "Non-Windows demo window", False)

    try:
        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return ("", "", False)
        title = (win32gui.GetWindowText(hwnd) or "").strip()
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc_name = ""
        if pid > 0:
            try:
                proc_name = psutil.Process(pid).name().lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = ""

        # Simple fullscreen check against primary screen bounds
        is_fullscreen = False
        try:
            left, top, right, bottom = win32gui.GetWindowRect(hwnd)
            sw = win32api.GetSystemMetrics(0)
            sh = win32api.GetSystemMetrics(1)
            is_fullscreen = (right - left) >= sw and (bottom - top) >= sh
        except Exception:
            is_fullscreen = False

        return (proc_name, title, is_fullscreen)
    except Exception:
        return ("", "", False)


def evaluate_rule(proc_name: str, title: str, is_fullscreen: bool, mode: str) -> Optional[tuple[str, str, str]]:
    """
    Returns (flag_type, flag_title, detail) if suspicious, else None.
    In FREE_TIME or SUBMITTED, misuse flagging is skipped.
    """
    if mode in ("FREE_TIME", "SUBMITTED"):
        return None

    low_title = title.lower()
    low_proc = proc_name.lower()

    # Unknown / blank window -> Flag for check (never hidden)
    if not low_proc and not low_title:
        return ("misuse", "Unknown window title", "Active window could not be read; flagged for inspection.")

    # Offline media players
    if low_proc in MEDIA_PLAYERS:
        return ("offline_media", "Offline media player open", f"{proc_name} — {title or 'untitled'}")

    # Known game launchers / executables
    if low_proc in GAME_EXES:
        return ("offline_media", "Game detected", f"{proc_name} — {title or 'running'}")

    # Suspicious desktop apps (chat, torrents, VPN/bypass)
    if low_proc in SUSPICIOUS_EXES:
        return ("misuse", f"Suspicious app: {proc_name}", f"{proc_name} open — {title[:120] or 'running'}")

    # Social media, Shorts, streaming, gaming, NSFW & VPN/proxy keywords
    for kw in SOCIAL_KEYWORDS:
        matched = False
        if kw in ("shorts", "reels", "meme", "vlog", "roast", "prank", "gta", "xxx", "nsfw"):
            matched = bool(re.search(rf"\b{re.escape(kw)}\b", low_title))
        else:
            matched = kw in low_title
        if matched:
            return ("misuse", f"Suspicious site: {kw.strip()}", f"Matched '{kw.strip()}' in {title[:140]}")

    # Local video filename patterns
    for ext in (".mp4", ".mkv", ".avi", ".mov"):
        if ext in low_title:
            return ("offline_media", "Local video file open", f"{proc_name} — {title[:120]}")

    # Project/coding tools during ACADEMIC_ONLY (8:40 PM - 11:00 PM)
    if mode == "ACADEMIC_ONLY" and low_proc in PROJECT_EXES:
        return ("misuse", "Project tool in study slot", f"{proc_name} open during ACADEMIC_ONLY ({title[:100]})")

    # Fullscreen high-CPU heuristic (catches renamed games)
    if is_fullscreen:
        try:
            cpu = psutil.cpu_percent(interval=None)
            if cpu >= 70.0:
                return ("offline_media", "High-CPU fullscreen app", f"{proc_name} fullscreen at {cpu:.0f}% CPU ({title[:80]})")
        except Exception:
            pass

    return None


def send_power_event(event_type: str = "SHUTTING_DOWN") -> None:
    global _shutdown_sent
    if _shutdown_sent:
        return
    _shutdown_sent = True
    try:
        SESSION.post(
            f"{SERVER_URL}/api/agent/power-event",
            json={"event": event_type},
            headers=HEADERS,
            timeout=3,
        )
    except Exception:
        pass


def send_heartbeat(proc_name: str, title: str) -> None:
    global _current_mode
    try:
        resp = SESSION.post(
            f"{SERVER_URL}/api/agent/heartbeat",
            json={"process_name": proc_name, "active_window": title},
            headers=HEADERS,
            timeout=5,
        )
        if resp.status_code == 200:
            data = resp.json()
            _current_mode = data.get("mode", _current_mode)
            _log(f"HB OK 200 mode={_current_mode} proc={proc_name!r}")
        else:
            _log(f"HB FAIL status={resp.status_code} body={resp.text[:160]}")
    except Exception as exc:
        _log(f"HB ERROR {type(exc).__name__}: {exc}")


def send_flag(flag_type: str, flag_title: str, detail: str) -> None:
    try:
        resp = SESSION.post(
            f"{SERVER_URL}/api/agent/flag",
            json={"type": flag_type, "title": flag_title, "detail": detail},
            headers=HEADERS,
            timeout=5,
        )
        _log(f"FLAG {resp.status_code} type={flag_type} title={flag_title!r}")
    except Exception as exc:
        _log(f"FLAG ERROR {type(exc).__name__}: {exc}")


def _handle_signal(_sig, _frame) -> None:
    send_power_event("SHUTTING_DOWN")
    _stop_event.set()


def start_power_listener() -> None:
    """Listens for Windows sleep/shutdown broadcasts via hidden message window."""
    if not IS_WINDOWS:
        return

    def wnd_proc(hwnd, msg, wparam, lparam):
        if msg == win32con.WM_POWERBROADCAST and wparam == win32con.PBT_APMSUSPEND:
            send_power_event("SLEEPING")
        elif msg in (win32con.WM_QUERYENDSESSION, win32con.WM_ENDSESSION):
            send_power_event("SHUTTING_DOWN")
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def run_window():
        wc = win32gui.WNDCLASS()
        wc.lpszClassName = "WardenPowerListener"
        wc.lpfnWndProc = wnd_proc
        class_atom = win32gui.RegisterClass(wc)
        hwnd = win32gui.CreateWindow(class_atom, "WardenPowerListener", 0, 0, 0, 0, 0, 0, 0, 0, None)
        win32gui.PumpMessages()

    t = threading.Thread(target=run_window, daemon=True)
    t.start()


def main() -> None:
    global _pending_flag, SERVER_URL, DEVICE_KEY, HEADERS
    SERVER_URL = (os.environ.get("WARDEN_SERVER_URL") or os.environ.get("WARDEN_SERVER") or SERVER_URL).rstrip("/")
    DEVICE_KEY = os.environ.get("WARDEN_DEVICE_KEY", DEVICE_KEY)
    HEADERS = {"X-Device-Key": DEVICE_KEY, "Content-Type": "application/json"}
    SESSION.headers.update(HEADERS)
    if DEVICE_KEY == "REPLACE_WITH_DEVICE_KEY":
        print("[Warden] WARNING: Set WARDEN_DEVICE_KEY to your enrolled laptop's API key.")

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    atexit.register(lambda: send_power_event("SHUTTING_DOWN"))
    start_power_listener()

    _log(f"Agent started -> {SERVER_URL} (key_len={len(DEVICE_KEY)}, Windows={IS_WINDOWS})")
    print(f"[Warden] Agent started -> {SERVER_URL} (Windows={IS_WINDOWS})")
    last_hb = 0.0
    last_sent_win = ("", "")
    psutil.cpu_percent(interval=None)  # prime CPU counter

    while not _stop_event.is_set():
        now = time.time()
        proc_name, title, is_fullscreen = get_active_window_info()
        cur_win = (proc_name, title[:80])

        # Fast update on window switch (min 3s gap) OR 20-second keepalive heartbeat
        win_changed = cur_win != last_sent_win and (now - last_hb >= WINDOW_PUSH_COOLDOWN_SEC)
        if win_changed or (now - last_hb >= HEARTBEAT_SEC):
            send_heartbeat(proc_name, title)
            last_hb = now
            last_sent_win = cur_win

        # Check local rules & persistence timer
        hit = evaluate_rule(proc_name, title, is_fullscreen, _current_mode)
        if hit:
            flag_type, flag_title, detail = hit
            sig_key = f"{flag_type}:{flag_title}"
            if _pending_flag and _pending_flag[0] == sig_key:
                if now - _pending_flag[2] >= FLAG_PERSIST_SEC:
                    last_sent = _last_sent_flags.get(sig_key, 0.0)
                    if now - last_sent >= LOCAL_FLAG_COOLDOWN_SEC:
                        send_flag(flag_type, flag_title, detail)
                        _last_sent_flags[sig_key] = now
                        print(f"[Warden] FLAGGED: {flag_title} — {detail}")
                    _pending_flag = None
            else:
                _pending_flag = (sig_key, flag_title, now)
        else:
            _pending_flag = None

        _stop_event.wait(POLL_SEC)


if __name__ == "__main__":
    main()