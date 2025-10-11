#!/usr/bin/env python3
"""
Full Linux forensic artifact collector and normalizer (single script).
- Collects logs, bash history (all users + root), recent files (xbel), usb events, mount, cron, login sessions
- Normalizes entries and:
  - parses timestamps (syslog / audit / ISO)
  - for file-path messages without timestamps, uses file mtime
  - includes machine info (interfaces/macs/ips)
- Writes per-artifact JSON and per-artifact normalized JSON in EXPORT_ROOT
Run as root (sudo) to collect root's artifacts.
"""

import re
import json
import os
import socket
import platform
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone, timedelta

EXPORT_ROOT = Path.home() / "linux_artifacts_exports"

# regexes
ISO_PREFIX_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(?P<host>\S+)\s+(?P<rest>.+)$"
)
SYSLOG_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w\-/\.]+(?:\[\d+\])?):\s*(?P<rest>.*)$"
)
AUDIT_EPOCH_RE = re.compile(r"audit\((?P<epoch>\d+(?:\.\d+)?)[:)]")
PROCESS_RE = re.compile(r"(?P<proc>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
SUDO_OPEN_RE = re.compile(
    r"session opened for user (?P<target>\w+)\(uid=(?P<target_uid>\d+)\) by (?P<actor>\w+)\(uid=(?P<actor_uid>\d+)\)"
)
SUDO_CLOSE_RE = re.compile(r"session closed for user (?P<target>\w+)")

# ---------------- Machine info ----------------
def get_machine_info():
    info = {}
    info["hostname"] = socket.gethostname()
    info["os"] = platform.platform()
    # CPU
    try:
        with open("/proc/cpuinfo") as f:
            cpus = [line.strip() for line in f if line.startswith("model name")]
        info["cpu"] = cpus[0].split(":")[1].strip() if cpus else "Unknown"
    except:
        info["cpu"] = "Unknown"
    # RAM
    try:
        with open("/proc/meminfo") as f:
            mem_total = next(line for line in f if line.startswith("MemTotal"))
        info["ram"] = mem_total.split(":")[1].strip()
    except:
        info["ram"] = "Unknown"
    # Interfaces
    interfaces = {}
    try:
        for iface in os.listdir("/sys/class/net/"):
            if iface == "lo":
                continue
            ip = mac = None
            try:
                with open(f"/sys/class/net/{iface}/address") as f:
                    mac = f.read().strip()
                with os.popen(f"ip -4 addr show {iface}") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("inet "):
                            ip = line.split()[1].split("/")[0]
            except:
                pass
            if ip or mac:
                interfaces[iface] = {"ip": ip, "mac": mac}
    except:
        pass
    info["interfaces"] = interfaces
    return info

MACHINE_INFO = get_machine_info()

# ---------------- helpers ----------------
def epoch_to_iso(s):
    try:
        ts = float(s)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
        return dt.isoformat(), ts
    except:
        return None, None

def guess_iso_from_syslog(mon, day, timestr):
    try:
        year = datetime.now().year
        dt = datetime.strptime(f"{year} {mon} {int(day)} {timestr}", "%Y %b %d %H:%M:%S")
        return dt.astimezone().isoformat(), dt.timestamp()
    except:
        return None, None

def parse_message(raw_msg):
    out = {"timestamp": None, "epoch": None, "host": None, "process": None, "pid": None, "message": raw_msg}
    if not raw_msg:
        return out
    m = ISO_PREFIX_RE.match(raw_msg)
    if m:
        out["timestamp"] = m.group("iso")
        out["host"] = m.group("host")
        pm = PROCESS_RE.match(m.group("rest"))
        if pm:
            out["process"] = pm.group("proc")
            out["pid"] = pm.group("pid")
            out["message"] = pm.group("msg")
        else:
            out["message"] = m.group("rest")
        return out
    m = SYSLOG_RE.match(raw_msg)
    if m:
        iso, epoch = guess_iso_from_syslog(m.group("mon"), m.group("day"), m.group("time"))
        out["timestamp"] = iso
        out["epoch"] = epoch
        out["host"] = m.group("host")
        pm = PROCESS_RE.match(m.group("proc") + ": " + m.group("rest"))
        if pm:
            out["process"] = pm.group("proc")
            out["pid"] = pm.group("pid")
            out["message"] = pm.group("msg")
        else:
            out["process"] = m.group("proc")
            out["message"] = m.group("rest")
        return out
    m = AUDIT_EPOCH_RE.search(raw_msg)
    if m:
        iso, epoch = epoch_to_iso(m.group("epoch"))
        out["timestamp"] = iso
        out["epoch"] = epoch
    pm = PROCESS_RE.match(raw_msg)
    if pm:
        out["process"] = pm.group("proc")
        out["pid"] = pm.group("pid")
        out["message"] = pm.group("msg")
    return out

def enrich(parsed, user=None):
    msg = parsed.get("message", "") or ""
    parsed["mac_addresses"] = MAC_RE.findall(msg)
    su = SUDO_OPEN_RE.search(msg)
    if su:
        parsed["event_type"] = "sudo_session_open"
        parsed["target_user"] = su.group("target")
        parsed["target_uid"] = su.group("target_uid")
        parsed["actor"] = su.group("actor")
        parsed["actor_uid"] = su.group("actor_uid")
    else:
        sc = SUDO_CLOSE_RE.search(msg)
        if sc:
            parsed["event_type"] = "sudo_session_close"
            parsed["target_user"] = sc.group("target")
    if user and "target_user" not in parsed:
        parsed["target_user"] = user
    parsed["machine_info"] = MACHINE_INFO
    return parsed

def try_file_mtime_from_message(msg):
    """
    Try to find a filesystem path in the message and return ISO mtime if exists.
    Heuristics:
      - If message is or contains an absolute path starting with '/', use that.
      - Clean leading slashes like '///home/..' -> '/home/...'
    """
    if not msg:
        return None
    # find first absolute path substring
    # basic pattern: whitespace or start, then one or more slashes and path chars
    m = re.search(r"(/+[\w\-\./@]+)", msg)
    if not m:
        return None
    path = m.group(1)
    # normalize multiple leading slashes
    path = re.sub(r"^/+", "/", path)
    try:
        p = Path(path)
        if p.exists():
            ts = p.stat().st_mtime
            return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat()
    except Exception:
        return None
    return None

# ---------------- Collect artifacts ----------------
def collect_artifacts(root_dir: Path):
    root_dir.mkdir(parents=True, exist_ok=True)
    artifacts = []

    # core logs (try common names; some distros use journal instead)
    log_paths = {
        "syslog": "/var/log/syslog",
        "auth_log": "/var/log/auth.log",
        "kernel_log": "/var/log/kern.log",
        "messages": "/var/log/messages"
    }
    for name, path in log_paths.items():
        p = Path(path)
        if p.exists():
            try:
                lines = p.read_text(errors="ignore").splitlines()
                events = [{"message": l.strip()} for l in lines if l.strip()]
                out_file = root_dir / f"{name}.json"
                json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
                artifacts.append(out_file)
            except Exception:
                pass

    # bash history: all /home users + root
    homes = list(Path("/home").glob("*"))
    # include root explicitly
    homes.append(Path("/root"))
    for user_home in homes:
        bh = user_home / ".bash_history"
        if bh.exists():
            try:
                lines = bh.read_text(errors="ignore").splitlines()
                events = [{"message": l.strip()} for l in lines if l.strip()]
                out_file = root_dir / f"{user_home.name}_bash_history.json"
                json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
                artifacts.append(out_file)
            except Exception:
                pass

    # recent files (.xbel) per user (including root)
    for user_home in homes:
        recent_file = user_home / ".local/share/recently-used.xbel"
        if recent_file.exists():
            events = []
            try:
                tree = ET.parse(recent_file)
                root = tree.getroot()
                for bm in root.findall(".//bookmark"):
                    ts = bm.get("last-used")
                    ts_iso = None
                    if ts:
                        try:
                            ts_iso = datetime.fromisoformat(ts).astimezone().isoformat()
                        except Exception:
                            ts_iso = None
                    uri = bm.get("href") or ""
                    title = bm.get("title") or ""
                    msg = f"{title} ({uri})" if title and uri else uri or title or ""
                    # if no timestamp in xml try file mtime heuristic (uri may be file:///...)
                    if not ts_iso:
                        file_mtime = try_file_mtime_from_message(uri)
                        if file_mtime:
                            ts_iso = file_mtime
                    events.append({"message": msg or uri, "timestamp": ts_iso})
                if events:
                    out_file = root_dir / f"{user_home.name}_recent_files.json"
                    json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
                    artifacts.append(out_file)
            except Exception:
                pass

    # usb events (dmesg) -> approximate timestamp by adding boot time + kernel seconds
    try:
        boot_s = os.popen("uptime -s").read().strip()
        if boot_s:
            boot_time = datetime.strptime(boot_s, "%Y-%m-%d %H:%M:%S")
        else:
            boot_time = None
    except:
        boot_time = None
    try:
        usb_lines = os.popen("dmesg | grep -i usb").read().splitlines()
        if usb_lines:
            events = []
            for l in usb_lines:
                m = re.match(r"\[\s*(\d+\.\d+)\]", l)
                ts = None
                if m and boot_time:
                    try:
                        delta = float(m.group(1))
                        ts = (boot_time + timedelta(seconds=delta)).astimezone().isoformat()
                    except:
                        ts = None
                events.append({"message": l.strip(), "timestamp": ts})
            out_file = root_dir / "usb_events.json"
            json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
            artifacts.append(out_file)
    except:
        pass

    # mount (stat current mounts) -> use current time as approximate (no native timestamp)
    try:
        mounts = os.popen("mount").read().splitlines()
        if mounts:
            events = []
            now_iso = datetime.now(timezone.utc).astimezone().isoformat()
            for line in mounts:
                events.append({"message": line.strip(), "timestamp": now_iso})
            out_file = root_dir / "mount_events.json"
            json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
            artifacts.append(out_file)
    except:
        pass

    # cron jobs
    cron_events = []
    try:
        sys_cron = Path("/etc/crontab")
        if sys_cron.exists():
            for l in sys_cron.read_text(errors="ignore").splitlines():
                if l.strip():
                    cron_events.append({"message": l.strip()})
        cron_dir = Path("/var/spool/cron/crontabs")
        if cron_dir.exists():
            for cr in cron_dir.glob("*"):
                try:
                    for l in cr.read_text(errors="ignore").splitlines():
                        if l.strip():
                            cron_events.append({"message": f"{cr.name}: {l.strip()}"})
                except:
                    continue
        if cron_events:
            out_file = root_dir / "cron_jobs.json"
            json.dump({"events": cron_events}, open(out_file, "w", encoding="utf-8"), indent=2)
            artifacts.append(out_file)
    except:
        pass

    # login sessions (last -F) -> extract login and logout timestamps when present
    try:
        last_out = os.popen("last -F").read().splitlines()
        last_lines = [l for l in last_out if l.strip() and "wtmp begins" not in l]
        if last_lines:
            events = []
            for l in last_lines:
                # best-effort parsing: try to extract the two timestamps inside the line
                ts_login = ts_logout = None
                # common format: <user> <tty> <host> <Mon DD HH:MM:SS YYYY> - <Mon DD HH:MM:SS YYYY> (duration)
                # We'll attempt to find two ISO-like date sequences by regex
                dt_matches = re.findall(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\b", l)
                if len(dt_matches) >= 1:
                    try:
                        ts_login = datetime.strptime(dt_matches[0], "%b %d %H:%M:%S %Y").replace(year=datetime.now().year).astimezone().isoformat()
                    except:
                        ts_login = None
                if len(dt_matches) >= 2:
                    try:
                        ts_logout = datetime.strptime(dt_matches[1], "%b %d %H:%M:%S %Y").replace(year=datetime.now().year).astimezone().isoformat()
                    except:
                        ts_logout = None
                # fallback: try to parse patterns like "Sat Oct 11 13:28:56 2025 - Sat Oct 11 13:51:51 2025"
                dash_match = re.search(r"([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s*-\s*([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})", l)
                if not ts_login and dash_match:
                    try:
                        ts_login = datetime.strptime(dash_match.group(1), "%a %b %d %H:%M:%S %Y").astimezone().isoformat()
                    except:
                        ts_login = None
                    try:
                        ts_logout = datetime.strptime(dash_match.group(2), "%a %b %d %H:%M:%S %Y").astimezone().isoformat()
                    except:
                        ts_logout = None
                events.append({"message": l.strip(), "timestamp": ts_login, "logout_time": ts_logout})
            out_file = root_dir / "login_sessions.json"
            json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=2)
            artifacts.append(out_file)
    except:
        pass

    return artifacts

# ---------------- Normalize (add file-mtime fallback) ----------------
def normalize_file(json_path: Path):
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[!] Could not read {json_path}: {e}")
        return

    events = data.get("events") or []
    normalized = []
    for ev in events:
        raw = ev.get("message") or ""
        parsed = parse_message(raw)
        # preserve already-set event timestamp (usb/recent/login extraction)
        if ev.get("timestamp"):
            parsed["timestamp"] = ev["timestamp"]
        if ev.get("logout_time"):
            parsed["logout_time"] = ev["logout_time"]

        # if still no timestamp, try to infer from file path in the message
        if not parsed.get("timestamp"):
            fm = try_file_mtime_from_message(raw)
            if fm:
                parsed["timestamp"] = fm

        # special-case: if this is a per-user bash_history file, tag the user
        if json_path.stem.endswith("_bash_history"):
            user = json_path.stem.replace("_bash_history", "")
            parsed["user"] = user
            parsed["user_home"] = "/root" if user == "root" else f"/home/{user}"
        # also for recent files use filename heuristic to add user
        if json_path.stem.endswith("_recent_files"):
            user = json_path.stem.replace("_recent_files", "")
            parsed["user"] = user
            parsed["user_home"] = "/root" if user == "root" else f"/home/{user}"

        parsed = enrich(parsed, parsed.get("user"))
        normalized.append(parsed)

    out_path = json_path.parent / f"{json_path.stem}_normalized.json"
    try:
        json.dump(
            {
                "normalized_at": datetime.now(timezone.utc).astimezone().isoformat(),
                "source_file": str(json_path),
                "events_count": len(normalized),
                "events": normalized,
            },
            open(out_path, "w", encoding="utf-8"),
            indent=2,
        )
        print(f"[+] Normalized: {out_path} ({len(normalized)} events)")
    except Exception as e:
        print(f"[!] Failed to write normalized {out_path}: {e}")

# ---------------- Main ----------------
def main():
    out_dir = EXPORT_ROOT
    print(f"[*] Export root: {out_dir}")
    artifacts = collect_artifacts(out_dir)
    # normalize each produced JSON
    for p in artifacts:
        normalize_file(p)
    print("[+] Done.")

if __name__ == "__main__":
    main()
