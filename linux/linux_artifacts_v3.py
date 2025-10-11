#!/usr/bin/env python3
"""
Collect and normalize Linux artifacts:
- syslog, auth.log, kern.log, bash_history
- Extract timestamps, host, process, pid, user
- Adds machine IPs and MAC addresses per interface for correlation
- Writes separate normalized JSON per artifact
"""

import re
import json
from pathlib import Path
from datetime import datetime, timezone
import argparse
import socket
import os

# Default export directory
EXPORT_ROOT = Path.home() / "linux_artifacts_exports"

# ---- Regex patterns ----
ISO_PREFIX_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(?P<host>\S+)\s+(?P<rest>.+)$"
)
SYSLOG_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w\-/\.]+(?:\[\d+\])?):\s*(?P<rest>.*)$"
)
AUDIT_EPOCH_RE = re.compile(r"audit\((?P<epoch>\d+(?:\.\d+)?)[:)]")
PROCESS_RE = re.compile(r"(?P<proc>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
SUDO_OPEN_RE = re.compile(r"session opened for user (?P<target>\w+)\(uid=(?P<target_uid>\d+)\) by (?P<actor>\w+)\(uid=(?P<actor_uid>\d+)\)")
SUDO_CLOSE_RE = re.compile(r"session closed for user (?P<target>\w+)")

# ---- Get machine IPs and MACs ----
def get_machine_info():
    """Return dict of {interface: {ip, mac}} excluding localhost"""
    info = {}
    try:
        for iface in os.listdir("/sys/class/net/"):
            if iface == "lo":
                continue
            ip = None
            mac = None
            # IP
            with os.popen(f"ip -4 addr show {iface}") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("inet "):
                        ip = line.split()[1].split("/")[0]
            # MAC
            try:
                mac_path = f"/sys/class/net/{iface}/address"
                mac = Path(mac_path).read_text().strip()
            except:
                pass
            info[iface] = {"ip": ip, "mac": mac}
    except:
        pass
    return info

MACHINE_INFO = get_machine_info()

# ---- Timestamp helpers ----
def epoch_to_iso(s):
    try:
        ts = float(s)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
        return dt.isoformat()
    except:
        return None

def guess_iso_from_syslog(mon, day, timestr):
    try:
        year = datetime.now().year
        dt = datetime.strptime(f"{year} {mon} {int(day)} {timestr}", "%Y %b %d %H:%M:%S")
        return dt.astimezone().isoformat()
    except:
        return None

# ---- Message parsing ----
def parse_message_for_fields(raw_msg):
    out = {"timestamp": None, "host": None, "process": None, "pid": None, "message": raw_msg}

    m = ISO_PREFIX_RE.match(raw_msg)
    if m:
        out["timestamp"] = m.group("iso")
        out["host"] = m.group("host")
        rest = m.group("rest")
        pm = PROCESS_RE.match(rest)
        if pm:
            out["process"] = pm.group("proc")
            out["pid"] = pm.group("pid")
            out["message"] = pm.group("msg")
        else:
            out["message"] = rest
        return out

    m = SYSLOG_RE.match(raw_msg)
    if m:
        iso = guess_iso_from_syslog(m.group("mon"), m.group("day"), m.group("time"))
        out["timestamp"] = iso
        out["host"] = m.group("host")
        proc = m.group("proc")
        rest = m.group("rest")
        pm = PROCESS_RE.match(proc + ": " + rest)
        if pm:
            out["process"] = pm.group("proc")
            out["pid"] = pm.group("pid")
            out["message"] = pm.group("msg")
        else:
            out["process"] = proc
            out["message"] = rest
        return out

    m = AUDIT_EPOCH_RE.search(raw_msg)
    if m:
        iso = epoch_to_iso(m.group("epoch"))
        if iso:
            out["timestamp"] = iso
    pm = PROCESS_RE.match(raw_msg)
    if pm:
        out["process"] = pm.group("proc")
        out["pid"] = pm.group("pid")
        out["message"] = pm.group("msg")
    return out

# ---- Enrichment ----
def enrich_parsed(parsed):
    msg = parsed.get("message", "") or ""
    parsed["mac_addresses"] = MAC_RE.findall(msg)

    su = SUDO_OPEN_RE.search(msg)
    if su:
        parsed["event_subtype"] = "sudo_session_open"
        parsed["target_user"] = su.group("target")
        parsed["target_uid"] = su.group("target_uid")
        parsed["actor"] = su.group("actor")
        parsed["actor_uid"] = su.group("actor_uid")
    else:
        sc = SUDO_CLOSE_RE.search(msg)
        if sc:
            parsed["event_subtype"] = "sudo_session_close"
            parsed["target_user"] = sc.group("target")

    user_for = re.search(r"\bfor\s+([A-Za-z0-9_\-\.]+)\b", msg)
    if user_for and "target_user" not in parsed:
        parsed["target_user"] = user_for.group(1)
    return parsed

# ---- Collect artifacts from system ----
def collect_artifacts(root_dir: Path):
    EXPORT_ROOT.mkdir(parents=True, exist_ok=True)
    artifacts = []

    # 1. Logs
    log_paths = {
        "syslog": "/var/log/syslog",
        "auth_log": "/var/log/auth.log",
        "kernel_log": "/var/log/kern.log",
    }
    for name, path in log_paths.items():
        p = Path(path)
        if p.exists():
            events = [{"message": line.strip()} for line in p.read_text(errors="ignore").splitlines() if line.strip()]
            out_file = root_dir / f"{name}.json"
            json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=4)
            artifacts.append(out_file)

    # 2. Bash history for all users
    for user_home in Path("/home").glob("*"):
        bh_file = user_home / ".bash_history"
        if bh_file.exists():
            events = [{"message": line.strip()} for line in bh_file.read_text(errors="ignore").splitlines() if line.strip()]
            out_file = root_dir / f"{user_home.name}_bash_history.json"
            json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=4)
            artifacts.append(out_file)

    # Root bash history
    root_bh = Path("/root/.bash_history")
    if root_bh.exists():
        events = [{"message": line.strip()} for line in root_bh.read_text(errors="ignore").splitlines() if line.strip()]
        out_file = root_dir / f"root_bash_history.json"
        json.dump({"events": events}, open(out_file, "w", encoding="utf-8"), indent=4)
        artifacts.append(out_file)

    return artifacts

# ---- Normalize per file ----
def normalize_file(json_path: Path, out_dir: Path):
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    events = data.get("events") or data.get("artifacts") or []
    normalized = []
    for ev in events:
        raw = ev.get("message") or ev.get("log") or ""
        parsed = parse_message_for_fields(raw)

        if ev.get("timestamp"):
            parsed["timestamp"] = ev.get("timestamp")

        parsed["artifact_type"] = ev.get("artifact_type") or data.get("artifact") or json_path.stem
        if ev.get("user"):
            parsed["user"] = ev.get("user")
        if ev.get("command"):
            parsed["command"] = ev.get("command")
        if ev.get("user_home"):
            parsed["user_home"] = ev.get("user_home")

        if "root" in str(json_path) and "user" not in parsed:
            parsed["user"] = "root"
            parsed["user_home"] = "/root"

        parsed = enrich_parsed(parsed)
        parsed["machine_info"] = MACHINE_INFO  # <-- Updated here
        normalized.append(parsed)

    artifact_name = json_path.stem.replace(".json", "")
    out_path = out_dir / f"{artifact_name}_normalized.json"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_data = {
        "normalized_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(json_path),
        "events_count": len(normalized),
        "events": normalized
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out_data, f, indent=4, ensure_ascii=False)
    print(f"[+] Wrote normalized file: {out_path} ({len(normalized)} events)")

# ---- Main ----
def main(out_dir: Path):
    json_files = collect_artifacts(EXPORT_ROOT)
    for p in json_files:
        try:
            normalize_file(p, out_dir)
        except Exception as e:
            print(f"[!] Failed to normalize {p}: {e}")

# ---- Entry ----
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", "-o", type=str, default=str(EXPORT_ROOT / "normalized"), help="output folder for normalized files")
    args = ap.parse_args()
    main(Path(args.out))