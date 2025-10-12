#!/usr/bin/env python3
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone

EXPORT_DIR = Path("./exports/artifacts/android")
EXPORT_DIR.mkdir(parents=True, exist_ok=True)

def export_json(name, data):
    out_file = EXPORT_DIR / f"{name}.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "artifact_count": len(data),
            "artifacts": data
        }, f, indent=4)
    print(f"[+] Exported {name} ({len(data)} artifacts) -> {out_file}")

# ----------------- Contacts -----------------
def parse_contacts(db_path):
    contacts = {}
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # Get raw contacts
    for rcid, display_name in cur.execute("SELECT _id, display_name FROM raw_contacts"):
        contacts[rcid] = {"artifact_type": "contact", "contact_id": rcid, "display_name": display_name, "phones": [], "emails": []}
    # Join data with mimetypes
    query = """
    SELECT d.raw_contact_id, m.mimetype, d.data1
    FROM data AS d
    JOIN mimetypes AS m ON d.mimetype_id = m._id
    """
    for rcid, mimetype, value in cur.execute(query):
        if rcid not in contacts:
            continue
        if mimetype == "vnd.android.cursor.item/phone_v2":
            contacts[rcid]["phones"].append(value)
        elif mimetype == "vnd.android.cursor.item/email_v2":
            contacts[rcid]["emails"].append(value)
        elif mimetype == "vnd.android.cursor.item/name":
            contacts[rcid]["display_name"] = value
    conn.close()
    return list(contacts.values())

# ----------------- Call Logs -----------------
def parse_calllog(db_path):
    calls = []
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    query = "SELECT _id, number, date, duration, type FROM calls"
    for _id, number, date_ms, duration, call_type in cur.execute(query):
        ts = None
        try:
            ts = datetime.fromtimestamp(date_ms/1000, tz=timezone.utc).isoformat()
        except:
            ts = None
        calls.append({
            "artifact_type": "call_log",
            "call_id": _id,
            "number": number,
            "timestamp": ts,
            "duration_sec": duration,
            "type": call_type
        })
    conn.close()
    return calls

# ----------------- SMS/MMS -----------------
def parse_sms(db_path):
    messages = []
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    query = "SELECT _id, address, date, body, type FROM sms"
    for _id, addr, date_ms, body, msg_type in cur.execute(query):
        ts = None
        try:
            ts = datetime.fromtimestamp(date_ms/1000, tz=timezone.utc).isoformat()
        except:
            ts = None
        messages.append({
            "artifact_type": "sms",
            "message_id": _id,
            "address": addr,
            "timestamp": ts,
            "body": body,
            "type": msg_type
        })
    conn.close()
    return messages

# ----------------- Browser History -----------------
def parse_browser_history(db_path):
    history = []
    if not db_path.exists():
        print(f"[!] Browser history DB not found: {db_path}")
        return history
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    query = "SELECT url, title, last_visit_time, visit_count FROM urls"
    for url, title, last_visit_time, visit_count in cur.execute(query):
        ts = None
        try:
            # Chrome stores timestamps as microseconds since 1601-01-01
            ts_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc).timestamp()
            ts = datetime.fromtimestamp(ts_epoch + last_visit_time / 1_000_000, tz=timezone.utc).isoformat()
        except:
            ts = None
        history.append({
            "artifact_type": "browser_history",
            "url": url,
            "title": title,
            "visit_count": visit_count,
            "last_visit": ts
        })
    conn.close()
    return history

# ----------------- Main -----------------
if __name__ == "__main__":
    contacts_db = Path("./contacts2.db")
    calllog_db = Path("./calllog.db")
    sms_db = Path("./mmssms.db")
    chrome_db = Path("./History")  # Chrome/Browser history DB

    if contacts_db.exists():
        export_json("contacts", parse_contacts(contacts_db))
    else:
        print("[!] contacts2.db not found")

    if calllog_db.exists():
        export_json("call_logs", parse_calllog(calllog_db))
    else:
        print("[!] calllog.db not found")

    if sms_db.exists():
        export_json("sms_messages", parse_sms(sms_db))
    else:
        print("[!] mmssms.db not found")

    if chrome_db.exists():
        export_json("browser_history", parse_browser_history(chrome_db))
    else:
        print("[!] Chrome History DB not found")
