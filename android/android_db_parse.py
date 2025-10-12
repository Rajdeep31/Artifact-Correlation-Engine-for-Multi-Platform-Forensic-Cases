#!/usr/bin/env python3
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
import argparse
import sys

# ---------- Helpers ----------
def ensure_dir(p: Path):
    p.mkdir(parents=True, exist_ok=True)

def save_json(obj, path: Path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=4, ensure_ascii=False)

def ms_to_iso(ms):
    try:
        # some dates may be in microseconds or milliseconds; handle common cases
        if ms is None:
            return None
        ms = int(ms)
        # unlikely values < 1e10 are seconds, 1e10-1e14 are milliseconds, >1e14 microseconds
        if ms > 1e14:
            # treat as microseconds since epoch
            dt = datetime.fromtimestamp(ms / 1_000_000, tz=timezone.utc)
        elif ms > 1e11:
            # treat as milliseconds since epoch
            dt = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
        elif ms > 1e9:
            # could be seconds (rare)
            dt = datetime.fromtimestamp(ms, tz=timezone.utc)
        else:
            # fallback: seconds
            dt = datetime.fromtimestamp(ms, tz=timezone.utc)
        return dt.isoformat()
    except Exception:
        return None

def webkit_ts_to_iso(wts):
    # WebKit / Chrome timestamps are microseconds since 1601-01-01
    try:
        if wts is None:
            return None
        wts = int(wts)
        base = datetime(1601, 1, 1, tzinfo=timezone.utc)
        dt = base + timedelta(microseconds=wts)
        return dt.isoformat()
    except Exception:
        return None

# ---------- Parsers ----------
def parse_calllog(db_path: Path):
    out = []
    if not db_path.exists():
        print(f"[!] calllog DB not found: {db_path}")
        return out
    print(f"[*] Parsing calllog: {db_path}")
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        # Common table name: calls
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}
        if "calls" in tables:
            q = "SELECT number, date, duration, type, name FROM calls ORDER BY date DESC"
            try:
                for row in cur.execute(q):
                    number, date, duration, ctype, name = row
                    out.append({
                        "artifact_type": "call_log",
                        "number": number,
                        "name": name,
                        "timestamp": ms_to_iso(date),
                        "raw_date": date,
                        "duration_seconds": duration,
                        "type": ctype
                    })
            except Exception as e:
                print(f"[!] calllog query failed: {e}")
        else:
            # fallback: try common columns in any table
            for t in tables:
                try:
                    for row in cur.execute(f"SELECT * FROM {t} LIMIT 1"):
                        # structure unknown; skip
                        break
                except:
                    continue
        conn.close()
    except Exception as e:
        print(f"[!] Error opening calllog DB: {e}")
    return out

def parse_sms(db_path: Path):
    out = []
    if not db_path.exists():
        print(f"[!] SMS DB not found: {db_path}")
        return out
    print(f"[*] Parsing SMS: {db_path}")
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        # Many devices use table 'sms'
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}
        target = None
        for cand in ("sms", "pdu"):
            if cand in tables:
                target = cand
                break
        if target is None:
            print("[!] No sms table found, trying to locate relevant table names:", tables)
            target = "sms"  # try anyway
        # common columns: address (sender), date, body, type (1=inbox,2=sent)
        q = f"SELECT address, date, body, type FROM {target} ORDER BY date DESC"
        try:
            for row in cur.execute(q):
                address, date, body, mtype = row
                out.append({
                    "artifact_type": "sms",
                    "address": address,
                    "body": body,
                    "timestamp": ms_to_iso(date),
                    "raw_date": date,
                    "type": mtype
                })
        except Exception as e:
            print(f"[!] SMS query failed: {e}")
        conn.close()
    except Exception as e:
        print(f"[!] Error opening SMS DB: {e}")
    return out

def parse_contacts(db_path: Path):
    """
    Best-effort contact extraction:
    - Query `raw_contacts` and `data` tables and aggregate phone/email/name per contact.
    """
    out = []
    if not db_path.exists():
        print(f"[!] contacts DB not found: {db_path}")
        return out
    print(f"[*] Parsing contacts: {db_path}")
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        # get table list
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}

        # Prefer aggregated view if present
        if "view_contacts" in tables or "contacts" in tables:
            possible = None
            if "view_contacts" in tables:
                possible = "view_contacts"
            elif "contacts" in tables:
                possible = "contacts"
            try:
                q = f"SELECT * FROM {possible} LIMIT 1"
                cur.execute(q)
                # we will attempt a simple query for common columns
                q2 = f"SELECT display_name, contact_id, lookup, _id FROM {possible}"
                # attempt safe select of columns that might not exist
                # fallback to raw_contacts/data approach below if fails
            except Exception:
                possible = None

        # Raw approach: raw_contacts + data
        if "raw_contacts" in tables and "data" in tables:
            # load raw_contacts to map id -> display_name/aggregate id
            contacts = {}
            for row in cur.execute("SELECT _id, display_name FROM raw_contacts"):
                cid, name = row
                contacts[cid] = {"name": name, "phones": [], "emails": [], "notes": []}
            # iterate data table
            # columns: mimetype, data1 (value), data2 (type), raw_contact_id
            # mimetypes examples: vnd.android.cursor.item/phone_v2, vnd.android.cursor.item/email_v2
            try:
                for row in cur.execute("SELECT raw_contact_id, mimetype, data1, data2 FROM data"):
                    raw_id, mimetype, d1, d2 = row
                    if raw_id not in contacts:
                        contacts.setdefault(raw_id, {"name": None, "phones": [], "emails": [], "notes": []})
                    if mimetype and "phone" in mimetype:
                        contacts[raw_id]["phones"].append(d1)
                    elif mimetype and "email" in mimetype:
                        contacts[raw_id]["emails"].append(d1)
                    elif mimetype and "name" in mimetype and not contacts[raw_id].get("name"):
                        contacts[raw_id]["name"] = d1
                    else:
                        # keep other data if useful
                        pass
            except Exception as e:
                # data table might have different columns; fallback to selecting many columns generically
                print(f"[!] data-table parsing error: {e}")
            # convert to list
            for cid, info in contacts.items():
                out.append({
                    "artifact_type": "contact",
                    "contact_id": cid,
                    "display_name": info.get("name"),
                    "phones": list(set([p for p in (info.get("phones") or []) if p])),
                    "emails": list(set([e for e in (info.get("emails") or []) if e]))
                })
        else:
            # fallback: try reading a simple contacts table
            for t in ("contacts", "people"):
                if t in tables:
                    try:
                        for row in cur.execute(f"SELECT * FROM {t} LIMIT 1000"):
                            out.append({"artifact_type": "contact", "raw_row": list(row)})
                        break
                    except:
                        continue
        conn.close()
    except Exception as e:
        print(f"[!] Error opening contacts DB: {e}")
    return out

def parse_browser_history(db_path: Path):
    out = []
    if not db_path.exists():
        print(f"[!] browser history DB not found: {db_path}")
        return out
    print(f"[*] Parsing browser history: {db_path}")
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        # Common table: urls with columns url,title,last_visit_time
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}
        # try common table names
        candidates = ["urls", "history", "webview", "visits"]
        target = None
        for c in candidates:
            if c in tables:
                target = c
                break
        if target == "urls" or "urls" in tables:
            try:
                for row in cur.execute("SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 1000"):
                    url, title, lvt = row
                    out.append({
                        "artifact_type": "browser_history",
                        "url": url,
                        "title": title,
                        "timestamp": webkit_ts_to_iso(lvt),
                        "raw_last_visit_time": lvt
                    })
            except Exception as e:
                print(f"[!] urls query failed: {e}")
        else:
            # try generic select from first table
            first = next(iter(tables)) if tables else None
            if first:
                try:
                    for row in cur.execute(f"SELECT * FROM {first} LIMIT 1000"):
                        out.append({"artifact_type": "browser_history", "row": list(row)})
                except Exception as e:
                    print(f"[!] generic browser table query failed: {e}")
        conn.close()
    except Exception as e:
        print(f"[!] Error opening browser DB: {e}")
    return out

# ---------- Main ----------
def main(input_dir: Path, output_dir: Path):
    ensure_dir(output_dir)
    # expected files (common names)
    contacts_db = input_dir / "contacts2.db"
    calllog_db = input_dir / "calllog.db"
    sms_db = input_dir / "mmssms.db"
    # Chrome history might be named 'History' or 'chrome_history.db' etc.
    possible_histories = [input_dir / "History", input_dir / "chrome_history.db", input_dir / "browser_history.db", input_dir / "Browser.db"]

    # parse
    contacts = parse_contacts(contacts_db)
    save_json({"generated_at": datetime.now(timezone.utc).isoformat(), "artifact_count": len(contacts), "artifacts": contacts},
              output_dir / "contacts.json")
    print(f"[+] contacts -> {output_dir/'contacts.json'} ({len(contacts)})")

    calls = parse_calllog(calllog_db)
    save_json({"generated_at": datetime.now(timezone.utc).isoformat(), "artifact_count": len(calls), "artifacts": calls},
              output_dir / "calllog.json")
    print(f"[+] calllog -> {output_dir/'calllog.json'} ({len(calls)})")

    sms = parse_sms(sms_db)
    save_json({"generated_at": datetime.now(timezone.utc).isoformat(), "artifact_count": len(sms), "artifacts": sms},
              output_dir / "sms.json")
    print(f"[+] sms -> {output_dir/'sms.json'} ({len(sms)})")

    # pick first existing history file
    history_db = None
    for p in possible_histories:
        if p.exists():
            history_db = p
            break
    if history_db:
        history = parse_browser_history(history_db)
        save_json({"generated_at": datetime.now(timezone.utc).isoformat(), "artifact_count": len(history), "artifacts": history},
                  output_dir / "browser_history.json")
        print(f"[+] browser history -> {output_dir/'browser_history.json'} ({len(history)})")
    else:
        print("[!] No browser history DB found in input directory.")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input-dir", "-i", type=str, default=".", help="Directory containing pulled DBs")
    ap.add_argument("--output-dir", "-o", type=str, default="exports/artifacts/android", help="Output JSON directory")
    args = ap.parse_args()
    main(Path(args.input_dir), Path(args.output_dir))