#!/usr/bin/env python3
"""
Windows Artifacts Extraction
- Extracts Prefetch, Recent Files, and Browser History (Chrome, Edge, Firefox)
- Saves separate JSON files for each artifact type
"""

import os
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
import shutil

# ---------------- Config ----------------
OUTPUT_DIR = Path("exports/artifacts/windows")  # existing folder for artifacts
PREFETCH_DIR = Path(r"C:\Windows\Prefetch")
TIMESTAMP = datetime.utcnow().isoformat() + "Z"

# ---------------- Helper Functions ----------------
def get_username():
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    if not user:
        import getpass
        user = getpass.getuser()
    return user

def ensure_dir(p: Path):
    p.mkdir(parents=True, exist_ok=True)

# ---------------- Prefetch ----------------
def extract_prefetch(prefetch_path: Path):
    artifacts = []
    if not prefetch_path.exists():
        return artifacts
    for f in prefetch_path.glob("*.pf"):
        try:
            stat = f.stat()
            artifacts.append({
                "artifact_type": "Prefetch",
                "file_name": f.name,
                "timestamp": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "full_path": str(f)
            })
        except Exception:
            continue
    return artifacts

# ---------------- Recent Files ----------------
def extract_recent_files(user: str):
    artifacts = []
    recent_path = Path(f"C:\\Users\\{user}\\AppData\\Roaming\\Microsoft\\Windows\\Recent")
    if not recent_path.exists():
        return artifacts
    for f in recent_path.glob("*.lnk"):
        try:
            stat = f.stat()
            artifacts.append({
                "artifact_type": "Recent File",
                "file_name": f.name,
                "timestamp": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "full_path": str(f)
            })
        except Exception:
            continue
    return artifacts

# ---------------- Chrome & Edge History ----------------
def extract_chrome_edge_history(user: str, browser_name: str):
    artifacts = []
    if browser_name == "Chrome":
        history_path = Path(f"C:\\Users\\{user}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History")
    elif browser_name == "Edge":
        history_path = Path(f"C:\\Users\\{user}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\History")
    else:
        return artifacts

    if not history_path.exists():
        return artifacts

    try:
        temp_db = OUTPUT_DIR / f"{browser_name}_History_copy.db"
        shutil.copy2(history_path, temp_db)
        conn = sqlite3.connect(temp_db)
        cursor = conn.cursor()
        cursor.execute("SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time ASC")
        rows = cursor.fetchall()
        for url, title, last_visit in rows:
            visit_time = datetime(1601, 1, 1) + timedelta(microseconds=last_visit)
            artifacts.append({
                "artifact_type": f"{browser_name} Browser History",
                "url": url,
                "title": title,
                "timestamp": visit_time.isoformat()
            })
        conn.close()
        temp_db.unlink()
    except Exception as e:
        print(f"[!] Error reading {browser_name} history: {e}")
    return artifacts

# ---------------- Firefox History ----------------
def extract_firefox_history(user: str):
    artifacts = []
    profile_base = Path(f"C:\\Users\\{user}\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles")
    if not profile_base.exists():
        return artifacts
    for profile in profile_base.iterdir():
        places_db = profile / "places.sqlite"
        if not places_db.exists():
            continue
        try:
            temp_db = OUTPUT_DIR / f"Firefox_{profile.name}_places_copy.db"
            shutil.copy2(places_db, temp_db)
            conn = sqlite3.connect(temp_db)
            cursor = conn.cursor()
            cursor.execute("SELECT url, title, last_visit_date FROM moz_places ORDER BY last_visit_date ASC")
            rows = cursor.fetchall()
            for url, title, last_visit in rows:
                if last_visit:
                    visit_time = datetime(1970, 1, 1) + timedelta(microseconds=last_visit)
                    artifacts.append({
                        "artifact_type": "Firefox Browser History",
                        "url": url,
                        "title": title,
                        "timestamp": visit_time.isoformat()
                    })
            conn.close()
            temp_db.unlink()
        except Exception as e:
            print(f"[!] Error reading Firefox history: {e}")
    return artifacts

# ---------------- Main ----------------
def main():
    username = get_username()
    print(f"[*] Detected username: {username}")
    ensure_dir(OUTPUT_DIR)

    # Prefetch
    print("[*] Extracting Prefetch artifacts...")
    prefetch_artifacts = extract_prefetch(PREFETCH_DIR)
    with open(OUTPUT_DIR / "prefetch.json", "w", encoding="utf-8") as f:
        json.dump({"generated_at": TIMESTAMP, "username": username, "artifacts_count": len(prefetch_artifacts),
                   "artifacts": prefetch_artifacts}, f, indent=4, ensure_ascii=False)
    print(f"[+] Prefetch artifacts saved (total {len(prefetch_artifacts)})")

    # Recent Files
    print("[*] Extracting Recent Files...")
    recent_artifacts = extract_recent_files(username)
    with open(OUTPUT_DIR / "recent_files.json", "w", encoding="utf-8") as f:
        json.dump({"generated_at": TIMESTAMP, "username": username, "artifacts_count": len(recent_artifacts),
                   "artifacts": recent_artifacts}, f, indent=4, ensure_ascii=False)
    print(f"[+] Recent files saved (total {len(recent_artifacts)})")

    # Browser History
    browser_artifacts = []
    for browser in ["Chrome", "Edge"]:
        print(f"[*] Extracting {browser} history...")
        browser_artifacts.extend(extract_chrome_edge_history(username, browser))
    print("[*] Extracting Firefox history...")
    browser_artifacts.extend(extract_firefox_history(username))
    with open(OUTPUT_DIR / "browser_history.json", "w", encoding="utf-8") as f:
        json.dump({"generated_at": TIMESTAMP, "username": username, "artifacts_count": len(browser_artifacts),
                   "artifacts": browser_artifacts}, f, indent=4, ensure_ascii=False)
    print(f"[+] Browser history saved (total {len(browser_artifacts)})")

if __name__ == "__main__":
    main()
