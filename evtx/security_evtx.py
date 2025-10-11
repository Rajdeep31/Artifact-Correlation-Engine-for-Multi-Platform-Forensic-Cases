from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from datetime import datetime
import json
import os  # for path management

# Path to your EVTX file
evtx_file = r"C:\Windows\System32\winevt\Logs\Security.evtx"

# Target date for filtering
target_date = datetime(2025, 10, 8).date()

# Relevant EventIDs
relevant_event_ids = {"4624", "4625", "4672", "4688", "1100", "4648"}

# EventID → human-readable type
event_map = {
    "4624": "login_success",
    "4625": "login_failure",
    "4688": "process_start",
    "4672": "admin_privilege",
    "1100": "log_service_event",
    "4648": "explicit_logon"
}

# XML namespace
ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}

normalized_events = []

with Evtx(evtx_file) as log:
    for record in log.records():
        xml_str = record.xml()
        root = ET.fromstring(xml_str)

        ts_node = root.find("./e:System/e:TimeCreated", ns)
        if ts_node is None or "SystemTime" not in ts_node.attrib:
            continue
        ts = ts_node.attrib["SystemTime"]
        try:
            ts_parsed = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f%z")
        except ValueError:
            ts_parsed = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S%z")

        if ts_parsed.date() != target_date:
            continue

        event_id_node = root.find("./e:System/e:EventID", ns)
        if event_id_node is None:
            continue
        event_id = event_id_node.text
        if event_id not in relevant_event_ids:
            continue
        event_type = event_map.get(event_id, "other_event")

        computer_node = root.find("./e:System/e:Computer", ns)
        computer = computer_node.text if computer_node is not None else None

        # User
        user = None
        for data in root.findall(".//e:Data", ns):
            if data.attrib.get("Name") in ["TargetUserName", "SubjectUserName"]:
                user = data.text
                break

        # Process
        process = None
        for data in root.findall(".//e:Data", ns):
            if data.attrib.get("Name") == "ProcessName":
                process = data.text
                break

        # Logon Type
        logon_type = None
        for data in root.findall(".//e:Data", ns):
            if data.attrib.get("Name") == "LogonType":
                logon_type = data.text
                break

        # IP & Domain
        ip = None
        domain = None
        for data in root.findall(".//e:Data", ns):
            if data.attrib.get("Name") in ["IpAddress", "TargetDomainName", "SubjectDomainName"]:
                if data.attrib.get("Name") == "IpAddress":
                    ip = data.text
                else:
                    domain = data.text

        # Normalized event dictionary
        event = {
            "timestamp": ts_parsed.isoformat(),
            "event_id": event_id,
            "event_type": event_type,
            "user": user,
            "process": process,
            "computer": computer,
            "logon_type": logon_type,
            "ip": ip,
            "domain": domain
        }
        normalized_events.append(event)

# --- Save to JSON in exports/evtx ---
output_dir = os.path.join("exports", "evtx")
os.makedirs(output_dir, exist_ok=True)  # create folder if it doesn't exist
output_file = os.path.join(output_dir, "normalized_windows_events.json")

with open(output_file, "w", encoding="utf-8") as f:
    json.dump(normalized_events, f, indent=4)

print(f"[+] JSON saved: {output_file}")
