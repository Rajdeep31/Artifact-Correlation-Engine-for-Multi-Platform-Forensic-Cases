from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from datetime import datetime
import json
import os  # added for directory handling

# Path to Application.evtx
evtx_file = r"C:\Windows\System32\winevt\Logs\Application.evtx"
target_date = datetime(2025, 10, 8).date()  # change date as needed

# Relevant Application event IDs (customize as per project needs)
relevant_event_ids = {"1000", "1001", "1002", "1026", "1023"}  

event_map = {
    "1000": "app_crash",
    "1001": "app_hang",
    "1002": "error_reporting",
    "1026": "clr_runtime_error",
    "1023": "app_startup"
}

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

        # Optional: extract application name or description
        data_nodes = root.findall(".//e:Data", ns)
        description = "; ".join([d.text for d in data_nodes if d.text is not None])

        event = {
            "timestamp": ts_parsed.isoformat(),
            "event_id": event_id,
            "event_type": event_type,
            "computer": computer,
            "description": description
        }
        normalized_events.append(event)

# ---------------- Save to exports/evtx ----------------
output_dir = os.path.join("exports", "evtx")  # one level up from current script
os.makedirs(output_dir, exist_ok=True)  # create folder if it doesn't exist
output_path = os.path.join(output_dir, "normalized_application_events.json")

with open(output_path, "w", encoding="utf-8") as f:
    json.dump(normalized_events, f, indent=4)

print(f"[+] Application events JSON saved to: {output_path}")
