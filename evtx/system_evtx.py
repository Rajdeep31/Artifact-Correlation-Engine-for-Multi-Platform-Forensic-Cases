from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
from datetime import datetime
import json
import re
import os  # for folder handling

evtx_file = r"C:\Windows\System32\winevt\Logs\System.evtx"
target_date = datetime(2025, 10, 8).date()  # change as needed

# Relevant System Event IDs
relevant_event_ids = {"6005", "6006", "6008", "7001", "7036"}

event_map = {
    "6005": "eventlog_start",
    "6006": "eventlog_stop",
    "6008": "unexpected_shutdown",
    "7001": "service_start_failed",
    "7036": "service_status_change"
}

ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
normalized_events = []

def clean_text(text):
    """Remove XML tags and extra spaces/newlines."""
    if text:
        text = re.sub(r"<.*?>", "", text)
        text = text.strip()
    return text or None

with Evtx(evtx_file) as log:
    for record in log.records():
        xml_str = record.xml()
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            continue

        # Timestamp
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

        # Event ID & type
        event_id_node = root.find("./e:System/e:EventID", ns)
        if event_id_node is None:
            continue
        event_id = event_id_node.text
        if event_id not in relevant_event_ids:
            continue
        event_type = event_map.get(event_id, "other_event")

        # Computer
        computer_node = root.find("./e:System/e:Computer", ns)
        computer = computer_node.text if computer_node is not None else None

        # Extract service info for 7001/7036
        service_name = None
        status = None
        description_node = root.find(".//e:Data", ns)
        description = clean_text(description_node.text) if description_node is not None else None

        if event_id == "7036" and description:
            match = re.match(r"Service '(.*)' entered the (.*) state\.", description)
            if match:
                service_name = match.group(1)
                status = match.group(2).lower()
        elif event_id == "7001" and description:
            match = re.match(r"Service '(.*)' failed to start\.", description)
            if match:
                service_name = match.group(1)
                status = "failed"

        event = {
            "timestamp": ts_parsed.isoformat(),
            "event_id": event_id,
            "event_type": event_type,
            "computer": computer,
            "service_name": service_name,
            "status": status,
            "description": description
        }
        normalized_events.append(event)

# --- Save to JSON in exports/evtx ---
output_dir = os.path.join("exports", "evtx")
os.makedirs(output_dir, exist_ok=True)
output_file = os.path.join(output_dir, "normalized_system_events.json")

with open(output_file, "w", encoding="utf-8") as f:
    json.dump(normalized_events, f, indent=4)

print(f"[+] System events JSON saved: {output_file} Total events: {len(normalized_events)}")
