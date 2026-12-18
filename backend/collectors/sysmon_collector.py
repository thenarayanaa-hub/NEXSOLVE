import os
import time
import json
import hashlib
import logging
import subprocess
import xml.etree.ElementTree as ET

from datetime import datetime, timezone

import requests


# ============================================================
# CONFIGURATION
# ============================================================

API_URL = os.getenv(
    "DEEPTRACE_API_URL",
    "http://127.0.0.1:8000/events"
)

API_HEALTH_URL = "http://127.0.0.1:8000/"

POLL_INTERVAL = 2

SUPPORTED_EVENTS = {
    1: "PROCESS_CREATE",
    3: "NETWORK_CONNECTION",
    11: "FILE_CREATE",
    22: "DNS_QUERY"
}

processed_records = set()

logging.basicConfig(
    level=logging.INFO,
    format="[DeepTrace] %(asctime)s - %(levelname)s - %(message)s",
    force=True
)

logger = logging.getLogger("DeepTraceCollector")


# ============================================================
# API CONNECTION
# ============================================================

def check_api():
    try:
        response = requests.get(API_HEALTH_URL, timeout=5)
        response.raise_for_status()

        logger.info("FastAPI connection established.")
        return True

    except requests.RequestException as error:
        logger.error("FastAPI unavailable: %s", error)
        return False


# ============================================================
# EVIDENCE HASH
# ============================================================

def calculate_evidence_hash(raw_event):
    canonical_data = json.dumps(
        raw_event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(
        canonical_data.encode("utf-8")
    ).hexdigest()


# ============================================================
# XML PARSER
# ============================================================

def parse_sysmon_xml(xml_data):
    try:
        root = ET.fromstring(xml_data)

        namespace = {
            "e": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        system = root.find("e:System", namespace)

        if system is None:
            return None

        event_id_element = system.find("e:EventID", namespace)
        record_element = system.find("e:EventRecordID", namespace)
        time_element = system.find("e:TimeCreated", namespace)
        computer_element = system.find("e:Computer", namespace)

        if event_id_element is None:
            return None

        event_id = int(event_id_element.text)

        if event_id not in SUPPORTED_EVENTS:
            return None

        record_id = (
            int(record_element.text)
            if record_element is not None
            else None
        )

        timestamp = (
            time_element.attrib.get("SystemTime")
            if time_element is not None
            else datetime.now(timezone.utc).isoformat()
        )

        computer = (
            computer_element.text
            if computer_element is not None
            else "Unknown"
        )

        event_data = {}

        for item in root.findall(
            ".//e:EventData/e:Data",
            namespace
        ):
            name = item.attrib.get("Name")

            if name:
                event_data[name] = item.text

        return {
            "event_id": event_id,
            "record_id": record_id,
            "timestamp": timestamp,
            "computer": computer,
            "data": event_data,
            "raw_xml": xml_data
        }

    except (ET.ParseError, ValueError, TypeError) as error:
        logger.error("XML parsing failed: %s", error)
        return None


# ============================================================
# EVENT NORMALIZATION
# ============================================================

def normalize_event(event):
    event_id = event["event_id"]
    data = event["data"]

    source_ip = data.get("SourceIp")
    destination_ip = data.get("DestinationIp")

    image = data.get("Image")
    query_name = data.get("QueryName")
    target_filename = data.get("TargetFilename")

    if event_id == 1:
        message = f"Process created: {image or 'Unknown'}"
        severity = "INFO"

    elif event_id == 3:
        message = (
            f"Network connection: "
            f"{source_ip or 'Unknown'} -> "
            f"{destination_ip or 'Unknown'}"
        )
        severity = "MEDIUM"

    elif event_id == 11:
        message = f"File created: {target_filename or 'Unknown'}"
        severity = "INFO"

    else:
        message = f"DNS query: {query_name or 'Unknown'}"
        severity = "INFO"

    raw_event = {
        "event_id": event_id,
        "record_id": event["record_id"],
        "timestamp": event["timestamp"],
        "computer": event["computer"],
        "data": data,
        "raw_xml": event["raw_xml"]
    }

    return {
        "source": "SYSMON",
        "event_type": SUPPORTED_EVENTS[event_id],
        "severity": severity,
        "message": message,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "timestamp": event["timestamp"],
        "sysmon_event_id": event_id,
        "sysmon_record_id": event["record_id"],
        "process_id": data.get("ProcessId"),
        "parent_process_id": data.get("ParentProcessId"),
        "user": data.get("User"),
        "image": image,
        "command_line": data.get("CommandLine"),
        "parent_image": data.get("ParentImage"),
        "destination_port": data.get("DestinationPort"),
        "protocol": data.get("Protocol"),
        "query_name": query_name,
        "target_filename": target_filename,
        "raw_event_data": raw_event,
        "evidence_sha256": calculate_evidence_hash(raw_event)
    }


# ============================================================
# POWERSHELL EVENT RETRIEVAL
# ============================================================

POWERSHELL_SCRIPT = r'''
$ErrorActionPreference = "Stop"

$events = Get-WinEvent `
    -LogName "Microsoft-Windows-Sysmon/Operational" `
    -MaxEvents 100 `
    -ErrorAction Stop

foreach ($event in $events) {
    if ($event.Id -in @(1, 3, 11, 22)) {
        $xml = $event.ToXml()
        $xml = $xml -replace '[\r\n]', ''
        [Console]::Out.WriteLine($xml)
    }
}
'''


def retrieve_sysmon_events():
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                POWERSHELL_SCRIPT
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30
        )

        if result.returncode != 0:
            logger.error(
                "PowerShell error: %s",
                result.stderr[:500]
            )
            return []

        events = []

        for line in result.stdout.splitlines():
            line = line.strip()

            if not line.startswith("<Event"):
                continue

            parsed = parse_sysmon_xml(line)

            if parsed:
                events.append(parsed)

        return events

    except subprocess.TimeoutExpired:
        logger.error("Sysmon retrieval timed out.")
        return []

    except Exception as error:
        logger.error("Sysmon retrieval failed: %s", error)
        return []


# ============================================================
# API SUBMISSION
# ============================================================

def submit_event(event):
    try:
        response = requests.post(
            API_URL,
            json=event,
            timeout=10
        )

        if response.status_code in (200, 201, 202, 204):
            logger.info(
                "EVENT SUBMITTED | ID=%s | TYPE=%s",
                event.get("sysmon_record_id"),
                event.get("event_type")
            )
            return True

        logger.error(
            "API REJECTED | STATUS=%s | RESPONSE=%s",
            response.status_code,
            response.text[:500]
        )

        return False

    except requests.RequestException as error:
        logger.error("Submission failed: %s", error)
        return False


# ============================================================
# EVENT PROCESSING
# ============================================================

def process_events():
    events = retrieve_sysmon_events()

    if not events:
        logger.info("No supported Sysmon events found.")
        return

    events.sort(
        key=lambda item: item["record_id"] or 0
    )

    for event in events:
        record_id = event["record_id"]

        if record_id is None:
            continue

        event_key = (
            event["computer"],
            record_id
        )

        if event_key in processed_records:
            continue

        normalized = normalize_event(event)

        if submit_event(normalized):
            processed_records.add(event_key)


# ============================================================
# START COLLECTOR
# ============================================================

def start_collector():
    logger.info("=" * 55)
    logger.info("DEEPTRACE SYSMON COLLECTOR STARTING")
    logger.info("=" * 55)

    logger.info("API URL: %s", API_URL)

    if not check_api():
        logger.error("Start FastAPI before starting collector.")
        return

    initial_events = retrieve_sysmon_events()

    logger.info(
        "Sysmon access verified. Events available: %s",
        len(initial_events)
    )

    logger.info("Continuous monitoring started.")

    try:
        while True:
            process_events()
            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        logger.info("Collector stopped by user.")

    finally:
        logger.info("Collector shutdown complete.")


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    start_collector()