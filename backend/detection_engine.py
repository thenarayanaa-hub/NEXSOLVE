import re
import ipaddress
from datetime import datetime, timezone


SUSPICIOUS_PROCESSES = {
    "mimikatz.exe",
    "psexec.exe",
    "procdump.exe",
    "nc.exe",
    "ncat.exe",
    "netcat.exe",
}

SUSPICIOUS_COMMANDS = {
    "powershell.exe": [
        "-enc",
        "-encodedcommand",
        "downloadstring",
        "invoke-expression",
        "iex ",
    ],
    "certutil.exe": [
        "-urlcache",
        "-decode",
    ],
    "mshta.exe": [
        "http://",
        "https://",
    ],
}

SUSPICIOUS_PATHS = [
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\downloads\\",
]

SUSPICIOUS_DNS_PATTERNS = [
    r"^[a-z0-9]{30,}\.",
    r"^.{60,}\.",
    r"\.onion$",
]


def is_public_ip(value):
    if not value:
        return False

    try:
        return ipaddress.ip_address(value.strip()).is_global
    except ValueError:
        return False


def create_alert(event, rule, severity, description, score):
    raw_data = event.get("raw_event_data") or {}

    return {
        "alert_type": rule,
        "severity": severity,
        "risk_score": score,
        "description": description,
        "event_type": event.get("event_type"),
        "computer": raw_data.get("computer", "Unknown"),
        "process": event.get("image"),
        "command_line": event.get("command_line"),
        "destination_ip": event.get("destination_ip"),
        "timestamp": event.get("timestamp"),
        "evidence_sha256": event.get("evidence_sha256"),
        "status": "OPEN",
        "detected_at": datetime.now(timezone.utc).isoformat(),
    }


def detect_process_threats(event):
    alerts = []

    image = (event.get("image") or "").lower()
    command = (event.get("command_line") or "").lower()

    filename = image.replace("/", "\\").split("\\")[-1]

    if filename in SUSPICIOUS_PROCESSES:
        alerts.append(
            create_alert(
                event,
                "SUSPICIOUS_PROCESS",
                "HIGH",
                f"Security-sensitive tool executed: {filename}",
                85,
            )
        )

    if filename in SUSPICIOUS_COMMANDS:
        for indicator in SUSPICIOUS_COMMANDS[filename]:
            if indicator in command:
                alerts.append(
                    create_alert(
                        event,
                        "SUSPICIOUS_COMMAND_EXECUTION",
                        "HIGH",
                        f"Suspicious command indicator: {indicator}",
                        80,
                    )
                )
                break

    for path in SUSPICIOUS_PATHS:
        if path in image:
            alerts.append(
                create_alert(
                    event,
                    "UNUSUAL_EXECUTION_LOCATION",
                    "MEDIUM",
                    f"Process executed from unusual location: {path}",
                    55,
                )
            )
            break

    return alerts


def detect_network_threats(event):
    alerts = []

    destination = event.get("destination_ip")
    port = event.get("destination_port")

    if not destination:
        return alerts

    if is_public_ip(destination) and str(port) in {
        "4444",
        "5555",
        "1337",
        "31337",
    }:
        alerts.append(
            create_alert(
                event,
                "SUSPICIOUS_NETWORK_CONNECTION",
                "HIGH",
                f"Connection to public IP on unusual port {port}",
                75,
            )
        )

    return alerts


def detect_dns_threats(event):
    alerts = []

    domain = (event.get("query_name") or "").lower().strip(".")

    if not domain:
        return alerts

    # Ignore legitimate reverse DNS lookups.
    if domain.endswith(".arpa"):
        return alerts

    # Detect unusually long DNS labels.
    labels = domain.split(".")

    suspicious = (
        domain.endswith(".onion")
        or any(len(label) >= 40 for label in labels)
    )

    if suspicious:
        alerts.append(
            create_alert(
                event,
                "SUSPICIOUS_DNS_QUERY",
                "MEDIUM",
                f"Unusual DNS query pattern: {domain}",
                60,
            )
        )

    return alerts


def analyze_event(event):
    alerts = []

    event_type = event.get("event_type")

    if event_type == "PROCESS_CREATE":
        alerts.extend(detect_process_threats(event))

    elif event_type == "NETWORK_CONNECTION":
        alerts.extend(detect_network_threats(event))

    elif event_type == "DNS_QUERY":
        alerts.extend(detect_dns_threats(event))

    return alerts