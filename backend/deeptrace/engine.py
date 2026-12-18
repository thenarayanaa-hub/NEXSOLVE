
"""Explainable event correlation and incident reconstruction for DeepTrace."""

import json
import re
from datetime import datetime, timezone, timedelta


CORRELATION_WINDOW_MINUTES = 10
PID_WINDOW_MINUTES = 2

SEVERITY_WEIGHTS = {
    "INFO": 0,
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 60,
    "CRITICAL": 85,
}


def parse_timestamp(value):
    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)


def process_value(event, field):
    value = event.get(field)

    if value is None:
        return None

    value = str(value).strip()
    return value or None


def raw_data(event):
    value = event.get("raw_event_data")

    if isinstance(value, dict):
        return value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            return {}

    return {}


def raw_value(event, *names):
    data = raw_data(event)

    for name in names:
        value = data.get(name)

        if value is not None and str(value).strip():
            return str(value).strip()

    return None


def process_guid(event):
    return raw_value(event, "ProcessGuid", "ProcessGUID")


def parent_process_guid(event):
    return raw_value(
        event,
        "ParentProcessGuid",
        "ParentProcessGUID",
    )


def event_number(event):
    value = event.get("sysmon_event_id")

    if value is not None:
        try:
            return int(value)
        except (ValueError, TypeError):
            pass

    event_type = str(event.get("event_type", ""))

    match = re.search(r"SYSMON_EVENT_(\d+)", event_type)

    return int(match.group(1)) if match else None


def process_identity(event):
    """Return a cautious fallback identity when GUID is unavailable."""

    pid = process_value(event, "process_id")
    image = process_value(event, "image")
    user = process_value(event, "user")

    if not pid:
        return None

    return (
        pid,
        image.lower() if image else None,
        user.lower() if user else None,
    )


def calculate_risk(events):
    if not events:
        return 0, "LOW"

    severities = [
        str(event.get("severity", "INFO")).upper()
        for event in events
    ]

    score = max(
        SEVERITY_WEIGHTS.get(severity, 0)
        for severity in severities
    )

    substantive = sum(
        severity != "INFO"
        for severity in severities
    )

    score = min(
        100,
        score + max(0, min(15, (substantive - 1) * 5)),
    )

    level = (
        "CRITICAL" if score >= 80
        else "HIGH" if score >= 55
        else "MEDIUM" if score >= 30
        else "LOW"
    )

    return score, level


def extract_ips(event):
    return {
        str(ip).strip()
        for ip in (
            event.get("source_ip"),
            event.get("destination_ip"),
        )
        if ip and str(ip).strip()
    }


def _connected_groups(events):
    """
    Build incidents using process identity and lifecycle evidence.

    Strong relationships:
      1. Same Sysmon ProcessGuid.
      2. Child ProcessGuid to ParentProcessGuid.
      3. Same fallback process identity.
      4. Parent PID with matching parent image.

    Events are never joined if the resulting incident exceeds
    the configured maximum time span.
    """

    ordered = sorted(
        events,
        key=lambda item: (
            parse_timestamp(item["timestamp"]),
            item.get("id") or 0,
        ),
    )

    count = len(ordered)

    if count == 0:
        return []

    parent = list(range(count))

    group_start = [
        parse_timestamp(event["timestamp"])
        for event in ordered
    ]

    group_end = list(group_start)

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]

        return index

    def union(left, right):
        root_left = find(left)
        root_right = find(right)

        if root_left == root_right:
            return True

        new_start = min(
            group_start[root_left],
            group_start[root_right],
        )

        new_end = max(
            group_end[root_left],
            group_end[root_right],
        )

        maximum_span = timedelta(
            minutes=CORRELATION_WINDOW_MINUTES
        )

        if new_end - new_start > maximum_span:
            return False

        parent[root_right] = root_left
        group_start[root_left] = new_start
        group_end[root_left] = new_end

        return True

    def within_window(previous, current, minutes):
        if previous is None:
            return False

        difference = (
            parse_timestamp(ordered[current]["timestamp"])
            - parse_timestamp(ordered[previous]["timestamp"])
        )

        return timedelta(0) <= difference <= timedelta(
            minutes=minutes
        )

    latest_by_guid = {}
    latest_by_pid = {}
    active_by_pid = {}

    for index, event in enumerate(ordered):
        pid = process_value(event, "process_id")
        ppid = process_value(event, "parent_process_id")

        guid = process_guid(event)
        parent_guid = parent_process_guid(event)

        identity = process_identity(event)

        image = process_value(event, "image")
        parent_image = process_value(event, "parent_image")

        number = event_number(event)

        # 1. Exact process GUID relationship.
        if guid:
            previous = latest_by_guid.get(guid)

            if previous is not None:
                if within_window(
                    previous,
                    index,
                    CORRELATION_WINDOW_MINUTES,
                ):
                    union(index, previous)

            latest_by_guid[guid] = index

        # 2. Parent GUID connects child activity to its parent.
        if parent_guid:
            previous_parent = latest_by_guid.get(parent_guid)

            if previous_parent is not None:
                if within_window(
                    previous_parent,
                    index,
                    CORRELATION_WINDOW_MINUTES,
                ):
                    union(index, previous_parent)

        # 3. PID fallback, only when exact GUID is unavailable.
        if identity and not guid:
            previous = latest_by_pid.get(identity)

            if previous is not None:
                if within_window(
                    previous,
                    index,
                    PID_WINDOW_MINUTES,
                ):
                    union(index, previous)

            latest_by_pid[identity] = index

        # 4. Parent PID relationship.
        # Match the parent image where available.
        if ppid:
            candidates = active_by_pid.get(ppid, [])

            for candidate in reversed(candidates):
                candidate_event = ordered[candidate]

                candidate_image = process_value(
                    candidate_event,
                    "image",
                )

                image_matches = (
                    not parent_image
                    or not candidate_image
                    or candidate_image.lower() == parent_image.lower()
                )

                if not image_matches:
                    continue

                if within_window(
                    candidate,
                    index,
                    PID_WINDOW_MINUTES,
                ):
                    union(index, candidate)

                break

        # 5. Track process lifecycle.
        # Event 1 = Process Create.
        # Event 5 = Process Terminate.
        if number == 1 and pid:
            active_by_pid.setdefault(pid, []).append(index)

        if number == 5 and pid:
            # Event 5 belongs to the process that terminated.
            # Close its active PID entry to reduce PID-reuse errors.
            active_by_pid.pop(pid, None)

    groups = {}

    for index, event in enumerate(ordered):
        root = find(index)
        groups.setdefault(root, []).append(event)

    return list(groups.values())


def build_incidents(events):
    if not events:
        return []

    incidents = []

    for group in _connected_groups(events):
        group = sorted(
            group,
            key=lambda item: (
                parse_timestamp(item["timestamp"]),
                item.get("id") or 0,
            ),
        )

        first_seen = parse_timestamp(group[0]["timestamp"])
        last_seen = parse_timestamp(group[-1]["timestamp"])

        score, level = calculate_risk(group)

        involved_ips = sorted({
            ip
            for event in group
            for ip in extract_ips(event)
        })

        process_ids = sorted({
            value
            for event in group
            for value in (
                process_value(event, "process_id"),
                process_value(event, "parent_process_id"),
            )
            if value
        })

        process_guids = sorted({
            value
            for event in group
            for value in (
                process_guid(event),
                parent_process_guid(event),
            )
            if value
        })

        reasons = []

        if len(group) > 1:
            reasons.append(
                f"{len(group)} events were reconstructed using "
                "process identity, lifecycle or parent-child relationships."
            )

        if process_guids:
            reasons.append(
                "Sysmon process GUID evidence: "
                + ", ".join(process_guids)
            )

        if process_ids:
            reasons.append(
                "Related process identifiers: "
                + ", ".join(process_ids)
            )

        if involved_ips:
            reasons.append(
                "Network indicators observed: "
                + ", ".join(involved_ips)
            )

        event_numbers = {
            event_number(event)
            for event in group
        }

        if 1 in event_numbers and 5 in event_numbers:
            reasons.append(
                "Process creation and termination evidence "
                "were observed in this incident."
            )

        strongest = max(
            (
                str(event.get("severity", "INFO")).upper()
                for event in group
            ),
            key=lambda value: SEVERITY_WEIGHTS.get(value, 0),
        )

        if strongest != "INFO":
            reasons.append(
                f"Strongest source severity: {strongest}. "
                "Review the underlying evidence before responding."
            )

        if len(group) == 1:
            reasons.append(
                "No sufficiently strong relationship with another "
                "event was found. Retained as an individual evidence record."
            )

        event_ids = [
            int(event["id"])
            for event in group
            if event.get("id") is not None
        ]

        incident_id = (
            f"INC-{min(event_ids)}"
            if event_ids
            else f"INC-{len(incidents) + 1}"
        )

        timeline = []

        for event in group:
            timeline.append({
                "event_id": event.get("id"),
                "timestamp": (
                    parse_timestamp(event["timestamp"])
                    .isoformat()
                    .replace("+00:00", "Z")
                ),
                "source": event.get("source", "Unknown"),
                "event_type": event.get("event_type", "Unknown"),
                "severity": str(
                    event.get("severity", "INFO")
                ).upper(),
                "message": event.get("message", ""),

                "source_ip": event.get("source_ip"),
                "destination_ip": event.get("destination_ip"),

                "sysmon_event_id": event.get("sysmon_event_id"),
                "sysmon_record_id": event.get("sysmon_record_id"),

                "process_id": event.get("process_id"),
                "parent_process_id": event.get("parent_process_id"),
                "process_guid": process_guid(event),
                "parent_process_guid": parent_process_guid(event),

                "user": event.get("user"),
                "image": event.get("image"),
                "command_line": event.get("command_line"),
                "parent_image": event.get("parent_image"),

                "destination_port": event.get("destination_port"),
                "protocol": event.get("protocol"),
                "query_name": event.get("query_name"),
                "target_filename": event.get("target_filename"),

                "evidence_sha256": event.get("evidence_sha256"),
            })

        incidents.append({
            "incident_id": incident_id,
            "event_count": len(group),
            "risk_score": score,
            "risk_level": level,
            "first_seen": (
                first_seen.isoformat().replace("+00:00", "Z")
            ),
            "last_seen": (
                last_seen.isoformat().replace("+00:00", "Z")
            ),
            "involved_ips": involved_ips,
            "related_process_ids": process_ids,
            "explanation": reasons,
            "timeline": timeline,
        })

    incidents.sort(
        key=lambda item: (
            item["risk_score"],
            item["last_seen"],
        ),
        reverse=True,
    )

    return incidents
