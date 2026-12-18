"""Dependency-free PCAP and PCAPNG summarizer used by NexSolve."""

from __future__ import annotations
import ipaddress
import math
import struct
from collections import Counter

MAX_CAPTURE_MB = 256
MAX_CAPTURE_BYTES = MAX_CAPTURE_MB * 1024 * 1024
MAX_CAPTURE_PACKETS = 500_000
MAX_TRACKED_FLOWS = 100_000
COMMON_PORTS = {21, 22, 23, 25, 445, 1433, 3306, 3389, 5900}


class PcapError(ValueError):
    pass


def _records(data):
    # Uploads are buffered as bytearray to avoid an extra full-size copy.
    # Convert only the four-byte signature before using it as a dict key.
    magic = bytes(data[:4])
    classic = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }
    if magic in classic:
        if len(data) < 24:
            raise PcapError("The PCAP header is incomplete.")
        endian, scale = classic[magic]
        link = struct.unpack_from(endian + "I", data, 20)[0]
        pos = 24
        while pos + 16 <= len(data):
            sec, frac, caplen, wirelen = struct.unpack_from(endian + "IIII", data, pos)
            pos += 16
            if caplen > len(data) - pos:
                raise PcapError("The capture ends inside a packet.")
            yield sec + frac * scale, memoryview(data)[pos:pos + caplen], link, wirelen
            pos += caplen
        if pos != len(data):
            raise PcapError("The capture has an incomplete packet header.")
        return

    if magic != b"\x0a\x0d\x0d\x0a":
        raise PcapError("Choose a valid .pcap or .pcapng file.")
    pos, endian, interfaces = 0, "<", []
    while pos + 12 <= len(data):
        is_shb = data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a"
        if is_shb:
            bom = data[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("The PCAPNG byte order is invalid.")
            interfaces = []
        kind = 0x0a0d0d0a if is_shb else struct.unpack_from(endian + "I", data, pos)[0]
        length = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if length < 12 or length > len(data) - pos:
            raise PcapError("The PCAPNG file has an invalid block length.")
        if struct.unpack_from(endian + "I", data, pos + length - 4)[0] != length:
            raise PcapError("The PCAPNG block trailer is invalid.")
        if kind == 1 and length >= 20:
            link = struct.unpack_from(endian + "H", data, pos + 8)[0]
            scale, shift, opt = 1e-6, 0, pos + 16
            end = pos + length - 4
            while opt + 4 <= end:
                code, size = struct.unpack_from(endian + "HH", data, opt)
                opt += 4
                if code == 0:
                    break
                if opt + size > end:
                    break
                if code == 9 and size:
                    res = data[opt]
                    scale = 1 / ((2 ** (res & 127)) if res & 128 else (10 ** res))
                elif code == 14 and size >= 8:
                    shift = struct.unpack_from(endian + "q", data, opt)[0]
                opt += (size + 3) & ~3
            interfaces.append((link, scale, shift))
        elif kind == 6 and length >= 32:
            iface, high, low, caplen, wirelen = struct.unpack_from(endian + "IIIII", data, pos + 8)
            if pos + 28 + caplen > pos + length - 4:
                raise PcapError("A PCAPNG packet length is invalid.")
            if iface >= len(interfaces):
                raise PcapError("A PCAPNG packet refers to an unknown interface.")
            link, scale, shift = interfaces[iface]
            tick = (high << 32) | low
            yield shift + tick * scale, memoryview(data)[pos + 28:pos + 28 + caplen], link, wirelen
        pos += length
    if pos != len(data):
        raise PcapError("The PCAPNG file ends inside a block.")


def _parse(frame, link):
    try:
        off = 0
        if link == 1:
            et, off = struct.unpack_from("!H", frame, 12)[0], 14
        elif link == 113:
            et, off = struct.unpack_from("!H", frame, 14)[0], 16
        elif link == 276:
            et, off = struct.unpack_from("!H", frame, 0)[0], 20
        elif link in (12, 101):
            et = 0x86dd if frame[0] >> 4 == 6 else 0x0800
        elif link in (228, 229):
            et = 0x0800 if link == 228 else 0x86dd
        else:
            return None
        while et in (0x8100, 0x88a8, 0x9100):
            et, off = struct.unpack_from("!H", frame, off + 2)[0], off + 4
        if et == 0x0800:
            if frame[off] >> 4 != 4:
                return None
            ihl = (frame[off] & 15) * 4
            src = str(ipaddress.ip_address(bytes(frame[off + 12:off + 16])))
            dst = str(ipaddress.ip_address(bytes(frame[off + 16:off + 20])))
            proto, trans = frame[off + 9], off + ihl
            if struct.unpack_from("!H", frame, off + 6)[0] & 0x1fff:
                proto, trans = 0, len(frame)
        elif et == 0x86dd:
            if frame[off] >> 4 != 6:
                return None
            src = str(ipaddress.ip_address(bytes(frame[off + 8:off + 24])))
            dst = str(ipaddress.ip_address(bytes(frame[off + 24:off + 40])))
            proto, trans = frame[off + 6], off + 40
            while proto in (0, 43, 44, 51, 60):
                nxt = frame[trans]
                size = 8 if proto == 44 else (frame[trans + 1] + 2) * 4 if proto == 51 else (frame[trans + 1] + 1) * 8
                proto, trans = nxt, trans + size
        else:
            return None
        name = "TCP" if proto == 6 else "UDP" if proto == 17 else "Other"
        sport = dport = None
        if name != "Other":
            sport, dport = struct.unpack_from("!HH", frame, trans)
        return {
            "src": src, "dst": dst, "protocol": name,
            "sport": sport, "dport": dport,
            "dns": sport == 53 or dport == 53,
            "common": sport in COMMON_PORTS or dport in COMMON_PORTS,
        }
    except (IndexError, struct.error, ValueError):
        return None


def analyze_pcap(data: bytes | bytearray, filename: str = "capture.pcap") -> dict:
    if not data:
        raise PcapError("The selected file is empty.")
    if len(data) > MAX_CAPTURE_BYTES:
        raise PcapError(f"Capture files must be {MAX_CAPTURE_MB} MB or smaller.")
    first, last, count = math.inf, -math.inf, 0
    for stamp, _frame, _link, _wire in _records(data):
        first, last, count = min(first, stamp), max(last, stamp), count + 1
        if count > MAX_CAPTURE_PACKETS:
            raise PcapError(f"Captures are limited to {MAX_CAPTURE_PACKETS:,} packets. Split the file and analyze a smaller section.")
    if not count:
        raise PcapError("No packet records were found.")

    duration, slots = max(0.0, last - first), 24
    bins = [{"i": i, "n": 0, "bytes": 0, "dst": set(), "dns": 0, "common": 0} for i in range(slots)]
    hosts, destinations, protocols, ports, flows = set(), set(), Counter(), Counter(), Counter()
    flow_details = {}
    ip_count = dns_queries = dns_responses = 0
    for stamp, frame, link, wire in _records(data):
        packet = _parse(frame, link)
        if packet is None:
            continue
        ip_count += 1
        hosts.update((packet["src"], packet["dst"]))
        destinations.add(packet["dst"])
        protocols[packet["protocol"]] += 1
        flow_key = (packet["src"], packet["dst"], packet["sport"], packet["dport"], packet["protocol"])
        if flow_key not in flow_details and len(flow_details) >= MAX_TRACKED_FLOWS:
            raise PcapError(f"This capture contains more than {MAX_TRACKED_FLOWS:,} unique flows. Split the file and analyze a smaller section.")
        flow = flow_details.setdefault(flow_key, {"packets": 0, "bytes": 0, "first": stamp, "last": stamp})
        flow["packets"] += 1
        flow["bytes"] += wire
        flow["first"] = min(flow["first"], stamp)
        flow["last"] = max(flow["last"], stamp)
        flows[flow_key] += 1
        slot = min(slots - 1, int((stamp - first) / duration * slots)) if duration else 0
        item = bins[slot]
        item["n"] += 1
        item["bytes"] += wire
        item["dst"].add(packet["dst"])
        if packet["dns"]:
            item["dns"] += 1
            dns_queries += packet["dport"] == 53
            dns_responses += packet["sport"] == 53
        item["common"] += packet["common"]
        for port in (packet["sport"], packet["dport"]):
            if port in COMMON_PORTS:
                ports[port] += 1
    if not ip_count:
        raise PcapError("No supported IP packets were found. Try an Ethernet or raw-IP capture.")

    active = [b for b in bins if b["n"]]
    max_n, max_dst = max(b["n"] for b in active), max(len(b["dst"]) for b in active)
    scores = []
    for b in bins:
        score = 0
        if b["n"]:
            score = min(30, len(b["dst"]) / max_dst * 30) + b["n"] / max_n * 35 + b["common"] / b["n"] * 20 + b["dns"] / b["n"] * 15
        scores.append(round(score))
    quarter = max(1, slots // 4)
    early = round(sum(scores[:quarter]) / quarter)
    late = round(sum(scores[-quarter:]) / quarter)
    delta = late - early
    direction = "Not enough time spread" if duration < 10 or len(active) < 3 else "Rising" if delta >= 8 else "Falling" if delta <= -8 else "Steady"
    # Linear trend through the 24 fixed windows gives a transparent, rough
    # extrapolation. It is intentionally labelled heuristic in the response.
    mean_x = (slots - 1) / 2
    mean_y = sum(scores) / slots
    denom = sum((i - mean_x) ** 2 for i in range(slots))
    slope = sum((i - mean_x) * (score - mean_y) for i, score in enumerate(scores)) / denom if denom else 0
    future = [] if direction == "Not enough time spread" else [max(0, min(100, round(late + slope * i))) for i in range(1, 6)]
    confidence = "Low" if len(active) < 6 or duration < 60 else "Moderate"
    forecast = [
        {
            "step": f"T+{i}",
            "estimated_pattern_score": score,
            "risk_band": "Elevated" if score >= 65 else "Watch" if score >= 35 else "Lower",
        }
        for i, score in enumerate(future, start=1)
    ]
    return {
        "engine": "NexSolve", "file_name": filename, "packet_count": count,
        "ip_packet_count": ip_count, "duration_seconds": round(duration),
        "host_count": len(hosts), "destination_count": len(destinations),
        "capture_start_epoch": first, "capture_end_epoch": last,
        "observed_ips": sorted(hosts),
        "top_flows": [
            {"source_ip": key[0], "destination_ip": key[1], "source_port": key[2], "destination_port": key[3],
             "protocol": key[4], "packet_count": value["packets"], "byte_count": value["bytes"],
             "first_seen_epoch": value["first"], "last_seen_epoch": value["last"]}
            for key, _count in flows.most_common(20)
            for value in [flow_details[key]]
        ],
        "dns_queries": dns_queries, "dns_responses": dns_responses,
        "protocols": {p: protocols[p] for p in ("TCP", "UDP", "Other")},
        "common_service_ports": [{"port": p, "packet_count": n} for p, n in ports.most_common(5)],
        "risk_direction": direction, "early_pattern_score": early,
        "late_pattern_score": late, "score_change": delta,
        "trend_estimate_next_5": future,
        "forecast": forecast,
        "forecast_confidence": confidence if future else "Insufficient data",
        "forecast_method": "Linear trend extrapolation over 24 fixed capture windows; exploratory heuristic, not a trained or validated attack predictor.",
        "time_series": [{"time_seconds": round(b["i"] / slots * duration), "packets": b["n"], "bytes": b["bytes"], "destinations": len(b["dst"]), "score": scores[b["i"]]} for b in bins],
        "method": "Compares relative packet volume, destination variety, DNS share, and selected common service ports across this capture.",
        "limitation": "This traffic-pattern indicator is not proof of an attack or a validated prediction.",
    }
