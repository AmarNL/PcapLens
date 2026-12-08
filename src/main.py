"""PcapLens — Pure-Python .pcap / .pcapng triage and protocol summary CLI."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import socket
import struct
import sys

VERSION = "0.1.0"

PCAP_LE_MAGIC = 0xD4C3B2A1
PCAP_BE_MAGIC = 0xA1B2C3D4
PCAP_LE_NS_MAGIC = 0x4D3CB2A1
PCAP_BE_NS_MAGIC = 0xA1B23C4D
PCAPNG_SHB_TYPE = 0x0A0D0D0A
PCAPNG_IDB_TYPE = 0x00000001
PCAPNG_SPB_TYPE = 0x00000003
PCAPNG_EPB_TYPE = 0x00000006

HTTP_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"HTTP/1.")


@dataclass
class CaptureSummary:
    path: str
    file_format: str
    total_packets: int = 0
    ipv4_packets: int = 0
    protocol_counts: dict[str, int] = field(default_factory=dict)
    top_talkers: list[dict[str, object]] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    http_requests: list[str] = field(default_factory=list)
    tls_sni: list[str] = field(default_factory=list)
    mqtt_events: list[str] = field(default_factory=list)
    upnp_ssdp: list[str] = field(default_factory=list)


def iter_pcap_packets(data: bytes) -> tuple[str, list[tuple[int, bytes]]]:
    """Parse classic .pcap or .pcapng bytes into (format_name, [(link_type, frame_bytes)])."""
    if len(data) < 24:
        raise ValueError("File too small to be a valid PCAP/PCAPNG capture.")

    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == PCAPNG_SHB_TYPE:
        return "pcapng", _parse_pcapng(data)

    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le in (PCAP_LE_MAGIC, PCAP_LE_NS_MAGIC):
        endian = "<"
    elif magic_be in (PCAP_BE_MAGIC, PCAP_BE_NS_MAGIC):
        endian = ">"
    elif magic_le == 0xA1B2C3D4 or magic_le == 0xA1B23C4D:
        endian = "<"
    elif magic_be == 0xD4C3B2A1 or magic_be == 0x4D3CB2A1:
        endian = ">"
    else:
        raise ValueError("Unrecognized PCAP/PCAPNG magic header.")

    _magic, _ver_maj, _ver_min, _thiszone, _sigfigs, _snaplen, link_type = struct.unpack_from(
        f"{endian}IHHiIII", data, 0
    )
    packets: list[tuple[int, bytes]] = []
    offset = 24
    while offset + 16 <= len(data):
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack_from(f"{endian}IIII", data, offset)
        offset += 16
        if offset + incl_len > len(data):
            break
        packets.append((link_type, data[offset : offset + incl_len]))
        offset += incl_len
    return "pcap", packets


def _parse_pcapng(data: bytes) -> list[tuple[int, bytes]]:
    """Parse PCAPNG blocks into [(link_type, frame_bytes)]."""
    packets: list[tuple[int, bytes]] = []
    endian = "<"
    link_types: list[int] = []
    offset = 0
    while offset + 12 <= len(data):
        block_type = struct.unpack_from(f"{endian}I", data, offset)[0]
        if block_type == PCAPNG_SHB_TYPE and offset + 12 <= len(data):
            bom_le = struct.unpack_from("<I", data, offset + 8)[0]
            endian = "<" if bom_le == 0x1A2B3C4D else ">"
        block_len = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
        if block_len < 12 or offset + block_len > len(data):
            break
        body = data[offset + 8 : offset + block_len - 4]
        if block_type == PCAPNG_SHB_TYPE:
            link_types = []
        elif block_type == PCAPNG_IDB_TYPE and len(body) >= 2:
            link_type = struct.unpack_from(f"{endian}H", body, 0)[0]
            link_types.append(link_type)
        elif block_type == PCAPNG_EPB_TYPE and len(body) >= 20:
            iface_id, _ts_hi, _ts_lo, cap_len, _orig_len = struct.unpack_from(f"{endian}IIIII", body, 0)
            frame = body[20 : 20 + cap_len]
            lt = link_types[iface_id] if iface_id < len(link_types) else 1
            packets.append((lt, frame))
        elif block_type == PCAPNG_SPB_TYPE and len(body) >= 4:
            frame = body[4:]
            lt = link_types[0] if link_types else 1
            packets.append((lt, frame))
        offset += block_len
    return packets


def parse_dns_qname(payload: bytes) -> str | None:
    """Extract first DNS question domain name from a UDP/TCP DNS payload."""
    if len(payload) < 13:
        return None
    qdcount = struct.unpack_from(">H", payload, 4)[0]
    if qdcount == 0:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            break
        pos += 1
        if pos + length > len(payload):
            return None
        labels.append(payload[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels) if labels else None


def parse_tls_sni(payload: bytes) -> str | None:
    """Extract SNI hostname from a TLS ClientHello record."""
    if len(payload) < 43 or payload[0] != 0x16:
        return None
    if payload[5] != 0x01:  # ClientHello
        return None
    pos = 5 + 4 + 2 + 32  # handshake header + version + random
    if pos >= len(payload):
        return None
    sess_len = payload[pos]
    pos += 1 + sess_len
    if pos + 2 > len(payload):
        return None
    cs_len = struct.unpack_from(">H", payload, pos)[0]
    pos += 2 + cs_len
    if pos >= len(payload):
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None
    ext_total = struct.unpack_from(">H", payload, pos)[0]
    pos += 2
    end = min(len(payload), pos + ext_total)
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack_from(">HH", payload, pos)
        pos += 4
        if ext_type == 0x0000 and pos + 5 <= end:
            _list_len, name_type, name_len = struct.unpack_from(">HBH", payload, pos)
            if name_type == 0 and pos + 5 + name_len <= end:
                return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace")
        pos += ext_len
    return None


def parse_mqtt_summary(payload: bytes) -> str | None:
    """Extract basic MQTT CONNECT/PUBLISH summary."""
    if len(payload) < 4:
        return None
    pkt_type = (payload[0] >> 4) & 0x0F
    if pkt_type == 1 and (b"MQTT" in payload[:12] or b"MQIsdp" in payload[:12]):
        return "CONNECT"
    if pkt_type == 3 and len(payload) >= 4:
        topic_len = struct.unpack_from(">H", payload, 2)[0]
        if 4 + topic_len <= len(payload):
            topic = payload[4 : 4 + topic_len].decode("utf-8", errors="replace")
            return f"PUBLISH {topic}"
    if pkt_type == 8:
        return "SUBSCRIBE"
    return None


def analyze_capture(path: Path) -> CaptureSummary:
    """Parse and summarize a .pcap or .pcapng file."""
    data = path.read_bytes()
    fmt, packets = iter_pcap_packets(data)
    summary = CaptureSummary(path=str(path), file_format=fmt, total_packets=len(packets))
    proto_counter: Counter[str] = Counter()
    talker_counter: Counter[str] = Counter()
    dns_seen: set[str] = set()
    http_seen: set[str] = set()
    sni_seen: set[str] = set()
    mqtt_seen: set[str] = set()
    upnp_seen: set[str] = set()

    for link_type, frame in packets:
        ip_offset = 0
        if link_type == 1:  # Ethernet
            if len(frame) < 14:
                continue
            ethertype = struct.unpack_from(">H", frame, 12)[0]
            ip_offset = 14
            if ethertype == 0x8100 and len(frame) >= 18:
                ethertype = struct.unpack_from(">H", frame, 16)[0]
                ip_offset = 18
            if ethertype != 0x0800:
                proto_counter[f"eth:0x{ethertype:04x}"] += 1
                continue
        elif link_type == 101:  # Raw IP
            ip_offset = 0
        else:
            continue

        if ip_offset + 20 > len(frame):
            continue
        ver_ihl = frame[ip_offset]
        if (ver_ihl >> 4) != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if ip_offset + ihl > len(frame):
            continue
        summary.ipv4_packets += 1
        ip_proto = frame[ip_offset + 9]
        src_ip = socket.inet_ntoa(frame[ip_offset + 12 : ip_offset + 16])
        dst_ip = socket.inet_ntoa(frame[ip_offset + 16 : ip_offset + 20])
        talker_counter[src_ip] += 1
        talker_counter[dst_ip] += 1

        l4 = frame[ip_offset + ihl :]
        if ip_proto == 6 and len(l4) >= 20:  # TCP
            proto_counter["TCP"] += 1
            sport, dport = struct.unpack_from(">HH", l4, 0)
            data_off = ((l4[12] >> 4) & 0x0F) * 4
            payload = l4[data_off:] if data_off <= len(l4) else b""
            if payload:
                if payload.startswith(HTTP_PREFIXES):
                    proto_counter["HTTP"] += 1
                    first_line = payload.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                    if first_line not in http_seen:
                        http_seen.add(first_line)
                        summary.http_requests.append(first_line)
                sni = parse_tls_sni(payload)
                if sni:
                    proto_counter["TLS"] += 1
                    if sni not in sni_seen:
                        sni_seen.add(sni)
                        summary.tls_sni.append(sni)
                if sport in (1883, 8883) or dport in (1883, 8883):
                    mqtt_ev = parse_mqtt_summary(payload)
                    if mqtt_ev:
                        proto_counter["MQTT"] += 1
                        if mqtt_ev not in mqtt_seen:
                            mqtt_seen.add(mqtt_ev)
                            summary.mqtt_events.append(mqtt_ev)
        elif ip_proto == 17 and len(l4) >= 8:  # UDP
            proto_counter["UDP"] += 1
            sport, dport = struct.unpack_from(">HH", l4, 0)
            payload = l4[8:]
            if sport in (53, 5353) or dport in (53, 5353):
                qname = parse_dns_qname(payload)
                proto_counter["mDNS" if 5353 in (sport, dport) else "DNS"] += 1
                if qname and qname not in dns_seen:
                    dns_seen.add(qname)
                    summary.dns_queries.append(qname)
            if sport == 1900 or dport == 1900 or b"urn:schemas-upnp-org" in payload:
                proto_counter["UPnP/SSDP"] += 1
                first_line = payload.split(b"\r\n", 1)[0].decode("ascii", errors="replace").strip()
                if first_line and first_line not in upnp_seen:
                    upnp_seen.add(first_line)
                    summary.upnp_ssdp.append(first_line)
        elif ip_proto == 1:
            proto_counter["ICMP"] += 1
        else:
            proto_counter[f"ip_proto:{ip_proto}"] += 1

    summary.protocol_counts = dict(proto_counter.most_common())
    summary.top_talkers = [
        {"ip": ip, "packets": cnt} for ip, cnt in talker_counter.most_common(10)
    ]
    return summary


def format_text_report(summary: CaptureSummary) -> str:
    lines = [
        f"PcapLens v{VERSION} — {summary.path} ({summary.file_format})",
        "=" * 60,
        f"Packets: {summary.total_packets} total | {summary.ipv4_packets} IPv4",
        f"Protocols: {summary.protocol_counts}",
        "Top Talkers:",
    ]
    for t in summary.top_talkers:
        lines.append(f"  - {t['ip']}: {t['packets']} packets")
    lines.append(f"DNS/mDNS Queries ({len(summary.dns_queries)}): {summary.dns_queries[:15]}")
    lines.append(f"HTTP Lines ({len(summary.http_requests)}): {summary.http_requests[:15]}")
    lines.append(f"TLS SNI ({len(summary.tls_sni)}): {summary.tls_sni[:15]}")
    lines.append(f"MQTT Events ({len(summary.mqtt_events)}): {summary.mqtt_events[:15]}")
    lines.append(f"UPnP/SSDP ({len(summary.upnp_ssdp)}): {summary.upnp_ssdp[:15]}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcaplens",
        description="PcapLens — Pure-Python .pcap / .pcapng triage and IoT protocol summary tool.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    an_p = subparsers.add_parser("analyze", help="Analyze a .pcap or .pcapng capture file.")
    an_p.add_argument("capture", help="Path to .pcap or .pcapng file.")
    an_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    an_p.add_argument("--output", "-o", help="Optional output file path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        cap_path = Path(args.capture)
        if not cap_path.is_file():
            print(f"Error: file not found: {cap_path}", file=sys.stderr)
            return 2
        try:
            summary = analyze_capture(cap_path)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            rendered = json.dumps({"version": VERSION, **asdict(summary)}, indent=2) + "\n"
        else:
            rendered = format_text_report(summary)

        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
