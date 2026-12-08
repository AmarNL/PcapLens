"""Unit tests for PcapLens."""

import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

from src.main import analyze_capture


def eth_ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00"
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    total_len = 20 + len(udp)
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + udp


def eth_ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\xff\xff\xff\xff\xff\xff\x00\x11\x22\x33\x44\x55\x08\x00"
    tcp = struct.pack(">HHIIHHHH", sport, dport, 1, 0, 5 << 12, 65535, 0, 0) + payload
    total_len = 20 + len(tcp)
    ip = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + tcp


def build_tls_client_hello(server_name: str) -> bytes:
    sni_bytes = server_name.encode("ascii")
    sni_ext_data = struct.pack(">HBH", len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    extensions = struct.pack(">HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    hello_body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack(">H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = struct.pack(">B", 1) + len(hello_body).to_bytes(3, "big") + hello_body
    return struct.pack(">BHH", 0x16, 0x0301, len(handshake)) + handshake


def build_pcap(frames: list[bytes]) -> bytes:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    out = bytearray(ghdr)
    for f in frames:
        out.extend(struct.pack("<IIII", 1700000000, 0, len(f), len(f)))
        out.extend(f)
    return bytes(out)


def build_pcapng(frames: list[bytes]) -> bytes:
    def block(btype: int, body: bytes) -> bytes:
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return struct.pack("<II", btype, total) + body + (b"\x00" * pad) + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epbs = b"".join(
        block(0x00000006, struct.pack("<IIIII", 0, 0, 0, len(f), len(f)) + f)
        for f in frames
    )
    return shb + idb + epbs


class PcapLensTests(unittest.TestCase):
    def test_pcap_dns_http_tls_mqtt_upnp(self) -> None:
        dns_payload = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x03iot\x05local\x00\x00\x01\x00\x01"
        f_dns = eth_ipv4_udp("192.168.1.10", "192.168.1.1", 55555, 53, dns_payload)
        f_http = eth_ipv4_tcp("192.168.1.10", "93.184.216.34", 55556, 80, b"GET /status HTTP/1.1\r\nHost: example.com\r\n\r\n")
        f_tls = eth_ipv4_tcp("192.168.1.10", "1.1.1.1", 55557, 443, build_tls_client_hello("api.iot.example"))
        f_mqtt = eth_ipv4_tcp("192.168.1.10", "192.168.1.2", 55558, 1883, b"\x30\x0e\x00\x0bsensor/temp22")
        f_ssdp = eth_ipv4_udp("192.168.1.10", "239.255.255.250", 55559, 1900, b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")

        with tempfile.TemporaryDirectory() as tmp:
            pcap_p = Path(tmp) / "sample.pcap"
            pcap_p.write_bytes(build_pcap([f_dns, f_http, f_tls, f_mqtt, f_ssdp]))
            summary = analyze_capture(pcap_p)
            self.assertEqual(summary.file_format, "pcap")
            self.assertEqual(summary.total_packets, 5)
            self.assertIn("iot.local", summary.dns_queries)
            self.assertIn("GET /status HTTP/1.1", summary.http_requests)
            self.assertIn("api.iot.example", summary.tls_sni)
            self.assertIn("PUBLISH sensor/temp", summary.mqtt_events)
            self.assertIn("M-SEARCH * HTTP/1.1", summary.upnp_ssdp)

            proc = subprocess.run(
                [sys.executable, "-m", "src.main", "analyze", str(pcap_p), "--format", "json"],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["version"], "0.1.0")
            self.assertEqual(payload["total_packets"], 5)

    def test_pcapng_parsing(self) -> None:
        f_http = eth_ipv4_tcp("10.0.0.5", "10.0.0.1", 40000, 80, b"POST /login HTTP/1.1\r\n\r\n")
        with tempfile.TemporaryDirectory() as tmp:
            ng_p = Path(tmp) / "sample.pcapng"
            ng_p.write_bytes(build_pcapng([f_http]))
            summary = analyze_capture(ng_p)
            self.assertEqual(summary.file_format, "pcapng")
            self.assertEqual(summary.total_packets, 1)
            self.assertIn("POST /login HTTP/1.1", summary.http_requests)

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PcapLens", proc.stdout)


if __name__ == "__main__":
    unittest.main()
