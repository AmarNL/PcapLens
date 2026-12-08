# PcapLens

> **Guide & Preview:** [amarnl.github.io/guides/pcaplens.html](https://amarnl.github.io/guides/pcaplens.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (Pure Python 3.12 stdlib, zero external dependencies)

Pure-Python `.pcap` and `.pcapng` triage tool for IoT and local network captures. Parses capture headers and Ethernet/IPv4/TCP/UDP frames without `tshark` to summarize DNS/mDNS queries, cleartext HTTP, TLS SNI hostnames, MQTT events, and UPnP/SSDP traffic.

## Features (v0.1.0)

- **Zero-dependency capture parsing:** Supports classic `.pcap` (LE/BE) and `.pcapng` (SHB/IDB/EPB/SPB)
- **Protocol & IoT triage:** Extracts DNS/mDNS queries, cleartext HTTP request/status lines, TLS ClientHello SNI, MQTT CONNECT/PUBLISH/SUBSCRIBE, and UPnP/SSDP discovery
- **Top talkers & counts:** Summarizes protocol breakdown and top IPv4 talkers
- **Output formats:** Human-readable text or structured JSON (`--format json`)

## Usage

```bash
# Analyze a capture file (text output)
python -m src.main analyze capture.pcap

# Analyze a .pcapng capture and save JSON report
python -m src.main analyze capture.pcapng --format json -o report.json
```

## Tests

```bash
python -m unittest discover -s tests
```

> **Authorized Use Only:** Intended for analyzing network captures from your own devices/lab or authorized audits.
