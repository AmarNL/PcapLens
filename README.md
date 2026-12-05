# PcapLens

> **Status:** Early Scaffold / Planning

Focused `.pcap` / `.pcapng` triage tool for IoT devices and home network captures. Turns noisy packet captures into a clear summary of **cleartext HTTP, DNS queries, UPnP/MQTT/SSDP chatter, and TLS certificate anomalies**.

## Planned Features

- Fast `tshark`-backed extraction
- Cleartext HTTP & credential/token leak highlighting
- DNS destination & IoT protocol breakdown (MQTT, mDNS, SSDP, UPnP)
- Self-signed / weak TLS certificate summary
- Single-file HTML triage report

> **Authorized Use Only:** Intended for analyzing network captures from your own devices/lab or authorized audits.
