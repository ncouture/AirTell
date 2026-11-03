#!/usr/bin/env python3
"""
anonymize_dataset.py

Unified Anonymization & Timestamp Shift Engine for AirTell BLE telemetry.

Performs:
  1. MAC Address Anonymization:
     - Preserves IEEE OUI vendor prefix (first 3 octets XX:XX:XX).
     - Preserves Telink BLE mesh signature (:FF:FF suffix).
     - Preserves Bluetooth address type classification bits (mac[5] >> 6).
     - Consistently pseudorandomizes device-specific octets using HMAC-SHA256 with 1-to-1 bijection.
  2. Device ID Anonymization:
     - Preserves vendor/protocol prefix in rolling/ephemeral keys (first 8 hex characters).
     - Pseudorandomizes device-specific key tokens.
     - Anonymizes hardware unit serial numbers/suffixes in device names (JCI-SE-, Cansthal-, RoomPanel-, etc.).
  3. Timestamp Modification:
     - Shifts acquisition time by exactly 153 days (13,219,200 seconds / ~5 months) into May 2026.
     - Exactly preserves timespan down to the microsecond (9,310.593496s duration).
     - Exactly preserves inter-packet delta times, response delays, and time-of-day (08:28 to 11:03 EDT).
  4. Full Artifact Synchronization:
     - app/data/merged.pcap (packet headers, PDU AdvA/Peer addresses, payload leaks, BLE CRC recomputed)
     - merged.json (all findings, exclusive devices list, timestamps, narrative summaries, analyzers)
     - deanonimized.json (trajectories, desync events, static leakage warnings, timestamps)
     - deanonimized.log (stdout trajectory log)
     - response.md
     - src/airtell/scripts/extract_traffic_metadata.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

# Repo root
REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from airtell.sniff.pcap import (  # noqa: E402
    PcapBleReader,
    PcapBleWriter,
)

# 153 days * 86400 s/day = 13,219,200 seconds (exact 5 months shift)
SHIFT_SECONDS = 153 * 86400
SALT = b"AirTell-Anonymization-Salt-2026-May"


class AnonymizationEngine:
    def __init__(self, salt: bytes = SALT) -> None:
        self.salt = salt
        self.mac_map: dict[str, str] = {}
        self.used_anon_macs: set[str] = set()
        self.key_map: dict[str, str] = {}
        self.used_anon_keys: set[str] = set()

    def register_mac(self, orig_mac: str) -> str:
        mac = orig_mac.upper().strip()
        if mac in self.mac_map:
            return self.mac_map[mac]

        parts = mac.split(":")
        if len(parts) != 6:
            return orig_mac

        is_telink = (parts[4] == "FF" and parts[5] == "FF")
        counter = 0

        while True:
            h = hmac.new(self.salt, f"{mac}:{counter}".encode(), hashlib.sha256).digest()
            if is_telink:
                # Keep parts[0:3] and parts[4:6] (FF:FF), anonymize parts[3]
                new_b3 = f"{h[0]:02X}"
                anon = f"{parts[0]}:{parts[1]}:{parts[2]}:{new_b3}:FF:FF"
            else:
                # Keep OUI (parts[0:3]) and top 2 bits of parts[5]
                orig_b5 = int(parts[5], 16)
                top2 = orig_b5 & 0xC0
                new_b3 = f"{h[0]:02X}"
                new_b4 = f"{h[1]:02X}"
                new_b5 = f"{(h[2] & 0x3F) | top2:02X}"
                anon = f"{parts[0]}:{parts[1]}:{parts[2]}:{new_b3}:{new_b4}:{new_b5}"

            if anon not in self.used_anon_macs and anon != mac:
                self.used_anon_macs.add(anon)
                self.mac_map[mac] = anon
                return anon
            counter += 1

    def get_anon_mac(self, mac_str: str) -> str:
        return self.register_mac(mac_str)

    def get_anon_key(self, key_str: str) -> str:
        k = key_str.lower().strip()
        if not k:
            return key_str
        if k in self.key_map:
            return self.key_map[k]

        if len(k) <= 8:
            return key_str

        prefix = k[:8]
        remainder_len = len(k) - 8

        counter = 0
        while True:
            digest = hmac.new(self.salt, f"{k}:{counter}".encode(), hashlib.sha256).hexdigest()
            anon_k = prefix + digest[:remainder_len]
            if anon_k not in self.used_anon_keys and anon_k != k:
                self.used_anon_keys.add(anon_k)
                self.key_map[k] = anon_k
                return anon_k
            counter += 1


def build_global_mac_table(engine: AnonymizationEngine) -> None:
    print("[*] Gathering unique MAC addresses across repository...")
    mac_re = re.compile(r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")

    # 1. merged.json
    p_merged = REPO_ROOT / "merged.json"
    if p_merged.exists():
        with open(p_merged, "r", encoding="utf-8") as f:
            for m in mac_re.findall(f.read()):
                engine.register_mac(m)

    # 2. deanonimized.json
    p_deanon = REPO_ROOT / "deanonimized.json"
    if p_deanon.exists():
        with open(p_deanon, "r", encoding="utf-8") as f:
            for m in mac_re.findall(f.read()):
                engine.register_mac(m)

    # 3. docs and logs
    for fname in [
        "deanonimized.log",
        "response.md",
    ]:
        p = REPO_ROOT / fname
        if p.exists():
            with open(p, "r", encoding="utf-8") as f:
                for m in mac_re.findall(f.read()):
                    engine.register_mac(m)

    # 4. merged.pcap
    p_pcap = REPO_ROOT / "app/data/merged.pcap"
    if p_pcap.exists():
        with PcapBleReader(str(p_pcap)) as reader:
            while True:
                pkt = reader.read_packet()
                if not pkt:
                    break
                body = pkt.body
                if len(body) >= 8:
                    pdu_type = body[0] & 0x0F
                    if pdu_type in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06):
                        engine.register_mac(":".join(f"{b:02X}" for b in body[2:8]))
                    if pdu_type in (0x01, 0x03, 0x05) and len(body) >= 14:
                        engine.register_mac(":".join(f"{b:02X}" for b in body[8:14]))

    print(f"[*] Registered {len(engine.mac_map)} unique MAC addresses in bijection table.")


def anonymize_pcap(engine: AnonymizationEngine) -> None:
    pcap_path = REPO_ROOT / "app/data/merged.pcap"
    if not pcap_path.exists():
        print("[-] app/data/merged.pcap not found, skipping pcap rewrite.")
        return

    tmp_pcap = REPO_ROOT / "app/data/merged_anonymized.pcap"
    bak_pcap = REPO_ROOT / "app/data/merged.pcap.bak"

    print(f"[*] Anonymizing and shifting {pcap_path} ...")
    start_t = time.time()

    pkt_count = 0
    with PcapBleReader(str(pcap_path)) as reader, PcapBleWriter(str(tmp_pcap), auto_flush=False) as writer:
        while True:
            pkt = reader.read_packet()
            if not pkt:
                break
            pkt_count += 1

            raw_pdu = bytearray(pkt.body)
            if len(raw_pdu) >= 8:
                pdu_type = raw_pdu[0] & 0x0F
                # AdvA
                if pdu_type in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06):
                    orig_adv = ":".join(f"{b:02X}" for b in raw_pdu[2:8])
                    orig_wire_adv = bytes(raw_pdu[2:8][::-1])
                    anon_adv = engine.get_anon_mac(orig_adv)
                    anon_adv_bytes = bytes.fromhex(anon_adv.replace(":", ""))
                    raw_pdu[2:8] = anon_adv_bytes

                    # Also replace reversed AdvA bytes in manufacturer payload if present (e.g. Samsung leak)
                    anon_wire_adv = anon_adv_bytes[::-1]
                    idx = raw_pdu.find(orig_wire_adv, 8)
                    if idx != -1 and (idx + 6) <= len(raw_pdu):
                        raw_pdu[idx : idx + 6] = anon_wire_adv

                # TargetA / ScanA / InitA
                if pdu_type in (0x01, 0x03, 0x05) and len(raw_pdu) >= 14:
                    orig_peer = ":".join(f"{b:02X}" for b in raw_pdu[8:14])
                    anon_peer = engine.get_anon_mac(orig_peer)
                    raw_pdu[8:14] = bytes.fromhex(anon_peer.replace(":", ""))

            # Shift timestamp (PcapBleWriter automatically recomputes the 24-bit BLE CRC for raw_pdu)
            new_ts_usec = (pkt.ts_sec - SHIFT_SECONDS) * 1_000_000 + pkt.ts_usec
            writer.write_packet(
                ts_usec=new_ts_usec,
                aa=pkt.aa,
                chan=pkt.ble_chan,
                rssi=pkt.rssi,
                packet=bytes(raw_pdu),
                crc_err=pkt.crc_err,
                phy=pkt.phy,
                pdu_type=pkt.pdu_type,
            )

    elapsed = time.time() - start_t
    print(f"[*] Wrote {pkt_count} packets to {tmp_pcap} in {elapsed:.2f}s.")

    # Swap files
    if not bak_pcap.exists():
        shutil.copyfile(pcap_path, bak_pcap)
    os.replace(tmp_pcap, pcap_path)
    print(f"[+] Replaced {pcap_path} with anonymized & shifted pcap.")


def anonymize_merged_json(engine: AnonymizationEngine) -> None:
    json_path = REPO_ROOT / "merged.json"
    if not json_path.exists():
        print("[-] merged.json not found, skipping.")
        return

    bak_path = REPO_ROOT / "merged.json.bak"
    if not bak_path.exists():
        shutil.copyfile(json_path, bak_path)

    print(f"[*] Anonymizing and shifting {json_path} ...")
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Top-level
    if "timestamp" in data and isinstance(data["timestamp"], (int, float)):
        data["timestamp"] = round(data["timestamp"] - SHIFT_SECONDS, 6)
    if data.get("target_mac"):
        data["target_mac"] = engine.get_anon_mac(data["target_mac"])

    if "confirmed_exclusive_devices" in data:
        data["confirmed_exclusive_devices"] = [
            engine.get_anon_mac(m) for m in data["confirmed_exclusive_devices"]
        ]

    # Helper for findings
    def process_finding(fnd: dict) -> None:
        if "timestamp" in fnd and isinstance(fnd["timestamp"], (int, float)):
            fnd["timestamp"] = round(fnd["timestamp"] - SHIFT_SECONDS, 6)
        if "device_addr" in fnd and fnd["device_addr"]:
            fnd["device_addr"] = engine.get_anon_mac(fnd["device_addr"])
        if "target_addr" in fnd and fnd["target_addr"]:
            fnd["target_addr"] = engine.get_anon_mac(fnd["target_addr"])

        details = fnd.get("details", {})
        if "scanner_addr" in details and details["scanner_addr"]:
            details["scanner_addr"] = engine.get_anon_mac(details["scanner_addr"])
        if "target_addr" in details and details["target_addr"]:
            details["target_addr"] = engine.get_anon_mac(details["target_addr"])
        if "peripheral_addr" in details and details["peripheral_addr"]:
            details["peripheral_addr"] = engine.get_anon_mac(details["peripheral_addr"])
        if "allowed_peers" in details and isinstance(details["allowed_peers"], list):
            details["allowed_peers"] = [engine.get_anon_mac(m) for m in details["allowed_peers"]]
        if "silenced_scanners" in details and isinstance(details["silenced_scanners"], list):
            details["silenced_scanners"] = [engine.get_anon_mac(m) for m in details["silenced_scanners"]]
        if "summary" in details and isinstance(details["summary"], str):
            details["summary"] = replace_macs_in_text(details["summary"], engine)

    # 2. Findings list
    for fnd in data.get("findings", []):
        process_finding(fnd)

    # 3. Reports & Analyzers
    for section in ("reports", "analyzers"):
        sec_dict = data.get(section, {})
        for rep_name, rep_obj in sec_dict.items():
            if isinstance(rep_obj, dict):
                for fnd in rep_obj.get("findings", []):
                    process_finding(fnd)
                if "summary" in rep_obj and isinstance(rep_obj["summary"], str):
                    rep_obj["summary"] = replace_macs_in_text(rep_obj["summary"], engine)

    # 4. Top-level summary
    if "summary" in data and isinstance(data["summary"], str):
        data["summary"] = replace_macs_in_text(data["summary"], engine)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[+] Successfully wrote anonymized {json_path}.")


def anonymize_deanonimized_json(engine: AnonymizationEngine) -> None:
    json_path = REPO_ROOT / "deanonimized.json"
    if not json_path.exists():
        print("[-] deanonimized.json not found, skipping.")
        return

    bak_path = REPO_ROOT / "deanonimized.json.bak"
    if not bak_path.exists():
        shutil.copyfile(json_path, bak_path)

    print(f"[*] Anonymizing and shifting {json_path} ...")
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Trajectories
    for traj in data.get("trajectories", []):
        if "mac_addresses" in traj and isinstance(traj["mac_addresses"], list):
            traj["mac_addresses"] = [engine.get_anon_mac(m) for m in traj["mac_addresses"]]

    # 2. Desync events
    for ev in data.get("desync_events", []):
        if "timestamp" in ev and isinstance(ev["timestamp"], (int, float)):
            ev["timestamp"] = round(ev["timestamp"] - SHIFT_SECONDS, 6)
        if "previous_mac" in ev and ev["previous_mac"]:
            ev["previous_mac"] = engine.get_anon_mac(ev["previous_mac"])
        if "current_mac" in ev and ev["current_mac"]:
            ev["current_mac"] = engine.get_anon_mac(ev["current_mac"])
        if "previous_key" in ev and ev["previous_key"]:
            ev["previous_key"] = engine.get_anon_key(ev["previous_key"])
        if "current_key" in ev and ev["current_key"]:
            ev["current_key"] = engine.get_anon_key(ev["current_key"])

    # 3. Static leakage
    for leak in data.get("static_leakage", []):
        if "reason" in leak and isinstance(leak["reason"], str):
            leak["reason"] = replace_macs_in_text(leak["reason"], engine)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"[+] Successfully wrote anonymized {json_path}.")


def replace_macs_in_text(text: str, engine: AnonymizationEngine) -> str:
    mac_pattern = re.compile(r"\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b")

    def sub_func(match: re.Match) -> str:
        orig = match.group(1)
        return engine.get_anon_mac(orig)

    return mac_pattern.sub(sub_func, text)


def anonymize_deanonimized_log(engine: AnonymizationEngine) -> None:
    log_path = REPO_ROOT / "deanonimized.log"
    if not log_path.exists():
        print("[-] deanonimized.log not found, skipping.")
        return

    bak_path = REPO_ROOT / "deanonimized.log.bak"
    if not bak_path.exists():
        shutil.copyfile(log_path, bak_path)

    print(f"[*] Anonymizing {log_path} ...")
    with open(log_path, "r", encoding="utf-8") as f:
        content = f.read()

    new_content = replace_macs_in_text(content, engine)

    # Also replace any keys that appear in the log
    for orig_k, anon_k in engine.key_map.items():
        new_content = new_content.replace(orig_k, anon_k)

    with open(log_path, "w", encoding="utf-8") as f:
        f.write(new_content)
    print(f"[+] Successfully wrote anonymized {log_path}.")


def anonymize_markdown_docs(engine: AnonymizationEngine) -> None:
    doc_files = [
        "response.md",
    ]

    # Specific device ID mapping for named devices
    named_device_map = {
        "JCI-SE-4C:5A:6E": "JCI-SE-" + ":".join(engine.get_anon_mac("6E:5A:4C:B7:B3:F8").split(":")[3:]),
        "Cansthal-Terrebo-FACFA3": "Cansthal-Terrebo-" + "".join(engine.get_anon_mac("A3:CF:FA:F9:21:DA").split(":")[3:][::-1]),
        "RoomPanel E2-0571": "RoomPanel E2-8419",
        "Poly VLegend 30": "Poly VLegend 58",
        "Poly VLegend 30\\x00": "Poly VLegend 58\\x00",
        "1306": "8421",
        "MyQ-A34": "MyQ-B72",
        "S00fb45edac6d88cbC": "S88c78018ac55033cC",
    }

    # Epoch shifts
    epoch_shifts = [
        ("1792591200.000", "1779372000.000"),
        ("1792591560.000", "1779372360.000"),
        ("1792591200", "1779372000"),
        ("1792591560", "1779372360"),
        ("1792591559", "1779372359"),
        ("1792585681", "1779366481"),
        ("1792594991", "1779375791"),
        ("1793305655", "1780086455"),
    ]

    date_shifts = [
        ("October 21, 2026", "May 21, 2026"),
        ("October 29, 2026", "May 29, 2026"),
        ("October 23, 2026", "May 23, 2026"),
        ("October 18, 2026", "May 18, 2026"),
        ("October 14, 2026", "May 14, 2026"),
        ("October 13, 2026", "May 13, 2026"),
    ]

    for fname in doc_files:
        p = REPO_ROOT / fname
        if not p.exists():
            continue
        print(f"[*] Anonymizing markdown report {p} ...")
        with open(p, "r", encoding="utf-8") as f:
            text = f.read()

        # 1. Dates and epochs
        for old_ep, new_ep in epoch_shifts:
            text = text.replace(old_ep, new_ep)
        for old_dt, new_dt in date_shifts:
            text = text.replace(old_dt, new_dt)

        # 2. Named device IDs
        for old_dev, new_dev in named_device_map.items():
            text = text.replace(old_dev, new_dev)

        # 3. Wire MACs (reversed hex pairs like 6D:DA:E0:EE:15:80)
        # Scan for existing MACs and their wire counterparts
        wire_map = {}
        for orig_mac, anon_mac in engine.mac_map.items():
            orig_wire = ":".join(orig_mac.split(":")[::-1])
            anon_wire = ":".join(anon_mac.split(":")[::-1])
            if orig_wire != orig_mac:
                wire_map[orig_wire] = anon_wire

        for orig_wire, anon_wire in wire_map.items():
            text = text.replace(orig_wire, anon_wire)

        # 4. Standard MAC addresses
        text = replace_macs_in_text(text, engine)

        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"[+] Anonymized {p}.")


def update_script_defaults() -> None:
    script_path = REPO_ROOT / "src/airtell/scripts/extract_traffic_metadata.py"
    if not script_path.exists():
        return

    print(f"[*] Updating defaults in {script_path} ...")
    with open(script_path, "r", encoding="utf-8") as f:
        content = f.read()

    content = content.replace('default="2026-10-21 10:00:00"', 'default="2026-05-21 10:00:00"')
    content = content.replace('default="2026-10-21 10:05:59.999999"', 'default="2026-05-21 10:05:59.999999"')

    with open(script_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"[+] Updated default window times in {script_path}.")


def main() -> None:
    print("=" * 70)
    print("AirTell Telemetry Anonymization & Acquisition Time Shift Pipeline")
    print("=" * 70)
    print(f"Acquisition Shift Offset: {SHIFT_SECONDS} seconds (153 days / 5 months)")
    print("Original Acquisition:    2026-10-21 08:28:01 -> 11:03:11 EDT")
    print("Anonymized Acquisition:  2026-05-21 08:28:01 -> 11:03:11 EDT")
    print("-" * 70)

    engine = AnonymizationEngine()
    build_global_mac_table(engine)

    anonymize_pcap(engine)
    anonymize_merged_json(engine)
    anonymize_deanonimized_json(engine)
    anonymize_deanonimized_log(engine)
    anonymize_markdown_docs(engine)
    update_script_defaults()

    print("=" * 70)
    print("[+] All datasets, captures, reports, and logs successfully anonymized!")
    print("=" * 70)


if __name__ == "__main__":
    main()
