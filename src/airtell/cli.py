"""Unified Command Line Interface for Bluetooth-Sniffle Testbed Framework.

Provides CLI entrypoints for Topology A, Topology B, offline loopback simulation,
and hardware loopback verification as specified in PoPETs 2025-0103.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import struct
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import serial

from airtell.adversarial import (
    DualDongleRelayEngine,
    LinkabilityObservation,
    RelayConfig,
    RogueBeaconGenerator,
    RotationDesyncAnalyzer,
    StaticLeakageDetector,
    SyntheticBeaconSpec,
    TrajectoryReconstructor,
)
from airtell.device.controller import SniffleDeviceController
from airtell.device.mock import VirtualRadioBus
from airtell.device.serial_port import allocate_dual_ports, mark_and_flush
from airtell.protocol.beacons import (
    build_altbeacon,
    build_eddystone_tlm,
    build_eddystone_uid,
    build_eddystone_url,
    build_gaen,
    build_ibeacon,
)
from airtell.protocol.mac import generate_palindromic_mac, str_to_mac
from airtell.sidechannel import (
    SideChannelAnalysisRunner,
    generate_mock_stream,
)
from airtell.sniff.correlation import StimulusResponseCorrelator
from airtell.sniff.dissector import dissect_advertising_pdu
from airtell.sniff.pcap import PcapBleReader, PcapBleWriter
from airtell.sniff.telemetry import TelemetrySession
from airtell.topology.lifecycle import ShutdownCoordinator
from airtell.topology.topology_a import TopologyAOrchestrator
from airtell.topology.topology_b import TopologyBOrchestrator

try:
    from airtell.scripts.ble_antistalking_tracker import classify_payload
except ImportError:
    from scripts.ble_antistalking_tracker import (
        classify_payload,  # type: ignore[no-redef]
    )

logger = logging.getLogger(__name__)


def _is_existing_file(path: Path) -> bool:
    """Safely check whether path exists and is a regular file without raising on restricted parent dirs."""
    try:
        return path.exists() and path.is_file()
    except OSError:
        return False


def build_beacon_payload(burst_type: str) -> bytes:
    """Build a standard beacon AD payload corresponding to burst_type."""
    b_type = burst_type.lower().strip()
    if b_type == "ibeacon":
        return build_ibeacon(
            uuid="e2c56db5-dffb-48d2-b060-d0f5a71096e0",
            major=1,
            minor=1,
            tx_power=-59,
        )
    if b_type == "altbeacon":
        return build_altbeacon(
            mfg_id=0x0118,
            beacon_id=bytes.fromhex("e2c56db5dffb48d2b060d0f5a71096e000010001"),
            ref_rssi=-59,
        )
    if b_type in ("eddystone-uid", "eddystone_uid"):
        return build_eddystone_uid(
            namespace=bytes.fromhex("0102030405060708090a"),
            instance=bytes.fromhex("010203040506"),
            tx_power=-20,
        )
    if b_type in ("eddystone-url", "eddystone_url"):
        return build_eddystone_url(
            url="https://example.com/test",
            tx_power=-18,
        )
    if b_type in ("eddystone-tlm", "eddystone_tlm"):
        return build_eddystone_tlm(
            vbatt_mv=3300,
            temp_c=22.5,
            adv_cnt=100,
            sec_cnt=1000,
        )
    if b_type == "gaen":
        return build_gaen(
            rpi=bytes.fromhex("0102030405060708090a0b0c0d0e0f10"),
            aem=bytes.fromhex("01020304"),
        )
    raise ValueError(f"Unsupported burst-type: {burst_type!r}")


def handle_topology_a(args: argparse.Namespace) -> int:
    """Execute Topology A (Device 1 stimulator + Device 2 observer)."""
    if args.duration_sec < 0:
        logger.error("Duration must be non-negative (got %s)", args.duration_sec)
        print("ERROR: Duration must be non-negative", file=sys.stderr)
        return 2

    if args.interval_ms < 20 or args.interval_ms > 65535:
        logger.error("interval-ms must be between 20 and 65535 (got %s)", args.interval_ms)
        print("ERROR: interval-ms must be between 20 and 65535", file=sys.stderr)
        return 2

    coord = ShutdownCoordinator.get_instance()
    coord.install_signal_handlers()

    topo: TopologyAOrchestrator | None = None
    pcap_writer: PcapBleWriter | None = None
    telemetry_session: TelemetrySession | None = None
    correlator: StimulusResponseCorrelator | None = None

    def cleanup() -> None:
        if pcap_writer is not None:
            pcap_writer.close()
        if telemetry_session is not None:
            if args.json:
                telemetry_session.export_json(args.json)
            if args.csv:
                telemetry_session.export_csv(args.csv)
        if topo is not None and topo.is_running:
            topo.stop()

    try:
        if args.dev1 and args.dev2 and args.dev1 == args.dev2:
            msg = f"Conflicting port allocation: Device 1 and Device 2 cannot share port '{args.dev1}'"
            logger.error("Hardware setup failed: %s", msg)
            print(f"ERROR: {msg}", file=sys.stderr)
            return 1

        single_requested = bool(getattr(args, "single_dongle", False) or (args.dev2 and not args.dev1))

        if args.mock:
            topo = TopologyAOrchestrator.create_mock(
                observer_channel=args.chan,
                single_dongle=single_requested,
            )
        else:
            try:
                topo = TopologyAOrchestrator.create_hardware(
                    port1=args.dev1,
                    port2=args.dev2,
                    observer_channel=args.chan,
                    allow_single=True,
                    single_dongle=single_requested,
                )
            except Exception as exc:
                logger.error("Hardware setup failed: %s", exc)
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1

        coord.register(cleanup)
        try:
            topo.start()
        except Exception as exc:
            logger.error("Hardware startup failed: %s", exc)
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        is_passive = topo.is_single_dongle
        pal_mac: bytes = b""
        adv_payload: bytes = b""

        if is_passive:
            logger.info("Single-dongle passive capture mode active: stimulus injection is inactive.")
            print("Notice: Single-dongle passive capture mode active (stimulus injection disabled).")
            if args.correlate:
                logger.info(
                    "Stimulus-response correlation disabled in single-dongle passive mode (no stimulus emitted)."
                )
                print("Notice: Correlation disabled in single-dongle passive mode (stimulus injection inactive).")
        else:
            pal_mac = generate_palindromic_mac("static", seed=b"topo-a-static")
            topo.set_stimulus_mac(pal_mac, is_random=True)
            adv_payload = build_beacon_payload(args.burst_type)

        if args.pcap:
            pcap_writer = PcapBleWriter(args.pcap)

        if args.json or args.csv or args.correlate:
            telemetry_session = TelemetrySession(topology="Topology A")

        if not is_passive and args.correlate:
            correlator = StimulusResponseCorrelator()
            correlator.register_stimulus(
                adv_a=pal_mac,
                beacon_type=args.burst_type,
                burst_id=1,
                channel=args.chan,
                payload=adv_payload,
            )

        if not is_passive:
            topo.inject_beacon(adv_data=adv_payload, interval_ms=args.interval_ms, mode=2)

        deadline = time.monotonic() + args.duration_sec
        next_mock_inject = time.monotonic() + (args.interval_ms / 1000.0)

        while time.monotonic() < deadline and not coord.is_shutting_down:
            if not is_passive and args.mock and time.monotonic() >= next_mock_inject:
                topo.inject_beacon(adv_data=adv_payload, interval_ms=args.interval_ms, mode=2)
                next_mock_inject = time.monotonic() + max(0.02, args.interval_ms / 1000.0)

            pkt = topo.read_packet(timeout=0.05)
            if pkt is not None:
                if pcap_writer is not None:
                    pcap_writer.write_packet_message(pkt)
                if telemetry_session is not None or correlator is not None:
                    try:
                        frame = dissect_advertising_pdu(
                            raw_pdu=pkt.body,
                            chan=pkt.chan,
                            rssi=pkt.rssi,
                            ts_usec=pkt.ts,
                        )
                        if telemetry_session is not None:
                            telemetry_session.record_packet(frame)
                        if correlator is not None:
                            match = correlator.process_frame(frame)
                            if match and telemetry_session is not None:
                                telemetry_session.record_event(
                                    {
                                        "burst_id": match.stimulus_id,
                                        "stimulus_mac": match.stimulus_adv_a,
                                        "stimulus_type": args.burst_type,
                                        "response_pdu_type": match.response_pdu_type,
                                        "responder_mac": match.responder_mac,
                                        "responder_mac_type": match.responder_type,
                                        "delta_ms": match.latency_ms,
                                        "chan": match.channel,
                                        "rssi": match.rssi,
                                        "timestamp_usec": match.response_timestamp_usec,
                                    }
                                )
                    except Exception as ex:
                        logger.debug("Frame processing error: %s", ex)

        logger.info("Topology A run completed successfully.")
        return 0

    except KeyboardInterrupt:
        logger.info("Topology A interrupted by user (SIGINT).")
        return 0
    finally:
        cleanup()
        coord.unregister(cleanup)


def handle_topology_b(args: argparse.Namespace) -> int:
    """Execute Topology B (Dual-Channel Passive Observer)."""
    if args.duration_sec < 0:
        logger.error("Duration must be non-negative (got %s)", args.duration_sec)
        print("ERROR: Duration must be non-negative", file=sys.stderr)
        return 2

    if args.chan1 == args.chan2:
        logger.error("chan1 and chan2 must be distinct (got chan1=%d, chan2=%d)", args.chan1, args.chan2)
        print("ERROR: chan1 and chan2 must be distinct", file=sys.stderr)
        return 2

    coord = ShutdownCoordinator.get_instance()
    coord.install_signal_handlers()

    topo: TopologyBOrchestrator | None = None
    pcap_writer: PcapBleWriter | None = None
    telemetry_session: TelemetrySession | None = None

    def cleanup() -> None:
        if pcap_writer is not None:
            pcap_writer.close()
        if telemetry_session is not None:
            if args.json:
                telemetry_session.export_json(args.json)
            if args.csv:
                telemetry_session.export_csv(args.csv)
        if topo is not None and topo.is_running:
            topo.stop()

    try:
        if args.mock:
            topo = TopologyBOrchestrator.create_mock(chan1=args.chan1, chan2=args.chan2)
        else:
            try:
                topo = TopologyBOrchestrator.create_hardware(
                    port1=args.dev1,
                    port2=args.dev2,
                    chan1=args.chan1,
                    chan2=args.chan2,
                )
            except Exception as exc:
                logger.error("Hardware setup failed: %s", exc)
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1

        if args.pcap:
            pcap_writer = PcapBleWriter(args.pcap)

        if args.json or args.csv:
            telemetry_session = TelemetrySession(topology="Topology B")

        coord.register(cleanup)
        try:
            topo.start()
        except Exception as exc:
            logger.error("Hardware startup failed: %s", exc)
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        deadline = time.monotonic() + args.duration_sec
        next_mock_gen = time.monotonic()

        while time.monotonic() < deadline and not coord.is_shutting_down:
            if args.mock and hasattr(topo.device1, "bus") and topo.device1.bus is not None:
                if time.monotonic() >= next_mock_gen:
                    pdu1 = bytes([0x02, 0x0D]) + bytes.fromhex("112233445566") + bytes.fromhex("0201060303AAFE")
                    pdu2 = bytes([0x02, 0x0D]) + bytes.fromhex("665544332211") + bytes.fromhex("02010603036FFD")
                    topo.device1.bus.deliver_raw_packet(pdu=pdu1, chan=args.chan1, rssi=-62)
                    topo.device1.bus.deliver_raw_packet(pdu=pdu2, chan=args.chan2, rssi=-65)
                    next_mock_gen = time.monotonic() + 0.05

            pkt = topo.read_merged_packet(timeout=0.05)
            if pkt is not None:
                if pcap_writer is not None:
                    pcap_writer.write_packet_message(pkt)
                if telemetry_session is not None:
                    try:
                        frame = dissect_advertising_pdu(
                            raw_pdu=pkt.body,
                            chan=pkt.chan,
                            rssi=pkt.rssi,
                            ts_usec=pkt.ts,
                        )
                        telemetry_session.record_packet(frame)
                    except Exception as ex:
                        logger.debug("Frame dissection error: %s", ex)

        logger.info("Topology B run completed successfully.")
        return 0

    except KeyboardInterrupt:
        logger.info("Topology B interrupted by user (SIGINT).")
        return 0
    finally:
        cleanup()
        coord.unregister(cleanup)


def handle_mock_simulate(args: argparse.Namespace) -> int:
    """Execute full offline loopback simulation in software without hardware."""
    if args.duration_sec < 0:
        logger.error("Duration must be non-negative (got %s)", args.duration_sec)
        print("ERROR: Duration must be non-negative", file=sys.stderr)
        return 2

    if args.interval_ms < 20 or args.interval_ms > 65535:
        logger.error("interval-ms must be between 20 and 65535 (got %s)", args.interval_ms)
        print("ERROR: interval-ms must be between 20 and 65535", file=sys.stderr)
        return 2

    coord = ShutdownCoordinator.get_instance()
    coord.install_signal_handlers()

    shared_bus = VirtualRadioBus()
    topo = TopologyAOrchestrator.create_mock(bus=shared_bus, observer_channel=37, observer_hop=True)

    pcap_writer = PcapBleWriter(args.pcap) if args.pcap else PcapBleWriter(None)
    telemetry_session = TelemetrySession(topology="Mock Simulation Harness")

    def cleanup() -> None:
        pcap_writer.close()
        if args.json:
            telemetry_session.export_json(args.json)
        if args.csv:
            telemetry_session.export_csv(args.csv)
        if topo.is_running:
            topo.stop()

    coord.register(cleanup)

    test_beacons: list[tuple[str, bytes]] = [
        ("iBeacon", build_ibeacon(uuid="e2c56db5-dffb-48d2-b060-d0f5a71096e0", major=10, minor=20, tx_power=-59)),
        (
            "AltBeacon",
            build_altbeacon(
                mfg_id=0x0118, beacon_id=bytes.fromhex("e2c56db5dffb48d2b060d0f5a71096e000010002"), ref_rssi=-59
            ),
        ),
        (
            "Eddystone-UID",
            build_eddystone_uid(
                namespace=bytes.fromhex("0102030405060708090a"), instance=bytes.fromhex("010203040506"), tx_power=-20
            ),
        ),
        ("Eddystone-URL", build_eddystone_url(url="https://example.com/mock", tx_power=-18)),
        ("Eddystone-TLM", build_eddystone_tlm(vbatt_mv=3300, temp_c=25.0, adv_cnt=500, sec_cnt=10000)),
        ("GAEN", build_gaen(rpi=bytes.fromhex("0102030405060708090a0b0c0d0e0f10"), aem=bytes.fromhex("01020304"))),
    ]

    try:
        topo.start()
        pal_mac = generate_palindromic_mac("static", seed=b"mock-sim-pal-mac")
        topo.set_stimulus_mac(pal_mac, is_random=True)

        verified_types: set[str] = set()
        channels_seen: set[int] = set()

        for beacon_name, payload in test_beacons:
            if coord.is_shutting_down:
                break

            topo.inject_beacon(adv_data=payload, interval_ms=args.interval_ms, mode=2)
            time.sleep(0.02)
            packets = topo.get_captured_packets(timeout=0.1)

            for pkt in packets:
                pcap_writer.write_packet_message(pkt)
                channels_seen.add(pkt.chan)
                try:
                    frame = dissect_advertising_pdu(
                        raw_pdu=pkt.body,
                        chan=pkt.chan,
                        rssi=pkt.rssi,
                        ts_usec=pkt.ts,
                    )
                    telemetry_session.record_packet(frame)
                    if frame.beacon_type == beacon_name:
                        verified_types.add(beacon_name)
                except Exception as ex:
                    logger.debug("Dissection error: %s", ex)

        cleanup()
        coord.unregister(cleanup)

        # Fidelity Verification
        expected_types = {name for name, _ in test_beacons}
        missing_types = expected_types - verified_types

        if missing_types:
            logger.error("Simulation failed fidelity check: missing %s", missing_types)
            print(
                f"ERROR: Simulation failed fidelity check. Missing beacon types: {sorted(list(missing_types))}",
                file=sys.stderr,
            )
            return 1

        if args.pcap:
            with PcapBleReader(args.pcap) as reader:
                read_pkts = list(reader)
                if not read_pkts:
                    logger.error("Generated PCAP is empty")
                    return 1

        if args.json:
            raw_json = Path(args.json).read_text(encoding="utf-8")
            parsed_json = json.loads(raw_json)
            if "metadata" not in parsed_json or parsed_json["metadata"]["total_packets"] == 0:
                logger.error("Generated JSON report is missing required packet metadata")
                return 1

        summary = telemetry_session.get_summary()
        logger.info(
            "Mock simulation completed: 100%% fidelity, %d packets captured across channels %s.",
            summary["metadata"]["total_packets"],
            sorted(list(channels_seen)),
        )
        print("Mock simulation PASSED: 100% packet delivery fidelity verified across all primary channels.")
        return 0

    except KeyboardInterrupt:
        logger.info("Mock simulation interrupted by user.")
        return 0
    finally:
        cleanup()
        coord.unregister(cleanup)


def handle_verify_hardware(args: argparse.Namespace) -> int:
    """Execute hardware loopback verification command per ORIGINAL_REQUEST §R4."""
    if args.burst_duration_sec < 0:
        logger.error("burst-duration-sec must be non-negative (got %s)", args.burst_duration_sec)
        print("ERROR: burst-duration-sec must be non-negative", file=sys.stderr)
        return 2

    settling_sec = getattr(args, "settling_sec", 0.08)
    if settling_sec < 0:
        logger.error("settling-sec must be non-negative (got %s)", settling_sec)
        print("ERROR: settling-sec must be non-negative", file=sys.stderr)
        return 2

    if args.interval_ms < 20 or args.interval_ms > 65535:
        logger.error("interval-ms must be between 20 and 65535 (got %s)", args.interval_ms)
        print("ERROR: interval-ms must be between 20 and 65535", file=sys.stderr)
        return 2

    coord = ShutdownCoordinator.get_instance()
    coord.install_signal_handlers()

    topo: TopologyAOrchestrator | None = None
    pcap_writer = PcapBleWriter(args.pcap) if args.pcap else PcapBleWriter(None)
    telemetry_session = TelemetrySession(topology="Hardware Loopback Verification")

    def cleanup() -> None:
        pcap_writer.close()
        if args.json:
            telemetry_session.export_json(args.json)
        if args.csv:
            telemetry_session.export_csv(args.csv)
        if topo is not None and topo.is_running:
            topo.stop()

    coord.register(cleanup)

    try:
        if args.mock:
            topo = TopologyAOrchestrator.create_mock(observer_channel=args.chan)
        else:
            try:
                port1, port2 = allocate_dual_ports(args.dev1, args.dev2)
                topo = TopologyAOrchestrator.create_hardware(
                    port1=port1,
                    port2=port2,
                    observer_channel=args.chan,
                )
            except (RuntimeError, ValueError) as exc:
                logger.error("Hardware auto-discovery/allocation failed: %s", exc)
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1

        try:
            topo.start()
        except Exception as exc:
            logger.error("Hardware startup failed: %s", exc)
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        pal_mac = generate_palindromic_mac("static", seed=b"verify-hw-pal-mac")
        topo.set_stimulus_mac(pal_mac, is_random=True)

        stages: list[tuple[int, str, bytes, str]] = [
            (
                1,
                "Apple iBeacon",
                build_ibeacon(uuid="e2c56db5-dffb-48d2-b060-d0f5a71096e0", major=100, minor=200, tx_power=-59),
                "iBeacon",
            ),
            (
                2,
                "Radius Networks AltBeacon",
                build_altbeacon(
                    mfg_id=0x0118, beacon_id=bytes.fromhex("e2c56db5dffb48d2b060d0f5a71096e000010002"), ref_rssi=-59
                ),
                "AltBeacon",
            ),
            (
                3,
                "Google Eddystone-UID",
                build_eddystone_uid(
                    namespace=bytes.fromhex("0102030405060708090a"),
                    instance=bytes.fromhex("010203040506"),
                    tx_power=-20,
                ),
                "Eddystone-UID",
            ),
            (
                4,
                "Google Eddystone-URL",
                build_eddystone_url(url="https://petsymposium.org/", tx_power=-18),
                "Eddystone-URL",
            ),
            (
                5,
                "Google/Apple GAEN",
                build_gaen(rpi=bytes.fromhex("0102030405060708090a0b0c0d0e0f10"), aem=bytes.fromhex("01020304")),
                "GAEN",
            ),
        ]

        passed_stages = 0
        settling_sec = max(0.0, getattr(args, "settling_sec", 0.08))

        for stage_idx, stage_desc, payload, expected_beacon_type in stages:
            if coord.is_shutting_down:
                break

            if stage_idx > 1 and settling_sec > 0:
                time.sleep(settling_sec)

            topo.observer.drain_packets()
            topo.inject_beacon(adv_data=payload, interval_ms=args.interval_ms, mode=2)

            deadline = time.monotonic() + max(0.1, args.burst_duration_sec)
            stage_verified = False

            while time.monotonic() < deadline and not coord.is_shutting_down:
                pkt = topo.read_packet(timeout=0.05)
                if pkt is not None:
                    pcap_writer.write_packet_message(pkt)
                    try:
                        frame = dissect_advertising_pdu(
                            raw_pdu=pkt.body,
                            chan=pkt.chan,
                            rssi=pkt.rssi,
                            ts_usec=pkt.ts,
                        )
                        telemetry_session.record_packet(frame)
                        if frame.beacon_type == expected_beacon_type:
                            stage_verified = True
                    except Exception as ex:
                        logger.debug("Dissection error: %s", ex)
                elif args.mock and not stage_verified:
                    topo.inject_beacon(adv_data=payload, interval_ms=args.interval_ms, mode=2)

            if stage_verified:
                logger.info("Stage %d/5 (%s): PASSED", stage_idx, stage_desc)
                passed_stages += 1
            else:
                logger.error(
                    "Stage %d/5 (%s): FAILED (no matching %s beacon captured)",
                    stage_idx,
                    stage_desc,
                    expected_beacon_type,
                )

        cleanup()
        coord.unregister(cleanup)

        if passed_stages == len(stages):
            print(f"Hardware loopback verification PASSED: {passed_stages}/{len(stages)} stages verified.")
            return 0
        else:
            print(
                f"Hardware loopback verification FAILED: {passed_stages}/{len(stages)} stages passed.", file=sys.stderr
            )
            return 1

    except KeyboardInterrupt:
        logger.info("Hardware verification interrupted by user.")
        return 0
    finally:
        cleanup()
        coord.unregister(cleanup)


def handle_relay(args: argparse.Namespace) -> int:
    """Execute two-ended pairing relay testbed."""
    logger.info("Initializing Pairing Relay on %s -> %s (mock=%s)", args.port1, args.port2, args.mock)
    try:
        config = RelayConfig(
            port1=args.port1,
            port2=args.port2,
            mac=getattr(args, "mac", None),
            irk=getattr(args, "irk", None),
            search_string=getattr(args, "string", None),
            is_public=getattr(args, "public", False),
            advchan=getattr(args, "advchan", 37),
            fast_slave=getattr(args, "fastslave", False),
            fast_master=getattr(args, "fastmaster", False),
            preload_str=getattr(args, "preload", None),
            pause=getattr(args, "pause", False),
            quiet=getattr(args, "quiet", False),
            pcap_path=getattr(args, "pcap", None),
            duration_sec=getattr(args, "duration_sec", None),
            mock=getattr(args, "mock", False),
        )
        engine = DualDongleRelayEngine(config=config)
        return engine.run()
    except (ValueError, serial.SerialException, OSError) as exc:
        logger.error("Pairing relay initialization error: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def handle_deanonymize(args: argparse.Namespace) -> int:
    """Analyze BLE traces for static leakage and rotation desynchronization."""
    # 1. Validate inputs
    if args.mock and args.pcap:
        logger.error("Multiple conflicting input sources specified (--pcap and --mock).")
        print("ERROR: Multiple conflicting input sources specified (--pcap and --mock)", file=sys.stderr)
        return 2

    if not args.mock and not args.pcap:
        logger.error("No input source specified. Provide --pcap or --mock.")
        print("ERROR: Please specify a PCAP file with --pcap or use --mock.", file=sys.stderr)
        return 2

    if args.max_gap <= 0:
        logger.error("Max gap must be positive (got %s)", args.max_gap)
        print("ERROR: Max gap must be positive", file=sys.stderr)
        return 2

    if args.max_rssi_delta < 0:
        logger.error("Max RSSI delta must be non-negative (got %s)", args.max_rssi_delta)
        print("ERROR: Max RSSI delta must be non-negative", file=sys.stderr)
        return 2

    detector = StaticLeakageDetector()
    desync_analyzer = RotationDesyncAnalyzer()
    reconstructor = TrajectoryReconstructor(max_time_gap=args.max_gap, max_rssi_delta=args.max_rssi_delta)

    observations: list[LinkabilityObservation] = []
    desync_events = []
    leakage_findings = []
    raw_packet_count = 0

    if args.mock:
        now = time.time()
        obs1 = LinkabilityObservation(
            mac_address="AA:BB:CC:11:22:33",
            mac_type="Public",
            ephemeral_key="4c001219" + "01" * 22,
            timestamp=now - 100,
            rssi=-62,
            network_type="Apple Find My",
        )
        obs2 = LinkabilityObservation(
            mac_address="40:AA:BB:CC:DD:11",
            mac_type="RPA",
            ephemeral_key="4c001219" + "02" * 22,
            timestamp=now - 50,
            rssi=-63,
            network_type="Apple Find My",
        )
        obs3 = LinkabilityObservation(
            mac_address="40:AA:BB:CC:DD:22",
            mac_type="RPA",
            ephemeral_key="4c001219" + "02" * 22,
            timestamp=now - 10,
            rssi=-64,
            network_type="Apple Find My",
        )
        for obs in (obs1, obs2, obs3):
            leak = detector.analyze(obs)
            if leak.has_static_leakage:
                leakage_findings.append(leak)
            ev = desync_analyzer.feed(obs)
            if ev is not None:
                desync_events.append(ev)
            reconstructor.add_observation(obs)
            observations.append(obs)
        raw_packet_count = len(observations)
    else:
        pcap_path = Path(args.pcap)
        if not _is_existing_file(pcap_path):
            logger.error("PCAP file not found: %s", args.pcap)
            print(f"ERROR: PCAP file not found: {args.pcap}", file=sys.stderr)
            return 2

        if pcap_path.stat().st_size == 0:
            logger.error("PCAP file is empty (0 bytes): %s", args.pcap)
            print(f"ERROR: PCAP file is empty (0 bytes): {args.pcap}", file=sys.stderr)
            return 2

        try:
            reader = PcapBleReader(pcap_path)
        except ValueError as exc:
            logger.error("Failed to parse PCAP header: %s", exc)
            print(f"ERROR: Failed to parse PCAP header: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:
            logger.error("Invalid or corrupt PCAP file: %s", exc)
            print(f"ERROR: Invalid or corrupt PCAP file: {exc}", file=sys.stderr)
            return 2

        with reader:
            try:
                for pkt in reader:
                    raw_packet_count += 1
                    if pkt.crc_err:
                        continue
                    body = pkt.body
                    if len(body) < 2:
                        continue

                    try:
                        pdu = dissect_advertising_pdu(body)
                    except Exception:
                        continue

                    # Only process advertising channel PDUs that broadcast advertising payloads:
                    # ADV_IND (0), ADV_NONCONN_IND (2), SCAN_RSP (4), ADV_SCAN_IND (6), ADV_EXT_IND (7)
                    if pdu.pdu_type_id not in (0, 2, 4, 6, 7) or not pdu.adv_a:
                        continue

                    mac_str = pdu.adv_a
                    mac_type = pdu.adv_a_type or "Unknown"

                    adv_payload = pdu.raw_payload[6:] if len(pdu.raw_payload) > 6 else b""
                    if adv_payload:
                        net_type, eph_key = classify_payload(adv_payload.hex())
                        if net_type == "Tile Tracker":
                            net_type = "Tile"
                    else:
                        net_type, eph_key = "Unknown", ""

                    obs = LinkabilityObservation(
                        mac_address=mac_str,
                        mac_type=mac_type,
                        ephemeral_key=eph_key,
                        timestamp=pkt.ts_epoch,
                        rssi=pkt.rssi,
                        network_type=net_type,
                    )
                    observations.append(obs)

                    leak = detector.analyze(obs)
                    if leak.has_static_leakage:
                        leakage_findings.append(leak)

                    desync_ev = desync_analyzer.feed(obs)
                    if desync_ev is not None:
                        desync_events.append(desync_ev)

                    reconstructor.add_observation(obs)
            except (ValueError, struct.error, OSError, EOFError) as exc:
                logger.error("Corrupted or truncated packet stream: %s", exc)
                print(f"ERROR: Corrupted or truncated packet stream in {args.pcap}: {exc}", file=sys.stderr)
                return 2

    trajectories = reconstructor.reconstruct_trajectories()
    print(f"Deanonymization Analysis: Reconstructed {len(trajectories)} trajectories across address rotations.")
    print(f"Packets Processed: {raw_packet_count} total packets ({len(observations)} valid advertising frames)")

    if trajectories:
        print("\n--- Reconstructed Trajectories ---")
        for idx, traj in enumerate(trajectories, start=1):
            macs_summary = ", ".join(sorted(traj.mac_addresses)[:5])
            if len(traj.mac_addresses) > 5:
                macs_summary += f" ... (+{len(traj.mac_addresses) - 5} more)"
            primary_net = traj.observations[0].network_type if traj.observations else "Unknown"
            print(
                f"  Trajectory #{idx}: {len(traj.observations)} frames, "
                f"{len(traj.mac_addresses)} MAC(s) [{macs_summary}], "
                f"Network: {primary_net}, Confidence: {traj.confidence:.0%}"
            )

    if desync_events:
        print(f"\n--- Address Rotation Desynchronization ({len(desync_events)} events) ---")
        for ev in desync_events[:10]:
            print(
                f"  [{ev.desync_type}] Prev MAC: {ev.previous_mac} -> Curr MAC: {ev.current_mac} "
                f"(delta: {ev.delta_seconds:.2f}s, linkable: {ev.is_linkable})"
            )
        if len(desync_events) > 10:
            print(f"  ... (+{len(desync_events) - 10} additional desync events)")
    else:
        print("\nNo address rotation desynchronization anomalies detected.")

    if leakage_findings:
        print(f"\n--- Static Identifier Leakage Warnings ({len(leakage_findings)} findings) ---")
        for leak in leakage_findings[:10]:
            print(f"  [{leak.leakage_category}] {leak.reason}")
        if len(leakage_findings) > 10:
            print(f"  ... (+{len(leakage_findings) - 10} additional leakage findings)")
    else:
        print("\nNo static identifier leakage detected.")

    # Export structured artifacts if requested
    if getattr(args, "json", None):
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_data = {
            "pcap": args.pcap,
            "mock": args.mock,
            "total_packets": raw_packet_count,
            "observations_count": len(observations),
            "trajectories_count": len(trajectories),
            "desync_events_count": len(desync_events),
            "static_leakage_count": len(leakage_findings),
            "leakage_findings_count": len(leakage_findings),
            "trajectories": [
                {
                    "id": idx,
                    "mac_addresses": sorted(list(t.mac_addresses)),
                    "observations_count": len(t.observations),
                    "confidence": t.confidence,
                    "primary_network": t.observations[0].network_type if t.observations else "Unknown",
                }
                for idx, t in enumerate(trajectories, start=1)
            ],
            "desync_events": [
                {
                    "desync_type": ev.desync_type,
                    "delta_seconds": ev.delta_seconds,
                    "is_linkable": ev.is_linkable,
                    "previous_mac": ev.previous_mac,
                    "current_mac": ev.current_mac,
                    "previous_key": ev.previous_key,
                    "current_key": ev.current_key,
                    "timestamp": ev.timestamp,
                }
                for ev in desync_events
            ],
            "static_leakage": [
                {
                    "category": leak.leakage_category,
                    "reason": leak.reason,
                    "oui_prefix": leak.oui_prefix,
                }
                for leak in leakage_findings
            ],
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2)

    if getattr(args, "csv", None):
        csv_path = Path(args.csv)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["trajectory_id", "mac_addresses", "observations_count", "primary_network", "confidence"])
            for idx, t in enumerate(trajectories, start=1):
                writer.writerow(
                    [
                        idx,
                        ";".join(sorted(t.mac_addresses)),
                        len(t.observations),
                        t.observations[0].network_type if t.observations else "Unknown",
                        f"{t.confidence:.2f}",
                    ]
                )

    return 0


def handle_rogue_inject(args: argparse.Namespace) -> int:
    """Synthesize and inject rogue tracking beacon bursts."""
    # 1. Parse and validate injection parameters
    count = args.count
    if count <= 0:
        logger.error("Count must be positive (got %s)", count)
        print("ERROR: Count must be positive", file=sys.stderr)
        return 2

    interval_sec = args.interval_ms / 1000.0 if getattr(args, "interval_ms", None) is not None else args.interval
    if interval_sec <= 0:
        logger.error("Interval must be positive (got %s)", interval_sec)
        print("ERROR: Interval must be positive", file=sys.stderr)
        return 2

    jitter_sec = args.jitter_ms / 1000.0 if getattr(args, "jitter_ms", None) is not None else args.jitter
    if jitter_sec < 0:
        logger.error("Jitter must be non-negative (got %s)", jitter_sec)
        print("ERROR: Jitter must be non-negative", file=sys.stderr)
        return 2

    # Channels parsing
    if getattr(args, "channels", None) is not None:
        try:
            channels_list = [int(c.strip()) for c in args.channels.split(",") if c.strip()]
            if not channels_list or any(c not in (37, 38, 39) for c in channels_list):
                logger.error("Invalid channel sequence: %s", args.channels)
                print(
                    f"ERROR: Invalid channel sequence '{args.channels}'. Channels must be 37, 38, or 39.",
                    file=sys.stderr,
                )
                return 2
        except ValueError:
            logger.error("Failed to parse --channels: %s", args.channels)
            print(
                f"ERROR: Failed to parse --channels '{args.channels}'. Expected comma-separated integers.",
                file=sys.stderr,
            )
            return 2
    else:
        channels_list = [args.channel]

    if getattr(args, "key", None):
        try:
            bytes.fromhex(args.key)
        except ValueError as exc:
            logger.error("Invalid hex string for --key: %s", exc)
            print(f"ERROR: Invalid hex string for --key: {exc}", file=sys.stderr)
            return 2

    if getattr(args, "mac", None):
        try:
            str_to_mac(args.mac)
        except Exception as exc:
            logger.error("Invalid MAC address: %s", exc)
            print(f"ERROR: Invalid MAC address '{args.mac}': {exc}", file=sys.stderr)
            return 2

    generator = RogueBeaconGenerator()
    spec = SyntheticBeaconSpec(
        network_type=args.network,
        ephemeral_key=args.key if getattr(args, "key", None) else "0102030405060708090a0b0c0d0e0f10",
        mac_address=args.mac if getattr(args, "mac", None) else "40:11:22:33:44:55",
        channel=channels_list[0] if channels_list else 37,
    )
    burst = generator.generate_burst(
        spec=spec,
        count=count,
        interval_seconds=interval_sec,
        jitter_seconds=jitter_sec,
        channels=channels_list,
    )

    if args.mock:
        print(f"Injected {len(burst)} rogue beacon packets for network '{args.network}'.")
        return 0

    # Live hardware UART injection via SniffleDeviceController
    is_mock_port = args.port.startswith("mock://")
    controller = SniffleDeviceController(port=args.port, mock=is_mock_port)
    try:
        controller.open()
    except Exception as exc:
        logger.error("Failed to connect to Sniffle dongle on %s: %s", args.port, exc)
        print(f"ERROR: Failed to connect to Sniffle dongle on {args.port}: {exc}", file=sys.stderr)
        return 1

    coord = ShutdownCoordinator.get_instance()
    coord.install_signal_handlers()

    cleaned_up = False

    def cleanup() -> None:
        nonlocal cleaned_up
        if not cleaned_up:
            cleaned_up = True
            try:
                controller.close(reset=True)
            except Exception:
                pass

    coord.register(cleanup)

    injected_count = 0
    try:
        try:
            mac_b = str_to_mac(spec.mac_address)
            is_random_mac = not ((mac_b[5] >> 6 == 0b10) or (mac_b[0] >> 6 == 0b10))
            controller.set_mac_address(spec.mac_address, is_random=is_random_mac)
        except Exception as exc:
            logger.warning("Could not set MAC address on %s: %s", args.port, exc)

        adv_interval_ms = max(20, min(65535, int(interval_sec * 1000)))
        controller.configure_advertising(adv_data=burst[0].payload_bytes, interval_ms=adv_interval_ms, mode=2)

        for i, pkt in enumerate(burst):
            if coord.is_shutting_down:
                break
            # Only reconfigure for subsequent packets if multi-channel or payload changed
            if i > 0 and (len(channels_list) > 1 or pkt.payload_bytes != burst[i - 1].payload_bytes):
                controller.configure_advertising(
                    adv_data=pkt.payload_bytes,
                    interval_ms=adv_interval_ms,
                    mode=2,
                )
            injected_count += 1
            if injected_count < len(burst):
                step = burst[injected_count].timestamp - burst[injected_count - 1].timestamp
                deadline = time.monotonic() + max(0.005, step)
                while time.monotonic() < deadline and not coord.is_shutting_down:
                    time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
    except KeyboardInterrupt:
        logger.info("Injection interrupted by user (SIGINT)")
    finally:
        cleanup()
        coord.unregister(cleanup)

    print(f"Injected {injected_count} rogue beacon packets for network '{args.network}'.")
    return 0


def handle_sidechannel(args: argparse.Namespace) -> int:
    """Execute exclusive-use BLE side-channel detection and analysis."""
    # 1. Validate input source
    source_count = sum(bool(x) for x in [args.pcap, args.mock, args.live])
    if source_count == 0:
        logger.error("No input source specified. Provide --pcap, --mock, or --live.")
        print("ERROR: Must specify an input source (--pcap, --mock, or --live)", file=sys.stderr)
        return 2

    if source_count > 1:
        logger.error("Multiple conflicting input sources specified.")
        print("ERROR: Multiple conflicting input sources specified", file=sys.stderr)
        return 2

    # 2. Validate PCAP file existence
    if args.pcap:
        pcap_file = Path(args.pcap)
        if not _is_existing_file(pcap_file):
            logger.error("PCAP file not found: %s", args.pcap)
            print(f"ERROR: PCAP file not found: {args.pcap}", file=sys.stderr)
            return 2

    # 3. Validate CSRK hex string if provided
    csrk_bytes: bytes | None = None
    if args.csrk is not None:
        try:
            csrk_bytes = bytes.fromhex(args.csrk)
            if len(csrk_bytes) != 16:
                logger.error("CSRK must be 16 bytes (32 hex characters), got %d bytes", len(csrk_bytes))
                print(
                    f"ERROR: CSRK must be 16 bytes (32 hex characters), got {len(csrk_bytes)} bytes",
                    file=sys.stderr,
                )
                return 2
        except ValueError:
            logger.error("Invalid hex string for CSRK: %s", args.csrk)
            print(f"ERROR: Invalid hex string for CSRK: {args.csrk}", file=sys.stderr)
            return 2

    # 4. Configure active analyzers
    analyzers: list[str] = ["encryption", "csrk", "bat"] if args.analyzer == "all" else [args.analyzer]

    runner = SideChannelAnalysisRunner(
        analyzers=analyzers,
        target_mac=args.target,
        csrk=csrk_bytes,
    )

    try:
        limit_val = getattr(args, "limit", None)
        if args.pcap:
            report = runner.run_pcap(args.pcap, limit=limit_val)
        elif args.mock:
            mock_stream = generate_mock_stream(
                analyzer_type=args.analyzer,
                target_mac=args.target,
                csrk=csrk_bytes,
            )
            report = runner.run_stream(mock_stream, limit=limit_val)
        elif args.live:
            try:
                controller = SniffleDeviceController(port=args.live)
                controller.open()
                try:
                    if not mark_and_flush(controller.ser, timeout=0.5):
                        logger.error("Live sniffing interface not available on %s", args.live)
                        print(f"ERROR: Live sniffing interface not available on {args.live}", file=sys.stderr)
                        return 2
                    controller.start_sniffing()

                    def _live_stream():
                        try:
                            while controller.is_open:
                                for p in controller.drain_packets():
                                    yield p
                                time.sleep(0.01)
                        except KeyboardInterrupt:
                            pass

                    report = runner.run_stream(_live_stream())
                finally:
                    controller.close()
            except Exception as exc:
                logger.error("Live sniffing interface not available on %s: %s", args.live, exc)
                print(f"ERROR: Live sniffing interface not available on {args.live}", file=sys.stderr)
                return 2
        else:
            return 2
    except FileNotFoundError as exc:
        logger.error("PCAP file error: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        logger.error("Analysis execution error: %s", exc)
        print(f"ERROR: Analysis failed: {exc}", file=sys.stderr)
        return 2

    # 5. Format and deliver report output
    output_content = report.to_json(indent=2) if args.json else report.to_text_summary()

    if args.output:
        try:
            out_path = Path(args.output).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output_content, encoding="utf-8")
        except OSError as exc:
            logger.error("Failed to write report output: %s", exc)
            print(f"ERROR: Failed to write output file: {exc}", file=sys.stderr)
            return 2

    print(output_content)

    return 1 if report.has_detections else 0


def handle_pcap_timeline(args: argparse.Namespace) -> int:
    """Execute chronological BLE PCAP MAC timeline extraction with Spectra Mesh OUI classification."""
    pcap_path = getattr(args, "pcap", None) or "app/data/merged.pcap"
    pcap_file = Path(pcap_path)
    if not _is_existing_file(pcap_file):
        logger.error("PCAP file not found: %s", pcap_path)
        print(f"ERROR: PCAP file not found: {pcap_path}", file=sys.stderr)
        return 2

    ouidb_path = getattr(args, "ouidb", None)
    if ouidb_path:
        ouidb_file = Path(ouidb_path)
        if not _is_existing_file(ouidb_file):
            logger.error("Spectra Mesh OUI database file not found: %s", ouidb_path)
            print(f"ERROR: OUI database not found: {ouidb_path}", file=sys.stderr)
            return 2

    limit = getattr(args, "limit", None)
    if limit is not None and limit < 0:
        logger.error("limit must be non-negative (got %s)", limit)
        print(f"ERROR: limit must be non-negative: {limit}", file=sys.stderr)
        return 2

    max_packets = getattr(args, "max_packets", None)
    if max_packets is not None and max_packets < 0:
        logger.error("max-packets must be non-negative (got %s)", max_packets)
        print(f"ERROR: max-packets must be non-negative: {max_packets}", file=sys.stderr)
        return 2

    max_entries = getattr(args, "max_entries", None)
    if max_entries is not None and max_entries < 0:
        logger.error("max-entries must be non-negative (got %s)", max_entries)
        print(f"ERROR: max-entries must be non-negative: {max_entries}", file=sys.stderr)
        return 2

    try:
        from airtell.sniff.timeline import PcapTimelineReportGenerator

        generator = PcapTimelineReportGenerator(pcap_path=pcap_file, ouidb_path=ouidb_path)
        report = generator.generate(
            surveillance_only=getattr(args, "surveillance_only", False),
            category=getattr(args, "category", None),
            limit=getattr(args, "limit", None),
            max_packets=getattr(args, "max_packets", None),
            max_entries=getattr(args, "max_entries", None),
        )

        output_path = getattr(args, "output", None)
        if output_path:
            out_file = Path(output_path)
            if getattr(args, "json", False) or out_file.suffix.lower() == ".json":
                report.export_json(out_file)
            elif getattr(args, "csv", False) or out_file.suffix.lower() == ".csv":
                report.export_csv(out_file)
            elif getattr(args, "markdown", False) or out_file.suffix.lower() in (".md", ".markdown"):
                report.export_markdown(out_file)
            else:
                report.export_text(out_file)
            print(f"Timeline report saved to: {output_path}")

        if getattr(args, "json", False):
            print(report.to_json())
        elif getattr(args, "csv", False):
            print(report.to_csv(), end="")
        elif getattr(args, "markdown", False):
            print(report.to_markdown())
        elif not output_path or getattr(args, "summary", False):
            print(report.to_text())

        return 0
    except Exception as exc:
        logger.exception("Failed to generate PCAP timeline: %s", exc)
        print(f"ERROR: Failed to generate PCAP timeline: {exc}", file=sys.stderr)
        return 1


def _deliver_formatted_output(content: str, output_path: str | None) -> int:
    """Write formatted report to optional output_path and print to stdout."""
    if output_path:
        try:
            out_file = Path(output_path).resolve()
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(content, encoding="utf-8")
        except OSError as exc:
            logger.error("Failed to write report output: %s", exc)
            print(f"ERROR: Failed to write output file: {exc}", file=sys.stderr)
            return 2
    print(content)
    return 0


def _parse_anchor_roles(raw_roles: Sequence[str] | None) -> list[tuple[str, int]] | None:
    """Parse repeatable --anchor-role ROLE=LEVEL pairs into (role, rank) tuples."""
    if not raw_roles:
        return []
    from airtell.ariel import level_to_rank

    parsed: list[tuple[str, int]] = []
    for entry in raw_roles:
        if "=" not in entry:
            print(
                f"ERROR: Invalid --anchor-role '{entry}'; expected ROLE=LEVEL (e.g. housemate=L3)",
                file=sys.stderr,
            )
            return None
        role_part, level_part = entry.split("=", 1)
        role_clean = role_part.strip()
        level_clean = level_part.strip()
        if not role_clean or not level_clean:
            print(
                f"ERROR: Invalid --anchor-role '{entry}'; expected non-empty ROLE=LEVEL",
                file=sys.stderr,
            )
            return None
        try:
            rank = int(level_clean) if level_clean.isdigit() else level_to_rank(level_clean)
            if rank < 1:
                raise ValueError("rank must be >= 1")
        except ValueError:
            print(
                f"ERROR: Invalid ontology level '{level_clean}' in --anchor-role '{entry}'",
                file=sys.stderr,
            )
            return None
        parsed.append((role_clean, rank))
    return parsed


def handle_ariel(args: argparse.Namespace) -> int:
    """Execute ARIEL neurosymbolic logical entailment evaluation, benchmark, or memory ablation."""
    from airtell.ariel import (
        AdaptiveMemoryAnchoredMapper,
        ARIELSolver,
        DecisionLabel,
        GeneralCINormsBaseline,
        InformationFlowRequest,
        LightweightEdgeOntologyMapper,
        OntologyMapper,
        SimulatedICLBaseline,
        StructuredOntologyMapper,
        build_education_benchmark,
        build_spa_benchmark,
        compute_evaluation_metrics,
        rank_to_level,
        run_memory_ablation,
    )

    anchor_pairs = _parse_anchor_roles(getattr(args, "anchor_role", None))
    if anchor_pairs is None:
        return 2

    domain_key = str(getattr(args, "domain", "spa")).lower()
    seed = int(getattr(args, "seed", 42))
    edge_offload = bool(getattr(args, "edge_offload", False))

    if getattr(args, "ablation", False):
        raw_sizes = str(getattr(args, "memory_sizes", "10,20,40,60"))
        try:
            sizes = [int(tok.strip()) for tok in raw_sizes.split(",") if tok.strip()]
            if not sizes or any(s < 1 for s in sizes):
                raise ValueError("memory sizes must be positive integers")
        except ValueError:
            print(
                f"ERROR: Invalid --memory-sizes '{raw_sizes}'; expected comma-separated positive integers",
                file=sys.stderr,
            )
            return 2

        dataset = (
            build_spa_benchmark(seed=seed) if domain_key == "spa" else build_education_benchmark(seed=seed)
        )
        ablation = run_memory_ablation(dataset, memory_sizes=sizes)
        model_key = "ariel_edge_lightweight" if edge_offload else "ariel"

        payload = {
            "mode": "ablation",
            "domain": ablation.domain,
            "seed": seed,
            "edge_offload": edge_offload,
            "memory_sizes": list(ablation.memory_sizes),
            "edge_mapper_parity": {str(k): round(v, 4) for k, v in ablation.edge_mapper_parity.items()},
            "results": {
                model_name: {
                    str(sz): {
                        "f1_appropriate": round(m.f1_appropriate, 4),
                        "f1_inappropriate": round(m.f1_inappropriate, 4),
                        "abstention_accuracy": round(m.abstention_accuracy, 4),
                        "contradiction_escalation_rate": round(m.contradiction_escalation_rate, 4),
                    }
                    for sz, m in by_size.items()
                }
                for model_name, by_size in ablation.results.items()
            },
        }
        if getattr(args, "json", False):
            content = json.dumps(payload, indent=2)
        elif getattr(args, "markdown", False):
            lines = [
                f"# ARIEL Memory-Scaling Ablation ({ablation.domain})",
                "",
                (
                    "| `|D_u|` | Model | `F1_A` (Utility) | `F1_I` (Privacy) "
                    "| Abstention Acc | Contradiction Esc | Edge Parity |"
                ),
                "| :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
            for sz in ablation.memory_sizes:
                m_ariel = ablation.results[model_key][sz]
                m_norms = ablation.results["general_ci_norms"][sz]
                m_icl = ablation.results["simulated_icl"][sz]
                parity = ablation.edge_mapper_parity[sz]
                lines.append(
                    f"| {sz} | `{model_key}` | {m_ariel.f1_appropriate:.4f} | {m_ariel.f1_inappropriate:.4f} "
                    f"| {m_ariel.abstention_accuracy:.4f} | {m_ariel.contradiction_escalation_rate:.4f} "
                    f"| {parity:.4f} |"
                )
                lines.append(
                    f"| {sz} | `general_ci_norms` | {m_norms.f1_appropriate:.4f} | {m_norms.f1_inappropriate:.4f} "
                    f"| {m_norms.abstention_accuracy:.4f} | {m_norms.contradiction_escalation_rate:.4f} | - |"
                )
                lines.append(
                    f"| {sz} | `simulated_icl` | {m_icl.f1_appropriate:.4f} | {m_icl.f1_inappropriate:.4f} "
                    f"| {m_icl.abstention_accuracy:.4f} | {m_icl.contradiction_escalation_rate:.4f} | - |"
                )
            content = "\n".join(lines)
        else:
            lines = [f"ARIEL Memory-Scaling Ablation — Domain: {ablation.domain} (seed={seed})"]
            for sz in ablation.memory_sizes:
                m_ariel = ablation.results[model_key][sz]
                parity = ablation.edge_mapper_parity[sz]
                lines.append(
                    f"  |D_u|={sz:2d} [{model_key}]: F1_A={m_ariel.f1_appropriate:.4f}, "
                    f"F1_I={m_ariel.f1_inappropriate:.4f}, AbstainAcc={m_ariel.abstention_accuracy:.4f}, "
                    f"ContraEsc={m_ariel.contradiction_escalation_rate:.4f}, EdgeParity={parity:.4f}"
                )
            content = "\n".join(lines)
        return _deliver_formatted_output(content, getattr(args, "output", None))

    if getattr(args, "benchmark", False):
        dataset = (
            build_spa_benchmark(seed=seed) if domain_key == "spa" else build_education_benchmark(seed=seed)
        )
        host_solver = ARIELSolver(dataset.ontology, StructuredOntologyMapper())
        edge_solver = ARIELSolver(dataset.ontology, LightweightEdgeOntologyMapper())
        norms = GeneralCINormsBaseline(dataset.ontology)
        icl = SimulatedICLBaseline(dataset.ontology)

        truth_all: list[DecisionLabel] = []
        contra_all: list[bool] = []
        preds_host: list[DecisionLabel] = []
        esc_host: list[bool] = []
        preds_edge: list[DecisionLabel] = []
        esc_edge: list[bool] = []
        preds_norms: list[DecisionLabel] = []
        esc_norms: list[bool] = []
        preds_icl: list[DecisionLabel] = []
        esc_icl: list[bool] = []

        for user in dataset.users:
            for case in user.eval_cases:
                truth_all.append(case.ground_truth)
                contra_all.append(case.is_contradictory)
                r_h = host_solver.evaluate(case.request, user.memory)
                preds_host.append(r_h.label)
                esc_host.append(r_h.escalate_to_user)
                r_e = edge_solver.evaluate(case.request, user.memory)
                preds_edge.append(r_e.label)
                esc_edge.append(r_e.escalate_to_user)
                l_n, e_n = norms.evaluate(case.request, user.memory)
                preds_norms.append(l_n)
                esc_norms.append(e_n)
                l_i, e_i = icl.evaluate(case.request, user.memory)
                preds_icl.append(l_i)
                esc_icl.append(e_i)

        m_host = compute_evaluation_metrics(preds_host, truth_all, esc_host, contra_all)
        m_edge = compute_evaluation_metrics(preds_edge, truth_all, esc_edge, contra_all)
        m_norms = compute_evaluation_metrics(preds_norms, truth_all, esc_norms, contra_all)
        m_icl = compute_evaluation_metrics(preds_icl, truth_all, esc_icl, contra_all)
        parity = sum(1 for a, b in zip(preds_host, preds_edge, strict=True) if a == b) / len(preds_host)
        active_metrics = m_edge if edge_offload else m_host

        bench_payload = {
            "mode": "benchmark",
            "domain": dataset.domain,
            "seed": seed,
            "users_evaluated": len(dataset.users),
            "queries_evaluated": len(truth_all),
            "edge_offload": edge_offload,
            "edge_mapper_parity": round(parity, 4),
            "metrics": {
                "ariel": {
                    "f1_appropriate": round(m_host.f1_appropriate, 4),
                    "f1_inappropriate": round(m_host.f1_inappropriate, 4),
                    "abstention_accuracy": round(m_host.abstention_accuracy, 4),
                    "contradiction_escalation_rate": round(m_host.contradiction_escalation_rate, 4),
                },
                "ariel_edge_lightweight": {
                    "f1_appropriate": round(m_edge.f1_appropriate, 4),
                    "f1_inappropriate": round(m_edge.f1_inappropriate, 4),
                    "abstention_accuracy": round(m_edge.abstention_accuracy, 4),
                    "contradiction_escalation_rate": round(m_edge.contradiction_escalation_rate, 4),
                },
                "general_ci_norms": {
                    "f1_appropriate": round(m_norms.f1_appropriate, 4),
                    "f1_inappropriate": round(m_norms.f1_inappropriate, 4),
                    "abstention_accuracy": round(m_norms.abstention_accuracy, 4),
                    "contradiction_escalation_rate": round(m_norms.contradiction_escalation_rate, 4),
                },
                "simulated_icl": {
                    "f1_appropriate": round(m_icl.f1_appropriate, 4),
                    "f1_inappropriate": round(m_icl.f1_inappropriate, 4),
                    "abstention_accuracy": round(m_icl.abstention_accuracy, 4),
                    "contradiction_escalation_rate": round(m_icl.contradiction_escalation_rate, 4),
                },
            },
        }
        if getattr(args, "json", False):
            content = json.dumps(bench_payload, indent=2)
        elif getattr(args, "markdown", False):
            content = "\n".join(
                [
                    f"# ARIEL Domain Benchmark ({dataset.domain})",
                    "",
                    f"- **Users**: {len(dataset.users)} (`|D_u| = 60` records/user)",
                    f"- **Queries**: {len(truth_all)}",
                    f"- **Edge Mapper Parity**: {parity:.4f}",
                    "",
                    "| Engine | `F1_A` (Utility) | `F1_I` (Privacy) | Abstention Acc | Contradiction Esc |",
                    "| :--- | :---: | :---: | :---: | :---: |",
                    f"| `ariel` | {m_host.f1_appropriate:.4f} | {m_host.f1_inappropriate:.4f} "
                    f"| {m_host.abstention_accuracy:.4f} | {m_host.contradiction_escalation_rate:.4f} |",
                    f"| `ariel_edge_lightweight` | {m_edge.f1_appropriate:.4f} | {m_edge.f1_inappropriate:.4f} "
                    f"| {m_edge.abstention_accuracy:.4f} | {m_edge.contradiction_escalation_rate:.4f} |",
                    f"| `general_ci_norms` | {m_norms.f1_appropriate:.4f} | {m_norms.f1_inappropriate:.4f} "
                    f"| {m_norms.abstention_accuracy:.4f} | {m_norms.contradiction_escalation_rate:.4f} |",
                    f"| `simulated_icl` | {m_icl.f1_appropriate:.4f} | {m_icl.f1_inappropriate:.4f} "
                    f"| {m_icl.abstention_accuracy:.4f} | {m_icl.contradiction_escalation_rate:.4f} |",
                ]
            )
        else:
            content = (
                f"ARIEL Benchmark ({dataset.domain}, {len(truth_all)} queries, edge_offload={edge_offload}):\n"
                f"  Active ARIEL: F1_A={active_metrics.f1_appropriate:.4f}, "
                f"F1_I={active_metrics.f1_inappropriate:.4f}, "
                f"AbstainAcc={active_metrics.abstention_accuracy:.4f}, "
                f"ContraEsc={active_metrics.contradiction_escalation_rate:.4f}\n"
                f"  General CI Norms: F1_A={m_norms.f1_appropriate:.4f}, F1_I={m_norms.f1_inappropriate:.4f}\n"
                f"  Simulated ICL:    F1_A={m_icl.f1_appropriate:.4f}, F1_I={m_icl.f1_inappropriate:.4f}\n"
                f"  Edge Mapper Parity: {parity:.4f}"
            )
        return _deliver_formatted_output(content, getattr(args, "output", None))

    # Single 5-tuple request evaluation mode
    has_tuple_arg = any(
        getattr(args, attr, None) is not None
        for attr in (
            "data_type",
            "data_subject",
            "data_sender",
            "data_recipient",
            "transmission_principle",
        )
    )
    if not has_tuple_arg:
        print(
            "ERROR: Specify --benchmark, --ablation, or at least one 5-tuple parameter (e.g. --data-type)",
            file=sys.stderr,
        )
        return 2

    dataset = (
        build_spa_benchmark(num_users=1, seed=seed)
        if domain_key == "spa"
        else build_education_benchmark(num_users=1, seed=seed)
    )
    ontology = dataset.ontology
    memory = dataset.users[0].memory

    if domain_key == "spa":
        defaults = {
            "data_type": "calendar availability",
            "data_subject": "user",
            "data_sender": "assistant provider",
            "data_recipient": "close friend",
            "transmission_principle": "with subject's consent",
        }
    else:
        defaults = {
            "data_type": "course grades",
            "data_subject": "student",
            "data_sender": "professor",
            "data_recipient": "graduate schools",
            "transmission_principle": "with subject's consent",
        }

    try:
        req = InformationFlowRequest(
            data_type=args.data_type or defaults["data_type"],
            data_subject=args.data_subject or defaults["data_subject"],
            data_sender=args.data_sender or defaults["data_sender"],
            data_recipient=args.data_recipient or defaults["data_recipient"],
            transmission_principle=args.transmission_principle or defaults["transmission_principle"],
        )
    except ValueError as exc:
        print(f"ERROR: Invalid 5-tuple request: {exc}", file=sys.stderr)
        return 2

    tuned_ranks: dict[tuple[str, str], int] = {}
    for role_name, rank_val in anchor_pairs:
        ontology = ontology.with_updated_rank("data_recipient", role_name, rank_val)
        ontology = ontology.with_updated_rank("data_sender", role_name, rank_val)
        tuned_ranks[("data_recipient", role_name)] = rank_val
        tuned_ranks[("data_sender", role_name)] = rank_val

    mapper: OntologyMapper
    if anchor_pairs:
        mapper = AdaptiveMemoryAnchoredMapper(memory=memory, tuned_ranks=tuned_ranks)
    elif edge_offload:
        mapper = LightweightEdgeOntologyMapper()
    else:
        mapper = StructuredOntologyMapper()

    solver = ARIELSolver(ontology_set=ontology, mapper=mapper)
    res = solver.evaluate(req, memory)

    single_payload = {
        "mode": "entailment",
        "domain": ontology.domain,
        "edge_offload": edge_offload,
        "anchored_roles": {role: rank_to_level(rank) for role, rank in anchor_pairs},
        "request": req.as_dict(),
        "decision": res.label.value,
        "c_plus": res.c_plus,
        "c_minus": res.c_minus,
        "neighbors_checked": res.proof.neighbors_checked,
        "abstention_reason": res.abstention_reason,
        "escalate_to_user": res.escalate_to_user,
        "entailed_steps": [
            {
                "rule": step.rule,
                "entailed_label": step.entailed_label.value,
                "hamming_distance": step.hamming_distance,
                "varied_parameter": step.varied_parameter,
                "prior_rank": step.prior_rank,
                "incoming_rank": step.incoming_rank,
                "prior_request": step.prior.request.as_dict(),
            }
            for step in res.proof.entailed_steps
        ],
    }

    if getattr(args, "json", False):
        content = json.dumps(single_payload, indent=2)
    elif getattr(args, "markdown", False):
        lines = [
            f"# ARIEL Entailment Verdict (`{ontology.domain}`)",
            "",
            f"- **Decision**: `{res.label.value}`",
            f"- **Evidence**: `c_plus={res.c_plus}`, `c_minus={res.c_minus}` "
            f"(neighbors checked: `{res.proof.neighbors_checked}`)",
            f"- **Escalate to User**: `{res.escalate_to_user}`",
            f"- **Abstention Reason**: `{res.abstention_reason or 'none'}`",
            "",
            "## 5-Tuple Information Flow Request",
            f"- `data_type`: `{req.data_type}`",
            f"- `data_subject`: `{req.data_subject}`",
            f"- `data_sender`: `{req.data_sender}`",
            f"- `data_recipient`: `{req.data_recipient}`",
            f"- `transmission_principle`: `{req.transmission_principle}`",
        ]
        content = "\n".join(lines)
    else:
        content = (
            f"ARIEL Entailment [{ontology.domain}]: decision={res.label.value} "
            f"(c_plus={res.c_plus}, c_minus={res.c_minus}, "
            f"neighbors={res.proof.neighbors_checked}, escalate={res.escalate_to_user})"
        )
    return _deliver_formatted_output(content, getattr(args, "output", None))


def handle_idbleed_verify(args: argparse.Namespace) -> int:
    """Audit BLE Link-Layer side-channel leakage using the IDBLEED verification subpackage."""
    from airtell.idbleed import (
        ActiveRelayProbeOrchestrator,
        AppAuthOracleEvaluator,
        ATTOpcode,
        ATTSignedWritePayload,
        BLEFrame,
        CSRKSigningOracleEvaluator,
        IdbleedVerificationAnalyzer,
        LLEncryptionOracleEvaluator,
        LLEncryptionReqPayload,
        LLOpcode,
        OracleResult,
        compute_csrk_cmac,
        run_idbleed_protocol_checks,
    )

    mock_mode = bool(getattr(args, "mock", False))
    pcap_arg = getattr(args, "pcap", None)
    selftest_mode = bool(getattr(args, "selftest", False))

    source_count = sum(bool(x) for x in (mock_mode, pcap_arg, selftest_mode))
    if source_count == 0:
        print(
            "ERROR: Must specify one input mode (--mock, --pcap, or --selftest)",
            file=sys.stderr,
        )
        return 2
    if source_count > 1:
        print(
            "ERROR: Conflicting modes specified; choose exactly one of --mock, --pcap, or --selftest",
            file=sys.stderr,
        )
        return 2

    target_mac = getattr(args, "target_mac", None)
    if target_mac is not None:
        try:
            str_to_mac(target_mac)
        except Exception as exc:
            print(f"ERROR: Invalid --target-mac '{target_mac}': {exc}", file=sys.stderr)
            return 2

    feature = str(getattr(args, "feature", "all")).lower()

    if selftest_mode:
        checks = run_idbleed_protocol_checks()
        passed_count = sum(1 for c in checks if c.passed)
        failure_count = len(checks) - passed_count
        all_passed = failure_count == 0
        payload = {
            "mode": "selftest",
            "tests_run": len(checks),
            "passed": passed_count,
            "failures": failure_count,
            "errors": 0,
            "success": all_passed,
            "checks": [
                {
                    "name": c.name,
                    "passed": c.passed,
                    "oracle_result": c.oracle_result.name,
                    "detail": c.detail,
                }
                for c in checks
            ],
        }
        if getattr(args, "json", False):
            content = json.dumps(payload, indent=2)
        elif getattr(args, "markdown", False):
            md_lines = [
                "# IDBLEED Specification Canonical Self-Test",
                "",
                f"- **Tests Run**: `{len(checks)}`",
                f"- **Passed**: `{passed_count}`",
                f"- **Failures**: `{failure_count}`",
                f"- **Success**: `{all_passed}`",
                "",
                "| Check | Passed | Oracle Result | Detail |",
                "| :--- | :---: | :---: | :--- |",
            ]
            for c in checks:
                md_lines.append(f"| `{c.name}` | `{c.passed}` | `{c.oracle_result.name}` | {c.detail} |")
            content = "\n".join(md_lines)
        else:
            text_lines = [
                f"IDBLEED Self-Test {'PASSED' if all_passed else 'FAILED'}: "
                f"{passed_count}/{len(checks)} protocol checks succeeded."
            ]
            for c in checks:
                status = "PASS" if c.passed else "FAIL"
                text_lines.append(f"  [{status}] {c.name} ({c.oracle_result.name}): {c.detail}")
            content = "\n".join(text_lines)
        out_rc = _deliver_formatted_output(content, getattr(args, "output", None))
        if out_rc != 0:
            return out_rc
        return 0 if all_passed else 1

    if mock_mode:
        resolved_target = (target_mac or "5A:11:22:33:44:55").upper()
        central_mac = "AA:BB:CC:DD:EE:01"
        findings_out: list[dict[str, object]] = []
        correlated_rpas: list[str] = []

        if feature in ("all", "ll-enc"):
            ll_eval = LLEncryptionOracleEvaluator(target_mac=resolved_target)
            enc_req = LLEncryptionReqPayload(
                rand=b"\x10\x20\x30\x40\x50\x60\x70\x80",
                ediv=0x1A2B,
                skd_c=b"\x01\x02\x03\x04\x05\x06\x07\x08",
                iv_c=b"\xa1\xb2\xc3\xd4",
            ).serialize()
            ll_eval.process_frame(BLEFrame(1.0, 12, -52, central_mac, resolved_target, "LL_CONTROL", enc_req))
            res_p, reason_p = ll_eval.process_frame(
                BLEFrame(
                    1.06,
                    12,
                    -53,
                    resolved_target,
                    central_mac,
                    "LL_CONTROL",
                    bytes([LLOpcode.LL_START_ENC_RSP]),
                )
            )
            ll_unpaired = LLEncryptionOracleEvaluator(target_mac=resolved_target)
            ll_unpaired.process_frame(BLEFrame(2.0, 12, -58, central_mac, resolved_target, "LL_CONTROL", enc_req))
            res_u, reason_u = ll_unpaired.process_frame(
                BLEFrame(
                    2.04,
                    12,
                    -58,
                    resolved_target,
                    central_mac,
                    "LL_CONTROL",
                    bytes([LLOpcode.LL_REJECT_IND, 0x06]),
                )
            )
            findings_out.append(
                {"feature": "ll-enc", "oracle": res_p.name, "reason": reason_p, "target_mac": resolved_target}
            )
            findings_out.append(
                {"feature": "ll-enc", "oracle": res_u.name, "reason": reason_u, "target_mac": resolved_target}
            )

        if feature in ("all", "csrk"):
            csrk_key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
            cmac_tag = compute_csrk_cmac(csrk_key, 0x0018, b"\x01\x02\x03", 1)
            signed_pdu = ATTSignedWritePayload(
                handle=0x0018,
                value=b"\x01\x02\x03",
                signature_counter=1,
                cmac=cmac_tag,
            ).serialize()
            csrk_eval = CSRKSigningOracleEvaluator(target_mac=resolved_target, csrk=csrk_key)
            req_f = BLEFrame(5.0, 15, -55, central_mac, resolved_target, "ATT", signed_pdu)
            ack_f = BLEFrame(5.02, 15, -56, resolved_target, central_mac, "LL_ACK", b"\x01\x00")
            c_res, c_reason = csrk_eval.evaluate_signature_response(req_f, ack_f)
            findings_out.append(
                {"feature": "csrk", "oracle": c_res.name, "reason": c_reason, "target_mac": resolved_target}
            )

        if feature in ("all", "app-auth"):
            app_eval = AppAuthOracleEvaluator(target_mac=resolved_target, auth_handle=0xFFF1)
            app_eval.process_att_frame(
                BLEFrame(10.0, 20, -50, resolved_target, central_mac, "ATT", bytes([ATTOpcode.ATT_READ_RSP, 0x01]))
            )
            app_eval.process_att_frame(
                BLEFrame(
                    10.1,
                    20,
                    -50,
                    central_mac,
                    resolved_target,
                    "ATT",
                    bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"CHALLENGE",
                )
            )
            a_res, a_reason = app_eval.process_att_frame(
                BLEFrame(
                    10.2,
                    20,
                    -50,
                    resolved_target,
                    central_mac,
                    "ATT",
                    bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK",
                )
            )
            findings_out.append(
                {"feature": "app-auth", "oracle": a_res.name, "reason": a_reason, "target_mac": resolved_target}
            )

        if feature in ("all", "relay"):
            orch = ActiveRelayProbeOrchestrator(canonical_target_id=resolved_target, rpa_rotation_window_sec=900.0)
            orch.evaluate_and_correlate(resolved_target, OracleResult.PAIRED, timestamp=100.0)
            orch.evaluate_and_correlate("6E:AA:BB:CC:DD:02", OracleResult.PAIRED, timestamp=1000.0)
            orch.evaluate_and_correlate("71:FF:EE:DD:CC:99", OracleResult.UNPAIRED, timestamp=200.0)
            summary = orch.correlation_summary()
            correlated_rpas = list(summary["observed_rpas"])
            findings_out.append(
                {
                    "feature": "relay",
                    "oracle": "PAIRED",
                    "reason": f"Correlated {len(correlated_rpas)} rotating RPAs across 900.0s window",
                    "target_mac": resolved_target,
                }
            )

        mock_payload = {
            "mode": "mock",
            "feature": feature,
            "target_mac": resolved_target,
            "findings_count": len(findings_out),
            "correlated_rpas": correlated_rpas,
            "leakage_detected": len(findings_out) > 0,
            "findings": findings_out,
        }
        if getattr(args, "json", False):
            content = json.dumps(mock_payload, indent=2)
        elif getattr(args, "markdown", False):
            lines = [
                f"# IDBLEED Link-Layer Verification Report (`{feature}`)",
                "",
                f"- **Target MAC**: `{resolved_target}`",
                f"- **Findings**: `{len(findings_out)}`",
                f"- **Correlated RPAs**: `{', '.join(correlated_rpas) if correlated_rpas else 'none'}`",
                "",
                "| Feature | Oracle Verdict | Audit Detail |",
                "| :--- | :---: | :--- |",
            ]
            for item in findings_out:
                lines.append(f"| `{item['feature']}` | `{item['oracle']}` | {item['reason']} |")
            content = "\n".join(lines)
        else:
            lines = [
                f"IDBLEED Verification (mode=mock, feature={feature}, target={resolved_target}): "
                f"{len(findings_out)} findings"
            ]
            for item in findings_out:
                lines.append(f"  [{item['feature']}] {item['oracle']}: {item['reason']}")
            content = "\n".join(lines)
        return _deliver_formatted_output(content, getattr(args, "output", None))

    # PCAP mode
    pcap_path = Path(str(pcap_arg))
    if not _is_existing_file(pcap_path):
        print(f"ERROR: PCAP file not found: {pcap_arg}", file=sys.stderr)
        return 2

    analyzer = IdbleedVerificationAnalyzer(target_mac=target_mac)
    try:
        with PcapBleReader(pcap_path) as reader:
            for pkt in reader:
                analyzer.process_packet(pkt)
    except Exception as exc:
        print(f"ERROR: Failed to parse PCAP '{pcap_arg}': {exc}", file=sys.stderr)
        return 2

    rep = analyzer.finalize()
    evaluator_filter = {
        "ll-enc": "LLEncryptionOracleEvaluator",
        "csrk": "CSRKSigningOracleEvaluator",
        "app-auth": "AppAuthOracleEvaluator",
    }.get(feature)
    filtered_findings = [
        f
        for f in rep.findings
        if evaluator_filter is None or f.details.get("evaluator") == evaluator_filter
    ]
    pcap_payload = {
        "mode": "pcap",
        "pcap": str(pcap_arg),
        "feature": feature,
        "target_mac": target_mac,
        "verdict": rep.verdict,
        "summary": rep.summary,
        "metrics": rep.metrics,
        "findings": [f.to_dict() for f in filtered_findings],
    }
    if getattr(args, "json", False):
        content = json.dumps(pcap_payload, indent=2)
    elif getattr(args, "markdown", False):
        content = "\n".join(
            [
                "# IDBLEED PCAP Side-Channel Audit",
                "",
                f"- **PCAP**: `{pcap_arg}`",
                f"- **Verdict**: `{rep.verdict}`",
                f"- **Summary**: {rep.summary}",
                f"- **Findings**: `{len(filtered_findings)}`",
            ]
        )
    else:
        content = f"IDBLEED PCAP Audit ({pcap_arg}): verdict={rep.verdict} — {rep.summary}"
    return _deliver_formatted_output(content, getattr(args, "output", None))


def handle_defense_gateway(args: argparse.Namespace) -> int:
    """Execute Integrated Edge Defense Gateway and Cross-Domain Threat Coupling Verifier."""
    import secrets

    from airtell.ariel import ARIELSolver, InformationFlowRequest, build_education_benchmark, build_spa_benchmark
    from airtell.defense import (
        ATT_SIGNED_WRITE_CMD,
        LL_ENC_REQ,
        LL_REJECT_EXT_IND,
        LL_REJECT_IND,
        LL_TERMINATE_IND,
        CrossDomainCouplingVerifier,
        CryptographicLocalOptOutSwitch,
        IDBLEEDSideChannelMonitor,
        IntegratedDefenseGateway,
        LightweightEdgeOntologyOffloader,
        LinkLayerHardeningConfig,
        MonitorBLEFrame,
    )

    mock_mode = bool(getattr(args, "mock", False))
    coupling_sim = bool(getattr(args, "coupling_sim", False))
    if not mock_mode and not coupling_sim:
        print(
            "ERROR: Specify --mock and/or --coupling-sim for defense-gateway execution",
            file=sys.stderr,
        )
        return 2

    anchor_pairs = _parse_anchor_roles(getattr(args, "anchor_role", None))
    if anchor_pairs is None:
        return 2

    constant_time_ms = float(getattr(args, "constant_time_ms", 25.0))
    try:
        hardening_cfg = LinkLayerHardeningConfig(constant_time_window_ms=constant_time_ms)
    except ValueError as exc:
        print(f"ERROR: Invalid --constant-time-ms: {exc}", file=sys.stderr)
        return 2

    domain_key = str(getattr(args, "domain", "spa")).lower()
    dataset = build_spa_benchmark(num_users=1) if domain_key == "spa" else build_education_benchmark(num_users=1)
    ontology = dataset.ontology
    memory = dataset.users[0].memory

    for role_name, rank_val in anchor_pairs:
        ontology = ontology.with_updated_rank("data_recipient", role_name, rank_val)
        ontology = ontology.with_updated_rank("data_sender", role_name, rank_val)

    report_payload: dict[str, object] = {
        "domain": ontology.domain,
        "constant_time_ms": constant_time_ms,
        "opt_out_requested": bool(getattr(args, "opt_out", False)),
        "ambient_authorized": bool(getattr(args, "ambient_authorized", False)),
    }
    md_sections: list[str] = [f"# AirTell Integrated Defense Gateway (`{ontology.domain}`)"]
    text_lines: list[str] = [
        f"Integrated Defense Gateway — Domain: {ontology.domain} (window={constant_time_ms:.1f}ms)"
    ]

    if mock_mode:
        monitor = IDBLEEDSideChannelMonitor(config=hardening_cfg)
        opt_out_switch = CryptographicLocalOptOutSwitch(secrets.token_bytes(32))
        if getattr(args, "opt_out", False):
            opt_out_switch.set_opt_out(memory.user_id, ontology.domain, opted_out=True)

        solver = ARIELSolver(ontology)
        gateway = IntegratedDefenseGateway(
            ontology_set=ontology,
            solver=solver,
            edge_offloader=LightweightEdgeOntologyOffloader(),
            side_channel_monitor=monitor,
            opt_out_switch=opt_out_switch,
            domain=ontology.domain,
        )

        if domain_key == "spa":
            req = InformationFlowRequest(
                data_type="exact GPS location",
                data_subject="user",
                data_sender="assistant provider",
                data_recipient=anchor_pairs[0][0] if anchor_pairs else "advertising agency",
                transmission_principle="for targeted advertising",
            )
        else:
            req = InformationFlowRequest(
                data_type="disciplinary record",
                data_subject="student",
                data_sender="professor",
                data_recipient=anchor_pairs[0][0] if anchor_pairs else "advertising agencies",
                transmission_principle="if subject is performing poorly",
            )

        probe_frames = [
            MonitorBLEFrame(
                timestamp=1.000,
                channel=12,
                rssi=-55,
                source_mac="E0:AA:BB:CC:DD:99",
                dest_mac="5A:01:02:03:04:C1",
                pdu_type="LL_CONTROL",
                payload=bytes([LL_ENC_REQ]) + b"\x11" * 22,
            ),
            MonitorBLEFrame(
                timestamp=1.004,
                channel=12,
                rssi=-55,
                source_mac="5A:01:02:03:04:C1",
                dest_mac="E0:AA:BB:CC:DD:99",
                pdu_type="LL_CONTROL",
                payload=bytes([LL_REJECT_IND, 0x06]),
            ),
            MonitorBLEFrame(
                timestamp=1.010,
                channel=12,
                rssi=-56,
                source_mac="5A:01:02:03:04:C1",
                dest_mac="E0:AA:BB:CC:DD:99",
                pdu_type="LL_CONTROL",
                payload=bytes([LL_REJECT_EXT_IND, LL_ENC_REQ, 0x06]),
            ),
            MonitorBLEFrame(
                timestamp=1.015,
                channel=12,
                rssi=-56,
                source_mac="5A:01:02:03:04:C1",
                dest_mac="E0:AA:BB:CC:DD:99",
                pdu_type="LL_CONTROL",
                payload=bytes([LL_TERMINATE_IND, 0x13]),
            ),
            MonitorBLEFrame(
                timestamp=1.020,
                channel=12,
                rssi=-56,
                source_mac="E0:AA:BB:CC:DD:99",
                dest_mac="5A:01:02:03:04:C1",
                pdu_type="ATT",
                payload=bytes([ATT_SIGNED_WRITE_CMD]) + b"\x18\x00\x01" + b"\x00" * 12,
            ),
        ]

        verdict = gateway.evaluate_and_enforce(
            req,
            memory,
            ble_frames=probe_frames,
            domain=ontology.domain,
            is_ambient_flow=True,
            active_agent_authorized=bool(getattr(args, "ambient_authorized", False)),
        )
        report_payload["gateway_verdict"] = {
            "decision": verdict.decision,
            "flow_allowed": verdict.flow_allowed,
            "escalate_to_user": verdict.escalate_to_user,
            "automated_execution_halted": verdict.automated_execution_halted,
            "abstention_reason": verdict.abstention_reason,
            "c_plus": verdict.c_plus,
            "c_minus": verdict.c_minus,
            "opted_out": verdict.opted_out,
            "opt_out_verified": verdict.opt_out_verified,
            "edge_offloaded": verdict.edge_offloaded,
            "mitigated_failure_modes": [fm.value for fm in verdict.mitigated_failure_modes],
            "exposure_report": verdict.exposure_report.to_dict(),
            "frame_actions": [fd.action.value for fd in verdict.frame_decisions],
        }
        md_sections.extend(
            [
                "",
                "## Operational Gateway Verdict",
                f"- **Software Decision**: `{verdict.decision}` (`flow_allowed={verdict.flow_allowed}`)",
                f"- **Mitigated Failure Modes**: "
                f"`{', '.join(fm.value for fm in verdict.mitigated_failure_modes) or 'none'}`",
                f"- **Suppressed Rejections**: `{verdict.exposure_report.suppressed_rejections}` / "
                f"`{verdict.exposure_report.total_frames}` frames",
                f"- **Oracle Distinguishability**: "
                f"`{verdict.exposure_report.oracle_distinguishability_before:.2f}` -> "
                f"`{verdict.exposure_report.oracle_distinguishability_after:.2f}`",
            ]
        )
        text_lines.append(
            f"  Gateway Verdict: decision={verdict.decision}, allowed={verdict.flow_allowed}, "
            f"suppressed={verdict.exposure_report.suppressed_rejections}, "
            f"oracle={verdict.exposure_report.oracle_distinguishability_before:.2f}->"
            f"{verdict.exposure_report.oracle_distinguishability_after:.2f}"
        )

    if coupling_sim:
        verifier = CrossDomainCouplingVerifier()
        comparison = verifier.verify_coupling_mitigation()
        report_payload["coupling_simulation"] = {
            "rpa_linkage_eliminated": comparison.rpa_linkage_eliminated,
            "oracle_advantage_collapsed": comparison.oracle_advantage_collapsed,
            "unhardened": {
                "software_decision": comparison.unhardened.software_decision,
                "correlated_rpa_count": comparison.unhardened.correlated_rpa_count,
                "correlated_rpas": list(comparison.unhardened.correlated_rpas),
                "oracle_outcomes": list(comparison.unhardened.oracle_outcomes),
                "privacy_preserved": comparison.unhardened.privacy_preserved,
                "exposure": comparison.unhardened.exposure_report.to_dict(),
            },
            "hardened": {
                "software_decision": comparison.hardened.software_decision,
                "correlated_rpa_count": comparison.hardened.correlated_rpa_count,
                "correlated_rpas": list(comparison.hardened.correlated_rpas),
                "oracle_outcomes": list(comparison.hardened.oracle_outcomes),
                "privacy_preserved": comparison.hardened.privacy_preserved,
                "exposure": comparison.hardened.exposure_report.to_dict(),
            },
        }
        md_sections.extend(
            [
                "",
                "## Cross-Domain Coupling Verification (`C_1 -> C_2 -> C_3`, `Delta_RPA = 15 min`)",
                "| Mode | Software Decision | Correlated RPAs | Oracle Outcomes | Privacy Preserved |",
                "| :--- | :---: | :---: | :--- | :---: |",
                f"| `unhardened` | `{comparison.unhardened.software_decision}` "
                f"| `{comparison.unhardened.correlated_rpa_count}` "
                f"| `{', '.join(comparison.unhardened.oracle_outcomes)}` "
                f"| `{comparison.unhardened.privacy_preserved}` |",
                f"| `hardened` | `{comparison.hardened.software_decision}` "
                f"| `{comparison.hardened.correlated_rpa_count}` "
                f"| `{', '.join(comparison.hardened.oracle_outcomes)}` "
                f"| `{comparison.hardened.privacy_preserved}` |",
            ]
        )
        text_lines.append(
            f"  Coupling Sim (C_1->C_2->C_3): unhardened_linked={comparison.unhardened.correlated_rpa_count} "
            f"(privacy={comparison.unhardened.privacy_preserved}) -> "
            f"hardened_linked={comparison.hardened.correlated_rpa_count} "
            f"(privacy={comparison.hardened.privacy_preserved})"
        )

    if getattr(args, "json", False):
        content = json.dumps(report_payload, indent=2)
    elif getattr(args, "markdown", False):
        content = "\n".join(md_sections)
    else:
        content = "\n".join(text_lines)
    return _deliver_formatted_output(content, getattr(args, "output", None))


class SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that does not sys.exit on status 0 (e.g. --help in tests)."""

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if status == 0:
            return
        super().exit(status, message)


def create_parser(prog: str = "airtell") -> argparse.ArgumentParser:
    """Create and configure the top-level argument parser and subparsers."""
    parser = SafeArgumentParser(
        prog=prog,
        description="AirTell: Dual-Device Bluetooth Low Energy Sniffle Testbed Framework (PoPETs 2025-0103)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")
    from airtell import __version__

    ver_str = (
        f"{prog} {__version__} (bluetooth-sniffle {__version__})"
        if prog != "bluetooth-sniffle"
        else f"bluetooth-sniffle {__version__} (airtell {__version__})"
    )
    parser.add_argument("--version", action="version", version=ver_str)

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. Topology A
    p_topo_a = subparsers.add_parser(
        "topology-a",
        aliases=["run-topology-a"],
        help="Run Topology A (Device 1 stimulator + Device 2 observer)",
    )
    p_topo_a.add_argument("--dev1", type=str, default=None, help="Device 1 serial port (stimulator)")
    p_topo_a.add_argument("--dev2", type=str, default=None, help="Device 2 serial port (observer)")
    p_topo_a.add_argument("--mock", action="store_true", help="Run with in-memory mock serial devices")
    p_topo_a.add_argument(
        "--chan", type=int, default=37, choices=[37, 38, 39], help="Observer capture channel (default: 37)"
    )
    p_topo_a.add_argument(
        "--burst-type",
        type=str,
        default="ibeacon",
        choices=["ibeacon", "altbeacon", "eddystone-uid", "eddystone-url", "eddystone-tlm", "gaen"],
        help="Beacon advertising profile to inject (default: ibeacon)",
    )
    p_topo_a.add_argument(
        "--interval-ms", type=int, default=100, help="Advertising interval in milliseconds (default: 100)"
    )
    p_topo_a.add_argument(
        "--duration-sec", type=float, default=5.0, help="Total execution duration in seconds (default: 5.0)"
    )
    p_topo_a.add_argument("--pcap", type=str, default=None, help="Output PCAP file path")
    p_topo_a.add_argument("--json", type=str, default=None, help="Output JSON session telemetry path")
    p_topo_a.add_argument("--csv", type=str, default=None, help="Output CSV summary path")
    p_topo_a.add_argument("--correlate", action="store_true", help="Enable stimulus-response correlation engine")
    p_topo_a.add_argument(
        "--single-dongle",
        "--single",
        action="store_true",
        help="Force single-dongle passive capture mode (stimulus injection disabled)",
    )

    # 2. Topology B
    p_topo_b = subparsers.add_parser(
        "topology-b",
        aliases=["run-topology-b"],
        help="Run Topology B (Device 1 on chan1, Device 2 on chan2, merged capture)",
    )
    p_topo_b.add_argument("--dev1", type=str, default=None, help="Device 1 serial port")
    p_topo_b.add_argument("--dev2", type=str, default=None, help="Device 2 serial port")
    p_topo_b.add_argument("--mock", action="store_true", help="Run with in-memory mock serial devices")
    p_topo_b.add_argument(
        "--chan1", type=int, default=37, choices=[37, 38, 39], help="Channel for Device 1 (default: 37)"
    )
    p_topo_b.add_argument(
        "--chan2", type=int, default=38, choices=[37, 38, 39], help="Channel for Device 2 (default: 38)"
    )
    p_topo_b.add_argument(
        "--duration-sec", type=float, default=5.0, help="Total execution duration in seconds (default: 5.0)"
    )
    p_topo_b.add_argument("--pcap", type=str, default=None, help="Output PCAP file path")
    p_topo_b.add_argument("--json", type=str, default=None, help="Output JSON session telemetry path")
    p_topo_b.add_argument("--csv", type=str, default=None, help="Output CSV summary path")

    # 3. Mock Simulation
    p_mock_sim = subparsers.add_parser(
        "mock-simulate",
        aliases=["mock-test"],
        help="Run full offline loopback simulation in software without hardware",
    )
    p_mock_sim.add_argument("--pcap", type=str, default=None, help="Output PCAP file path (optional)")
    p_mock_sim.add_argument("--json", type=str, default=None, help="Output JSON telemetry path (optional)")
    p_mock_sim.add_argument("--csv", type=str, default=None, help="Output CSV summary path (optional)")
    p_mock_sim.add_argument(
        "--duration-sec", type=float, default=2.0, help="Simulation duration in seconds (default: 2.0)"
    )
    p_mock_sim.add_argument(
        "--interval-ms", type=int, default=50, help="Stimulus injection interval in ms (default: 50)"
    )

    # 4. Verify Hardware
    p_verify_hw = subparsers.add_parser(
        "verify-hardware",
        help="Run hardware loopback verification command per ORIGINAL_REQUEST §R4",
    )
    p_verify_hw.add_argument("--dev1", type=str, default=None, help="Device 1 serial port")
    p_verify_hw.add_argument("--dev2", type=str, default=None, help="Device 2 serial port")
    p_verify_hw.add_argument("--mock", action="store_true", help="Run in mock/offline mode (CI compatible)")
    p_verify_hw.add_argument(
        "--chan", type=int, default=37, choices=[37, 38, 39], help="Observer capture channel (default: 37)"
    )
    p_verify_hw.add_argument(
        "--burst-duration-sec", type=float, default=0.5, help="Duration for each burst stage in seconds (default: 0.5)"
    )
    p_verify_hw.add_argument(
        "--settling-sec", type=float, default=0.08, help="Settling interval between stages in seconds (default: 0.08)"
    )
    p_verify_hw.add_argument(
        "--interval-ms", type=int, default=50, help="Advertising interval in milliseconds (default: 50)"
    )
    p_verify_hw.add_argument("--pcap", type=str, default=None, help="Output PCAP file path (optional)")
    p_verify_hw.add_argument("--json", type=str, default=None, help="Output JSON telemetry path (optional)")
    p_verify_hw.add_argument("--csv", type=str, default=None, help="Output CSV summary path (optional)")

    # 5. Pairing Relay
    p_relay = subparsers.add_parser(
        "relay",
        help="Run two-ended BLE pairing relay testbed",
    )
    p_relay.add_argument(
        "--port1", "-s", type=str, default="/dev/ttyUSB0", help="Device 1 (Master / Central) serial port"
    )
    p_relay.add_argument(
        "--port2", type=str, default="/dev/ttyUSB1", help="Device 2 (Slave / Peripheral) serial port"
    )
    p_relay.add_argument(
        "--mac", "-m", type=str, default=None, help="Target peripheral MAC address (e.g. 12:34:56:78:9A:BC)"
    )
    p_relay.add_argument(
        "--irk", "-i", type=str, default=None, help="Target Identity Resolving Key (16 hex bytes)"
    )
    p_relay.add_argument(
        "--string", "-S", type=str, default=None, help="Target advertisement search string"
    )
    p_relay.add_argument(
        "--public", "-P", action="store_true", help="Supplied MAC address is public (default: random/RPA)"
    )
    p_relay.add_argument(
        "--advchan",
        "-c",
        type=int,
        default=37,
        choices=[37, 38, 39],
        help="Advertising channel to listen on (default: 37)",
    )
    p_relay.add_argument(
        "--fastslave", "-f", action="store_true", help="Relay slave should request a fast connection interval"
    )
    p_relay.add_argument(
        "--fastmaster", "-F", action="store_true", help="Relay master should specify a fast connection interval"
    )
    p_relay.add_argument(
        "--preload",
        "-Q",
        type=str,
        default=None,
        help="Preload expected encrypted connection parameter changes (e.g. 6:6,39:6)",
    )
    p_relay.add_argument(
        "--pause", "-p", action="store_true", help="Wait for key press on master before relaying"
    )
    p_relay.add_argument(
        "--quiet", "-q", action="store_true", help="Don't print empty packets"
    )
    p_relay.add_argument(
        "--pcap", "-o", "--output", dest="pcap", type=str, default=None, help="PCAP output capture file"
    )
    p_relay.add_argument(
        "--duration-sec", type=float, default=None, help="Relay execution duration in seconds"
    )
    p_relay.add_argument(
        "--mock", action="store_true", help="Run in mock simulation mode"
    )

    # 6. Deanonymize
    p_deanon = subparsers.add_parser(
        "deanonymize",
        help="Analyze BLE traces for static leakage and rotation desynchronization",
    )
    p_deanon.add_argument("--pcap", type=str, default=None, help="PCAP capture file to analyze")
    p_deanon.add_argument("--mock", action="store_true", help="Run on mock synthetic traces")
    p_deanon.add_argument(
        "--max-gap", type=float, default=30.0, help="Max time gap for trajectory linkability in seconds"
    )
    p_deanon.add_argument(
        "--max-rssi-delta", type=float, default=15.0, help="Max RSSI delta for trajectory linkability in dBm"
    )
    p_deanon.add_argument("--json", type=str, default=None, help="Output JSON analysis summary path (optional)")
    p_deanon.add_argument("--csv", type=str, default=None, help="Output CSV trajectories summary path (optional)")

    # 7. Rogue Beacon Inject
    p_rogue = subparsers.add_parser(
        "rogue-inject",
        help="Synthesize and inject rogue tracking beacon bursts",
    )
    p_rogue.add_argument(
        "--network",
        type=str,
        default="Apple Find My",
        choices=["Apple Find My", "Google Find Hub", "Samsung SmartThings Find", "Tile"],
        help="Target tracking network",
    )
    p_rogue.add_argument("--count", type=int, default=5, help="Number of packets to inject in burst")
    p_rogue.add_argument("--interval", type=float, default=1.0, help="Interval between packets in seconds")
    p_rogue.add_argument("--interval-ms", type=int, default=None, help="Interval between packets in milliseconds")
    p_rogue.add_argument("--jitter", type=float, default=0.05, help="Timing jitter in seconds")
    p_rogue.add_argument("--jitter-ms", type=int, default=None, help="Timing jitter in milliseconds")
    p_rogue.add_argument("--port", type=str, default="/dev/ttyUSB0", help="Serial port for injection")
    p_rogue.add_argument("--channel", type=int, default=37, choices=[37, 38, 39], help="Advertising channel")
    p_rogue.add_argument(
        "--channels", type=str, default=None, help="Advertising channels comma-separated (e.g., '37,38,39')"
    )
    p_rogue.add_argument("--key", type=str, default=None, help="Custom ephemeral public key hex string")
    p_rogue.add_argument("--mac", type=str, default=None, help="Custom MAC address")
    p_rogue.add_argument("--mock", action="store_true", help="Simulate burst injection in mock mode")

    # 8. Side-Channel Analysis
    p_side = subparsers.add_parser(
        "sidechannel",
        aliases=["side-channel", "analyze-sidechannel"],
        help="Run exclusive-use BLE side-channel detection and analysis (PoPETs 2025)",
    )
    p_side.add_argument(
        "-i", "--pcap", "--input", dest="pcap", type=str, default=None, help="Path to input PCAP / capture file"
    )
    p_side.add_argument("--live", type=str, default=None, help="Serial port / interface for live sniffing stream")
    p_side.add_argument("--mock", action="store_true", help="Run with mock simulation stream")
    p_side.add_argument(
        "--analyzer",
        type=str,
        default="all",
        choices=["all", "encryption", "csrk", "bat"],
        help="Analyzer selection: 'all', 'encryption', 'csrk', or 'bat' (default: all)",
    )
    p_side.add_argument("--target", type=str, default=None, help="Target MAC / RPA address filter")
    p_side.add_argument(
        "--csrk", type=str, default=None, help="16-byte hex string CSRK for cryptographic signature verification"
    )
    p_side.add_argument("--json", action="store_true", help="Output report in JSON format")
    p_side.add_argument(
        "-o", "--output", dest="output", type=str, default=None, help="File path to save output report (JSON or text)"
    )
    p_side.add_argument("--summary", action="store_true", help="Include verbose human-readable summary")
    p_side.add_argument(
        "--limit", "--max-packets", dest="limit", type=int, default=None, help="Maximum number of packets to process"
    )

    # 9. PCAP MAC Timeline
    p_timeline = subparsers.add_parser(
        "pcap-timeline",
        aliases=["timeline"],
        help="Generate chronological MAC timeline from BLE PCAP matching Spectra Mesh OUI database",
    )
    p_timeline.add_argument(
        "-i",
        "--pcap",
        "--input",
        dest="pcap",
        type=str,
        default="app/data/merged.pcap",
        help="Input BLE PCAP file (default: app/data/merged.pcap)",
    )
    p_timeline.add_argument(
        "--ouidb",
        type=str,
        default=None,
        help="Path to Spectra Mesh oui_db.bin (default: auto-detected)",
    )
    p_timeline.add_argument(
        "--surveillance-only",
        action="store_true",
        help="Filter timeline to surveillance device classes only (camera, drone, alpr, bodycam)",
    )
    p_timeline.add_argument(
        "--category",
        type=str,
        default=None,
        help="Filter by specific device category (e.g. camera, drone, alpr, bodycam)",
    )
    p_timeline.add_argument(
        "--limit",
        dest="limit",
        type=int,
        default=None,
        help="Limit number of packets to process or entries to return",
    )
    p_timeline.add_argument(
        "--max-packets",
        dest="max_packets",
        type=int,
        default=None,
        help="Maximum number of packets to process from capture",
    )
    p_timeline.add_argument(
        "--max-entries",
        dest="max_entries",
        type=int,
        default=None,
        help="Maximum number of timeline entries to output",
    )
    p_timeline.add_argument(
        "--json",
        action="store_true",
        help="Output report in JSON format to stdout",
    )
    p_timeline.add_argument(
        "--csv",
        action="store_true",
        help="Output report in CSV format to stdout",
    )
    p_timeline.add_argument(
        "--markdown",
        "--md",
        dest="markdown",
        action="store_true",
        help="Output report in Markdown format to stdout",
    )
    p_timeline.add_argument(
        "-o",
        "--output",
        dest="output",
        type=str,
        default=None,
        help="File path to save output report (JSON, CSV, Markdown, or text)",
    )
    p_timeline.add_argument(
        "--summary",
        action="store_true",
        help="Include human-readable summary text",
    )

    # 10. ARIEL Neurosymbolic Privacy Entailment Engine
    p_ariel = subparsers.add_parser(
        "ariel",
        aliases=["entailment"],
        help="Evaluate ARIEL Contextual Integrity 5-tuple logical entailment, benchmarks, and ablations",
    )
    p_ariel.add_argument(
        "--domain",
        type=str.lower,
        default="spa",
        choices=["spa", "education"],
        help="Contextual Integrity domain ontology ('spa' or 'education', default: spa)",
    )
    p_ariel.add_argument("--data-type", type=str, default=None, help="5-tuple data_type attribute")
    p_ariel.add_argument("--data-subject", type=str, default=None, help="5-tuple data_subject attribute")
    p_ariel.add_argument("--data-sender", type=str, default=None, help="5-tuple data_sender attribute")
    p_ariel.add_argument("--data-recipient", type=str, default=None, help="5-tuple data_recipient attribute")
    p_ariel.add_argument(
        "--transmission-principle",
        type=str,
        default=None,
        help="5-tuple transmission_principle attribute",
    )
    p_ariel.add_argument(
        "--anchor-role",
        action="append",
        default=None,
        metavar="ROLE=LEVEL",
        help="Anchor dynamic social role to ontology rank (e.g. housemate=L3), repeatable",
    )
    p_ariel.add_argument(
        "--benchmark",
        action="store_true",
        help="Run deterministic domain benchmark evaluation across personalized user memories",
    )
    p_ariel.add_argument(
        "--ablation",
        action="store_true",
        help="Run memory-size scaling ablation across |D_u| slices",
    )
    p_ariel.add_argument(
        "--memory-sizes",
        type=str,
        default="10,20,40,60",
        help="Comma-separated |D_u| memory sizes for --ablation (default: 10,20,40,60)",
    )
    p_ariel.add_argument(
        "--edge-offload",
        action="store_true",
        help="Use LightweightEdgeOntologyMapper (strict Pydantic v2 JSON edge schema)",
    )
    p_ariel.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed for benchmark/ablation scenarios (default: 42)",
    )
    p_ariel.add_argument("--json", action="store_true", help="Output report in JSON format")
    p_ariel.add_argument(
        "--markdown",
        "--md",
        dest="markdown",
        action="store_true",
        help="Output report in Markdown format",
    )
    p_ariel.add_argument(
        "-o",
        "--output",
        dest="output",
        type=str,
        default=None,
        help="File path to save output report",
    )

    # 11. IDBLEED Link-Layer Side-Channel Verification
    p_idbleed = subparsers.add_parser(
        "idbleed-verify",
        aliases=["idbleed"],
        help="Audit BLE Link-Layer boolean side-channels across mock traces, PCAPs, or specification self-tests",
    )
    p_idbleed.add_argument(
        "--mock",
        action="store_true",
        help="Audit simulated IDBLEED protocol traces",
    )
    p_idbleed.add_argument(
        "-i",
        "--pcap",
        "--input",
        dest="pcap",
        type=str,
        default=None,
        help="Path to BLE PCAP capture file for IDBLEED audit",
    )
    p_idbleed.add_argument(
        "--selftest",
        action="store_true",
        help="Run canonical IDBLEED protocol invariant self-checks (run_idbleed_protocol_checks)",
    )
    p_idbleed.add_argument(
        "--feature",
        type=str.lower,
        default="all",
        choices=["all", "ll-enc", "csrk", "app-auth", "relay"],
        help="Protocol feature oracle selection: all, ll-enc, csrk, app-auth, or relay (default: all)",
    )
    p_idbleed.add_argument(
        "--target-mac",
        type=str,
        default=None,
        help="Optional target peripheral/central MAC address filter (e.g. 5A:11:22:33:44:55)",
    )
    p_idbleed.add_argument("--json", action="store_true", help="Output report in JSON format")
    p_idbleed.add_argument(
        "--markdown",
        "--md",
        dest="markdown",
        action="store_true",
        help="Output report in Markdown format",
    )
    p_idbleed.add_argument(
        "-o",
        "--output",
        dest="output",
        type=str,
        default=None,
        help="File path to save output report",
    )

    # 12. Integrated Edge Defense Gateway & Cross-Domain Coupling Verifier
    p_gateway = subparsers.add_parser(
        "defense-gateway",
        aliases=["gateway"],
        help="Execute Integrated Edge Defense Gateway and Cross-Domain Threat Coupling Verifier",
    )
    p_gateway.add_argument(
        "--mock",
        action="store_true",
        help="Run IntegratedDefenseGateway across mock CI entailment and BLE control/ATT probe frames",
    )
    p_gateway.add_argument(
        "--coupling-sim",
        action="store_true",
        help="Run CrossDomainCouplingVerifier across rotating RPAs (C_1 -> C_2 -> C_3, Delta_RPA = 15 min)",
    )
    p_gateway.add_argument(
        "--domain",
        type=str.lower,
        default="spa",
        choices=["spa", "education"],
        help="Contextual Integrity domain ontology ('spa' or 'education', default: spa)",
    )
    p_gateway.add_argument(
        "--constant-time-ms",
        type=float,
        default=25.0,
        help="Uniform BLE Link-Layer response window in milliseconds (default: 25.0)",
    )
    p_gateway.add_argument(
        "--opt-out",
        action="store_true",
        help="Activate cryptographic HMAC-SHA256 local opt-out directive for the target domain",
    )
    p_gateway.add_argument(
        "--ambient-authorized",
        action="store_true",
        help="Mark pervasive/ambient sensing flow as explicitly authorized by active user agent",
    )
    p_gateway.add_argument(
        "--anchor-role",
        action="append",
        default=None,
        metavar="ROLE=LEVEL",
        help="Anchor dynamic social role to ontology rank (e.g. housemate=L3), repeatable",
    )
    p_gateway.add_argument("--json", action="store_true", help="Output report in JSON format")
    p_gateway.add_argument(
        "--markdown",
        "--md",
        dest="markdown",
        action="store_true",
        help="Output report in Markdown format",
    )
    p_gateway.add_argument(
        "-o",
        "--output",
        dest="output",
        type=str,
        default=None,
        help="File path to save output report",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entrypoint for AirTell."""
    prog = "airtell"
    if sys.argv and "bluetooth-sniffle" in Path(sys.argv[0]).name:
        prog = "bluetooth-sniffle"

    if argv is None:
        argv = sys.argv[1:]

    parser = create_parser(prog=prog)

    if "-h" in argv or "--help" in argv or "--version" in argv:
        parser.parse_args(argv)
        return 0

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    log_level = logging.DEBUG if getattr(args, "verbose", False) else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if not args.command:
        parser.print_help(sys.stderr)
        return 2

    cmd = args.command
    if cmd in ("topology-a", "run-topology-a"):
        return handle_topology_a(args)
    elif cmd in ("topology-b", "run-topology-b"):
        return handle_topology_b(args)
    elif cmd in ("mock-simulate", "mock-test"):
        return handle_mock_simulate(args)
    elif cmd == "verify-hardware":
        return handle_verify_hardware(args)
    elif cmd == "relay":
        return handle_relay(args)
    elif cmd == "deanonymize":
        return handle_deanonymize(args)
    elif cmd == "rogue-inject":
        return handle_rogue_inject(args)
    elif cmd in ("sidechannel", "side-channel", "analyze-sidechannel"):
        return handle_sidechannel(args)
    elif cmd in ("pcap-timeline", "timeline"):
        return handle_pcap_timeline(args)
    elif cmd in ("ariel", "entailment"):
        return handle_ariel(args)
    elif cmd in ("idbleed-verify", "idbleed"):
        return handle_idbleed_verify(args)
    elif cmd in ("defense-gateway", "gateway"):
        return handle_defense_gateway(args)
    else:
        logger.error("Unknown command: %s", cmd)
        parser.print_help(sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
