"""Comprehensive unit and integration tests for bluetooth-sniffle unified CLI.

Verifies argument parsing, topology execution, mock simulation harness, hardware
loopback verification, output artifact generation (PCAP, JSON, CSV), error paths,
and graceful SIGINT handling.
"""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from airtell.cli import create_parser, main
from airtell.sniff.pcap import PcapBleReader, PcapBleWriter
from airtell.topology.lifecycle import ShutdownCoordinator
from airtell.topology.topology_a import TopologyAOrchestrator
from airtell.topology.topology_b import TopologyBOrchestrator


@pytest.fixture(autouse=True)
def reset_shutdown_coordinator() -> None:
    """Ensure ShutdownCoordinator is reset before and after each test."""
    coord = ShutdownCoordinator.get_instance()
    coord.reset()
    yield
    coord.reset()


class TestCliArgumentParsing:
    """Tests for CLI parser configuration and command routing."""

    def test_parser_creation(self) -> None:
        parser = create_parser()
        assert parser.prog == "airtell"
        compat_parser = create_parser(prog="bluetooth-sniffle")
        assert compat_parser.prog == "bluetooth-sniffle"

    def test_help_flag_returns_zero(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["--help"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "topology-a" in captured.out
        assert "topology-b" in captured.out
        assert "mock-simulate" in captured.out
        assert "verify-hardware" in captured.out

    def test_subcommand_help(self, capsys: pytest.CaptureFixture[str]) -> None:
        for subcmd in ["topology-a", "topology-b", "mock-simulate", "verify-hardware"]:
            rc = main([subcmd, "--help"])
            assert rc == 0
            captured = capsys.readouterr()
            assert subcmd in captured.out or "usage:" in captured.out

    def test_version_flag(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["--version"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "airtell 0.1.0" in captured.out

    def test_empty_arguments_returns_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main([])
        assert rc == 2
        captured = capsys.readouterr()
        assert "usage:" in captured.err

    def test_default_argv_uses_sys_argv(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sys.argv", ["airtell", "--help"])
        rc = main()
        assert rc == 0


class TestTopologyACli:
    """Tests for CLI execution of Topology A in mock mode."""

    def test_topology_a_mock_basic(self) -> None:
        rc = main(["topology-a", "--mock", "--duration-sec", "0.1", "--interval-ms", "50"])
        assert rc == 0

    def test_topology_a_alias_run_topology_a(self) -> None:
        rc = main(["run-topology-a", "--mock", "--duration-sec", "0.1", "--interval-ms", "50"])
        assert rc == 0

    @pytest.mark.parametrize(
        "burst_type",
        ["ibeacon", "altbeacon", "eddystone-uid", "eddystone-url", "eddystone-tlm", "gaen"],
    )
    def test_topology_a_all_burst_types(self, burst_type: str) -> None:
        rc = main([
            "topology-a",
            "--mock",
            "--burst-type",
            burst_type,
            "--duration-sec",
            "0.1",
            "--interval-ms",
            "50",
        ])
        assert rc == 0

    def test_topology_a_with_artifacts_and_correlation(self, tmp_path: Path) -> None:
        pcap_file = tmp_path / "topo_a.pcap"
        json_file = tmp_path / "topo_a.json"
        csv_file = tmp_path / "topo_a.csv"

        rc = main([
            "topology-a",
            "--mock",
            "--burst-type",
            "ibeacon",
            "--chan",
            "37",
            "--duration-sec",
            "0.2",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_file),
            "--json",
            str(json_file),
            "--csv",
            str(csv_file),
            "--correlate",
        ])
        assert rc == 0

        # 1. Verify PCAP
        assert pcap_file.exists()
        with PcapBleReader(pcap_file) as reader:
            packets = list(reader)
            assert len(packets) >= 1
            for pkt in packets:
                assert pkt.ble_chan == 37
                assert not pkt.crc_err

        # 2. Verify JSON
        assert json_file.exists()
        data = json.loads(json_file.read_text(encoding="utf-8"))
        assert "metadata" in data
        assert "devices" in data
        assert data["metadata"]["topology"] == "Topology A"
        assert data["metadata"]["total_packets"] >= 1

        # 3. Verify CSV
        assert csv_file.exists()
        with open(csv_file, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) >= 1
            assert "mac_address" in rows[0]

    def test_topology_a_accepts_chan1_and_chan2(self, tmp_path: Path) -> None:
        """Verify topology-a accepts --chan1 and --chan2 arguments and configures channels accordingly."""
        parser = create_parser()
        parsed = parser.parse_args([
            "topology-a",
            "--dev1",
            "/dev/ttyUSB0",
            "--dev2",
            "/dev/ttyUSB1",
            "--chan1",
            "37",
            "--chan2",
            "38",
            "--pcap",
            "app/data/tshark_ch37_capture_2026-01-03.pcap",
            "--json",
            "app/data/tshark_ch37_capture_2026-01-03.json",
        ])
        assert parsed.command == "topology-a"
        assert parsed.dev1 == "/dev/ttyUSB0"
        assert parsed.dev2 == "/dev/ttyUSB1"
        assert parsed.chan1 == 37
        assert parsed.chan2 == 38
        assert parsed.pcap == "app/data/tshark_ch37_capture_2026-01-03.pcap"
        assert parsed.json == "app/data/tshark_ch37_capture_2026-01-03.json"

        pcap_file = tmp_path / "topo_a_chan1_chan2.pcap"
        json_file = tmp_path / "topo_a_chan1_chan2.json"

        rc = main([
            "topology-a",
            "--mock",
            "--chan1",
            "37",
            "--chan2",
            "38",
            "--duration-sec",
            "0.2",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_file),
            "--json",
            str(json_file),
        ])
        assert rc == 0
        assert pcap_file.exists()
        assert json_file.exists()
        with PcapBleReader(pcap_file) as reader:
            packets = list(reader)
            assert len(packets) >= 1
            for pkt in packets:
                assert pkt.ble_chan == 38

    def test_topology_a_invalid_chan1_or_chan2_returns_error(self) -> None:
        """Verify invalid --chan1 / --chan2 values outside {37, 38, 39} fail with exit code 2."""
        assert main(["topology-a", "--mock", "--chan1", "40", "--duration-sec", "0.1"]) == 2
        assert main(["topology-a", "--mock", "--chan2", "36", "--duration-sec", "0.1"]) == 2

    def test_topology_a_channel_precedence_no_magic_number_split(self, tmp_path: Path) -> None:
        """Verify passing --chan 38 --chan1 39 keeps observer_chan synchronized with stimulator_chan (39)."""
        pcap_file = tmp_path / "topo_a_chan_precedence.pcap"
        rc = main([
            "topology-a",
            "--mock",
            "--chan",
            "38",
            "--chan1",
            "39",
            "--duration-sec",
            "0.2",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_file),
        ])
        assert rc == 0
        assert pcap_file.exists()
        with PcapBleReader(pcap_file) as reader:
            packets = list(reader)
            assert len(packets) >= 1
            for pkt in packets:
                assert pkt.ble_chan == 39

        # Also verify TopologyAOrchestrator direct resolution when observer_channel != 37 and chan1 is passed
        topo = TopologyAOrchestrator.create_mock(observer_channel=38, chan1=39)
        assert topo.stimulator_channel == 39
        assert topo.observer_channel == 39

        # Mixed legacy + override kwargs: chan1 overrides stimulator_channel and synchronizes observer_channel when chan2 is None
        topo_mixed = TopologyAOrchestrator.create_mock(observer_channel=38, stimulator_channel=37, chan1=39)
        assert topo_mixed.stimulator_channel == 39
        assert topo_mixed.observer_channel == 39

        # Explicit chan2 overrides chan1
        topo_both = TopologyAOrchestrator.create_mock(observer_channel=37, stimulator_channel=37, chan1=38, chan2=39)
        assert topo_both.stimulator_channel == 38
        assert topo_both.observer_channel == 39


class TestTopologyBCli:
    """Tests for CLI execution of Topology B in mock mode."""

    def test_topology_b_mock_basic(self) -> None:
        rc = main(["topology-b", "--mock", "--chan1", "37", "--chan2", "38", "--duration-sec", "0.1"])
        assert rc == 0

    def test_topology_b_alias_run_topology_b(self) -> None:
        rc = main(["run-topology-b", "--mock", "--chan1", "38", "--chan2", "39", "--duration-sec", "0.1"])
        assert rc == 0

    def test_topology_b_artifacts(self, tmp_path: Path) -> None:
        pcap_file = tmp_path / "topo_b.pcap"
        json_file = tmp_path / "topo_b.json"
        csv_file = tmp_path / "topo_b.csv"

        rc = main([
            "topology-b",
            "--mock",
            "--chan1",
            "37",
            "--chan2",
            "38",
            "--duration-sec",
            "0.25",
            "--pcap",
            str(pcap_file),
            "--json",
            str(json_file),
            "--csv",
            str(csv_file),
        ])
        assert rc == 0

        # Verify PCAP output
        assert pcap_file.exists()
        with PcapBleReader(pcap_file) as reader:
            packets = list(reader)
            assert len(packets) >= 1
            # Check channels in capture
            channels_seen = {pkt.ble_chan for pkt in packets}
            assert channels_seen.issubset({37, 38})

        # Verify tshark clean dissection when available
        tshark_bin = shutil.which("tshark")
        if tshark_bin is not None:
            proc = subprocess.run(
                [tshark_bin, "-r", str(pcap_file), "-V"],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0
            assert "[Malformed Packet" not in proc.stdout
            assert "[Malformed Packet: BT Common]" not in proc.stdout
            assert "Bluetooth Low Energy Link Layer" in proc.stdout

        # Verify JSON output
        assert json_file.exists()
        data = json.loads(json_file.read_text(encoding="utf-8"))
        assert data["metadata"]["topology"] == "Topology B"
        assert data["metadata"]["total_packets"] >= 1

        # Verify CSV output
        assert csv_file.exists()
        with open(csv_file, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
            assert len(rows) >= 1

    @pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
    def test_topology_b_mock_pcap_tshark_clean_dissection(self, tmp_path: Path) -> None:
        """Verify topology-b --mock PCAP parses cleanly without [Malformed Packet: BT Common]."""
        pcap_file = tmp_path / "topo_b_clean.pcap"
        rc = main([
            "topology-b",
            "--mock",
            "--chan1",
            "37",
            "--chan2",
            "38",
            "--duration-sec",
            "0.2",
            "--pcap",
            str(pcap_file),
        ])
        assert rc == 0
        assert pcap_file.exists()

        tshark_bin = shutil.which("tshark")
        assert tshark_bin is not None
        proc = subprocess.run(
            [tshark_bin, "-r", str(pcap_file), "-V"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert "[Malformed Packet" not in proc.stdout
        assert "[Malformed Packet: BT Common]" not in proc.stdout
        assert "Bluetooth Low Energy Link Layer" in proc.stdout


class TestMockSimulateCli:
    """Tests for offline loopback simulation command."""

    def test_mock_simulate_in_memory(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["mock-simulate", "--duration-sec", "0.5", "--interval-ms", "50"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "PASSED: 100% packet delivery fidelity verified" in captured.out

    def test_mock_simulate_alias_mock_test(self) -> None:
        rc = main(["mock-test", "--duration-sec", "0.5", "--interval-ms", "50"])
        assert rc == 0

    def test_mock_simulate_with_artifacts(self, tmp_path: Path) -> None:
        pcap_path = tmp_path / "simulation.pcap"
        json_path = tmp_path / "simulation.json"
        csv_path = tmp_path / "simulation.csv"

        rc = main([
            "mock-simulate",
            "--duration-sec",
            "0.5",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_path),
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
        ])
        assert rc == 0

        # Verify PCAP
        assert pcap_path.exists()
        with PcapBleReader(pcap_path) as reader:
            pkts = list(reader)
            assert len(pkts) >= 6
            # Assert all 3 primary channels are represented
            channels = {pkt.ble_chan for pkt in pkts}
            assert {37, 38, 39}.issubset(channels)

        # Verify JSON
        assert json_path.exists()
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["metadata"]["total_packets"] >= 6
        # Assert detected beacon types
        beacon_types = set()
        for dev in data["devices"]:
            beacon_types.update(dev.get("beacon_types", []))
        assert "iBeacon" in beacon_types
        assert "AltBeacon" in beacon_types
        assert "Eddystone-UID" in beacon_types
        assert "Eddystone-URL" in beacon_types
        assert "Eddystone-TLM" in beacon_types
        assert "GAEN" in beacon_types

        # Verify CSV
        assert csv_path.exists()
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader)
            assert header == [
                "mac_address",
                "address_type",
                "packet_count",
                "rssi_min",
                "rssi_max",
                "rssi_avg",
                "first_seen_iso",
                "last_seen_iso",
                "duration_sec",
                "observed_names",
                "service_uuids",
                "beacon_types",
                "channels",
            ]
            rows = list(reader)
            assert len(rows) >= 1


class TestVerifyHardwareCli:
    """Tests for hardware loopback verification command."""

    def test_verify_hardware_mock_mode(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["verify-hardware", "--mock", "--burst-duration-sec", "0.2", "--interval-ms", "50"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "Hardware loopback verification PASSED: 5/5 stages verified" in captured.out

    def test_verify_hardware_mock_with_artifacts(self, tmp_path: Path) -> None:
        pcap_path = tmp_path / "verify_hw.pcap"
        json_path = tmp_path / "verify_hw.json"
        csv_path = tmp_path / "verify_hw.csv"

        rc = main([
            "verify-hardware",
            "--mock",
            "--chan",
            "37",
            "--burst-duration-sec",
            "0.2",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_path),
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
        ])
        assert rc == 0

        # Verify PCAP
        assert pcap_path.exists()
        with PcapBleReader(pcap_path) as reader:
            pkts = list(reader)
            assert len(pkts) >= 5

        # Verify JSON
        assert json_path.exists()
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["metadata"]["topology"] == "Hardware Loopback Verification"
        assert data["metadata"]["total_packets"] >= 5

    def test_verify_hardware_channel_precedence(self, tmp_path: Path) -> None:
        pcap_path = tmp_path / "verify_hw_chan_precedence.pcap"
        rc = main([
            "verify-hardware",
            "--mock",
            "--chan",
            "38",
            "--chan1",
            "39",
            "--burst-duration-sec",
            "0.1",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_path),
        ])
        assert rc == 0
        with PcapBleReader(pcap_path) as reader:
            pkts = list(reader)
            assert len(pkts) >= 5
            assert all(pkt.ble_chan == 39 for pkt in pkts)


class TestCliErrorHandling:
    """Tests for error checking and validation."""

    def test_invalid_subcommand(self) -> None:
        rc = main(["nonexistent-command"])
        assert rc == 2

    def test_topology_a_negative_duration(self) -> None:
        rc = main(["topology-a", "--mock", "--duration-sec", "-1.0"])
        assert rc == 2

    def test_topology_a_invalid_interval(self) -> None:
        rc = main(["topology-a", "--mock", "--interval-ms", "5"])
        assert rc == 2

    def test_topology_a_invalid_channel(self) -> None:
        rc = main(["topology-a", "--mock", "--chan", "99"])
        assert rc == 2

    def test_topology_a_invalid_burst_type(self) -> None:
        rc = main(["topology-a", "--mock", "--burst-type", "nonexistent"])
        assert rc == 2

    def test_topology_b_negative_duration(self) -> None:
        rc = main(["topology-b", "--mock", "--duration-sec", "-2.0"])
        assert rc == 2

    def test_topology_b_identical_channels(self) -> None:
        rc = main(["topology-b", "--mock", "--chan1", "37", "--chan2", "37"])
        assert rc == 2

    def test_mock_simulate_negative_duration(self) -> None:
        rc = main(["mock-simulate", "--duration-sec", "-0.5"])
        assert rc == 2

    def test_verify_hardware_negative_duration(self) -> None:
        rc = main(["verify-hardware", "--mock", "--burst-duration-sec", "-0.1"])
        assert rc == 2

    def test_verify_hardware_missing_dongles(self) -> None:
        with patch("airtell.cli.allocate_dual_ports", side_effect=RuntimeError("No devices found")):
            rc = main(["verify-hardware"])
            assert rc == 1

    def test_topology_a_hardware_allocation_failure(self) -> None:
        with patch("airtell.topology.topology_a.allocate_dual_ports", side_effect=RuntimeError("Allocation failed")):
            rc = main(["topology-a"])
            assert rc == 1

    def test_topology_b_hardware_allocation_failure(self) -> None:
        with patch("airtell.topology.topology_b.allocate_dual_ports", side_effect=RuntimeError("Allocation failed")):
            rc = main(["topology-b"])
            assert rc == 1

    def test_topology_a_inaccessible_serial_port(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Assert topology-a with inaccessible ports exits with code 1 without unhandled traceback."""
        rc = main([
            "topology-a",
            "--dev1", "/dev/ttyNONEXISTENT1",
            "--dev2", "/dev/ttyNONEXISTENT2",
            "--duration-sec", "0.1",
        ])
        assert rc == 1
        captured = capsys.readouterr()
        assert "ERROR:" in captured.err

    def test_topology_b_inaccessible_serial_port(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Assert topology-b with inaccessible ports exits with code 1 without unhandled traceback."""
        rc = main([
            "topology-b",
            "--dev1", "/dev/ttyNONEXISTENT1",
            "--dev2", "/dev/ttyNONEXISTENT2",
            "--duration-sec", "0.1",
        ])
        assert rc == 1
        captured = capsys.readouterr()
        assert "ERROR:" in captured.err

    def test_verify_hardware_inaccessible_serial_port(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Assert verify-hardware with inaccessible ports exits with code 1 without unhandled traceback."""
        rc = main([
            "verify-hardware",
            "--dev1", "/dev/ttyNONEXISTENT1",
            "--dev2", "/dev/ttyNONEXISTENT2",
        ])
        assert rc == 1
        captured = capsys.readouterr()
        assert "ERROR:" in captured.err

    @pytest.mark.parametrize(
        ("subcmd", "extra_args"),
        [
            ("topology-a", ["--duration-sec", "0.1"]),
            ("topology-b", ["--duration-sec", "0.1"]),
            ("verify-hardware", []),
        ],
    )
    def test_hardware_commands_handle_serial_exception_gracefully(
        self,
        subcmd: str,
        extra_args: list[str],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Assert that SerialException during port opening is caught cleanly across all hardware commands."""
        import serial

        with patch(
            "airtell.device.controller.open_sniffle_serial",
            side_effect=serial.SerialException("could not open port /dev/ttyUSB0: [Errno 13] Permission denied"),
        ):
            rc = main([subcmd, "--dev1", "/dev/ttyUSB0", "--dev2", "/dev/ttyUSB1", *extra_args])
            assert rc == 1
            captured = capsys.readouterr()
            assert "ERROR:" in captured.err
            assert "could not open port" in captured.err or "Permission denied" in captured.err


class TestCliLifecycleAndSigint:
    """Tests for clean process lifecycle, SIGINT handling, and artifact finalization."""

    def test_topology_a_sigint_handling(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        pcap_path = tmp_path / "sigint_topo_a.pcap"
        json_path = tmp_path / "sigint_topo_a.json"

        call_count = 0
        orig_read = TopologyAOrchestrator.read_packet

        def mock_read(self: TopologyAOrchestrator, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            pkt = orig_read(self, *args, **kwargs)
            if call_count >= 2:
                raise KeyboardInterrupt()
            return pkt

        monkeypatch.setattr(TopologyAOrchestrator, "read_packet", mock_read)

        rc = main([
            "topology-a",
            "--mock",
            "--duration-sec",
            "10.0",
            "--interval-ms",
            "50",
            "--pcap",
            str(pcap_path),
            "--json",
            str(json_path),
        ])
        assert rc == 0

        # Assert PCAP was cleanly flushed and closed with valid header
        assert pcap_path.exists()
        with PcapBleReader(pcap_path) as reader:
            pkts = list(reader)
            assert len(pkts) >= 1

        # Assert JSON was written
        assert json_path.exists()
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["metadata"]["total_packets"] >= 1

    def test_topology_b_sigint_handling(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        pcap_path = tmp_path / "sigint_topo_b.pcap"
        json_path = tmp_path / "sigint_topo_b.json"

        call_count = 0
        orig_read = TopologyBOrchestrator.read_merged_packet

        def mock_read(self: TopologyBOrchestrator, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            pkt = orig_read(self, *args, **kwargs)
            if call_count >= 2:
                raise KeyboardInterrupt()
            return pkt

        monkeypatch.setattr(TopologyBOrchestrator, "read_merged_packet", mock_read)

        rc = main([
            "topology-b",
            "--mock",
            "--duration-sec",
            "10.0",
            "--pcap",
            str(pcap_path),
            "--json",
            str(json_path),
        ])
        assert rc == 0

        # Assert PCAP was cleanly flushed and closed with valid header
        assert pcap_path.exists()
        with PcapBleReader(pcap_path) as reader:
            pkts = list(reader)
            assert len(pkts) >= 1

        # Assert JSON was written
        assert json_path.exists()
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["metadata"]["total_packets"] >= 1

    def test_mock_simulate_sigint_handling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mock_inject(*args, **kwargs):
            raise KeyboardInterrupt()

        monkeypatch.setattr(TopologyAOrchestrator, "inject_beacon", mock_inject)
        rc = main(["mock-simulate", "--duration-sec", "5.0"])
        assert rc == 0

    def test_verify_hardware_sigint_handling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mock_inject(*args, **kwargs):
            raise KeyboardInterrupt()

        monkeypatch.setattr(TopologyAOrchestrator, "inject_beacon", mock_inject)
        rc = main(["verify-hardware", "--mock", "--burst-duration-sec", "5.0"])
        assert rc == 0


class TestDatasetScriptsCli:
    """Tests for dataset anonymization and traffic metadata extraction scripts."""

    def test_anonymize_pcap_replaces_reversed_adva_in_payload(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from airtell.scripts import anonymize_dataset

        data_dir = tmp_path / "app" / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        pcap_file = data_dir / "merged.pcap"

        orig_adv_bytes = bytes.fromhex("112233445566")
        orig_wire_leaked = orig_adv_bytes[::-1]
        # PDU: Header(2B) + AdvA(6B) + Payload containing leaked reversed AdvA(8B) + CRC(3B)
        raw_pdu = b"\x02\x0e" + orig_adv_bytes + b"\x07\xff" + orig_wire_leaked + b"\xaa\xbb\xcc"

        with PcapBleWriter(pcap_file) as writer:
            writer.write_packet(
                ts_usec=1_792_591_200_000_000,
                aa=0x8E89BED6,
                chan=37,
                rssi=-60,
                packet=raw_pdu,
            )

        monkeypatch.setattr(anonymize_dataset, "REPO_ROOT", tmp_path)
        engine = anonymize_dataset.AnonymizationEngine()
        anonymize_dataset.anonymize_pcap(engine)

        anon_mac = engine.get_anon_mac("11:22:33:44:55:66")
        anon_adv_bytes = bytes.fromhex(anon_mac.replace(":", ""))
        anon_wire_leaked = anon_adv_bytes[::-1]

        with PcapBleReader(pcap_file) as reader:
            pkts = list(reader)
            assert len(pkts) == 1
            body = pkts[0].body
            assert body[2:8] == anon_adv_bytes
            assert orig_wire_leaked not in body[8:]
            assert anon_wire_leaked in body[8:]

    def test_extract_traffic_metadata_bare_output_and_pattern(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import datetime

        from airtell.scripts import extract_traffic_metadata

        ts = datetime.datetime.fromisoformat("2026-05-21 10:01:00").timestamp()
        merged_json = tmp_path / "merged.json"
        merged_json.write_text(
            json.dumps({
                "findings": [
                    {"timestamp": ts, "device_addr": "03:0C:05:1A:FF:FF", "target_addr": None},
                    {"timestamp": ts + 1, "device_addr": "AA:BB:CC:11:22:33", "target_addr": None},
                ]
            }),
            encoding="utf-8",
        )
        pcap_path = tmp_path / "empty.pcap"
        with PcapBleWriter(pcap_path):
            pass

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(extract_traffic_metadata, "load_ieee_oui_database", lambda: {})
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "extract_traffic_metadata.py",
                "-i",
                str(merged_json),
                "-p",
                str(pcap_path),
                "-o",
                "bare_output.json",
                "--pattern",
                ":FF:FF",
            ],
        )
        extract_traffic_metadata.main()

        out_file = tmp_path / "bare_output.json"
        assert out_file.exists()
        report = json.loads(out_file.read_text(encoding="utf-8"))
        assert report["analysis_metadata"]["total_findings_processed"] == 1
        assert list(report["mac_metadata_table"].keys()) == ["03:0C:05:1A:FF:FF"]

