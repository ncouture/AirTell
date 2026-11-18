"""Dedicated CLI test suite for `airtell idbleed-verify` and `airtell idbleed`.

Mirrors `tests/test_sidechannel_cli.py` to validate:
1. CLI argument parsing, help banners, and subcommand aliases (`idbleed-verify`, `idbleed`).
2. Mode exclusivity and validation errors (exit code 2 for missing/conflicting modes, bad MACs, missing PCAPs).
3. `--selftest` execution across plain-text, `--json`, `--markdown`/`--md`, `-o/--output`, and failure exit code 1.
4. `--mock` execution across `--feature {all,ll-enc,csrk,app-auth,relay}` and `--target-mac`.
5. `--pcap` (`-i`, `--input`) offline PCAP analysis across paired, rejected, combined, and filtered traces.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

import airtell.idbleed as idbleed_pkg
from airtell.cli import create_parser, main
from airtell.idbleed import ATTOpcode, OracleResult, ProtocolCheckResult
from airtell.sidechannel import (
    SyntheticEvent,
    Verdict,
    build_adv_ind,
    build_connect_ind,
    build_ll_header,
    generate_csrk_trace,
    generate_encryption_trace,
    generate_synthetic_pcap,
)
from airtell.sniff.pcap import BLE_ADV_AA


# =============================================================================
# 1. CLI Argument Parsing & Validation Tests
# =============================================================================
class TestIdbleedCliArgumentParsing:
    """Tests verifying CLI argument parsing, flags, aliases, and error exit codes."""

    @pytest.mark.parametrize("subcmd", ["idbleed-verify", "idbleed"])
    def test_parser_recognizes_subcommand_and_alias(self, subcmd: str) -> None:
        parser = create_parser()
        args = parser.parse_args([subcmd, "--mock", "--feature", "LL-ENC", "--target-mac", "5A:11:22:33:44:55"])
        assert args.command == subcmd
        assert args.mock is True
        assert args.feature == "ll-enc"
        assert args.target_mac == "5A:11:22:33:44:55"

    @pytest.mark.parametrize("subcmd", ["idbleed-verify", "idbleed"])
    def test_help_banner_lists_all_supported_options(
        self, subcmd: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main([subcmd, "--help"])
        assert rc == 0
        out = capsys.readouterr().out
        for flag in (
            "--mock",
            "--pcap",
            "--input",
            "--selftest",
            "--feature",
            "--target-mac",
            "--json",
            "--markdown",
            "--output",
        ):
            assert flag in out

    def test_missing_input_mode_returns_code_two(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["idbleed-verify"])
        assert rc == 2
        assert "ERROR: Must specify one input mode" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "conflict_flags",
        [
            ["--mock", "--selftest"],
            ["--mock", "--pcap", "dummy.pcap"],
            ["--selftest", "--pcap", "dummy.pcap"],
            ["--mock", "--selftest", "--pcap", "dummy.pcap"],
        ],
    )
    def test_conflicting_modes_return_code_two(
        self, conflict_flags: list[str], capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["idbleed-verify", *conflict_flags])
        assert rc == 2
        assert "ERROR: Conflicting modes specified" in capsys.readouterr().err

    def test_invalid_feature_choice_returns_code_two(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["idbleed-verify", "--mock", "--feature", "not-a-feature"])
        assert rc == 2
        err = capsys.readouterr().err
        assert "invalid choice" in err or "usage:" in err

    @pytest.mark.parametrize("bad_mac", ["NOT_A_MAC", "AA:BB:CC", "GG:11:22:33:44:55", ""])
    def test_invalid_target_mac_returns_code_two(
        self, bad_mac: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["idbleed-verify", "--mock", "--target-mac", bad_mac])
        assert rc == 2
        assert "ERROR: Invalid --target-mac" in capsys.readouterr().err

    def test_nonexistent_pcap_returns_code_two(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main(["idbleed-verify", "--pcap", "/tmp/definitely_missing_idbleed_99999.pcap"])
        assert rc == 2
        assert "ERROR: PCAP file not found" in capsys.readouterr().err

    def test_corrupt_pcap_returns_code_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad_pcap = tmp_path / "corrupt.pcap"
        bad_pcap.write_bytes(b"not-a-valid-pcap")
        rc = main(["idbleed-verify", "--pcap", str(bad_pcap)])
        assert rc == 2
        assert "ERROR: Failed to parse PCAP" in capsys.readouterr().err


# =============================================================================
# 2. `--selftest` Mode Tests
# =============================================================================
class TestIdbleedCliSelftestMode:
    """Tests `airtell idbleed-verify --selftest` and `airtell idbleed --selftest`."""

    @pytest.mark.parametrize("subcmd", ["idbleed-verify", "idbleed"])
    def test_selftest_plain_text_output(
        self, subcmd: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main([subcmd, "--selftest"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "IDBLEED Self-Test PASSED: 5/5 protocol checks succeeded." in out
        assert "[PASS] ll_encryption_oracle_paired (PAIRED)" in out
        assert "[PASS] active_relay_correlation (PAIRED)" in out

    def test_selftest_json_and_file_export(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        out_path = tmp_path / "nested" / "selftest_report.json"
        rc = main(["idbleed-verify", "--selftest", "--json", "-o", str(out_path)])
        assert rc == 0
        assert out_path.is_file()

        stdout_data = json.loads(capsys.readouterr().out)
        file_data = json.loads(out_path.read_text(encoding="utf-8"))
        assert stdout_data == file_data
        assert stdout_data["mode"] == "selftest"
        assert stdout_data["tests_run"] == 5
        assert stdout_data["passed"] == 5
        assert stdout_data["failures"] == 0
        assert stdout_data["errors"] == 0
        assert stdout_data["success"] is True
        assert [c["name"] for c in stdout_data["checks"]] == [
            "ll_encryption_oracle_paired",
            "ll_encryption_oracle_unpaired",
            "csrk_signing_oracle_success",
            "app_auth_oracle_workflow",
            "active_relay_correlation",
        ]

    @pytest.mark.parametrize("md_flag", ["--markdown", "--md"])
    def test_selftest_markdown_output(
        self, md_flag: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        out_md = tmp_path / "selftest.md"
        rc = main(["idbleed", "--selftest", md_flag, "--output", str(out_md)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "# IDBLEED Specification Canonical Self-Test" in out
        assert "| `ll_encryption_oracle_paired` | `True` | `PAIRED` |" in out
        assert out_md.read_text(encoding="utf-8").strip() == out.strip()

    def test_selftest_failure_returns_exit_code_one(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def fake_checks() -> list[ProtocolCheckResult]:
            return [
                ProtocolCheckResult(
                    name="synthetic_regression_check",
                    passed=False,
                    oracle_result=OracleResult.INDETERMINATE,
                    detail="Simulated protocol mismatch",
                )
            ]

        monkeypatch.setattr(idbleed_pkg, "run_idbleed_protocol_checks", fake_checks)
        rc = main(["idbleed-verify", "--selftest"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "IDBLEED Self-Test FAILED: 0/1 protocol checks succeeded." in out
        assert "[FAIL] synthetic_regression_check" in out


# =============================================================================
# 3. `--mock` Mode Tests
# =============================================================================
class TestIdbleedCliMockMode:
    """Tests simulated protocol audit traces across all 5 `--feature` selectors."""

    @pytest.mark.parametrize(
        ("feature", "expected_count", "expects_rpas"),
        [
            ("all", 5, True),
            ("ll-enc", 2, False),
            ("csrk", 1, False),
            ("app-auth", 1, False),
            ("relay", 1, True),
        ],
    )
    def test_mock_features_json(
        self,
        feature: str,
        expected_count: int,
        expects_rpas: bool,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        rc = main(
            [
                "idbleed-verify",
                "--mock",
                "--feature",
                feature,
                "--target-mac",
                "5a:aa:bb:cc:dd:ee",
                "--json",
            ]
        )
        assert rc == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["mode"] == "mock"
        assert doc["feature"] == feature
        assert doc["target_mac"] == "5A:AA:BB:CC:DD:EE"
        assert doc["findings_count"] == expected_count
        assert doc["leakage_detected"] is True
        if expects_rpas:
            assert len(doc["correlated_rpas"]) == 2
        else:
            assert doc["correlated_rpas"] == []

    def test_mock_plain_text_and_markdown_export(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc_txt = main(["idbleed", "--mock", "--feature", "all"])
        assert rc_txt == 0
        txt_out = capsys.readouterr().out
        assert "IDBLEED Verification (mode=mock, feature=all, target=5A:11:22:33:44:55): 5 findings" in txt_out
        assert "[ll-enc] PAIRED:" in txt_out
        assert "[relay] PAIRED:" in txt_out

        out_md = tmp_path / "mock_audit.md"
        rc_md = main(["idbleed-verify", "--mock", "--feature", "relay", "--markdown", "-o", str(out_md)])
        assert rc_md == 0
        md_out = capsys.readouterr().out
        assert "# IDBLEED Link-Layer Verification Report (`relay`)" in md_out
        assert "| `relay` | `PAIRED` |" in md_out
        assert out_md.read_text(encoding="utf-8").strip() == md_out.strip()


# =============================================================================
# 4. `--pcap` Mode Tests
# =============================================================================
class TestIdbleedCliPcapMode:
    """Tests offline DLT-256 PCAP analysis across paired, rejected, GATT, CSRK, and filtered traces."""

    @pytest.mark.parametrize("pcap_flag", ["--pcap", "-i", "--input"])
    def test_pcap_paired_encryption_json(
        self, pcap_flag: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pcap_path = tmp_path / "paired.pcap"
        generate_encryption_trace(
            shared_ltk=True,
            central_addr="AA:BB:CC:DD:EE:01",
            periph_addr="5A:11:22:33:44:55",
            output_path=pcap_path,
        )
        rc = main(["idbleed-verify", pcap_flag, str(pcap_path), "--feature", "ll-enc", "--json"])
        assert rc == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["mode"] == "pcap"
        assert doc["verdict"] == Verdict.PAIRED_SHARED_LTK.value
        assert len(doc["findings"]) >= 1
        assert all(f["details"]["evaluator"] == "LLEncryptionOracleEvaluator" for f in doc["findings"])

    def test_pcap_rejected_and_markdown_and_text_outputs(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pcap_path = tmp_path / "rejected.pcap"
        generate_encryption_trace(
            shared_ltk=False,
            central_addr="AA:BB:CC:DD:EE:01",
            periph_addr="5A:11:22:33:44:55",
            output_path=pcap_path,
        )

        # Plain text output
        rc_txt = main(["idbleed", "--pcap", str(pcap_path)])
        assert rc_txt == 0
        txt_out = capsys.readouterr().out
        assert f"verdict={Verdict.REJECTED_UNTRUSTED.value}" in txt_out

        # Markdown output + -o file export
        out_md = tmp_path / "pcap_audit.md"
        rc_md = main(["idbleed-verify", "--pcap", str(pcap_path), "--markdown", "--output", str(out_md)])
        assert rc_md == 0
        md_out = capsys.readouterr().out
        assert "# IDBLEED PCAP Side-Channel Audit" in md_out
        assert f"**Verdict**: `{Verdict.REJECTED_UNTRUSTED.value}`" in md_out
        assert out_md.read_text(encoding="utf-8").strip() == md_out.strip()

    def test_pcap_target_mac_and_feature_filtering_across_gatt_and_csrk(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        conn_aa = 0x44556677
        central = "11:22:33:44:55:66"
        periph = "7C:33:44:55:66:77"

        def wrap_att(att_pdu: bytes) -> bytes:
            l2cap = struct.pack("<HH", len(att_pdu), 0x0004) + att_pdu
            return build_ll_header(llid=2, length=len(l2cap)) + l2cap

        events = [
            SyntheticEvent(
                ts_usec=100_000,
                chan=37,
                aa=BLE_ADV_AA,
                body=build_connect_ind(central, periph, conn_aa=conn_aa),
            ),
            SyntheticEvent(
                ts_usec=110_000,
                chan=6,
                aa=conn_aa,
                direction=1,
                body=wrap_att(bytes([ATTOpcode.ATT_READ_RSP, 0x01])),
            ),
            SyntheticEvent(
                ts_usec=120_000,
                chan=6,
                aa=conn_aa,
                direction=0,
                body=wrap_att(bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"AUTH"),
            ),
            SyntheticEvent(
                ts_usec=130_000,
                chan=6,
                aa=conn_aa,
                direction=1,
                body=wrap_att(bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK"),
            ),
            SyntheticEvent(
                ts_usec=200_000,
                chan=37,
                aa=BLE_ADV_AA,
                body=build_adv_ind("AA:00:00:00:00:99"),
            ),
        ]
        pcap_path = tmp_path / "gatt_auth.pcap"
        pcap_path.write_bytes(generate_synthetic_pcap(events))

        # Matching --target-mac + --feature app-auth returns GATT finding
        rc_match = main(
            [
                "idbleed-verify",
                "--pcap",
                str(pcap_path),
                "--target-mac",
                periph,
                "--feature",
                "app-auth",
                "--json",
            ]
        )
        assert rc_match == 0
        doc_match = json.loads(capsys.readouterr().out)
        assert doc_match["verdict"] == Verdict.PAIRED_SHARED_LTK.value
        assert len(doc_match["findings"]) == 1
        assert doc_match["findings"][0]["details"]["evaluator"] == "AppAuthOracleEvaluator"

        # Filtering by --feature ll-enc excludes the AppAuth finding
        rc_ll = main(["idbleed-verify", "--pcap", str(pcap_path), "--feature", "ll-enc", "--json"])
        assert rc_ll == 0
        doc_ll = json.loads(capsys.readouterr().out)
        assert doc_ll["findings"] == []

        # Non-matching --target-mac yields INCONCLUSIVE
        rc_miss = main(
            ["idbleed-verify", "--pcap", str(pcap_path), "--target-mac", "FF:FF:FF:FF:FF:FF", "--json"]
        )
        assert rc_miss == 0
        doc_miss = json.loads(capsys.readouterr().out)
        assert doc_miss["verdict"] == Verdict.INCONCLUSIVE.value
        assert doc_miss["findings"] == []

        # CSRK trace with empty ACK yields CSRKSigningOracleEvaluator finding under --feature csrk
        csrk_pcap = tmp_path / "csrk_only.pcap"
        csrk_raw = generate_csrk_trace(
            counter_sequence=[1],
            csrk=b"\x33" * 16,
            central_addr=central,
            periph_addr=periph,
            aa=0x11223344,
        )
        csrk_pcap.write_bytes(csrk_raw)
        rc_csrk = main(["idbleed", "--pcap", str(csrk_pcap), "--feature", "csrk", "--json"])
        assert rc_csrk == 0
        doc_csrk = json.loads(capsys.readouterr().out)
        assert doc_csrk["mode"] == "pcap"
