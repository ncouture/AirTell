"""Comprehensive 5-Tier End-to-End (E2E) and Adversarial Verification Suite for `airtell.idbleed`.

Follows `TEST_INFRA.md` and `tests/e2e/test_sidechannel_e2e.py` across five verification tiers:
- Tier 1: Feature Isolation (Feature Sets I-IV, IdbleedVerificationAnalyzer, protocol self-checks)
- Tier 2: Boundary Conditions (0/1/2-byte PDUs, exact 2.0s timeout, 0 & 0xFFFFFFFF CSRK counters, 900.0s RPA window)
- Tier 3: Combinatorial Interactions (interleaved multi-MAC streams, Runner + Analyzer co-execution, ARIEL + Defense)
- Tier 4: Operational Scenarios (DLT-256 PCAP -> CLI -> JSON/Markdown -> IntegratedDefenseGateway 1.0 -> 0.0)
- Tier 5: Adversarial / Malformed Input Resilience (truncated L2CAP/ATT, bad CRCs, bad MACs, resets, rollback bursts)
"""

from __future__ import annotations

import io
import json
import random
import secrets
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from airtell.ariel import (
    ARIELSolver,
    DecisionLabel,
    InformationFlowRequest,
    PriorDecisionRecord,
    StructuredOntologyMapper,
    UserDecisionMemory,
    build_spa_ontology,
)
from airtell.cli import main
from airtell.defense import (
    CrossDomainCouplingVerifier,
    CryptographicLocalOptOutSwitch,
    FrameAction,
    IDBLEEDSideChannelMonitor,
    IntegratedDefenseGateway,
    LightweightEdgeOntologyOffloader,
    LinkLayerHardeningConfig,
)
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
    ble_packet_record_to_frame,
    compute_csrk_cmac,
    run_idbleed_protocol_checks,
)
from airtell.sidechannel import (
    BlePacketRecord,
    SideChannelAnalysisRunner,
    SyntheticEvent,
    Verdict,
    build_att_signed_write,
    build_connect_ind,
    build_ll_enc_req,
    build_ll_enc_rsp,
    build_ll_header,
    build_ll_reject_ext_ind,
    build_ll_reject_ind,
    build_ll_start_enc_req,
    build_ll_start_enc_rsp,
    build_ll_terminate_ind,
    generate_encryption_trace,
    generate_synthetic_pcap,
)
from airtell.sidechannel.synthetic import ERROR_PIN_OR_KEY_MISSING, OPCODE_LL_ENC_REQ
from airtell.sniff.pcap import (
    BLE_ADV_AA,
    DLT_BLUETOOTH_LE_LL_WITH_PHDR,
    GLOBAL_HEADER_FORMAT,
    PCAP_MAGIC_USEC,
    PcapBleReader,
)

CSRK_E2E_KEY: bytes = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def _wrap_l2cap_att(att_pdu: bytes, cid: int = 0x0004) -> bytes:
    """Wrap raw ATT bytes inside an L2CAP header and BLE Data Channel LL header."""
    l2cap = struct.pack("<HH", len(att_pdu), cid) + att_pdu
    return build_ll_header(llid=0b10, length=len(l2cap)) + l2cap


# =============================================================================
# Tier 1: Feature Isolation Tests
# =============================================================================
class TestTier1FeatureIsolation:
    """Tier 1: Independent end-to-end verification of Feature Sets I-IV and IdbleedVerificationAnalyzer."""

    def test_feature_set_i_ll_encryption_handshake_paired_vs_unpaired(self) -> None:
        """Feature Set I: 4-way LL encryption handshake yields PAIRED; 0x0D and 0x11 yield UNPAIRED."""
        central = "AA:BB:CC:DD:EE:01"
        periph = "5A:11:22:33:44:55"
        conn_aa = 0x10203040

        paired_records = [
            BlePacketRecord(build_ll_enc_req(ediv=0x4321), 10, -50, 1_000_000, access_address=conn_aa, direction=0),
            BlePacketRecord(build_ll_enc_rsp(), 10, -51, 1_020_000, access_address=conn_aa, direction=1),
            BlePacketRecord(build_ll_start_enc_req(), 10, -50, 1_040_000, access_address=conn_aa, direction=0),
            BlePacketRecord(build_ll_start_enc_rsp(), 10, -51, 1_060_000, access_address=conn_aa, direction=1),
        ]
        eval_paired = LLEncryptionOracleEvaluator(target_mac=periph)
        outcomes = [
            eval_paired.process_frame(
                ble_packet_record_to_frame(
                    rec,
                    source_mac=central if rec.direction == 0 else periph,
                    dest_mac=periph if rec.direction == 0 else central,
                )
            )[0]
            for rec in paired_records
        ]
        assert outcomes == [
            OracleResult.INDETERMINATE,
            OracleResult.INDETERMINATE,
            OracleResult.INDETERMINATE,
            OracleResult.PAIRED,
        ]

        for reject_pdu in (
            build_ll_reject_ind(ERROR_PIN_OR_KEY_MISSING),
            build_ll_reject_ext_ind(OPCODE_LL_ENC_REQ, ERROR_PIN_OR_KEY_MISSING),
        ):
            eval_rej = LLEncryptionOracleEvaluator(target_mac=periph)
            eval_rej.process_frame(
                ble_packet_record_to_frame(
                    paired_records[0],
                    source_mac=central,
                    dest_mac=periph,
                )
            )
            rej_frame = ble_packet_record_to_frame(
                BlePacketRecord(reject_pdu, 10, -52, 1_030_000, access_address=conn_aa, direction=1),
                source_mac=periph,
                dest_mac=central,
            )
            res, _ = eval_rej.process_frame(rej_frame)
            assert res is OracleResult.UNPAIRED

    def test_feature_set_ii_csrk_64bit_aes_cmac_signing_oracle(self) -> None:
        """Feature Set II: RFC 4493 64-bit AES-CMAC signed write + LL ACK yields PAIRED; forged fails."""
        central = "AA:BB:CC:DD:EE:02"
        periph = "6B:22:33:44:55:66"
        conn_aa = 0x20304050
        evaluator = CSRKSigningOracleEvaluator(target_mac=periph, csrk=CSRK_E2E_KEY)

        valid_rec = BlePacketRecord(
            build_att_signed_write(csrk=CSRK_E2E_KEY, handle=0x0018, value=b"TEMP=21C", counter=1),
            12,
            -55,
            2_000_000,
            access_address=conn_aa,
            direction=0,
        )
        req_frame = ble_packet_record_to_frame(valid_rec, source_mac=central, dest_mac=periph)
        ack_frame = BLEFrame(2.015, 12, -55, periph, central, "LL_ACK", b"\x01\x00")
        res_ok, _ = evaluator.evaluate_signature_response(req_frame, ack_frame)
        assert res_ok is OracleResult.PAIRED
        assert evaluator.last_counter == 1

        forged_rec = BlePacketRecord(
            build_att_signed_write(csrk=CSRK_E2E_KEY, handle=0x0018, value=b"TEMP=21C", counter=2, corrupt_mac=True),
            12,
            -55,
            3_000_000,
            access_address=conn_aa,
            direction=0,
        )
        forged_frame = ble_packet_record_to_frame(forged_rec, source_mac=central, dest_mac=periph)
        res_bad, _ = evaluator.evaluate_signature_response(forged_frame, ack_frame)
        assert res_bad is OracleResult.UNPAIRED
        assert evaluator.last_counter == 1

    def test_feature_set_iii_gatt_0xfff1_application_auth_oracle(self) -> None:
        """Feature Set III: GATT 0xFFF1 discovery -> write -> NOTIFY(OK) vs ATT_ERROR_RSP."""
        central = "AA:BB:CC:DD:EE:03"
        periph = "7C:33:44:55:66:77"
        conn_aa = 0x30405060
        evaluator = AppAuthOracleEvaluator(target_mac=periph, auth_handle=0xFFF1)

        steps = [
            (1, bytes([ATTOpcode.ATT_READ_BY_TYPE_RSP, 0x07, 0xF0, 0xFF])),
            (0, bytes([ATTOpcode.ATT_WRITE_REQ]) + struct.pack("<H", 0xFFF1) + b"NONCE_SIGNED"),
            (1, bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK"),
        ]
        results = []
        for idx, (direction, att_bytes) in enumerate(steps):
            rec = BlePacketRecord(
                _wrap_l2cap_att(att_bytes),
                15,
                -49,
                4_000_000 + idx * 10_000,
                access_address=conn_aa,
                direction=direction,
            )
            frame = ble_packet_record_to_frame(
                rec,
                source_mac=central if direction == 0 else periph,
                dest_mac=periph if direction == 0 else central,
            )
            results.append(evaluator.process_att_frame(frame)[0])

        assert results == [OracleResult.INDETERMINATE, OracleResult.INDETERMINATE, OracleResult.PAIRED]

        evaluator.reset()
        err_rec = BlePacketRecord(
            _wrap_l2cap_att(bytes([ATTOpcode.ATT_ERROR_RSP, ATTOpcode.ATT_WRITE_REQ, 0xF1, 0xFF, 0x05])),
            15,
            -49,
            5_000_000,
            access_address=conn_aa,
            direction=1,
        )
        err_frame = ble_packet_record_to_frame(err_rec, source_mac=periph, dest_mac=central)
        assert evaluator.process_att_frame(err_frame)[0] is OracleResult.UNPAIRED

    def test_feature_set_iv_spatial_relay_and_multi_window_rpa_correlation(self) -> None:
        """Feature Set IV: Retargeted relay probes link rotating RPAs across three 15-minute windows."""
        orch = ActiveRelayProbeOrchestrator("wearable-target-01", rpa_rotation_window_sec=900.0)
        central = "AA:BB:CC:DD:EE:04"
        base_enc = LLEncryptionReqPayload(b"\x01" * 8, 0x0077, b"\x02" * 8, b"\x03" * 4).serialize()
        captured = BLEFrame(0.0, 9, -54, central, "5A:00:00:00:00:00", "LL_CONTROL", base_enc)

        epochs = [
            ("5A:01:02:03:04:C1", 0.0, True),
            ("7F:DE:AD:BE:EF:01", 300.0, False),
            ("6B:01:02:03:04:C2", 900.0, True),
            ("7C:01:02:03:04:C3", 1800.0, True),
        ]
        for candidate_rpa, ts, is_target in epochs:
            probed = orch.relay_probe_frame(captured, candidate_rpa)
            probed.timestamp = ts
            ev = LLEncryptionOracleEvaluator(target_mac=candidate_rpa)
            ev.process_frame(probed)
            rsp_pdu = bytes([LLOpcode.LL_START_ENC_RSP]) if is_target else bytes([LLOpcode.LL_REJECT_IND, 0x06])
            outcome, _ = ev.process_frame(
                BLEFrame(ts + 0.02, 9, -54, candidate_rpa, central, "LL_CONTROL", rsp_pdu)
            )
            correlated = orch.evaluate_and_correlate(candidate_rpa, outcome, timestamp=ts)
            assert correlated is is_target

        summary = orch.correlation_summary()
        assert summary["correlated_rpa_count"] == 3
        assert summary["rotation_intervals"] == [900.0, 900.0]
        assert summary["aligned_15min_transitions"] == 2
        assert summary["privacy_leak_detected"] is True

    def test_idbleed_verification_analyzer_and_canonical_selfchecks_isolation(self) -> None:
        """IdbleedVerificationAnalyzer processes DLT-256 PCAP streams and self-checks pass 5/5."""
        checks = run_idbleed_protocol_checks()
        assert len(checks) == 5
        assert all(c.passed for c in checks)

        pcap_bytes = generate_encryption_trace(
            shared_ltk=True,
            central_addr="AA:BB:CC:DD:EE:01",
            periph_addr="5A:11:22:33:44:55",
        )
        analyzer = IdbleedVerificationAnalyzer()
        with PcapBleReader(io.BytesIO(pcap_bytes)) as reader:
            for pkt in reader:
                analyzer.process_packet(pkt)

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.PAIRED_SHARED_LTK.value
        assert rep.metrics["paired_verdicts"] >= 1
        assert rep.metrics["unpaired_verdicts"] == 0


# =============================================================================
# Tier 2: Boundary Conditions Tests
# =============================================================================
class TestTier2BoundaryConditions:
    """Tier 2: 0/1/2-byte PDUs, exact 2.0s timeout, 0 & 0xFFFFFFFF CSRK counters, 900.0s RPA window."""

    @pytest.mark.parametrize(
        "short_pdu",
        [
            b"",
            b"\x03",
            b"\x0b",
            b"\x02",
            b"\x02\x13",
            b"\x52\xf1",
            b"\x1b\xf1",
            b"\xd2\x18",
        ],
    )
    def test_zero_one_and_two_byte_pdu_boundaries(self, short_pdu: bytes) -> None:
        """0-byte, 1-byte, and 2-byte PDUs never raise struct/index errors across any evaluator."""
        target = "5A:11:22:33:44:55"
        peer = "AA:BB:CC:DD:EE:01"
        frame = BLEFrame(1.0, 12, -55, peer, target, "ATT", short_pdu)
        rsp_frame = BLEFrame(1.01, 12, -55, target, peer, "LL_ACK", short_pdu)

        ll_res, _ = LLEncryptionOracleEvaluator(target).process_frame(frame)
        assert isinstance(ll_res, OracleResult)

        csrk_res, _ = CSRKSigningOracleEvaluator(target, csrk=CSRK_E2E_KEY).evaluate_signature_response(
            frame, rsp_frame
        )
        assert isinstance(csrk_res, OracleResult)

        app_res, _ = AppAuthOracleEvaluator(target).process_att_frame(frame)
        assert isinstance(app_res, OracleResult)

        rec = BlePacketRecord(short_pdu, 12, -55, 1_000_000, access_address=0x11223344)
        converted = ble_packet_record_to_frame(rec)
        assert isinstance(converted, BLEFrame)

    def test_exact_two_second_encryption_timeout_edge(self) -> None:
        """Exact elapsed == 2.0s succeeds as PAIRED; elapsed == 2.000001s expires as INDETERMINATE."""
        target = "5A:11:22:33:44:55"
        peer = "AA:BB:CC:DD:EE:01"
        enc_req = LLEncryptionReqPayload(b"\x11" * 8, 0x0102, b"\x22" * 8, b"\x33" * 4).serialize()

        # Exact boundary: 12.0 - 10.0 == 2.0s (not > 2.0s) -> PAIRED
        eval_exact = LLEncryptionOracleEvaluator(target_mac=target, timeout_seconds=2.0)
        eval_exact.process_frame(BLEFrame(10.0, 8, -50, peer, target, "LL_CONTROL", enc_req))
        res_exact, _ = eval_exact.process_frame(
            BLEFrame(12.0, 8, -50, target, peer, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert res_exact is OracleResult.PAIRED

        # Strictly past boundary: 12.000001 - 10.0 > 2.0s -> INDETERMINATE timeout & state reset
        eval_expired = LLEncryptionOracleEvaluator(target_mac=target, timeout_seconds=2.0)
        eval_expired.process_frame(BLEFrame(10.0, 8, -50, peer, target, "LL_CONTROL", enc_req))
        res_exp, reason_exp = eval_expired.process_frame(
            BLEFrame(12.000001, 8, -50, target, peer, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert res_exp is OracleResult.INDETERMINATE
        assert "timeout" in reason_exp.lower()
        assert eval_expired.state == "IDLE"

    def test_zero_and_uint32_max_csrk_counters_and_15_byte_min_pdu(self) -> None:
        """Verify SignCounter=0, SignCounter=0xFFFFFFFF, empty value (15B PDU), and rollover rejection."""
        target = "6B:22:33:44:55:66"
        central = "AA:BB:CC:DD:EE:02"
        evaluator = CSRKSigningOracleEvaluator(target_mac=target, csrk=CSRK_E2E_KEY)
        ack = BLEFrame(1.1, 6, -50, target, central, "LL_ACK", b"\x01\x00")

        # Counter = 0 with empty value (exact 15-byte minimum ATT_SIGNED_WRITE_CMD)
        tag_zero = compute_csrk_cmac(CSRK_E2E_KEY, 0x0001, b"", 0)
        pdu_zero = ATTSignedWritePayload(0x0001, b"", 0, tag_zero).serialize()
        assert len(pdu_zero) == 15
        res_0, _ = evaluator.evaluate_signature_response(
            BLEFrame(1.0, 6, -50, central, target, "ATT", pdu_zero),
            ack,
        )
        assert res_0 is OracleResult.PAIRED
        assert evaluator.last_counter == 0

        # Counter = 0xFFFFFFFF (uint32 maximum)
        tag_max = compute_csrk_cmac(CSRK_E2E_KEY, 0xFFFF, b"", 0xFFFFFFFF)
        pdu_max = ATTSignedWritePayload(0xFFFF, b"", 0xFFFFFFFF, tag_max).serialize()
        res_max, _ = evaluator.evaluate_signature_response(
            BLEFrame(2.0, 6, -50, central, target, "ATT", pdu_max),
            ack,
        )
        assert res_max is OracleResult.PAIRED
        assert evaluator.last_counter == 0xFFFFFFFF

        # Replay of 0xFFFFFFFF and wraparound to 0 are both strictly rejected (<= 0xFFFFFFFF)
        assert (
            evaluator.evaluate_signature_response(
                BLEFrame(3.0, 6, -50, central, target, "ATT", pdu_max),
                ack,
            )[0]
            is OracleResult.UNPAIRED
        )
        assert (
            evaluator.evaluate_signature_response(
                BLEFrame(4.0, 6, -50, central, target, "ATT", pdu_zero),
                ack,
            )[0]
            is OracleResult.UNPAIRED
        )

    def test_exact_900_second_rpa_rotation_window_and_tolerance_boundaries(self) -> None:
        """Verify 900.0s exact interval and +/-25% tolerance boundaries (675.0s and 1125.0s)."""
        orch = ActiveRelayProbeOrchestrator("boundary-rpa-dev", rpa_rotation_window_sec=900.0)
        # Timestamps producing deltas: 900.0s, 675.0s, 1125.0s (all 3 aligned), then 674.9s & 1125.1s (unaligned)
        schedule = [
            ("5A:00:00:00:00:01", 0.0),
            ("5A:00:00:00:00:02", 900.0),  # dt = 900.0 (exact)
            ("5A:00:00:00:00:03", 1575.0),  # dt = 675.0 (lower edge)
            ("5A:00:00:00:00:04", 2700.0),  # dt = 1125.0 (upper edge)
            ("5A:00:00:00:00:05", 3374.9),  # dt = 674.9 (outside tolerance)
            ("5A:00:00:00:00:06", 4500.0),  # dt = 1125.1 (outside tolerance)
        ]
        for rpa, ts in schedule:
            assert orch.evaluate_and_correlate(rpa, OracleResult.PAIRED, timestamp=ts) is True

        summary = orch.correlation_summary()
        assert summary["correlated_rpa_count"] == 6
        assert summary["aligned_15min_transitions"] == 3

    def test_empty_header_only_dlt256_pcap_boundary(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """24-byte DLT-256 PCAP with 0 packets yields INCONCLUSIVE with 0 findings."""
        empty_pcap = tmp_path / "empty_dlt256.pcap"
        empty_pcap.write_bytes(
            struct.pack(GLOBAL_HEADER_FORMAT, PCAP_MAGIC_USEC, 2, 4, 0, 0, 65535, DLT_BLUETOOTH_LE_LL_WITH_PHDR)
        )
        rc = main(["idbleed-verify", "--pcap", str(empty_pcap), "--json"])
        assert rc == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["verdict"] == Verdict.INCONCLUSIVE.value
        assert doc["metrics"]["packets_processed"] == 0
        assert doc["findings"] == []


# =============================================================================
# Tier 3: Combinatorial Interactions Tests
# =============================================================================
class TestTier3CombinatorialInteractions:
    """Tier 3: Multi-MAC streams, Runner + Analyzer co-execution, and ARIEL + Monitor + Coupling."""

    def test_interleaved_multi_mac_concurrent_sessions(self) -> None:
        """Interleaved packets from 3 concurrent connections (LL-Enc, CSRK, AppAuth) isolate cleanly."""
        aa_enc = 0xAAAA0001
        aa_csrk = 0xBBBB0002
        aa_gatt = 0xCCCC0003
        central = "11:22:33:44:55:00"
        mac_enc = "5A:11:11:11:11:01"
        mac_csrk = "6B:22:22:22:22:02"
        mac_gatt = "7C:33:33:33:33:03"

        interleaved_stream = [
            # All 3 connections established
            BlePacketRecord(build_connect_ind(central, mac_enc, conn_aa=aa_enc), 37, -50, 100_000),
            BlePacketRecord(build_connect_ind(central, mac_csrk, conn_aa=aa_csrk), 38, -52, 101_000),
            BlePacketRecord(build_connect_ind(central, mac_gatt, conn_aa=aa_gatt), 39, -48, 102_000),
            # Step 1 across all 3 connections
            BlePacketRecord(build_ll_enc_req(ediv=0x1111), 4, -50, 110_000, access_address=aa_enc, direction=0),
            BlePacketRecord(
                build_att_signed_write(csrk=CSRK_E2E_KEY, handle=0x0018, value=b"A", counter=10),
                8,
                -52,
                111_000,
                access_address=aa_csrk,
                direction=0,
            ),
            BlePacketRecord(
                _wrap_l2cap_att(bytes([ATTOpcode.ATT_READ_RSP, 0x01])),
                12,
                -48,
                112_000,
                access_address=aa_gatt,
                direction=1,
            ),
            # Step 2 across all 3 connections
            BlePacketRecord(
                build_ll_reject_ind(ERROR_PIN_OR_KEY_MISSING),
                4,
                -50,
                120_000,
                access_address=aa_enc,
                direction=1,
            ),
            BlePacketRecord(
                build_ll_header(llid=1, length=0),
                8,
                -52,
                121_000,
                access_address=aa_csrk,
                direction=1,
            ),
            BlePacketRecord(
                _wrap_l2cap_att(bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"TOK"),
                12,
                -48,
                122_000,
                access_address=aa_gatt,
                direction=0,
            ),
            # Step 3 finishes GATT auth
            BlePacketRecord(
                _wrap_l2cap_att(bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK"),
                12,
                -48,
                130_000,
                access_address=aa_gatt,
                direction=1,
            ),
        ]

        analyzer = IdbleedVerificationAnalyzer(csrk=CSRK_E2E_KEY)
        for pkt in interleaved_stream:
            analyzer.process_packet(pkt)

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.CONFIRMED_EXCLUSIVE.value
        assert rep.metrics["paired_verdicts"] == 2
        assert rep.metrics["unpaired_verdicts"] == 1
        by_dev = {f.device_addr: f for f in rep.findings}
        assert by_dev[mac_enc].verdict == Verdict.REJECTED_UNTRUSTED.value
        assert by_dev[mac_csrk].verdict == Verdict.PAIRED_SHARED_LTK.value
        assert by_dev[mac_gatt].verdict == Verdict.PAIRED_SHARED_LTK.value

    def test_sidechannel_analysis_runner_and_idbleed_analyzer_coexecution(self) -> None:
        """SideChannelAnalysisRunner and IdbleedVerificationAnalyzer agree on shared PCAP streams."""
        for shared_ltk, expected_verdict in (
            (True, Verdict.PAIRED_SHARED_LTK.value),
            (False, Verdict.REJECTED_UNTRUSTED.value),
        ):
            pcap_blob = generate_encryption_trace(
                shared_ltk=shared_ltk,
                central_addr="AA:BB:CC:DD:EE:01",
                periph_addr="5A:11:22:33:44:55",
            )
            suite_report = SideChannelAnalysisRunner(analyzers=["encryption"]).run_pcap(io.BytesIO(pcap_blob))

            idbleed_analyzer = IdbleedVerificationAnalyzer()
            with PcapBleReader(io.BytesIO(pcap_blob)) as reader:
                for pkt in reader:
                    idbleed_analyzer.process_packet(pkt)
            idbleed_report = idbleed_analyzer.finalize()

            assert suite_report.overall_verdict == expected_verdict
            assert idbleed_report.verdict == expected_verdict

    def test_ariel_solver_monitor_and_cross_domain_coupling_verifier_interaction(self) -> None:
        """ARIELSolver Rule 1 denial + IDBLEEDSideChannelMonitor + CrossDomainCouplingVerifier co-execute."""
        ontology = build_spa_ontology()
        mapper = StructuredOntologyMapper()
        solver = ARIELSolver(ontology, mapper)

        prior_denied = InformationFlowRequest(
            data_type="calendar availability",
            data_subject="user",
            data_sender="assistant provider",
            data_recipient="advertising agency",
            transmission_principle="for targeted advertising",
        )
        incoming_gps = InformationFlowRequest(
            data_type="exact GPS location",
            data_subject="user",
            data_sender="assistant provider",
            data_recipient="advertising agency",
            transmission_principle="for targeted advertising",
        )
        memory = UserDecisionMemory(
            user_id="combo-user",
            records=[PriorDecisionRecord(prior_denied, DecisionLabel.INAPPROPRIATE)],
        )
        res = solver.evaluate(incoming_gps, memory)
        assert res.label is DecisionLabel.INAPPROPRIATE
        assert res.c_minus == 1

        monitor = IDBLEEDSideChannelMonitor(LinkLayerHardeningConfig(constant_time_window_ms=25.0))
        rej_frame = BLEFrame(1.0, 12, -55, "5A:01:02:03:04:C1", "AA:BB:CC:DD:EE:FF", "LL_CONTROL", b"\x0d\x06")
        dec = monitor.inspect_frame(rej_frame, elapsed_ms=7.0)
        assert dec.action is FrameAction.SILENT_DROP_CONSTANT_TIME
        assert dec.scheduled_delay_ms == pytest.approx(18.0)
        assert monitor.compute_exposure_report().oracle_distinguishability_after == 0.0

        coupling = CrossDomainCouplingVerifier(
            oracle_factory=LLEncryptionOracleEvaluator,
            orchestrator_factory=ActiveRelayProbeOrchestrator,
        ).verify_coupling_mitigation()
        assert coupling.unhardened.correlated_rpa_count == 3
        assert coupling.hardened.correlated_rpa_count == 0
        assert coupling.rpa_linkage_eliminated is True


# =============================================================================
# Tier 4: Operational Scenarios Tests
# =============================================================================
class TestTier4OperationalScenarios:
    """Tier 4: DLT-256 PCAP capture -> CLI JSON/Markdown -> IntegratedDefenseGateway suppression."""

    def test_synthetic_dlt256_pcap_to_cli_reports_to_gateway_suppression(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """End-to-end operational pipeline from DLT-256 PCAP capture to constant-time suppression."""
        central = "AA:BB:CC:DD:EE:01"
        paired_rpa = "5A:11:22:33:44:55"
        unpaired_rpa = "6E:99:88:77:66:55"
        aa_paired = 0x11223344
        aa_unpaired = 0x55667788

        # 1. Write multi-connection DLT-256 PCAP via PcapBleWriter / generate_synthetic_pcap
        pcap_file = tmp_path / "operational_capture.pcap"
        events = [
            SyntheticEvent(
                ts_usec=1_000_000,
                chan=37,
                rssi=-50,
                aa=BLE_ADV_AA,
                direction=0,
                body=build_connect_ind(central, paired_rpa, conn_aa=aa_paired),
            ),
            SyntheticEvent(
                ts_usec=1_010_000,
                chan=9,
                rssi=-50,
                aa=aa_paired,
                direction=0,
                body=build_ll_enc_req(ediv=0x2222),
            ),
            SyntheticEvent(
                ts_usec=1_020_000,
                chan=9,
                rssi=-51,
                aa=aa_paired,
                direction=1,
                body=build_ll_enc_rsp(),
            ),
            SyntheticEvent(
                ts_usec=1_030_000,
                chan=9,
                rssi=-50,
                aa=aa_paired,
                direction=0,
                body=build_ll_start_enc_req(),
            ),
            SyntheticEvent(
                ts_usec=1_040_000,
                chan=9,
                rssi=-51,
                aa=aa_paired,
                direction=1,
                body=build_ll_start_enc_rsp(),
            ),
            SyntheticEvent(
                ts_usec=2_000_000,
                chan=38,
                rssi=-58,
                aa=BLE_ADV_AA,
                direction=0,
                body=build_connect_ind(central, unpaired_rpa, conn_aa=aa_unpaired),
            ),
            SyntheticEvent(
                ts_usec=2_010_000,
                chan=11,
                rssi=-58,
                aa=aa_unpaired,
                direction=0,
                body=build_ll_enc_req(ediv=0x2222),
            ),
            SyntheticEvent(
                ts_usec=2_015_000,
                chan=11,
                rssi=-58,
                aa=aa_unpaired,
                direction=1,
                body=build_ll_reject_ind(ERROR_PIN_OR_KEY_MISSING),
            ),
            SyntheticEvent(
                ts_usec=2_020_000,
                chan=11,
                rssi=-58,
                aa=aa_unpaired,
                direction=1,
                body=build_ll_reject_ext_ind(OPCODE_LL_ENC_REQ, ERROR_PIN_OR_KEY_MISSING),
            ),
        ]
        generate_synthetic_pcap(events, output_path=pcap_file)

        # 2. Audit via `airtell idbleed-verify --pcap` -> JSON & Markdown reports
        json_report_path = tmp_path / "audit.json"
        md_report_path = tmp_path / "audit.md"
        assert main(["idbleed-verify", "--pcap", str(pcap_file), "--json", "-o", str(json_report_path)]) == 0
        _ = capsys.readouterr()
        assert main(["idbleed-verify", "--pcap", str(pcap_file), "--markdown", "-o", str(md_report_path)]) == 0
        _ = capsys.readouterr()

        json_report = json.loads(json_report_path.read_text(encoding="utf-8"))
        md_report = md_report_path.read_text(encoding="utf-8")
        assert json_report["verdict"] == Verdict.CONFIRMED_EXCLUSIVE.value
        assert json_report["metrics"]["paired_verdicts"] == 1
        assert json_report["metrics"]["unpaired_verdicts"] >= 1
        assert f"**Verdict**: `{Verdict.CONFIRMED_EXCLUSIVE.value}`" in md_report

        # 3. Extract captured frames and enforce IntegratedDefenseGateway constant-time suppression (1.0 -> 0.0)
        with PcapBleReader(pcap_file) as reader:
            captured_records = [BlePacketRecord.from_captured_ble_packet(p) for p in reader]
        ontology = build_spa_ontology()
        solver = ARIELSolver(ontology, StructuredOntologyMapper())
        memory = UserDecisionMemory(
            user_id="ops-user",
            records=[
                PriorDecisionRecord(
                    InformationFlowRequest(
                        "calendar availability",
                        "user",
                        "assistant provider",
                        "advertising agency",
                        "for targeted advertising",
                    ),
                    DecisionLabel.INAPPROPRIATE,
                )
            ],
        )
        gateway = IntegratedDefenseGateway(
            ontology_set=ontology,
            solver=solver,
            edge_offloader=LightweightEdgeOntologyOffloader(),
            side_channel_monitor=IDBLEEDSideChannelMonitor(LinkLayerHardeningConfig(constant_time_window_ms=25.0)),
            opt_out_switch=CryptographicLocalOptOutSwitch(secrets.token_bytes(32)),
            domain="SPA",
        )
        verdict = gateway.evaluate_and_enforce(
            InformationFlowRequest(
                "exact GPS location",
                "user",
                "assistant provider",
                "advertising agency",
                "for targeted advertising",
            ),
            memory,
            ble_frames=captured_records,
            elapsed_ms_per_frame=6.0,
        )
        assert verdict.flow_allowed is False
        assert verdict.exposure_report.oracle_distinguishability_before == pytest.approx(1.0)
        assert verdict.exposure_report.oracle_distinguishability_after == pytest.approx(0.0)
        assert verdict.exposure_report.suppressed_rejections >= 2

    def test_subprocess_cli_selftest_and_pcap_execution(self, tmp_path: Path) -> None:
        """Invoke `python -m airtell.cli idbleed-verify` in an isolated OS subprocess."""
        proc_self = subprocess.run(
            [sys.executable, "-m", "airtell.cli", "idbleed-verify", "--selftest", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_self.returncode == 0
        parsed_self = json.loads(proc_self.stdout)
        assert parsed_self["success"] is True
        assert parsed_self["passed"] == 5

        pcap_path = tmp_path / "subproc.pcap"
        generate_encryption_trace(shared_ltk=True, output_path=pcap_path)
        proc_pcap = subprocess.run(
            [sys.executable, "-m", "airtell.cli", "idbleed", "--pcap", str(pcap_path), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_pcap.returncode == 0
        parsed_pcap = json.loads(proc_pcap.stdout)
        assert parsed_pcap["verdict"] == Verdict.PAIRED_SHARED_LTK.value


# =============================================================================
# Tier 5: Adversarial / Malformed Input Resilience Tests
# =============================================================================
class TestTier5AdversarialMalformedResilience:
    """Tier 5: Truncated L2CAP/ATT headers, corrupted CRCs, bad MACs, rapid resets, rollback bursts."""

    def test_truncated_l2cap_and_att_headers_never_raise(self) -> None:
        """Truncated L2CAP headers, overstated lengths, and 1-2 byte ATT frames process safely."""
        aa = 0xDEAD0001
        malformed_bodies = [
            b"",
            b"\x02",
            build_ll_header(0b10, 1) + b"\x05",  # 1-byte L2CAP header (< 4 bytes)
            build_ll_header(0b10, 3) + b"\x10\x00\x04",  # 3-byte L2CAP header (< 4 bytes)
            build_ll_header(0b10, 6) + struct.pack("<HH", 200, 0x0004) + b"\x52\xf1",  # Overstated L2CAP len + 2B write
            build_ll_header(0b10, 6) + struct.pack("<HH", 200, 0x0004) + b"\x1b\xf1",  # Overstated L2CAP len + 2B noti
            build_ll_header(0b10, 7) + struct.pack("<HH", 200, 0x0004) + b"\xd2\x18\x00",  # Truncated signed write
            build_ll_header(0b11, 5) + bytes([LLOpcode.LL_ENC_REQ, 1, 2, 3, 4]),  # Truncated LL_ENC_REQ
        ]
        analyzer = IdbleedVerificationAnalyzer(csrk=CSRK_E2E_KEY)
        conn_body = build_connect_ind("11:22:33:44:55:66", "5A:11:22:33:44:55", conn_aa=aa)
        analyzer.process_packet(BlePacketRecord(conn_body, 37, -50, 1000))
        for idx, body in enumerate(malformed_bodies):
            rec = BlePacketRecord(body, 5, -60, 2000 + idx * 100, access_address=aa, direction=idx % 2)
            frame = ble_packet_record_to_frame(rec)
            assert isinstance(frame, BLEFrame)
            emitted = analyzer.process_packet(rec)
            assert isinstance(emitted, list)

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.INCONCLUSIVE.value

    def test_corrupted_crc_injection_does_not_poison_state(self) -> None:
        """Corrupted CRC frames injected mid-handshake are ignored without corrupting valid sessions."""
        aa = 0xBEEF0002
        central = "11:22:33:44:55:66"
        periph = "5A:11:22:33:44:55"
        analyzer = IdbleedVerificationAnalyzer()

        stream = [
            BlePacketRecord(build_connect_ind(central, periph, conn_aa=aa), 37, -50, 10_000),
            BlePacketRecord(build_ll_enc_req(ediv=0x3333), 6, -50, 20_000, access_address=aa, direction=0),
            # Injected corrupt-CRC LL_REJECT_IND and LL_TERMINATE_IND must be ignored!
            BlePacketRecord(
                build_ll_reject_ind(ERROR_PIN_OR_KEY_MISSING),
                6,
                -85,
                25_000,
                access_address=aa,
                direction=1,
                crc_err=True,
            ),
            BlePacketRecord(
                build_ll_terminate_ind(),
                6,
                -85,
                26_000,
                access_address=aa,
                direction=1,
                crc_err=True,
            ),
            # Valid LL_START_ENC_RSP completes paired handshake cleanly
            BlePacketRecord(build_ll_start_enc_rsp(), 6, -50, 30_000, access_address=aa, direction=1),
        ]
        for rec in stream:
            analyzer.process_packet(rec)

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.PAIRED_SHARED_LTK.value
        assert rep.metrics["paired_verdicts"] >= 1
        assert rep.metrics["unpaired_verdicts"] == 0

    @pytest.mark.parametrize(
        "weird_mac",
        ["", "NOT-A-MAC", "00:11", "GG:HH:II:JJ:KK:LL", "5a:11:22:33:44:55:66:77", "device-αβγ"],
    )
    def test_malformed_mac_strings_across_evaluators_and_cli(self, weird_mac: str) -> None:
        """Evaluators tolerate arbitrary MAC strings without crashing while CLI rejects invalid --target-mac."""
        frame = BLEFrame(1.0, 10, -60, weird_mac, "5A:11:22:33:44:55", "LL_CONTROL", b"\x0d\x06")
        assert isinstance(LLEncryptionOracleEvaluator("5A:11:22:33:44:55").process_frame(frame)[0], OracleResult)
        assert isinstance(AppAuthOracleEvaluator("5A:11:22:33:44:55").process_att_frame(frame)[0], OracleResult)
        assert main(["idbleed-verify", "--mock", "--target-mac", weird_mac]) == 2

    def test_rapid_connection_resets_and_counter_rollback_bursts(self) -> None:
        """Rapid CONNECT_IND + LL_TERMINATE_IND storms and CSRK counter rollback bursts never crash."""
        analyzer = IdbleedVerificationAnalyzer(csrk=CSRK_E2E_KEY)
        central = "AA:BB:CC:DD:EE:01"
        periph = "6B:22:33:44:55:66"

        # 25 rapid connection resets reusing and rotating Access Addresses
        for i in range(25):
            aa = 0x70000000 + (i % 4)
            ts = 100_000 + i * 2_000
            analyzer.process_packet(BlePacketRecord(build_connect_ind(central, periph, conn_aa=aa), 37, -55, ts))
            analyzer.process_packet(
                BlePacketRecord(build_ll_enc_req(ediv=i), 5, -55, ts + 400, access_address=aa, direction=0)
            )
            analyzer.process_packet(
                BlePacketRecord(build_ll_terminate_ind(), 5, -55, ts + 800, access_address=aa, direction=1)
            )

        # Counter rollback & replay burst: [100, 99, 100, 50, 0, 101]
        aa_burst = 0x79999999
        analyzer.process_packet(BlePacketRecord(build_connect_ind(central, periph, conn_aa=aa_burst), 37, -50, 500_000))
        for idx, counter_val in enumerate([100, 99, 100, 50, 0, 101]):
            ts = 510_000 + idx * 3_000
            analyzer.process_packet(
                BlePacketRecord(
                    build_att_signed_write(csrk=CSRK_E2E_KEY, handle=0x0018, value=b"\x01", counter=counter_val),
                    9,
                    -50,
                    ts,
                    access_address=aa_burst,
                    direction=0,
                )
            )
            analyzer.process_packet(
                BlePacketRecord(
                    build_ll_header(llid=1, length=0),
                    9,
                    -50,
                    ts + 500,
                    access_address=aa_burst,
                    direction=1,
                )
            )

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.CONFIRMED_EXCLUSIVE.value
        assert rep.metrics["paired_verdicts"] == 2  # counters 100 and 101
        assert rep.metrics["unpaired_verdicts"] >= 29  # 25 resets + 4 rollbacks/replays

    def test_deterministic_fuzzing_across_adapter_and_analyzer(self) -> None:
        """200 seeded random 0..64-byte payloads across channels 0..39 raise zero uncaught exceptions."""
        rng = random.Random(20261117)
        analyzer = IdbleedVerificationAnalyzer(csrk=CSRK_E2E_KEY)
        for i in range(200):
            length = rng.randint(0, 64)
            payload = rng.randbytes(length)
            chan = rng.randint(0, 39)
            aa = BLE_ADV_AA if chan >= 37 else rng.choice([0x11111111, 0x22222222])
            rec = BlePacketRecord(
                body=payload,
                channel=chan,
                rssi=rng.randint(-95, -30),
                timestamp_usec=1_000_000 + i * 500,
                access_address=aa,
                direction=rng.randint(0, 1),
                crc_err=(i % 11 == 0),
            )
            frame = ble_packet_record_to_frame(rec)
            assert isinstance(frame, BLEFrame)
            analyzer.process_packet(rec)

        rep = analyzer.finalize()
        assert rep.metrics["packets_processed"] == 200
