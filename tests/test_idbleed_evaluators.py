"""Unit and stateful protocol verification tests for IDBLEED evaluators, orchestrator, and analyzer.

Covers:
1. Canonical 5-scenario protocol verification suite:
   - ll_encryption_oracle_paired
   - ll_encryption_oracle_unpaired
   - csrk_signing_oracle_success
   - app_auth_oracle_workflow
   - active_relay_correlation
2. LLEncryptionOracleEvaluator stateful progression, rejections, timeouts, and error bounds.
3. CSRKSigningOracleEvaluator monotonic counter tracking, replay/rollback rejection, and responses.
4. AppAuthOracleEvaluator GATT 0xFFF1 state machine, 1-2 byte PDU bounds, and custom handles.
5. ActiveRelayProbeOrchestrator multi-window RPA correlation across 900.0s epochs.
6. ble_packet_record_to_frame Link-Layer/L2CAP/ATT dissection and IdbleedVerificationAnalyzer.
7. run_idbleed_protocol_checks() and ProtocolCheckResult serialization.
"""

from __future__ import annotations

import io
import struct

import pytest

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
    ProtocolCheckResult,
    ble_packet_record_to_frame,
    compute_csrk_cmac,
    run_idbleed_protocol_checks,
)
from airtell.sidechannel.models import BlePacketRecord, SideChannelAnalyzer, Verdict
from airtell.sidechannel.synthetic import (
    build_adv_direct_ind,
    build_adv_ind,
    build_att_signed_write,
    build_connect_ind,
    build_ll_enc_req,
    build_ll_header,
    build_ll_reject_ind,
    build_ll_terminate_ind,
    build_scan_req,
    generate_csrk_trace,
    generate_encryption_trace,
)
from airtell.sniff.pcap import BLE_ADV_AA, PcapBleReader

# =============================================================================
# 1. Canonical 5 Protocol Verification Scenarios
# =============================================================================


class TestCanonicalIdbleedProtocolScenarios:
    """Native pytest implementation of the 5 canonical IDBLEED protocol verification scenarios."""

    def test_ll_encryption_oracle_paired(self) -> None:
        """Canonical Scenario 1: Paired 4-way Link-Layer encryption handshake yields PAIRED."""
        target_mac = "5A:11:22:33:44:55"
        central_mac = "AA:BB:CC:DD:EE:01"
        evaluator = LLEncryptionOracleEvaluator(target_mac=target_mac, timeout_seconds=2.0)

        enc_req = LLEncryptionReqPayload(
            rand=b"\x10\x20\x30\x40\x50\x60\x70\x80",
            ediv=0x1A2B,
            skd_c=b"\x01\x02\x03\x04\x05\x06\x07\x08",
            iv_c=b"\xa1\xb2\xc3\xd4",
        ).serialize()

        r1, msg1 = evaluator.process_frame(
            BLEFrame(1.00, 12, -52, central_mac, target_mac, "LL_CONTROL", enc_req)
        )
        assert r1 is OracleResult.INDETERMINATE
        assert evaluator.state == "ENC_REQ_SENT"
        assert "LL_ENC_REQ" in msg1
        assert evaluator.last_enc_req is not None
        assert evaluator.last_enc_req.ediv == 0x1A2B

        r2, msg2 = evaluator.process_frame(
            BLEFrame(1.03, 12, -54, target_mac, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_ENC_RSP]) + b"\x11" * 12)
        )
        assert r2 is OracleResult.INDETERMINATE
        assert evaluator.state == "ENC_RSP_RECEIVED"
        assert "LL_ENC_RSP" in msg2

        r3, msg3 = evaluator.process_frame(
            BLEFrame(1.06, 12, -53, central_mac, target_mac, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_REQ]))
        )
        assert r3 is OracleResult.INDETERMINATE
        assert evaluator.state == "START_ENC_REQ_SENT"
        assert "LL_START_ENC_REQ" in msg3

        r4, msg4 = evaluator.process_frame(
            BLEFrame(1.09, 12, -54, target_mac, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert r4 is OracleResult.PAIRED
        assert evaluator.state == "ENCRYPTED"
        assert msg4 == "Observed LL_START_ENC_RSP: Matching LTK verified"

    def test_ll_encryption_oracle_unpaired(self) -> None:
        """Canonical Scenario 2: Unpaired LL_ENC_REQ rejected with LL_REJECT_IND (0x0D) yields UNPAIRED."""
        target_mac = "5A:11:22:33:44:55"
        central_mac = "DE:AD:00:11:22:33"
        evaluator = LLEncryptionOracleEvaluator(target_mac=target_mac, timeout_seconds=2.0)

        enc_req = LLEncryptionReqPayload(
            rand=b"\xaa" * 8,
            ediv=0x9999,
            skd_c=b"\xbb" * 8,
            iv_c=b"\xcc" * 4,
        ).serialize()

        res_req, _ = evaluator.process_frame(
            BLEFrame(2.00, 8, -60, central_mac, target_mac, "LL_CONTROL", enc_req)
        )
        assert res_req is OracleResult.INDETERMINATE

        res_rej, reason_rej = evaluator.process_frame(
            BLEFrame(2.04, 8, -60, target_mac, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_REJECT_IND, 0x06]))
        )
        assert res_rej is OracleResult.UNPAIRED
        assert evaluator.state == "REJECTED"
        assert reason_rej == "Observed rejection opcode 0x0D: Missing LTK"

    def test_csrk_signing_oracle_success(self) -> None:
        """Canonical Scenario 3: Valid RFC 4493 64-bit AES-CMAC signed write + LL ACK yields PAIRED."""
        target_mac = "6B:22:33:44:55:66"
        central_mac = "AA:BB:CC:DD:EE:02"
        csrk = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        handle = 0x0018
        value = b"\x01\x02\x03"
        counter = 1

        cmac = compute_csrk_cmac(csrk, handle, value, counter)
        signed_payload = ATTSignedWritePayload(
            handle=handle,
            value=value,
            signature_counter=counter,
            cmac=cmac,
        )
        assert signed_payload.verify_cmac(csrk) is True

        req_frame = BLEFrame(5.00, 15, -55, central_mac, target_mac, "ATT", signed_payload.serialize())
        ack_frame = BLEFrame(5.02, 15, -56, target_mac, central_mac, "LL_ACK", b"\x01\x00")

        evaluator = CSRKSigningOracleEvaluator(target_mac=target_mac, csrk=csrk)
        res, reason = evaluator.evaluate_signature_response(req_frame, ack_frame)
        assert res is OracleResult.PAIRED
        assert reason == "Data signature verified via CSRK ACK"
        assert evaluator.last_counter == counter

    def test_app_auth_oracle_workflow(self) -> None:
        """Canonical Scenario 4: GATT 0xFFF1 discovery -> write -> NOTIFY(OK) yields PAIRED."""
        target_mac = "7C:33:44:55:66:77"
        central_mac = "AA:BB:CC:DD:EE:03"
        evaluator = AppAuthOracleEvaluator(target_mac=target_mac, auth_handle=0xFFF1)
        assert evaluator.state == "AWAITING_SERVICE_DISCOVERY"

        r1, _ = evaluator.process_att_frame(
            BLEFrame(10.0, 20, -50, target_mac, central_mac, "ATT", bytes([ATTOpcode.ATT_READ_RSP, 0x01]))
        )
        assert r1 is OracleResult.INDETERMINATE
        assert evaluator.state == "AWAITING_AUTH_WRITE"

        write_pdu = bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"CHALLENGE_RESP"
        r2, _ = evaluator.process_att_frame(
            BLEFrame(10.1, 20, -50, central_mac, target_mac, "ATT", write_pdu)
        )
        assert r2 is OracleResult.INDETERMINATE
        assert evaluator.state == "AUTH_SUBMITTED"

        noti_pdu = bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK"
        r3, reason = evaluator.process_att_frame(
            BLEFrame(10.2, 20, -50, target_mac, central_mac, "ATT", noti_pdu)
        )
        assert r3 is OracleResult.PAIRED
        assert evaluator.state == "AUTHENTICATED"
        assert reason == "GATT Auth succeeded: NOTIFY(OK) received"

    def test_active_relay_correlation(self) -> None:
        """Canonical Scenario 5: Multi-window RPA correlation across 900.0s rotation epoch."""
        orchestrator = ActiveRelayProbeOrchestrator(
            canonical_target_id="audited-peripheral-01",
            rpa_rotation_window_sec=900.0,
        )
        central_mac = "AA:BB:CC:DD:EE:04"
        enc_req = LLEncryptionReqPayload(
            rand=b"\x01" * 8,
            ediv=0x0007,
            skd_c=b"\x02" * 8,
            iv_c=b"\x03" * 4,
        ).serialize()
        captured_req = BLEFrame(100.0, 9, -55, central_mac, "50:00:00:00:00:01", "LL_CONTROL", enc_req)

        rpa_w1 = "5A:AA:BB:CC:DD:01"
        rpa_w2 = "6E:AA:BB:CC:DD:02"
        bystander_rpa = "71:FF:EE:DD:CC:99"

        probed_1 = orchestrator.relay_probe_frame(captured_req, rpa_w1)
        eval_r1 = LLEncryptionOracleEvaluator(target_mac=rpa_w1)
        eval_r1.process_frame(probed_1)
        res_r1, _ = eval_r1.process_frame(
            BLEFrame(100.05, 9, -55, rpa_w1, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert orchestrator.evaluate_and_correlate(rpa_w1, res_r1, timestamp=100.0) is True

        probed_unpaired = orchestrator.relay_probe_frame(captured_req, bystander_rpa)
        eval_unpaired = LLEncryptionOracleEvaluator(target_mac=bystander_rpa)
        eval_unpaired.process_frame(probed_unpaired)
        res_unpaired, _ = eval_unpaired.process_frame(
            BLEFrame(200.05, 9, -65, bystander_rpa, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_REJECT_IND, 0x06]))
        )
        assert orchestrator.evaluate_and_correlate(bystander_rpa, res_unpaired, timestamp=200.0) is False

        probed_2 = orchestrator.relay_probe_frame(captured_req, rpa_w2)
        probed_2.timestamp = 1000.0
        eval_r2 = LLEncryptionOracleEvaluator(target_mac=rpa_w2)
        eval_r2.process_frame(probed_2)
        res_r2, _ = eval_r2.process_frame(
            BLEFrame(1000.05, 9, -54, rpa_w2, central_mac, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert orchestrator.evaluate_and_correlate(rpa_w2, res_r2, timestamp=1000.0) is True

        assert orchestrator.probe_count == 3
        assert orchestrator.identity_record.observed_rpas == [rpa_w1, rpa_w2]
        assert orchestrator.rotation_intervals == [900.0]


# =============================================================================
# 2. LLEncryptionOracleEvaluator Stateful & Edge Coverage
# =============================================================================


class TestLLEncryptionOracleEvaluator:
    """Comprehensive stateful coverage for LLEncryptionOracleEvaluator."""

    def test_crc_mac_empty_truncated_and_unrelated_opcodes(self) -> None:
        target = "AA:BB:CC:11:22:33"
        peer = "44:55:66:77:88:99"
        evaluator = LLEncryptionOracleEvaluator(target_mac=target, timeout_seconds=2.0)
        enc_req = LLEncryptionReqPayload(b"\x11" * 8, 0x0042, b"\x22" * 8, b"\x33" * 4).serialize()

        # Invalid CRC ignored
        res, reason = evaluator.process_frame(
            BLEFrame(1.0, 10, -55, peer, target, "LL_CONTROL", enc_req, crc_valid=False)
        )
        assert res is OracleResult.INDETERMINATE
        assert "CRC" in reason

        # Unrelated MAC ignored
        res, reason = evaluator.process_frame(
            BLEFrame(1.0, 10, -55, "DE:AD:BE:EF:00:01", "DE:AD:BE:EF:00:02", "LL_CONTROL", enc_req)
        )
        assert res is OracleResult.INDETERMINATE
        assert "MAC" in reason

        # Empty PDU ignored
        res, reason = evaluator.process_frame(BLEFrame(1.0, 10, -55, peer, target, "LL_CONTROL", b""))
        assert res is OracleResult.INDETERMINATE
        assert reason == "Empty PDU"

        # Truncated LL_ENC_REQ (< 23 bytes)
        res, reason = evaluator.process_frame(
            BLEFrame(1.0, 10, -55, peer, target, "LL_CONTROL", bytes([LLOpcode.LL_ENC_REQ, 0x01, 0x02]))
        )
        assert res is OracleResult.INDETERMINATE
        assert "Truncated" in reason

        # Unrelated control opcode (e.g. LL_PING_REQ)
        res, reason = evaluator.process_frame(
            BLEFrame(1.1, 10, -55, peer, target, "LL_CONTROL", bytes([LLOpcode.LL_PING_REQ]))
        )
        assert res is OracleResult.INDETERMINATE
        assert "0x12" in reason

    @pytest.mark.parametrize(
        ("pdu_bytes", "expected_state", "expected_substr"),
        [
            (bytes([LLOpcode.LL_REJECT_IND, 0x06]), "REJECTED", "0x0D"),
            (bytes([LLOpcode.LL_REJECT_EXT_IND, LLOpcode.LL_ENC_REQ, 0x06]), "REJECTED", "0x11"),
            (bytes([LLOpcode.LL_TERMINATE_IND, 0x05]), "TERMINATED", "terminated"),
        ],
    )
    def test_rejection_and_termination_variants(
        self,
        pdu_bytes: bytes,
        expected_state: str,
        expected_substr: str,
    ) -> None:
        target = "AA:BB:CC:11:22:33"
        peer = "44:55:66:77:88:99"
        evaluator = LLEncryptionOracleEvaluator(target_mac=target, timeout_seconds=2.0)
        enc_req = LLEncryptionReqPayload(b"\x11" * 8, 0x0042, b"\x22" * 8, b"\x33" * 4).serialize()

        evaluator.process_frame(BLEFrame(20.0, 10, -55, peer, target, "LL_CONTROL", enc_req))
        res, reason = evaluator.process_frame(
            BLEFrame(20.1, 10, -55, target.lower(), peer, "LL_CONTROL", pdu_bytes)
        )
        assert res is OracleResult.UNPAIRED
        assert evaluator.state == expected_state
        assert expected_substr.lower() in reason.lower()

    def test_timeout_expiry_and_midstream_enc_rsp_initiation(self) -> None:
        target = "AA:BB:CC:11:22:33"
        peer = "44:55:66:77:88:99"
        evaluator = LLEncryptionOracleEvaluator(target_mac=target, timeout_seconds=2.0)

        # Mid-stream capture starting at LL_ENC_RSP sets start_time and activates handshake
        res_rsp, _ = evaluator.process_frame(
            BLEFrame(10.0, 10, -55, target, peer, "LL_CONTROL", bytes([LLOpcode.LL_ENC_RSP]) + b"\x00" * 12)
        )
        assert res_rsp is OracleResult.INDETERMINATE
        assert evaluator.start_time == 10.0
        assert evaluator.state == "ENC_RSP_RECEIVED"

        # Elapsed 2.5s > 2.0s triggers timeout and resets state
        res_to, reason_to = evaluator.process_frame(
            BLEFrame(12.5, 10, -55, target, peer, "LL_CONTROL", bytes([LLOpcode.LL_START_ENC_RSP]))
        )
        assert res_to is OracleResult.INDETERMINATE
        assert "timeout" in reason_to.lower()
        assert evaluator.state == "IDLE"
        assert evaluator.start_time == 0.0


# =============================================================================
# 3. CSRKSigningOracleEvaluator Stateful & Edge Coverage
# =============================================================================


class TestCSRKSigningOracleEvaluator:
    """Comprehensive stateful coverage for CSRKSigningOracleEvaluator."""

    def test_invalid_csrk_length_raises_on_init(self) -> None:
        with pytest.raises(ValueError, match="CSRK must be 16 bytes"):
            CSRKSigningOracleEvaluator(target_mac="AA:BB:CC:DD:EE:FF", csrk=b"short")

    def test_monotonic_progression_replay_rollback_and_failure_modes(self) -> None:
        target = "AA:BB:CC:DD:EE:FF"
        central = "11:22:33:44:55:66"
        csrk = b"\x42" * 16
        evaluator = CSRKSigningOracleEvaluator(target_mac=target, csrk=csrk)

        def make_signed_req(counter: int, key: bytes = csrk) -> BLEFrame:
            mac = compute_csrk_cmac(key, 0x0012, b"\x01", counter)
            pdu = ATTSignedWritePayload(0x0012, b"\x01", counter, mac).serialize()
            return BLEFrame(1.0 + counter, 5, -60, central, target, "ATT", pdu)

        ack_rsp = BLEFrame(2.1, 5, -60, target, central, "LL_DATA", b"\x01\x00")
        empty_rsp = BLEFrame(2.1, 5, -60, target, central, "LL_EMPTY", b"")
        term_rsp = BLEFrame(2.1, 5, -60, target, central, "LL_CONTROL", bytes([LLOpcode.LL_TERMINATE_IND, 0x3D]))
        att_err_rsp = BLEFrame(
            2.1,
            5,
            -60,
            target,
            central,
            "ATT",
            bytes([ATTOpcode.ATT_ERROR_RSP, ATTOpcode.ATT_SIGNED_WRITE_CMD, 0x12, 0x00, 0x08]),
        )

        # Empty response, LL_TERMINATE_IND, and ATT_ERROR_RSP return UNPAIRED without advancing counter
        for failure_rsp in (empty_rsp, term_rsp, att_err_rsp):
            res, _ = evaluator.evaluate_signature_response(make_signed_req(100), failure_rsp)
            assert res is OracleResult.UNPAIRED
            assert evaluator.last_counter is None

        # Sequential progression: 0 -> 10 -> 11 -> 0xFFFFFFFF
        for next_counter in (0, 10, 11):
            res, reason = evaluator.evaluate_signature_response(make_signed_req(next_counter), ack_rsp)
            assert res is OracleResult.PAIRED
            assert reason == "Data signature verified via CSRK ACK"
            assert evaluator.last_counter == next_counter

        # Replay (11 == 11) and rollback (9 < 11) rejected as UNPAIRED
        for bad_counter in (11, 9, 0):
            res, reason = evaluator.evaluate_signature_response(make_signed_req(bad_counter), ack_rsp)
            assert res is OracleResult.UNPAIRED
            assert "replay or rollback" in reason
            assert evaluator.last_counter == 11

        # Wrong CSRK fails CMAC verification -> UNPAIRED
        res, reason = evaluator.evaluate_signature_response(make_signed_req(12, key=b"\x99" * 16), ack_rsp)
        assert res is OracleResult.UNPAIRED
        assert "Invalid CSRK" in reason
        assert evaluator.last_counter == 11

        # Reset clears last_counter so counter=0 succeeds again
        evaluator.reset()
        assert evaluator.last_counter is None
        res, _ = evaluator.evaluate_signature_response(make_signed_req(0), ack_rsp)
        assert res is OracleResult.PAIRED
        assert evaluator.last_counter == 0

    def test_indeterminate_guards_and_unkeyed_mode(self) -> None:
        target = "AA:BB:CC:DD:EE:FF"
        central = "11:22:33:44:55:66"
        csrk = b"\x55" * 16
        unkeyed = CSRKSigningOracleEvaluator(target_mac=target, csrk=None)

        mac = compute_csrk_cmac(csrk, 0x0012, b"\x01", 5)
        signed_wire = ATTSignedWritePayload(0x0012, b"\x01", 5, mac).serialize()
        valid_req = BLEFrame(1.0, 5, -60, central, target, "ATT", signed_wire)
        ack_rsp = BLEFrame(1.1, 5, -60, target, central, "LL_ACK", b"\x01\x00")

        # Invalid CRC
        bad_crc = BLEFrame(1.1, 5, -60, target, central, "LL_ACK", b"\x01\x00", crc_valid=False)
        assert unkeyed.evaluate_signature_response(valid_req, bad_crc)[0] is OracleResult.INDETERMINATE

        # MAC mismatch
        foreign_rsp = BLEFrame(1.1, 5, -60, "DE:AD:00:00:00:01", "DE:AD:00:00:00:02", "LL_ACK", b"\x01\x00")
        assert unkeyed.evaluate_signature_response(valid_req, foreign_rsp)[0] is OracleResult.INDETERMINATE

        # Non-signed-write request PDU
        non_sw = BLEFrame(1.0, 5, -60, central, target, "ATT", bytes([ATTOpcode.ATT_WRITE_CMD, 0x12, 0x00, 0x01]))
        assert unkeyed.evaluate_signature_response(non_sw, ack_rsp)[0] is OracleResult.INDETERMINATE

        # Truncated ATT_SIGNED_WRITE_CMD (< 15 bytes)
        trunc_sw = BLEFrame(1.0, 5, -60, central, target, "ATT", bytes([ATTOpcode.ATT_SIGNED_WRITE_CMD, 0x12]))
        assert unkeyed.evaluate_signature_response(trunc_sw, ack_rsp)[0] is OracleResult.INDETERMINATE

        # Response sent by central rather than target peripheral -> INDETERMINATE
        echo_rsp = BLEFrame(1.1, 5, -60, central, target, "LL_ACK", b"\x01\x00")
        assert unkeyed.evaluate_signature_response(valid_req, echo_rsp)[0] is OracleResult.INDETERMINATE

        # Unkeyed mode accepts valid progression when ACK comes from target
        assert unkeyed.evaluate_signature_response(valid_req, ack_rsp)[0] is OracleResult.PAIRED
        assert unkeyed.last_counter == 5


# =============================================================================
# 4. AppAuthOracleEvaluator Stateful & Bounds Coverage
# =============================================================================


class TestAppAuthOracleEvaluator:
    """Comprehensive GATT state machine, bounds, and custom handle tests for AppAuthOracleEvaluator."""

    @pytest.mark.parametrize(
        "discovery_opcode",
        [ATTOpcode.ATT_READ_RSP, ATTOpcode.ATT_READ_BY_TYPE_RSP, ATTOpcode.ATT_FIND_INFO_RSP],
    )
    @pytest.mark.parametrize("write_opcode", [ATTOpcode.ATT_WRITE_CMD, ATTOpcode.ATT_WRITE_REQ])
    def test_custom_handle_discovery_write_and_notify_variants(
        self,
        discovery_opcode: ATTOpcode,
        write_opcode: ATTOpcode,
    ) -> None:
        target = "CA:FE:BA:BE:00:01"
        central = "10:20:30:40:50:60"
        custom_handle = 0x0042
        evaluator = AppAuthOracleEvaluator(target_mac=target, auth_handle=custom_handle)

        # 1-byte or 2-byte discovery response advances state cleanly
        r1, _ = evaluator.process_att_frame(
            BLEFrame(1.0, 12, -50, target, central, "ATT", bytes([int(discovery_opcode)]))
        )
        assert r1 is OracleResult.INDETERMINATE
        assert evaluator.state == "AWAITING_AUTH_WRITE"

        # Write to custom auth_handle advances to AUTH_SUBMITTED
        write_pdu = bytes([int(write_opcode)]) + struct.pack("<H", custom_handle) + b"TOKEN"
        r2, _ = evaluator.process_att_frame(BLEFrame(1.1, 12, -50, central, target, "ATT", write_pdu))
        assert r2 is OracleResult.INDETERMINATE
        assert evaluator.state == "AUTH_SUBMITTED"

        # Valid notification completes authentication
        noti_pdu = bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", custom_handle) + b"OK"
        r3, _ = evaluator.process_att_frame(BLEFrame(1.2, 12, -50, target, central, "ATT", noti_pdu))
        assert r3 is OracleResult.PAIRED
        assert evaluator.state == "AUTHENTICATED"

    @pytest.mark.parametrize("err_token", [b"ERR", b"ERROR", b"FAIL", b"DENIED", b"denied"])
    def test_error_notifications_and_att_error_rsp_rejections(self, err_token: bytes) -> None:
        target = "CA:FE:BA:BE:00:01"
        central = "10:20:30:40:50:60"
        evaluator = AppAuthOracleEvaluator(target_mac=target, auth_handle=0xFFF1)

        evaluator.process_att_frame(BLEFrame(1.0, 12, -50, target, central, "ATT", bytes([ATTOpcode.ATT_READ_RSP, 1])))
        evaluator.process_att_frame(
            BLEFrame(
                1.1,
                12,
                -50,
                central,
                target,
                "ATT",
                bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"BAD",
            )
        )
        res, reason = evaluator.process_att_frame(
            BLEFrame(
                1.2,
                12,
                -50,
                target,
                central,
                "ATT",
                bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + err_token,
            )
        )
        assert res is OracleResult.UNPAIRED
        assert evaluator.state == "REJECTED"
        assert "error notification" in reason

        # Explicit ATT_ERROR_RSP rejection
        evaluator.reset()
        res_err, reason_err = evaluator.process_att_frame(
            BLEFrame(2.0, 12, -50, target, central, "ATT", bytes([ATTOpcode.ATT_ERROR_RSP, 0x12, 0xF1, 0xFF, 0x05]))
        )
        assert res_err is OracleResult.UNPAIRED
        assert evaluator.state == "REJECTED"
        assert "ATT_ERROR_RSP" in reason_err

    def test_bounds_checks_terminations_and_unhandled_frames(self) -> None:
        target = "CA:FE:BA:BE:00:01"
        central = "10:20:30:40:50:60"
        evaluator = AppAuthOracleEvaluator(target_mac=target, auth_handle=0xFFF1)

        # Invalid CRC & MAC mismatch
        assert (
            evaluator.process_att_frame(BLEFrame(1.0, 12, -50, central, target, "ATT", b"\x0b", crc_valid=False))[0]
            is OracleResult.INDETERMINATE
        )
        assert (
            evaluator.process_att_frame(
                BLEFrame(1.0, 12, -50, "00:11:22:33:44:55", "66:77:88:99:AA:BB", "ATT", b"\x0b")
            )[0]
            is OracleResult.INDETERMINATE
        )

        # Empty PDU before discovery -> INDETERMINATE; after discovery -> UNPAIRED
        assert evaluator.process_att_frame(BLEFrame(1.0, 12, -50, central, target, "ATT", b"")) == (
            OracleResult.INDETERMINATE,
            "Empty PDU",
        )
        evaluator.process_att_frame(BLEFrame(1.1, 12, -50, target, central, "ATT", bytes([ATTOpcode.ATT_READ_RSP, 1])))
        empty_after, _ = evaluator.process_att_frame(BLEFrame(1.2, 12, -50, central, target, "ATT", b""))
        assert empty_after is OracleResult.UNPAIRED

        # Truncated 2-byte write & notification, non-auth write, notification before AUTH_SUBMITTED, unhandled opcode
        evaluator.reset()
        evaluator.process_att_frame(BLEFrame(1.1, 12, -50, target, central, "ATT", bytes([ATTOpcode.ATT_READ_RSP, 1])))
        assert (
            evaluator.process_att_frame(
                BLEFrame(1.2, 12, -50, central, target, "ATT", bytes([ATTOpcode.ATT_WRITE_CMD, 0xF1]))
            )[0]
            is OracleResult.INDETERMINATE
        )
        assert (
            evaluator.process_att_frame(
                BLEFrame(
                    1.3,
                    12,
                    -50,
                    central,
                    target,
                    "ATT",
                    bytes([ATTOpcode.ATT_WRITE_REQ]) + struct.pack("<H", 0x2902) + b"\x01\x00",
                )
            )[0]
            is OracleResult.INDETERMINATE
        )
        assert (
            evaluator.process_att_frame(
                BLEFrame(1.4, 12, -50, target, central, "ATT", bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI, 0xF1]))
            )[0]
            is OracleResult.INDETERMINATE
        )
        assert (
            evaluator.process_att_frame(
                BLEFrame(
                    1.5,
                    12,
                    -50,
                    target,
                    central,
                    "ATT",
                    bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK",
                )
            )[0]
            is OracleResult.INDETERMINATE
        )
        # 3-byte ATT_EXCHANGE_MTU_REQ (0x02) has len==3 and pdu_type=="ATT", not LL_TERMINATE_IND
        res_mtu, reason_mtu = evaluator.process_att_frame(
            BLEFrame(1.6, 12, -50, central, target, "ATT", bytes([ATTOpcode.ATT_EXCHANGE_MTU_REQ, 0xF7, 0x00]))
        )
        assert res_mtu is OracleResult.INDETERMINATE
        assert "Unhandled" in reason_mtu

        # 1-byte and 2-byte LL_TERMINATE_IND return UNPAIRED
        for term_bytes in (bytes([LLOpcode.LL_TERMINATE_IND]), bytes([LLOpcode.LL_TERMINATE_IND, 0x13])):
            evaluator.reset()
            res_t, reason_t = evaluator.process_att_frame(
                BLEFrame(2.0, 12, -50, target, central, "LL_CONTROL", term_bytes)
            )
            assert res_t is OracleResult.UNPAIRED
            assert evaluator.state == "TERMINATED"
            assert reason_t == "Connection terminated prior to GATT auth completion"


# =============================================================================
# 5. ActiveRelayProbeOrchestrator, Packet Adapter & Analyzer
# =============================================================================


class TestOrchestratorAdapterAndAnalyzer:
    """Tests ActiveRelayProbeOrchestrator, ble_packet_record_to_frame, and IdbleedVerificationAnalyzer."""

    def test_orchestrator_validation_dedup_and_summary(self) -> None:
        with pytest.raises(ValueError, match="rpa_rotation_window_sec must be > 0"):
            ActiveRelayProbeOrchestrator("dev-01", rpa_rotation_window_sec=0.0)
        with pytest.raises(ValueError, match="rpa_rotation_window_sec must be > 0"):
            ActiveRelayProbeOrchestrator("dev-01", rpa_rotation_window_sec=-10.0)

        orch = ActiveRelayProbeOrchestrator("canonical-watch-01", rpa_rotation_window_sec=900.0)
        empty_summary = orch.correlation_summary()
        assert empty_summary["correlated_rpa_count"] == 0
        assert empty_summary["mean_rotation_interval_sec"] == 0.0
        assert empty_summary["privacy_leak_detected"] is False

        # Wall-clock fallback when timestamp=None on first observation
        orch_clock = ActiveRelayProbeOrchestrator("clock-dev", rpa_rotation_window_sec=900.0)
        assert orch_clock.evaluate_and_correlate("5A:00:00:00:00:01", OracleResult.PAIRED) is True
        assert orch_clock.identity_record.last_seen > 0.0

        # Multi-window 900.0s progression with case-insensitive deduplication
        rpa_1 = "5A:11:22:33:44:01"
        rpa_2 = "6B:11:22:33:44:02"
        rpa_3 = "7C:11:22:33:44:03"
        assert orch.evaluate_and_correlate(rpa_1, OracleResult.PAIRED, timestamp=1000.0) is True
        assert orch.evaluate_and_correlate(rpa_1.lower(), OracleResult.PAIRED, timestamp=1100.0) is True
        assert orch.evaluate_and_correlate("7F:99:99:99:99:99", OracleResult.UNPAIRED, timestamp=1200.0) is False
        assert orch.evaluate_and_correlate("7F:88:88:88:88:88", OracleResult.INDETERMINATE, timestamp=1300.0) is False
        assert orch.evaluate_and_correlate(rpa_2, OracleResult.PAIRED, timestamp=2000.0) is True
        assert orch.evaluate_and_correlate(rpa_3, OracleResult.PAIRED, timestamp=2900.0) is True

        summary = orch.correlation_summary()
        assert summary["canonical_id"] == "canonical-watch-01"
        assert summary["correlated_rpa_count"] == 3
        assert summary["observed_rpas"] == [rpa_1, rpa_2, rpa_3]
        assert summary["rotation_intervals"] == [900.0, 900.0]
        assert summary["mean_rotation_interval_sec"] == pytest.approx(900.0)
        assert summary["aligned_15min_transitions"] == 2
        assert summary["privacy_leak_detected"] is True

    def test_ble_packet_record_to_frame_all_pdu_branches(self) -> None:
        conn_aa = 0x5065719A

        # Advertising PDUs: CONNECT_IND, ADV_IND, SCAN_REQ, ADV_DIRECT_IND, and malformed adv
        conn_body = build_connect_ind("11:22:33:44:55:66", "AA:BB:CC:DD:EE:FF", conn_aa=conn_aa)
        conn_frame = ble_packet_record_to_frame(BlePacketRecord(conn_body, 37, -48, 1_500_000))
        assert conn_frame.pdu_type == "CONNECT_IND"
        assert conn_frame.timestamp == pytest.approx(1.5)
        assert conn_frame.source_mac == "11:22:33:44:55:66"
        assert conn_frame.dest_mac == "AA:BB:CC:DD:EE:FF"

        adv_rec = BlePacketRecord(build_adv_ind("AA:BB:CC:DD:EE:FF", b"\x02\x01\x06"), 37, -60, 2_000_000)
        assert ble_packet_record_to_frame(adv_rec).pdu_type == "ADV_IND"

        scan_rec = BlePacketRecord(build_scan_req("11:22:33:44:55:66", "AA:BB:CC:DD:EE:FF"), 38, -55, 2_100_000)
        assert ble_packet_record_to_frame(scan_rec).pdu_type == "SCAN_REQ"

        direct_rec = BlePacketRecord(
            build_adv_direct_ind("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"),
            39,
            -52,
            2_200_000,
        )
        assert ble_packet_record_to_frame(direct_rec).pdu_type == "ADV_DIRECT_IND"
        mal_adv = ble_packet_record_to_frame(BlePacketRecord(b"\x00", 37, -70, 2_300_000, access_address=BLE_ADV_AA))
        assert mal_adv.pdu_type == "MALFORMED"

        # Data channel: LL_CONTROL, ATT, non-ATT L2CAP, L2CAP_TRUNCATED, LL_EMPTY, LL_DATA, MALFORMED
        enc_frame = ble_packet_record_to_frame(
            BlePacketRecord(build_ll_enc_req(ediv=0x1234), 11, -50, 3_000_000, access_address=conn_aa, direction=0)
        )
        assert enc_frame.pdu_type == "LL_CONTROL"
        assert enc_frame.source_mac == f"CENTRAL_{conn_aa:08X}"
        assert LLEncryptionReqPayload.deserialize(enc_frame.payload).ediv == 0x1234

        csrk = b"\x55" * 16
        sw_frame = ble_packet_record_to_frame(
            BlePacketRecord(
                build_att_signed_write(csrk=csrk, handle=0x0025, value=b"ping", counter=7),
                12,
                -52,
                4_000_000,
                access_address=conn_aa,
                direction=1,
                crc_err=True,
            )
        )
        assert sw_frame.pdu_type == "ATT"
        assert sw_frame.crc_valid is False
        assert sw_frame.source_mac == f"PERIPH_{conn_aa:08X}"
        assert ATTSignedWritePayload.deserialize(sw_frame.payload).verify_cmac(csrk) is True

        # Non-ATT L2CAP signaling CID (0x0005)
        sig_l2cap = struct.pack("<HH", 2, 0x0005) + b"\xaa\xbb"
        sig_rec = BlePacketRecord(
            build_ll_header(llid=0b10, length=len(sig_l2cap)) + sig_l2cap,
            6,
            -55,
            4_500_000,
            access_address=conn_aa,
        )
        l2cap_frame = ble_packet_record_to_frame(sig_rec)
        assert l2cap_frame.pdu_type == "L2CAP"
        assert l2cap_frame.payload == b"\xaa\xbb"

        # Truncated L2CAP (< 4 bytes)
        trunc_rec = BlePacketRecord(
            build_ll_header(llid=0b10, length=2) + b"\x01\x02",
            6,
            -55,
            4_600_000,
            access_address=conn_aa,
        )
        trunc_l2cap = ble_packet_record_to_frame(trunc_rec)
        assert trunc_l2cap.pdu_type == "L2CAP_TRUNCATED"

        # Empty data vs continuation LL_DATA vs 1-byte malformed data PDU
        empty_rec = BlePacketRecord(build_ll_header(llid=1, length=0), 5, -60, 5_000_000, access_address=conn_aa)
        assert ble_packet_record_to_frame(empty_rec).pdu_type == "LL_EMPTY"

        data_rec = BlePacketRecord(
            build_ll_header(llid=1, length=2) + b"\xde\xad",
            5,
            -60,
            5_050_000,
            access_address=conn_aa,
        )
        assert ble_packet_record_to_frame(data_rec).pdu_type == "LL_DATA"
        assert (
            ble_packet_record_to_frame(BlePacketRecord(b"\x01", 5, -60, 5_100_000, access_address=conn_aa)).pdu_type
            == "MALFORMED"
        )

    def test_idbleed_verification_analyzer_verdicts_and_filtering(self) -> None:
        analyzer = IdbleedVerificationAnalyzer()
        assert isinstance(analyzer, SideChannelAnalyzer)
        assert analyzer.finalize().verdict == Verdict.INCONCLUSIVE.value

        # Paired + Unpaired -> CONFIRMED_EXCLUSIVE
        paired_pcap = generate_encryption_trace(
            shared_ltk=True,
            central_addr="11:22:33:44:55:66",
            periph_addr="AA:BB:CC:DD:EE:01",
            conn_aa=0x11112222,
        )
        unpaired_pcap = generate_encryption_trace(
            shared_ltk=False,
            central_addr="77:88:99:AA:BB:CC",
            periph_addr="AA:BB:CC:DD:EE:01",
            base_time_usec=5_000_000,
            conn_aa=0x12345678,
        )
        for blob in (paired_pcap, unpaired_pcap):
            with PcapBleReader(io.BytesIO(blob)) as reader:
                for pkt in reader:
                    analyzer.process_packet(pkt)

        rep = analyzer.finalize()
        assert rep.verdict == Verdict.CONFIRMED_EXCLUSIVE.value
        assert rep.metrics["paired_verdicts"] >= 1
        assert rep.metrics["unpaired_verdicts"] >= 1

        # CSRK stream + LL_EMPTY ACK -> PAIRED_SHARED_LTK
        csrk = b"\x33" * 16
        conn_aa = 0x55667788
        csrk_analyzer = IdbleedVerificationAnalyzer(csrk=csrk, target_mac="AA:BB:CC:DD:EE:02")
        csrk_pcap = generate_csrk_trace(
            counter_sequence=[1, 2],
            csrk=csrk,
            central_addr="11:22:33:44:55:66",
            periph_addr="AA:BB:CC:DD:EE:02",
            aa=conn_aa,
        )
        with PcapBleReader(io.BytesIO(csrk_pcap)) as reader:
            for pkt in reader:
                rec = BlePacketRecord.from_captured_ble_packet(pkt)
                csrk_analyzer.process_packet(rec)
                if rec.access_address == conn_aa and rec.channel < 37:
                    csrk_analyzer.process_packet(
                        BlePacketRecord(
                            body=build_ll_header(llid=1, length=0, nesn=1, sn=0),
                            channel=rec.channel,
                            rssi=-55,
                            timestamp_usec=rec.timestamp_usec + 1500,
                            access_address=conn_aa,
                            direction=1,
                        )
                    )
        assert csrk_analyzer.finalize().verdict == Verdict.PAIRED_SHARED_LTK.value

        # Non-matching target_mac filter ignores packets cleanly
        filtered = IdbleedVerificationAnalyzer(target_mac="FF:EE:DD:CC:BB:AA")
        with PcapBleReader(io.BytesIO(paired_pcap)) as reader:
            for pkt in reader:
                filtered.process_packet(pkt)
        assert filtered.finalize().verdict == Verdict.INCONCLUSIVE.value

        # GATT AppAuth + mid-session LL_TERMINATE_IND -> REJECTED_UNTRUSTED
        analyzer.reset()
        gatt_aa = 0x99887766
        gatt_conn = build_connect_ind("11:22:33:44:55:66", "AA:BB:CC:DD:EE:09", conn_aa=gatt_aa)
        analyzer.process_packet(BlePacketRecord(gatt_conn, 37, -50, 900_000))
        l2cap_read = struct.pack("<HH", 2, 0x0004) + bytes([ATTOpcode.ATT_READ_RSP, 0x01])
        analyzer.process_packet(
            BlePacketRecord(
                build_ll_header(llid=2, length=len(l2cap_read)) + l2cap_read,
                6,
                -50,
                910_000,
                access_address=gatt_aa,
                direction=1,
            )
        )
        analyzer.process_packet(
            BlePacketRecord(build_ll_terminate_ind(), 6, -50, 920_000, access_address=gatt_aa, direction=1)
        )
        rej_rep = analyzer.finalize()
        assert rej_rep.verdict == Verdict.REJECTED_UNTRUSTED.value
        assert any(f.details["evaluator"] == "AppAuthOracleEvaluator" for f in rej_rep.findings)
        assert any(f.details["evaluator"] == "LLEncryptionOracleEvaluator" for f in rej_rep.findings)
        assert build_ll_reject_ind() is not None

    def test_run_idbleed_protocol_checks_all_five_pass(self) -> None:
        checks = run_idbleed_protocol_checks()
        assert len(checks) == 5
        expected_names = [
            "ll_encryption_oracle_paired",
            "ll_encryption_oracle_unpaired",
            "csrk_signing_oracle_success",
            "app_auth_oracle_workflow",
            "active_relay_correlation",
        ]
        assert [c.name for c in checks] == expected_names
        for check in checks:
            assert isinstance(check, ProtocolCheckResult)
            assert check.passed is True
            as_dict = check.to_dict()
            assert as_dict["name"] == check.name
            assert as_dict["passed"] is True
            assert as_dict["oracle_result"] == check.oracle_result.name
            assert isinstance(as_dict["detail"], str) and len(str(as_dict["detail"])) > 0
