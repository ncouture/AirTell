"""AirTell packet adapter, SideChannelAnalyzer integration, and protocol invariant self-checks."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from airtell.idbleed.evaluators import (
    AppAuthOracleEvaluator,
    CSRKSigningOracleEvaluator,
    LLEncryptionOracleEvaluator,
)
from airtell.idbleed.models import (
    FINDING_TYPE_IDBLEED,
    L2CAP_CID_ATT,
    ATTOpcode,
    ATTSignedWritePayload,
    BLEFrame,
    LLEncryptionReqPayload,
    LLOpcode,
    OracleResult,
    compute_csrk_cmac,
)
from airtell.idbleed.orchestrator import ActiveRelayProbeOrchestrator
from airtell.sidechannel.ll_dissector import dissect_advertising_pdu
from airtell.sidechannel.models import (
    AnalyzerReport,
    BlePacketRecord,
    SideChannelAnalyzer,
    SideChannelFinding,
    Verdict,
)
from airtell.sniff.pcap import BLE_ADV_AA


def ble_packet_record_to_frame(
    record: BlePacketRecord,
    source_mac: str | None = None,
    dest_mac: str | None = None,
) -> BLEFrame:
    """Convert an AirTell BlePacketRecord into a normalized BLEFrame for specification auditing.

    Args:
        record: AirTell BlePacketRecord (or compatible packet object).
        source_mac: Optional resolved transmitter MAC address for data-channel packets.
        dest_mac: Optional resolved receiver MAC address for data-channel packets.

    Returns:
        Normalized BLEFrame with extracted inner LL Control or ATT PDU payload.
    """
    coerced = BlePacketRecord.coerce(record)
    crc_valid = not coerced.crc_err
    ts = coerced.timestamp

    if coerced.access_address == BLE_ADV_AA or coerced.channel >= 37:
        adv = dissect_advertising_pdu(coerced.body)
        if adv is None:
            return BLEFrame(
                timestamp=ts,
                channel=coerced.channel,
                rssi=coerced.rssi,
                source_mac=source_mac or "00:00:00:00:00:00",
                dest_mac=dest_mac or "FF:FF:FF:FF:FF:FF",
                pdu_type="MALFORMED",
                payload=b"",
                crc_valid=crc_valid,
            )

        if adv.pdu_type == 0x05:  # CONNECT_IND
            src = source_mac or adv.init_a or "00:00:00:00:00:00"
            dst = dest_mac or adv.adv_a or "FF:FF:FF:FF:FF:FF"
            inner = coerced.body[2:]
        elif adv.pdu_type == 0x03:  # SCAN_REQ
            src = source_mac or adv.scan_a or "00:00:00:00:00:00"
            dst = dest_mac or adv.adv_a or "FF:FF:FF:FF:FF:FF"
            inner = coerced.body[2:]
        elif adv.pdu_type == 0x01:  # ADV_DIRECT_IND
            src = source_mac or adv.adv_a or "00:00:00:00:00:00"
            dst = dest_mac or adv.target_a or "FF:FF:FF:FF:FF:FF"
            inner = coerced.body[2:]
        else:
            src = source_mac or adv.adv_a or "00:00:00:00:00:00"
            dst = dest_mac or "FF:FF:FF:FF:FF:FF"
            inner = adv.data

        return BLEFrame(
            timestamp=ts,
            channel=coerced.channel,
            rssi=coerced.rssi,
            source_mac=src,
            dest_mac=dst,
            pdu_type=adv.pdu_name,
            payload=inner,
            crc_valid=crc_valid,
        )

    central_default = f"CENTRAL_{coerced.access_address:08X}"
    periph_default = f"PERIPH_{coerced.access_address:08X}"
    src = source_mac or (central_default if coerced.direction == 0 else periph_default)
    dst = dest_mac or (periph_default if coerced.direction == 0 else central_default)

    raw = coerced.body
    if len(raw) < 2:
        return BLEFrame(
            timestamp=ts,
            channel=coerced.channel,
            rssi=coerced.rssi,
            source_mac=src,
            dest_mac=dst,
            pdu_type="MALFORMED",
            payload=b"",
            crc_valid=crc_valid,
        )

    llid = raw[0] & 0x03
    length = raw[1]
    ll_payload = raw[2 : 2 + length] if len(raw) >= 2 + length else raw[2:]

    if llid == 0b11:
        pdu_type = "LL_CONTROL"
        inner_payload = ll_payload
    elif llid == 0b10:
        if len(ll_payload) >= 4:
            l2cap_len, cid = struct.unpack("<HH", ll_payload[0:4])
            l2cap_body = (
                ll_payload[4 : 4 + l2cap_len] if len(ll_payload) >= 4 + l2cap_len else ll_payload[4:]
            )
            pdu_type = "ATT" if cid == L2CAP_CID_ATT else "L2CAP"
            inner_payload = l2cap_body
        else:
            pdu_type = "L2CAP_TRUNCATED"
            inner_payload = ll_payload
    else:
        if not ll_payload:
            pdu_type = "LL_EMPTY"
            inner_payload = b""
        else:
            pdu_type = "LL_DATA"
            inner_payload = ll_payload

    return BLEFrame(
        timestamp=ts,
        channel=coerced.channel,
        rssi=coerced.rssi,
        source_mac=src,
        dest_mac=dst,
        pdu_type=pdu_type,
        payload=inner_payload,
        crc_valid=crc_valid,
    )


class IdbleedVerificationAnalyzer(SideChannelAnalyzer):
    """AirTell SideChannelAnalyzer adapter auditing BlePacketRecord streams with IDBLEED oracles."""

    def __init__(
        self,
        target_mac: str | None = None,
        auth_handle: int = 0xFFF1,
        timeout_seconds: float = 2.0,
        csrk: bytes | None = None,
        rpa_rotation_window_sec: float = 900.0,
    ) -> None:
        """Initialize the stream-compatible IDBLEED side-channel verification analyzer.

        Args:
            target_mac: Optional peripheral/central MAC address filter.
            auth_handle: GATT characteristic handle audited for application auth workflows.
            timeout_seconds: Link-Layer encryption handshake timeout threshold.
            csrk: Optional 16-byte CSRK for cryptographic ATT signed write verification.
            rpa_rotation_window_sec: Expected RPA rotation interval for identity correlation.
        """
        self.target_mac: str | None = target_mac.upper() if target_mac else None
        self.auth_handle: int = auth_handle
        self.timeout_seconds: float = timeout_seconds
        self.csrk: bytes | None = csrk
        self.rpa_rotation_window_sec: float = rpa_rotation_window_sec

        self._conn_map: dict[int, tuple[str, str]] = {}
        self._ll_evaluators: dict[int, LLEncryptionOracleEvaluator] = {}
        self._csrk_evaluators: dict[str, CSRKSigningOracleEvaluator] = {}
        self._app_evaluators: dict[int, AppAuthOracleEvaluator] = {}
        self._pending_signed_req: dict[int, BLEFrame] = {}
        self._orchestrator: ActiveRelayProbeOrchestrator = ActiveRelayProbeOrchestrator(
            canonical_target_id=self.target_mac or "SESSION_TARGET",
            rpa_rotation_window_sec=rpa_rotation_window_sec,
        )
        self._findings: list[SideChannelFinding] = []
        self._packets_processed: int = 0
        self._paired_count: int = 0
        self._unpaired_count: int = 0

    def reset(self) -> None:
        """Reset all per-connection evaluators and accumulated telemetry."""
        self._conn_map.clear()
        self._ll_evaluators.clear()
        self._csrk_evaluators.clear()
        self._app_evaluators.clear()
        self._pending_signed_req.clear()
        self._orchestrator = ActiveRelayProbeOrchestrator(
            canonical_target_id=self.target_mac or "SESSION_TARGET",
            rpa_rotation_window_sec=self.rpa_rotation_window_sec,
        )
        self._findings.clear()
        self._packets_processed = 0
        self._paired_count = 0
        self._unpaired_count = 0

    def _emit_finding(
        self,
        timestamp: float,
        periph_addr: str,
        central_addr: str,
        evaluator_name: str,
        result: OracleResult,
        reason: str,
    ) -> SideChannelFinding:
        if result == OracleResult.PAIRED:
            self._paired_count += 1
            self._orchestrator.evaluate_and_correlate(periph_addr, result, timestamp=timestamp)
            verdict = Verdict.PAIRED_SHARED_LTK.value
        else:
            self._unpaired_count += 1
            verdict = Verdict.REJECTED_UNTRUSTED.value

        finding = SideChannelFinding(
            finding_type=FINDING_TYPE_IDBLEED,
            timestamp=timestamp,
            device_addr=periph_addr,
            target_addr=central_addr,
            verdict=verdict,
            confidence=1.0,
            details={
                "evaluator": evaluator_name,
                "oracle_result": result.name,
                "reason": reason,
            },
        )
        self._findings.append(finding)
        return finding

    def process_packet(self, packet: BlePacketRecord | Any) -> list[SideChannelFinding]:
        """Process a single BlePacketRecord and emit any triggered side-channel findings.

        Args:
            packet: BlePacketRecord or coercible packet event.

        Returns:
            List of newly triggered SideChannelFinding instances.
        """
        record = BlePacketRecord.coerce(packet)
        self._packets_processed += 1
        emitted: list[SideChannelFinding] = []

        if record.access_address == BLE_ADV_AA or record.channel >= 37:
            adv_frame = ble_packet_record_to_frame(record)
            if adv_frame.pdu_type == "CONNECT_IND":
                adv = dissect_advertising_pdu(record.body)
                if adv and adv.conn_aa is not None and adv.init_a and adv.adv_a:
                    self._conn_map[adv.conn_aa] = (adv.init_a.upper(), adv.adv_a.upper())
            return emitted

        aa = record.access_address
        central_addr, periph_addr = self._conn_map.get(
            aa,
            (f"CENTRAL_{aa:08X}", f"PERIPH_{aa:08X}"),
        )
        if self.target_mac and self.target_mac not in (central_addr, periph_addr):
            return emitted

        src = central_addr if record.direction == 0 else periph_addr
        dst = periph_addr if record.direction == 0 else central_addr
        frame = ble_packet_record_to_frame(record, source_mac=src, dest_mac=dst)

        # Resolve pending CSRK signed write request when target responds on the link
        if aa in self._pending_signed_req and src == periph_addr:
            req_frame = self._pending_signed_req.pop(aa)
            rsp_frame = frame
            if frame.pdu_type == "LL_EMPTY" and len(record.body) >= 2:
                rsp_frame = BLEFrame(
                    timestamp=frame.timestamp,
                    channel=frame.channel,
                    rssi=frame.rssi,
                    source_mac=frame.source_mac,
                    dest_mac=frame.dest_mac,
                    pdu_type="LL_ACK",
                    payload=record.body[:2],
                    crc_valid=frame.crc_valid,
                )
            csrk_eval = self._csrk_evaluators.setdefault(
                periph_addr,
                CSRKSigningOracleEvaluator(target_mac=periph_addr, csrk=self.csrk),
            )
            csrk_res, csrk_reason = csrk_eval.evaluate_signature_response(req_frame, rsp_frame)
            if csrk_res in (OracleResult.PAIRED, OracleResult.UNPAIRED):
                emitted.append(
                    self._emit_finding(
                        frame.timestamp,
                        periph_addr,
                        central_addr,
                        "CSRKSigningOracleEvaluator",
                        csrk_res,
                        csrk_reason,
                    )
                )

        if frame.pdu_type == "LL_CONTROL":
            ll_eval = self._ll_evaluators.setdefault(
                aa,
                LLEncryptionOracleEvaluator(
                    target_mac=periph_addr,
                    timeout_seconds=self.timeout_seconds,
                ),
            )
            ll_res, ll_reason = ll_eval.process_frame(frame)
            if ll_res in (OracleResult.PAIRED, OracleResult.UNPAIRED):
                emitted.append(
                    self._emit_finding(
                        frame.timestamp,
                        periph_addr,
                        central_addr,
                        "LLEncryptionOracleEvaluator",
                        ll_res,
                        ll_reason,
                    )
                )

            if (
                aa in self._app_evaluators
                and frame.payload
                and (frame.payload[0] == LLOpcode.LL_TERMINATE_IND)
            ):
                app_res, app_reason = self._app_evaluators[aa].process_att_frame(frame)
                if app_res in (OracleResult.PAIRED, OracleResult.UNPAIRED):
                    emitted.append(
                        self._emit_finding(
                            frame.timestamp,
                            periph_addr,
                            central_addr,
                            "AppAuthOracleEvaluator",
                            app_res,
                            app_reason,
                        )
                    )

        elif frame.pdu_type == "ATT":
            if frame.payload and frame.payload[0] == ATTOpcode.ATT_SIGNED_WRITE_CMD:
                self._pending_signed_req[aa] = frame
            else:
                app_eval = self._app_evaluators.setdefault(
                    aa,
                    AppAuthOracleEvaluator(target_mac=periph_addr, auth_handle=self.auth_handle),
                )
                app_res, app_reason = app_eval.process_att_frame(frame)
                if app_res in (OracleResult.PAIRED, OracleResult.UNPAIRED):
                    emitted.append(
                        self._emit_finding(
                            frame.timestamp,
                            periph_addr,
                            central_addr,
                            "AppAuthOracleEvaluator",
                            app_res,
                            app_reason,
                        )
                    )

        return emitted

    def finalize(self) -> AnalyzerReport:
        """Aggregate all evaluator observations into an AirTell AnalyzerReport.

        Returns:
            AnalyzerReport summarizing side-channel audit outcomes and RPA correlation metrics.
        """
        summary_data = self._orchestrator.correlation_summary()
        if self._paired_count > 0 and self._unpaired_count > 0:
            verdict = Verdict.CONFIRMED_EXCLUSIVE.value
            summary = (
                f"Differential side-channel behavior confirmed ({self._paired_count} PAIRED, "
                f"{self._unpaired_count} UNPAIRED across {self._packets_processed} packets)."
            )
        elif self._paired_count > 0:
            verdict = Verdict.PAIRED_SHARED_LTK.value
            summary = (
                f"Verified {self._paired_count} PAIRED protocol state observation(s) across "
                f"{self._packets_processed} packets."
            )
        elif self._unpaired_count > 0:
            verdict = Verdict.REJECTED_UNTRUSTED.value
            summary = (
                f"Verified {self._unpaired_count} UNPAIRED rejection/termination observation(s) "
                f"across {self._packets_processed} packets."
            )
        else:
            verdict = Verdict.INCONCLUSIVE.value
            summary = f"No decisive side-channel state transitions in {self._packets_processed} packets."

        return AnalyzerReport(
            analyzer_name="IdbleedVerificationAnalyzer",
            verdict=verdict,
            summary=summary,
            findings=list(self._findings),
            metrics={
                "packets_processed": self._packets_processed,
                "paired_verdicts": self._paired_count,
                "unpaired_verdicts": self._unpaired_count,
                "correlated_rpas": summary_data["observed_rpas"],
                "rotation_intervals": summary_data["rotation_intervals"],
                "findings_count": len(self._findings),
            },
        )


@dataclass(frozen=True)
class ProtocolCheckResult:
    """Immutable outcome record for a canonical IDBLEED protocol invariant self-check."""

    name: str
    passed: bool
    oracle_result: OracleResult
    detail: str

    def to_dict(self) -> dict[str, object]:
        """Serialize check result into a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "passed": self.passed,
            "oracle_result": self.oracle_result.name,
            "detail": self.detail,
        }


def run_idbleed_protocol_checks() -> list[ProtocolCheckResult]:
    """Deterministically execute the 5 canonical IDBLEED protocol invariant checks.

    Returns:
        Ordered list of 5 ProtocolCheckResult records covering Link-Layer paired/unpaired
        encryption handshakes, RFC 4493 AES-CMAC CSRK signed writes, GATT application
        authentication state transitions, and 15-minute multi-window RPA correlation.
    """
    results: list[ProtocolCheckResult] = []

    # 1. ll_encryption_oracle_paired
    target_mac_1 = "5A:11:22:33:44:55"
    central_mac_1 = "AA:BB:CC:DD:EE:01"
    eval_ll_paired = LLEncryptionOracleEvaluator(target_mac=target_mac_1, timeout_seconds=2.0)
    enc_req_1 = LLEncryptionReqPayload(
        rand=b"\x10\x20\x30\x40\x50\x60\x70\x80",
        ediv=0x1A2B,
        skd_c=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        iv_c=b"\xa1\xb2\xc3\xd4",
    ).serialize()
    paired_frames = [
        BLEFrame(1.00, 12, -52, central_mac_1, target_mac_1, "LL_CONTROL", enc_req_1),
        BLEFrame(
            1.03,
            12,
            -54,
            target_mac_1,
            central_mac_1,
            "LL_CONTROL",
            bytes([LLOpcode.LL_ENC_RSP]) + b"\x11" * 12,
        ),
        BLEFrame(
            1.06,
            12,
            -53,
            central_mac_1,
            target_mac_1,
            "LL_CONTROL",
            bytes([LLOpcode.LL_START_ENC_REQ]),
        ),
        BLEFrame(
            1.09,
            12,
            -54,
            target_mac_1,
            central_mac_1,
            "LL_CONTROL",
            bytes([LLOpcode.LL_START_ENC_RSP]),
        ),
    ]
    outcomes_1 = [eval_ll_paired.process_frame(f) for f in paired_frames]
    passed_1 = (
        outcomes_1[0][0] == OracleResult.INDETERMINATE
        and outcomes_1[1][0] == OracleResult.INDETERMINATE
        and outcomes_1[2][0] == OracleResult.INDETERMINATE
        and outcomes_1[3] == (OracleResult.PAIRED, "Observed LL_START_ENC_RSP: Matching LTK verified")
    )
    results.append(
        ProtocolCheckResult(
            name="ll_encryption_oracle_paired",
            passed=passed_1,
            oracle_result=outcomes_1[3][0],
            detail=outcomes_1[3][1],
        )
    )

    # 2. ll_encryption_oracle_unpaired
    target_mac_2 = "5A:11:22:33:44:55"
    central_mac_2 = "DE:AD:00:11:22:33"
    eval_ll_unpaired = LLEncryptionOracleEvaluator(target_mac=target_mac_2, timeout_seconds=2.0)
    enc_req_2 = LLEncryptionReqPayload(
        rand=b"\xaa" * 8,
        ediv=0x9999,
        skd_c=b"\xbb" * 8,
        iv_c=b"\xcc" * 4,
    ).serialize()
    res_req_2, _ = eval_ll_unpaired.process_frame(
        BLEFrame(2.00, 8, -60, central_mac_2, target_mac_2, "LL_CONTROL", enc_req_2)
    )
    res_rej_2, reason_2 = eval_ll_unpaired.process_frame(
        BLEFrame(
            2.04,
            8,
            -60,
            target_mac_2,
            central_mac_2,
            "LL_CONTROL",
            bytes([LLOpcode.LL_REJECT_IND, 0x06]),
        )
    )
    passed_2 = (
        res_req_2 == OracleResult.INDETERMINATE
        and res_rej_2 == OracleResult.UNPAIRED
        and reason_2 == "Observed rejection opcode 0x0D: Missing LTK"
    )
    results.append(
        ProtocolCheckResult(
            name="ll_encryption_oracle_unpaired",
            passed=passed_2,
            oracle_result=res_rej_2,
            detail=reason_2,
        )
    )

    # 3. csrk_signing_oracle_success
    target_mac_3 = "6B:22:33:44:55:66"
    central_mac_3 = "AA:BB:CC:DD:EE:02"
    csrk_3 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    handle_3 = 0x0018
    value_3 = b"\x01\x02\x03"
    counter_3 = 1
    cmac_3 = compute_csrk_cmac(csrk_3, handle_3, value_3, counter_3)
    signed_payload_3 = ATTSignedWritePayload(
        handle=handle_3,
        value=value_3,
        signature_counter=counter_3,
        cmac=cmac_3,
    )
    cmac_ok_3 = signed_payload_3.verify_cmac(csrk_3)
    req_frame_3 = BLEFrame(
        timestamp=5.00,
        channel=15,
        rssi=-55,
        source_mac=central_mac_3,
        dest_mac=target_mac_3,
        pdu_type="ATT",
        payload=signed_payload_3.serialize(),
    )
    ack_frame_3 = BLEFrame(
        timestamp=5.02,
        channel=15,
        rssi=-56,
        source_mac=target_mac_3,
        dest_mac=central_mac_3,
        pdu_type="LL_ACK",
        payload=b"\x01\x00",
    )
    eval_csrk = CSRKSigningOracleEvaluator(target_mac=target_mac_3, csrk=csrk_3)
    res_3, reason_3 = eval_csrk.evaluate_signature_response(req_frame_3, ack_frame_3)
    passed_3 = (
        cmac_ok_3
        and res_3 == OracleResult.PAIRED
        and reason_3 == "Data signature verified via CSRK ACK"
        and eval_csrk.last_counter == counter_3
    )
    results.append(
        ProtocolCheckResult(
            name="csrk_signing_oracle_success",
            passed=passed_3,
            oracle_result=res_3,
            detail=reason_3,
        )
    )

    # 4. app_auth_oracle_workflow
    target_mac_4 = "7C:33:44:55:66:77"
    central_mac_4 = "AA:BB:CC:DD:EE:03"
    eval_app = AppAuthOracleEvaluator(target_mac=target_mac_4, auth_handle=0xFFF1)
    res_4_step1, _ = eval_app.process_att_frame(
        BLEFrame(
            10.0,
            20,
            -50,
            target_mac_4,
            central_mac_4,
            "ATT",
            bytes([ATTOpcode.ATT_READ_RSP, 0x01]),
        )
    )
    state_after_1 = eval_app.state
    write_pdu_4 = bytes([ATTOpcode.ATT_WRITE_CMD]) + struct.pack("<H", 0xFFF1) + b"CHALLENGE_RESP"
    res_4_step2, _ = eval_app.process_att_frame(
        BLEFrame(10.1, 20, -50, central_mac_4, target_mac_4, "ATT", write_pdu_4)
    )
    state_after_2 = eval_app.state
    noti_pdu_4 = bytes([ATTOpcode.ATT_HANDLE_VALUE_NOTI]) + struct.pack("<H", 0xFFF1) + b"OK"
    res_4_step3, reason_4 = eval_app.process_att_frame(
        BLEFrame(10.2, 20, -50, target_mac_4, central_mac_4, "ATT", noti_pdu_4)
    )
    passed_4 = (
        res_4_step1 == OracleResult.INDETERMINATE
        and state_after_1 == "AWAITING_AUTH_WRITE"
        and res_4_step2 == OracleResult.INDETERMINATE
        and state_after_2 == "AUTH_SUBMITTED"
        and res_4_step3 == OracleResult.PAIRED
        and reason_4 == "GATT Auth succeeded: NOTIFY(OK) received"
    )
    results.append(
        ProtocolCheckResult(
            name="app_auth_oracle_workflow",
            passed=passed_4,
            oracle_result=res_4_step3,
            detail=reason_4,
        )
    )

    # 5. active_relay_correlation
    orchestrator = ActiveRelayProbeOrchestrator(
        canonical_target_id="audited-peripheral-01",
        rpa_rotation_window_sec=900.0,
    )
    central_mac_5 = "AA:BB:CC:DD:EE:04"
    enc_req_5 = LLEncryptionReqPayload(
        rand=b"\x01" * 8,
        ediv=0x0007,
        skd_c=b"\x02" * 8,
        iv_c=b"\x03" * 4,
    ).serialize()
    captured_req = BLEFrame(100.0, 9, -55, central_mac_5, "50:00:00:00:00:01", "LL_CONTROL", enc_req_5)

    rpa_window_1 = "5A:AA:BB:CC:DD:01"
    rpa_window_2 = "6E:AA:BB:CC:DD:02"
    unpaired_rpa = "71:FF:EE:DD:CC:99"

    probed_1 = orchestrator.relay_probe_frame(captured_req, rpa_window_1)
    eval_r1 = LLEncryptionOracleEvaluator(target_mac=rpa_window_1)
    eval_r1.process_frame(probed_1)
    res_r1, _ = eval_r1.process_frame(
        BLEFrame(
            100.05,
            9,
            -55,
            rpa_window_1,
            central_mac_5,
            "LL_CONTROL",
            bytes([LLOpcode.LL_START_ENC_RSP]),
        )
    )
    corr_1 = orchestrator.evaluate_and_correlate(rpa_window_1, res_r1, timestamp=100.0)

    probed_unpaired = orchestrator.relay_probe_frame(captured_req, unpaired_rpa)
    eval_unpaired = LLEncryptionOracleEvaluator(target_mac=unpaired_rpa)
    eval_unpaired.process_frame(probed_unpaired)
    res_unpaired, _ = eval_unpaired.process_frame(
        BLEFrame(
            200.05,
            9,
            -65,
            unpaired_rpa,
            central_mac_5,
            "LL_CONTROL",
            bytes([LLOpcode.LL_REJECT_IND, 0x06]),
        )
    )
    corr_unpaired = orchestrator.evaluate_and_correlate(unpaired_rpa, res_unpaired, timestamp=200.0)

    probed_2 = orchestrator.relay_probe_frame(captured_req, rpa_window_2)
    probed_2.timestamp = 1000.0
    eval_r2 = LLEncryptionOracleEvaluator(target_mac=rpa_window_2)
    eval_r2.process_frame(probed_2)
    res_r2, _ = eval_r2.process_frame(
        BLEFrame(
            1000.05,
            9,
            -54,
            rpa_window_2,
            central_mac_5,
            "LL_CONTROL",
            bytes([LLOpcode.LL_START_ENC_RSP]),
        )
    )
    corr_2 = orchestrator.evaluate_and_correlate(rpa_window_2, res_r2, timestamp=1000.0)

    passed_5 = (
        corr_1
        and (not corr_unpaired)
        and corr_2
        and orchestrator.identity_record.observed_rpas == [rpa_window_1, rpa_window_2]
        and orchestrator.rotation_intervals == [900.0]
    )
    detail_5 = (
        f"Correlated {len(orchestrator.identity_record.observed_rpas)} rotating RPAs "
        f"across {orchestrator.rpa_rotation_window_sec:.1f}s window"
    )
    results.append(
        ProtocolCheckResult(
            name="active_relay_correlation",
            passed=passed_5,
            oracle_result=res_r2,
            detail=detail_5,
        )
    )

    return results


__all__ = [
    "ble_packet_record_to_frame",
    "IdbleedVerificationAnalyzer",
    "ProtocolCheckResult",
    "run_idbleed_protocol_checks",
]
