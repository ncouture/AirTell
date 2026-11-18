"""Link-Layer, CSRK signing, and GATT application-auth side-channel evaluators for IDBLEED."""

from __future__ import annotations

import struct

from airtell.idbleed.models import (
    ATTOpcode,
    ATTSignedWritePayload,
    BLEFrame,
    LLEncryptionReqPayload,
    LLOpcode,
    OracleResult,
)


class LLEncryptionOracleEvaluator:
    """Audits BLE Link-Layer encryption handshakes for differential LTK state leakage."""

    def __init__(self, target_mac: str, timeout_seconds: float = 2.0) -> None:
        """Initialize evaluator for a specific peripheral or peer MAC address.

        Args:
            target_mac: Target device MAC or RPA address to audit.
            timeout_seconds: Maximum allowed handshake duration before timeout.
        """
        self.target_mac: str = target_mac.upper()
        self.timeout_seconds: float = timeout_seconds
        self.start_time: float = 0.0
        self.state: str = "IDLE"
        self.last_enc_req: LLEncryptionReqPayload | None = None
        self._handshake_active: bool = False

    def reset(self) -> None:
        """Reset handshake tracking state for a new audit session."""
        self.start_time = 0.0
        self.state = "IDLE"
        self.last_enc_req = None
        self._handshake_active = False

    def process_frame(self, frame: BLEFrame) -> tuple[OracleResult, str]:
        """Evaluate a single Link-Layer frame for differential encryption side-channel leakage.

        Args:
            frame: Captured or synthesized BLEFrame.

        Returns:
            Tuple of (OracleResult classification, diagnostic explanation string).
        """
        if not frame.crc_valid:
            return (OracleResult.INDETERMINATE, "Invalid CRC: frame ignored")

        if self.target_mac not in (frame.source_mac.upper(), frame.dest_mac.upper()):
            return (OracleResult.INDETERMINATE, "MAC address mismatch")

        pdu = frame.payload
        if not pdu:
            return (OracleResult.INDETERMINATE, "Empty PDU")

        if (self.start_time > 0.0 or self._handshake_active) and (
            frame.timestamp - self.start_time
        ) > self.timeout_seconds:
            self.reset()
            return (OracleResult.INDETERMINATE, "Encryption handshake timeout exceeded")

        opcode = pdu[0]

        if opcode == LLOpcode.LL_ENC_REQ:
            if len(pdu) < 23:
                return (OracleResult.INDETERMINATE, "Truncated LL_ENC_REQ payload")
            self.last_enc_req = LLEncryptionReqPayload.deserialize(pdu)
            self.start_time = frame.timestamp
            self._handshake_active = True
            self.state = "ENC_REQ_SENT"
            return (OracleResult.INDETERMINATE, "Observed LL_ENC_REQ: Handshake initiated")

        if opcode == LLOpcode.LL_ENC_RSP:
            if not self._handshake_active and self.start_time == 0.0:
                self.start_time = frame.timestamp
                self._handshake_active = True
            self.state = "ENC_RSP_RECEIVED"
            return (OracleResult.INDETERMINATE, "Observed LL_ENC_RSP: Session diversifier exchanged")

        if opcode == LLOpcode.LL_START_ENC_REQ:
            self.state = "START_ENC_REQ_SENT"
            return (OracleResult.INDETERMINATE, "Observed LL_START_ENC_REQ: Awaiting confirmation")

        if opcode == LLOpcode.LL_START_ENC_RSP:
            self.state = "ENCRYPTED"
            self._handshake_active = False
            return (OracleResult.PAIRED, "Observed LL_START_ENC_RSP: Matching LTK verified")

        if opcode in (LLOpcode.LL_REJECT_IND, LLOpcode.LL_REJECT_EXT_IND):
            self.state = "REJECTED"
            self._handshake_active = False
            return (OracleResult.UNPAIRED, f"Observed rejection opcode 0x{opcode:02X}: Missing LTK")

        if opcode == LLOpcode.LL_TERMINATE_IND:
            self.state = "TERMINATED"
            self._handshake_active = False
            return (OracleResult.UNPAIRED, "Connection terminated during encryption handshake")

        return (OracleResult.INDETERMINATE, f"Unrelated Link-Layer opcode 0x{opcode:02X}")


class CSRKSigningOracleEvaluator:
    """Audits ATT Signed Write (0xD2) acknowledgement behavior and SignCounter monotonicity."""

    def __init__(self, target_mac: str, csrk: bytes | None = None) -> None:
        """Initialize CSRK signing oracle evaluator.

        Args:
            target_mac: Target peripheral MAC or RPA address to audit.
            csrk: Optional 16-byte CSRK for local AES-CMAC signature verification.
        """
        if csrk is not None and len(csrk) != 16:
            raise ValueError(f"CSRK must be 16 bytes, got {len(csrk)}")
        self.target_mac: str = target_mac.upper()
        self.csrk: bytes | None = csrk
        self.last_counter: int | None = None

    def reset(self) -> None:
        """Reset monotonic counter tracking state."""
        self.last_counter = None

    def evaluate_signature_response(
        self,
        request_frame: BLEFrame,
        response_frame: BLEFrame,
    ) -> tuple[OracleResult, str]:
        """Evaluate a signed write request/response pair for CSRK verification leakage.

        Args:
            request_frame: Outbound ATT_SIGNED_WRITE_CMD frame directed to target.
            response_frame: Subsequent response or Link-Layer event frame from target.

        Returns:
            Tuple of (OracleResult classification, diagnostic explanation string).
        """
        if not request_frame.crc_valid or not response_frame.crc_valid:
            return (OracleResult.INDETERMINATE, "Invalid CRC in request or response frame")

        req_involves_target = self.target_mac in (
            request_frame.source_mac.upper(),
            request_frame.dest_mac.upper(),
        )
        rsp_involves_target = self.target_mac in (
            response_frame.source_mac.upper(),
            response_frame.dest_mac.upper(),
        )
        if not req_involves_target or not rsp_involves_target:
            return (OracleResult.INDETERMINATE, "MAC address mismatch")

        req_pdu = request_frame.payload
        if not req_pdu or req_pdu[0] != ATTOpcode.ATT_SIGNED_WRITE_CMD:
            return (OracleResult.INDETERMINATE, "Request PDU is not ATT_SIGNED_WRITE_CMD")

        if len(req_pdu) < 15:
            return (OracleResult.INDETERMINATE, "Truncated ATT_SIGNED_WRITE_CMD payload")

        parsed_req = ATTSignedWritePayload.deserialize(req_pdu)
        counter = parsed_req.signature_counter

        if self.csrk is not None and not parsed_req.verify_cmac(self.csrk):
            return (OracleResult.UNPAIRED, "Invalid CSRK AES-CMAC signature")

        if self.last_counter is not None and counter <= self.last_counter:
            return (
                OracleResult.UNPAIRED,
                f"SignCounter replay or rollback rejected ({counter} <= {self.last_counter})",
            )

        rsp_pdu = response_frame.payload
        if not rsp_pdu:
            return (OracleResult.UNPAIRED, "Empty response PDU: silent signature drop")

        rsp_opcode = rsp_pdu[0]
        if rsp_opcode == LLOpcode.LL_TERMINATE_IND:
            return (OracleResult.UNPAIRED, "Connection terminated on CSRK verification failure")

        if (
            len(rsp_pdu) >= 5
            and rsp_opcode == ATTOpcode.ATT_ERROR_RSP
            and rsp_pdu[1] == ATTOpcode.ATT_SIGNED_WRITE_CMD
        ):
            return (OracleResult.UNPAIRED, "ATT_ERROR_RSP rejected signed write")

        if response_frame.source_mac.upper() != self.target_mac:
            return (OracleResult.INDETERMINATE, "Response did not originate from target MAC")

        self.last_counter = counter
        return (OracleResult.PAIRED, "Data signature verified via CSRK ACK")


class AppAuthOracleEvaluator:
    """Audits application-layer GATT challenge-response authentication state leakage."""

    def __init__(self, target_mac: str, auth_handle: int = 0xFFF1) -> None:
        """Initialize GATT application authentication state machine evaluator.

        Args:
            target_mac: Target peripheral MAC or RPA address to audit.
            auth_handle: 16-bit GATT characteristic handle used for auth token submission.
        """
        self.target_mac: str = target_mac.upper()
        self.auth_handle: int = auth_handle
        self.state: str = "AWAITING_SERVICE_DISCOVERY"

    def reset(self) -> None:
        """Reset GATT authentication workflow state."""
        self.state = "AWAITING_SERVICE_DISCOVERY"

    def process_att_frame(self, frame: BLEFrame) -> tuple[OracleResult, str]:
        """Process an ATT or Link-Layer control frame with strict per-opcode bounds checks.

        Args:
            frame: Captured or synthesized BLEFrame in the GATT session.

        Returns:
            Tuple of (OracleResult classification, diagnostic explanation string).
        """
        if not frame.crc_valid:
            return (OracleResult.INDETERMINATE, "Invalid CRC: frame ignored")

        if self.target_mac not in (frame.source_mac.upper(), frame.dest_mac.upper()):
            return (OracleResult.INDETERMINATE, "MAC address mismatch")

        pdu = frame.payload
        if not pdu:
            if self.state in ("AWAITING_AUTH_WRITE", "AUTH_SUBMITTED"):
                return (OracleResult.UNPAIRED, "Empty PDU during active GATT authentication")
            return (OracleResult.INDETERMINATE, "Empty PDU")

        opcode = pdu[0]

        # Guarded check for LL_TERMINATE_IND (1-2 bytes, or non-ATT control PDU)
        if opcode == LLOpcode.LL_TERMINATE_IND and (len(pdu) <= 2 or frame.pdu_type.upper() != "ATT"):
            self.state = "TERMINATED"
            return (OracleResult.UNPAIRED, "Connection terminated prior to GATT auth completion")

        if opcode == ATTOpcode.ATT_ERROR_RSP:
            self.state = "REJECTED"
            return (OracleResult.UNPAIRED, "GATT authentication rejected via ATT_ERROR_RSP")

        if opcode in (
            ATTOpcode.ATT_READ_RSP,
            ATTOpcode.ATT_READ_BY_TYPE_RSP,
            ATTOpcode.ATT_FIND_INFO_RSP,
        ):
            if self.state == "AWAITING_SERVICE_DISCOVERY":
                self.state = "AWAITING_AUTH_WRITE"
            return (OracleResult.INDETERMINATE, "GATT service discovery response observed")

        if opcode in (ATTOpcode.ATT_WRITE_CMD, ATTOpcode.ATT_WRITE_REQ):
            if len(pdu) < 3:
                return (OracleResult.INDETERMINATE, "Truncated ATT write PDU")
            handle = struct.unpack("<H", pdu[1:3])[0]
            if handle == self.auth_handle:
                self.state = "AUTH_SUBMITTED"
                return (OracleResult.INDETERMINATE, f"Auth token submitted to 0x{handle:04X}")
            return (OracleResult.INDETERMINATE, f"ATT write to non-auth handle 0x{handle:04X}")

        if opcode == ATTOpcode.ATT_HANDLE_VALUE_NOTI:
            if len(pdu) < 3:
                return (OracleResult.INDETERMINATE, "Truncated ATT_HANDLE_VALUE_NOTI PDU")
            handle = struct.unpack("<H", pdu[1:3])[0]
            noti_value = pdu[3:]
            if self.state == "AUTH_SUBMITTED":
                if noti_value.upper() in (b"ERR", b"ERROR", b"FAIL", b"DENIED"):
                    self.state = "REJECTED"
                    return (OracleResult.UNPAIRED, "GATT Auth rejected via error notification")
                self.state = "AUTHENTICATED"
                return (OracleResult.PAIRED, "GATT Auth succeeded: NOTIFY(OK) received")
            return (
                OracleResult.INDETERMINATE,
                f"Notification on 0x{handle:04X} outside AUTH_SUBMITTED state",
            )

        return (OracleResult.INDETERMINATE, f"Unhandled ATT/LL opcode 0x{opcode:02X}")


__all__ = [
    "LLEncryptionOracleEvaluator",
    "CSRKSigningOracleEvaluator",
    "AppAuthOracleEvaluator",
]
