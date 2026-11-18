"""Protocol data models, opcodes, bounds-checked PDUs, and RFC 4493 AES-CMAC helpers for IDBLEED.

Provides Link-Layer Control and Attribute Protocol (ATT) opcode enumerations, normalized BLE frame
containers, bounds-checked PDU serializers/deserializers, 64-bit truncated RFC 4493 AES-CMAC CSRK
signature computation, and correlated RPA identity records.
"""

from __future__ import annotations

import enum
import hmac
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

L2CAP_CID_ATT: int = 0x0004
FINDING_TYPE_IDBLEED: str = "idbleed_verification"


class OracleResult(enum.Enum):
    """Classification outcome emitted by Link-Layer and GATT privacy leak evaluators."""

    UNPAIRED = 0
    PAIRED = 1
    INDETERMINATE = 2


class LLOpcode(enum.IntEnum):
    """Bluetooth Low Energy Link-Layer Control PDU opcodes (Core Spec Vol 6, Part B, §2.4.2)."""

    LL_CONNECTION_UPDATE_IND = 0x00
    LL_CHANNEL_MAP_IND = 0x01
    LL_TERMINATE_IND = 0x02
    LL_ENC_REQ = 0x03
    LL_ENC_RSP = 0x04
    LL_START_ENC_REQ = 0x05
    LL_START_ENC_RSP = 0x06
    LL_REJECT_IND = 0x0D
    LL_SLAVE_FEATURE_REQ = 0x0E
    LL_CONNECTION_PARAM_REQ = 0x0F
    LL_CONNECTION_PARAM_RSP = 0x10
    LL_REJECT_EXT_IND = 0x11
    LL_PING_REQ = 0x12
    LL_PING_RSP = 0x13
    LL_LENGTH_REQ = 0x14
    LL_LENGTH_RSP = 0x15
    LL_PHY_REQ = 0x16
    LL_PHY_RSP = 0x17
    LL_PHY_UPDATE_IND = 0x18
    LL_MIN_USED_CHANNELS_IND = 0x19


class ATTOpcode(enum.IntEnum):
    """Bluetooth Low Energy Attribute Protocol (ATT) opcodes (Core Spec Vol 3, Part F, §3.4)."""

    ATT_ERROR_RSP = 0x01
    ATT_EXCHANGE_MTU_REQ = 0x02
    ATT_EXCHANGE_MTU_RSP = 0x03
    ATT_FIND_INFO_REQ = 0x04
    ATT_FIND_INFO_RSP = 0x05
    ATT_READ_BY_TYPE_REQ = 0x08
    ATT_READ_BY_TYPE_RSP = 0x09
    ATT_READ_REQ = 0x0A
    ATT_READ_RSP = 0x0B
    ATT_WRITE_REQ = 0x12
    ATT_WRITE_RSP = 0x13
    ATT_WRITE_CMD = 0x52
    ATT_SIGNED_WRITE_CMD = 0xD2
    ATT_HANDLE_VALUE_NOTI = 0x1B


@dataclass
class BLEFrame:
    """Normalized BLE protocol frame representation for offline side-channel verification.

    Attributes:
        timestamp: Capture or simulation timestamp in fractional seconds.
        channel: BLE logical channel index (0-39).
        rssi: Received signal strength indicator in dBm.
        source_mac: Transmitter MAC or Resolvable Private Address string.
        dest_mac: Receiver MAC or Resolvable Private Address string.
        pdu_type: Logical protocol layer label (e.g. 'LL_CONTROL', 'ATT', 'LL_DATA').
        payload: Inner protocol PDU bytes starting with opcode (or empty bytes).
        crc_valid: Whether Link-Layer CRC check succeeded.
    """

    timestamp: float
    channel: int
    rssi: int
    source_mac: str
    dest_mac: str
    pdu_type: str
    payload: bytes
    crc_valid: bool = True


@dataclass
class LLEncryptionReqPayload:
    """Structured representation of a Link-Layer LL_ENC_REQ (0x03) control PDU.

    Attributes:
        rand: 8-byte random vector (Rand).
        ediv: 16-bit unsigned little-endian Encrypted Diversifier (EDIV).
        skd_c: 8-byte Central Session Key Diversifier (SKD_m / SKD_c).
        iv_c: 4-byte Central Initialization Vector (IV_m / IV_c).
    """

    rand: bytes
    ediv: int
    skd_c: bytes
    iv_c: bytes

    def serialize(self) -> bytes:
        """Serialize LL_ENC_REQ fields into a 23-byte wire payload.

        Returns:
            23-byte LL_ENC_REQ PDU starting with opcode 0x03.

        Raises:
            ValueError: If any field violates Bluetooth Core Spec byte length or integer bounds.
        """
        if len(self.rand) != 8:
            raise ValueError(f"LL_ENC_REQ rand must be 8 bytes, got {len(self.rand)}")
        if not (0 <= self.ediv <= 0xFFFF):
            raise ValueError(f"LL_ENC_REQ ediv must be uint16 (0..0xFFFF), got {self.ediv}")
        if len(self.skd_c) != 8:
            raise ValueError(f"LL_ENC_REQ skd_c must be 8 bytes, got {len(self.skd_c)}")
        if len(self.iv_c) != 4:
            raise ValueError(f"LL_ENC_REQ iv_c must be 4 bytes, got {len(self.iv_c)}")

        return struct.pack(
            "<B8sH8s4s",
            int(LLOpcode.LL_ENC_REQ),
            self.rand,
            self.ediv,
            self.skd_c,
            self.iv_c,
        )

    @classmethod
    def deserialize(cls, data: bytes) -> LLEncryptionReqPayload:
        """Bounds-checked deserialization of a 23-byte LL_ENC_REQ PDU.

        Args:
            data: Raw LL Control PDU bytes starting with opcode 0x03.

        Returns:
            Parsed LLEncryptionReqPayload instance.

        Raises:
            ValueError: If data is shorter than 23 bytes or opcode is not LL_ENC_REQ.
        """
        if len(data) < 23:
            raise ValueError(f"LL_ENC_REQ requires at least 23 bytes, got {len(data)}")
        if data[0] != LLOpcode.LL_ENC_REQ:
            raise ValueError(f"Expected LL_ENC_REQ opcode 0x03, got 0x{data[0]:02X}")

        _, rand, ediv, skd_c, iv_c = struct.unpack("<B8sH8s4s", data[:23])
        return cls(rand=rand, ediv=ediv, skd_c=skd_c, iv_c=iv_c)


def compute_csrk_cmac(
    csrk: bytes,
    handle: int,
    value: bytes,
    signature_counter: int,
) -> bytes:
    """Compute 64-bit (8-byte) truncated RFC 4493 AES-CMAC signature per Core Spec Vol 3 Part H §2.4.5.

    Args:
        csrk: 16-byte (128-bit) Connection Signature Resolving Key.
        handle: 16-bit unsigned little-endian ATT attribute handle.
        value: Variable-length ATT attribute value payload.
        signature_counter: 32-bit unsigned little-endian monotonic SignCounter.

    Returns:
        8-byte (64-bit) truncated RFC 4493 AES-CMAC tag.

    Raises:
        ValueError: If CSRK length is not 16 bytes or integer fields are out of bounds.
    """
    if len(csrk) != 16:
        raise ValueError(f"CSRK must be 16 bytes (128 bits), got {len(csrk)}")
    if not (0 <= handle <= 0xFFFF):
        raise ValueError(f"Attribute handle must be uint16 (0..0xFFFF), got {handle}")
    if not (0 <= signature_counter <= 0xFFFFFFFF):
        raise ValueError(f"Signature counter must be uint32 (0..0xFFFFFFFF), got {signature_counter}")

    message = (
        struct.pack("<BH", int(ATTOpcode.ATT_SIGNED_WRITE_CMD), handle)
        + value
        + struct.pack("<I", signature_counter)
    )
    signer = CMAC(algorithms.AES(csrk))
    signer.update(message)
    return signer.finalize()[:8]


@dataclass
class ATTSignedWritePayload:
    """Structured representation of an ATT_SIGNED_WRITE_CMD (0xD2) PDU for signature auditing.

    Attributes:
        handle: 16-bit unsigned little-endian attribute handle.
        value: Characteristic value payload bytes.
        signature_counter: 32-bit unsigned little-endian monotonic SignCounter.
        cmac: 8-byte truncated RFC 4493 AES-CMAC authentication tag.
    """

    handle: int
    value: bytes
    signature_counter: int
    cmac: bytes

    compute_csrk_cmac = staticmethod(compute_csrk_cmac)

    def serialize(self) -> bytes:
        """Serialize ATT_SIGNED_WRITE_CMD into wire format (15 + len(value) bytes).

        Returns:
            Serialized ATT PDU bytes starting with opcode 0xD2.

        Raises:
            ValueError: If handle, signature_counter, or cmac violates bounds.
        """
        if not (0 <= self.handle <= 0xFFFF):
            raise ValueError(f"Attribute handle must be uint16 (0..0xFFFF), got {self.handle}")
        if not (0 <= self.signature_counter <= 0xFFFFFFFF):
            raise ValueError(
                f"Signature counter must be uint32 (0..0xFFFFFFFF), got {self.signature_counter}"
            )
        if len(self.cmac) != 8:
            raise ValueError(f"Truncated AES-CMAC must be 8 bytes, got {len(self.cmac)}")

        return (
            struct.pack("<BH", int(ATTOpcode.ATT_SIGNED_WRITE_CMD), self.handle)
            + self.value
            + struct.pack("<I", self.signature_counter)
            + self.cmac
        )

    @classmethod
    def deserialize(cls, data: bytes) -> ATTSignedWritePayload:
        """Bounds-checked deserialization of an ATT_SIGNED_WRITE_CMD (0xD2) PDU.

        Args:
            data: Raw ATT PDU bytes (minimum 15 bytes: 1B opcode + 2B handle + 4B counter + 8B CMAC).

        Returns:
            Parsed ATTSignedWritePayload instance.

        Raises:
            ValueError: If data is shorter than 15 bytes or opcode is not 0xD2.
        """
        if len(data) < 15:
            raise ValueError(f"ATT_SIGNED_WRITE_CMD requires at least 15 bytes, got {len(data)}")
        if data[0] != ATTOpcode.ATT_SIGNED_WRITE_CMD:
            raise ValueError(f"Expected ATT_SIGNED_WRITE_CMD opcode 0xD2, got 0x{data[0]:02X}")

        handle = struct.unpack("<H", data[1:3])[0]
        value = data[3:-12]
        signature_counter = struct.unpack("<I", data[-12:-8])[0]
        cmac_tag = data[-8:]
        return cls(
            handle=handle,
            value=value,
            signature_counter=signature_counter,
            cmac=cmac_tag,
        )

    def verify_cmac(self, csrk: bytes) -> bool:
        """Cryptographically verify the 8-byte truncated RFC 4493 AES-CMAC against a 16-byte CSRK.

        Args:
            csrk: 16-byte Connection Signature Resolving Key.

        Returns:
            True if the constant-time CMAC comparison matches, False otherwise.

        Raises:
            ValueError: If csrk is not 16 bytes.
        """
        if len(self.cmac) != 8:
            return False
        expected = compute_csrk_cmac(
            csrk=csrk,
            handle=self.handle,
            value=self.value,
            signature_counter=self.signature_counter,
        )
        return hmac.compare_digest(self.cmac, expected)


@dataclass
class IdentityRecord:
    """Correlated identity record mapping rotating RPAs to a canonical audit identifier.

    Attributes:
        canonical_id: Stable identifier representing a single tracked hardware entity.
        observed_rpas: Ordered list of distinct RPAs linked to this identity.
        last_seen: Most recent correlation timestamp in seconds.
    """

    canonical_id: str
    observed_rpas: list[str] = field(default_factory=list)
    last_seen: float = 0.0


__all__ = [
    "L2CAP_CID_ATT",
    "FINDING_TYPE_IDBLEED",
    "OracleResult",
    "LLOpcode",
    "ATTOpcode",
    "BLEFrame",
    "LLEncryptionReqPayload",
    "compute_csrk_cmac",
    "ATTSignedWritePayload",
    "IdentityRecord",
]
