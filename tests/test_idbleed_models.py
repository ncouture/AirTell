"""Unit tests for IDBLEED protocol models, opcodes, PDUs, AES-CMAC, and package exports.

Covers:
1. OracleResult classification enum invariants.
2. All 20 Bluetooth Link-Layer Control opcodes (LLOpcode).
3. All 14 Attribute Protocol opcodes (ATTOpcode) and protocol constants.
4. BLEFrame representation, default fields, and mutability.
5. LLEncryptionReqPayload round-trip serialization/deserialization and bounds validation.
6. ATTSignedWritePayload and RFC 4493 64-bit truncated AES-CMAC (compute_csrk_cmac).
7. IdentityRecord default isolation and explicit initialization.
8. airtell.idbleed and airtell.sidechannel __all__ export parity and pure-library invariants.
"""

from __future__ import annotations

import importlib
import inspect
import struct
import types

import pytest
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

import airtell.idbleed as idbleed_pkg
import airtell.sidechannel as sidechannel_pkg
from airtell.idbleed import (
    FINDING_TYPE_IDBLEED,
    L2CAP_CID_ATT,
    ATTOpcode,
    ATTSignedWritePayload,
    BLEFrame,
    IdentityRecord,
    LLEncryptionReqPayload,
    LLOpcode,
    OracleResult,
    compute_csrk_cmac,
)
from airtell.sidechannel.synthetic import compute_csrk_mac

# =============================================================================
# 1. Enumerations & Constants
# =============================================================================


def test_protocol_constants() -> None:
    """Verify L2CAP ATT CID and finding type constants."""
    assert L2CAP_CID_ATT == 0x0004
    assert FINDING_TYPE_IDBLEED == "idbleed_verification"


@pytest.mark.parametrize(
    ("member_name", "expected_value"),
    [
        ("UNPAIRED", 0),
        ("PAIRED", 1),
        ("INDETERMINATE", 2),
    ],
)
def test_oracle_result_enum_values(member_name: str, expected_value: int) -> None:
    """Verify exact OracleResult enum members, values, and strict non-int type."""
    member = OracleResult[member_name]
    assert member.value == expected_value
    assert OracleResult(expected_value) is member
    assert not issubclass(OracleResult, int)
    assert len(OracleResult) == 3


EXPECTED_LL_OPCODES: list[tuple[str, int]] = [
    ("LL_CONNECTION_UPDATE_IND", 0x00),
    ("LL_CHANNEL_MAP_IND", 0x01),
    ("LL_TERMINATE_IND", 0x02),
    ("LL_ENC_REQ", 0x03),
    ("LL_ENC_RSP", 0x04),
    ("LL_START_ENC_REQ", 0x05),
    ("LL_START_ENC_RSP", 0x06),
    ("LL_REJECT_IND", 0x0D),
    ("LL_SLAVE_FEATURE_REQ", 0x0E),
    ("LL_CONNECTION_PARAM_REQ", 0x0F),
    ("LL_CONNECTION_PARAM_RSP", 0x10),
    ("LL_REJECT_EXT_IND", 0x11),
    ("LL_PING_REQ", 0x12),
    ("LL_PING_RSP", 0x13),
    ("LL_LENGTH_REQ", 0x14),
    ("LL_LENGTH_RSP", 0x15),
    ("LL_PHY_REQ", 0x16),
    ("LL_PHY_RSP", 0x17),
    ("LL_PHY_UPDATE_IND", 0x18),
    ("LL_MIN_USED_CHANNELS_IND", 0x19),
]


@pytest.mark.parametrize(("opcode_name", "expected_hex"), EXPECTED_LL_OPCODES)
def test_ll_opcode_all_twenty_values(opcode_name: str, expected_hex: int) -> None:
    """Verify all 20 Bluetooth Link-Layer Control PDU opcodes."""
    assert len(LLOpcode) == 20
    assert issubclass(LLOpcode, int)
    assert int(LLOpcode[opcode_name]) == expected_hex
    assert LLOpcode(expected_hex) is LLOpcode[opcode_name]


EXPECTED_ATT_OPCODES: list[tuple[str, int]] = [
    ("ATT_ERROR_RSP", 0x01),
    ("ATT_EXCHANGE_MTU_REQ", 0x02),
    ("ATT_EXCHANGE_MTU_RSP", 0x03),
    ("ATT_FIND_INFO_REQ", 0x04),
    ("ATT_FIND_INFO_RSP", 0x05),
    ("ATT_READ_BY_TYPE_REQ", 0x08),
    ("ATT_READ_BY_TYPE_RSP", 0x09),
    ("ATT_READ_REQ", 0x0A),
    ("ATT_READ_RSP", 0x0B),
    ("ATT_WRITE_REQ", 0x12),
    ("ATT_WRITE_RSP", 0x13),
    ("ATT_WRITE_CMD", 0x52),
    ("ATT_SIGNED_WRITE_CMD", 0xD2),
    ("ATT_HANDLE_VALUE_NOTI", 0x1B),
]


@pytest.mark.parametrize(("opcode_name", "expected_hex"), EXPECTED_ATT_OPCODES)
def test_att_opcode_all_fourteen_values(opcode_name: str, expected_hex: int) -> None:
    """Verify all 14 Attribute Protocol (ATT) opcodes."""
    assert len(ATTOpcode) == 14
    assert issubclass(ATTOpcode, int)
    assert int(ATTOpcode[opcode_name]) == expected_hex
    assert ATTOpcode(expected_hex) is ATTOpcode[opcode_name]


# =============================================================================
# 2. BLEFrame & IdentityRecord Models
# =============================================================================


def test_ble_frame_construction_defaults_and_equality() -> None:
    """Verify BLEFrame field storage, default crc_valid=True, and retargeting mutability."""
    frame = BLEFrame(
        timestamp=12.345,
        channel=17,
        rssi=-58,
        source_mac="AA:BB:CC:DD:EE:01",
        dest_mac="5A:11:22:33:44:55",
        pdu_type="LL_CONTROL",
        payload=bytes([LLOpcode.LL_PING_REQ]),
    )
    assert frame.timestamp == 12.345
    assert frame.channel == 17
    assert frame.rssi == -58
    assert frame.source_mac == "AA:BB:CC:DD:EE:01"
    assert frame.dest_mac == "5A:11:22:33:44:55"
    assert frame.pdu_type == "LL_CONTROL"
    assert frame.payload == b"\x12"
    assert frame.crc_valid is True

    corrupt = BLEFrame(12.345, 17, -58, "AA:BB:CC:DD:EE:01", "5A:11:22:33:44:55", "LL_CONTROL", b"\x12", False)
    assert corrupt.crc_valid is False
    assert corrupt != frame

    frame.timestamp = 912.345
    assert frame.timestamp == 912.345


def test_identity_record_defaults_and_list_isolation() -> None:
    """Verify IdentityRecord fields and independent mutable observed_rpas defaults."""
    rec_a = IdentityRecord("canonical-a")
    rec_b = IdentityRecord("canonical-b")
    assert rec_a.observed_rpas == []
    assert rec_a.last_seen == 0.0

    rec_a.observed_rpas.append("5A:00:00:00:00:01")
    assert rec_b.observed_rpas == []
    assert rec_a.observed_rpas is not rec_b.observed_rpas

    rec_c = IdentityRecord(canonical_id="canonical-c", observed_rpas=["6B:00:00:00:00:02"], last_seen=900.5)
    assert rec_c.canonical_id == "canonical-c"
    assert rec_c.observed_rpas == ["6B:00:00:00:00:02"]
    assert rec_c.last_seen == 900.5


# =============================================================================
# 3. LLEncryptionReqPayload Serialization & Bounds
# =============================================================================


@pytest.mark.parametrize("ediv", [0x0000, 0x0001, 0xABCD, 0xFFFF])
def test_ll_encryption_req_payload_roundtrip_and_trailing_mic(ediv: int) -> None:
    """Verify 23-byte LL_ENC_REQ round-trip serialization across uint16 EDIV boundaries."""
    req = LLEncryptionReqPayload(
        rand=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        ediv=ediv,
        skd_c=b"\x11\x12\x13\x14\x15\x16\x17\x18",
        iv_c=b"\x21\x22\x23\x24",
    )
    wire = req.serialize()
    assert len(wire) == 23
    assert wire[0] == LLOpcode.LL_ENC_REQ
    assert struct.unpack("<H", wire[9:11])[0] == ediv

    decoded = LLEncryptionReqPayload.deserialize(wire)
    assert decoded == req

    decoded_with_mic = LLEncryptionReqPayload.deserialize(wire + b"\xde\xad\xbe\xef")
    assert decoded_with_mic == req


@pytest.mark.parametrize("truncated_len", [0, 1, 2, 9, 15, 22])
def test_ll_encryption_req_deserialize_truncated_raises(truncated_len: int) -> None:
    """Verify LLEncryptionReqPayload.deserialize rejects buffers shorter than 23 bytes."""
    valid = LLEncryptionReqPayload(b"\xaa" * 8, 0x1234, b"\xbb" * 8, b"\xcc" * 4).serialize()
    with pytest.raises(ValueError, match="at least 23 bytes"):
        LLEncryptionReqPayload.deserialize(valid[:truncated_len])


@pytest.mark.parametrize("wrong_opcode", [0x00, LLOpcode.LL_ENC_RSP, LLOpcode.LL_REJECT_IND, 0xFF])
def test_ll_encryption_req_deserialize_wrong_opcode_raises(wrong_opcode: int) -> None:
    """Verify LLEncryptionReqPayload.deserialize rejects non-0x03 opcodes."""
    valid = LLEncryptionReqPayload(b"\xaa" * 8, 0x1234, b"\xbb" * 8, b"\xcc" * 4).serialize()
    corrupted = bytes([int(wrong_opcode)]) + valid[1:]
    with pytest.raises(ValueError, match="Expected LL_ENC_REQ opcode 0x03"):
        LLEncryptionReqPayload.deserialize(corrupted)


@pytest.mark.parametrize(
    ("rand", "ediv", "skd_c", "iv_c", "err_match"),
    [
        (b"\x00" * 7, 1, b"\x00" * 8, b"\x00" * 4, "rand must be 8 bytes"),
        (b"\x00" * 9, 1, b"\x00" * 8, b"\x00" * 4, "rand must be 8 bytes"),
        (b"\x00" * 8, -1, b"\x00" * 8, b"\x00" * 4, "ediv must be uint16"),
        (b"\x00" * 8, 0x10000, b"\x00" * 8, b"\x00" * 4, "ediv must be uint16"),
        (b"\x00" * 8, 1, b"\x00" * 7, b"\x00" * 4, "skd_c must be 8 bytes"),
        (b"\x00" * 8, 1, b"\x00" * 9, b"\x00" * 4, "skd_c must be 8 bytes"),
        (b"\x00" * 8, 1, b"\x00" * 8, b"\x00" * 3, "iv_c must be 4 bytes"),
        (b"\x00" * 8, 1, b"\x00" * 8, b"\x00" * 5, "iv_c must be 4 bytes"),
    ],
)
def test_ll_encryption_req_serialize_invalid_bounds_raise(
    rand: bytes,
    ediv: int,
    skd_c: bytes,
    iv_c: bytes,
    err_match: str,
) -> None:
    """Verify LLEncryptionReqPayload.serialize validates field lengths and uint16 EDIV bounds."""
    bad = LLEncryptionReqPayload(rand=rand, ediv=ediv, skd_c=skd_c, iv_c=iv_c)
    with pytest.raises(ValueError, match=err_match):
        bad.serialize()


# =============================================================================
# 4. RFC 4493 AES-CMAC & ATTSignedWritePayload
# =============================================================================


@pytest.mark.parametrize(
    ("handle", "value", "counter"),
    [
        (0x0000, b"", 0),
        (0x0018, b"\x01\x02\x03", 1),
        (0x002A, b"audit-probe-payload", 42),
        (0xFFFF, b"\xff" * 64, 0xFFFFFFFF),
    ],
)
def test_compute_csrk_cmac_rfc4493_and_payload_roundtrip(handle: int, value: bytes, counter: int) -> None:
    """Verify 64-bit truncated RFC 4493 AES-CMAC parity and ATTSignedWritePayload round-trip."""
    csrk = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    other_csrk = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    tag = compute_csrk_cmac(csrk, handle, value, counter)
    assert len(tag) == 8
    assert tag == ATTSignedWritePayload.compute_csrk_cmac(csrk, handle, value, counter)

    # Independent RFC 4493 AES-128 CMAC verification over opcode || handle_le || value || counter_le
    raw_msg = struct.pack("<BH", int(ATTOpcode.ATT_SIGNED_WRITE_CMD), handle) + value + struct.pack("<I", counter)
    cmac_ctx = CMAC(algorithms.AES(csrk))
    cmac_ctx.update(raw_msg)
    assert tag == cmac_ctx.finalize()[:8]

    # Exact parity with AirTell synthetic reference implementation
    assert tag == compute_csrk_mac(
        csrk=csrk,
        opcode=int(ATTOpcode.ATT_SIGNED_WRITE_CMD),
        handle=handle,
        value=value,
        counter=counter,
    )

    payload = ATTSignedWritePayload(handle=handle, value=value, signature_counter=counter, cmac=tag)
    assert payload.verify_cmac(csrk) is True
    assert payload.verify_cmac(other_csrk) is False

    wire = payload.serialize()
    assert len(wire) == 15 + len(value)
    assert wire[0] == ATTOpcode.ATT_SIGNED_WRITE_CMD

    decoded = ATTSignedWritePayload.deserialize(wire)
    assert decoded == payload
    assert decoded.verify_cmac(csrk) is True


def test_att_signed_write_tamper_and_invalid_cmac_length_rejection() -> None:
    """Verify tamper rejection across handle, value, counter, CMAC tag, and wrong tag length."""
    csrk = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    tag = compute_csrk_cmac(csrk, 0x0012, b"trusted", 7)

    assert ATTSignedWritePayload(0x0013, b"trusted", 7, tag).verify_cmac(csrk) is False
    assert ATTSignedWritePayload(0x0012, b"trusted!", 7, tag).verify_cmac(csrk) is False
    assert ATTSignedWritePayload(0x0012, b"trusted", 8, tag).verify_cmac(csrk) is False
    flipped_tag = bytes([tag[0] ^ 0xFF]) + tag[1:]
    assert ATTSignedWritePayload(0x0012, b"trusted", 7, flipped_tag).verify_cmac(csrk) is False
    assert ATTSignedWritePayload(0x0012, b"trusted", 7, tag[:7]).verify_cmac(csrk) is False


@pytest.mark.parametrize(
    ("csrk", "handle", "counter", "err_match"),
    [
        (b"", 0x0010, 0, "CSRK must be 16 bytes"),
        (b"\x11" * 15, 0x0010, 0, "CSRK must be 16 bytes"),
        (b"\x11" * 17, 0x0010, 0, "CSRK must be 16 bytes"),
        (b"\x11" * 16, -1, 0, "Attribute handle must be uint16"),
        (b"\x11" * 16, 0x10000, 0, "Attribute handle must be uint16"),
        (b"\x11" * 16, 0x0010, -1, "Signature counter must be uint32"),
        (b"\x11" * 16, 0x0010, 0x100000000, "Signature counter must be uint32"),
    ],
)
def test_compute_csrk_cmac_invalid_inputs_raise(
    csrk: bytes,
    handle: int,
    counter: int,
    err_match: str,
) -> None:
    """Verify compute_csrk_cmac rejects malformed CSRK lengths and out-of-range integers."""
    with pytest.raises(ValueError, match=err_match):
        compute_csrk_cmac(csrk, handle, b"x", counter)


@pytest.mark.parametrize(
    ("handle", "counter", "cmac", "err_match"),
    [
        (-1, 0, b"\x00" * 8, "Attribute handle must be uint16"),
        (0x10000, 0, b"\x00" * 8, "Attribute handle must be uint16"),
        (1, -1, b"\x00" * 8, "Signature counter must be uint32"),
        (1, 0x100000000, b"\x00" * 8, "Signature counter must be uint32"),
        (1, 0, b"\x00" * 7, "Truncated AES-CMAC must be 8 bytes"),
        (1, 0, b"\x00" * 9, "Truncated AES-CMAC must be 8 bytes"),
    ],
)
def test_att_signed_write_serialize_invalid_bounds_raise(
    handle: int,
    counter: int,
    cmac: bytes,
    err_match: str,
) -> None:
    """Verify ATTSignedWritePayload.serialize enforces uint16, uint32, and 8-byte CMAC bounds."""
    pkt = ATTSignedWritePayload(handle=handle, value=b"", signature_counter=counter, cmac=cmac)
    with pytest.raises(ValueError, match=err_match):
        pkt.serialize()


@pytest.mark.parametrize("truncated_len", [0, 1, 3, 7, 14])
def test_att_signed_write_deserialize_truncated_raises(truncated_len: int) -> None:
    """Verify ATTSignedWritePayload.deserialize rejects buffers shorter than 15 bytes."""
    csrk = b"\x22" * 16
    wire = ATTSignedWritePayload(0x0010, b"", 0, compute_csrk_cmac(csrk, 0x0010, b"", 0)).serialize()
    with pytest.raises(ValueError, match="at least 15 bytes"):
        ATTSignedWritePayload.deserialize(wire[:truncated_len])


@pytest.mark.parametrize("wrong_opcode", [0x00, ATTOpcode.ATT_WRITE_CMD, ATTOpcode.ATT_WRITE_REQ])
def test_att_signed_write_deserialize_wrong_opcode_raises(wrong_opcode: int) -> None:
    """Verify ATTSignedWritePayload.deserialize rejects non-0xD2 opcodes."""
    csrk = b"\x22" * 16
    wire = ATTSignedWritePayload(0x0010, b"", 0, compute_csrk_cmac(csrk, 0x0010, b"", 0)).serialize()
    with pytest.raises(ValueError, match="Expected ATT_SIGNED_WRITE_CMD opcode 0xD2"):
        ATTSignedWritePayload.deserialize(bytes([int(wrong_opcode)]) + wire[1:])


def test_att_signed_write_verify_cmac_invalid_key_raises() -> None:
    """Verify ATTSignedWritePayload.verify_cmac raises ValueError on non-16-byte CSRKs."""
    pkt = ATTSignedWritePayload(0x0010, b"abc", 1, b"\x00" * 8)
    with pytest.raises(ValueError, match="CSRK must be 16 bytes"):
        pkt.verify_cmac(b"short-key")


# =============================================================================
# 5. Package Export Parity & Pure-Library Invariants
# =============================================================================


def test_idbleed_and_sidechannel_export_parity_and_pure_library_invariants() -> None:
    """Verify __all__ parity, PEP 562 re-exports, and pure-library class hierarchies."""
    expected_reexports = {
        "OracleResult",
        "LLOpcode",
        "ATTOpcode",
        "BLEFrame",
        "LLEncryptionReqPayload",
        "ATTSignedWritePayload",
        "compute_csrk_cmac",
        "LLEncryptionOracleEvaluator",
        "CSRKSigningOracleEvaluator",
        "AppAuthOracleEvaluator",
        "IdentityRecord",
        "ActiveRelayProbeOrchestrator",
        "ble_packet_record_to_frame",
        "IdbleedVerificationAnalyzer",
    }
    expected_idbleed_all = expected_reexports | {
        "L2CAP_CID_ATT",
        "FINDING_TYPE_IDBLEED",
        "ProtocolCheckResult",
        "run_idbleed_protocol_checks",
    }

    assert set(idbleed_pkg.__all__) == expected_idbleed_all
    assert expected_reexports.issubset(set(sidechannel_pkg.__all__))
    assert expected_reexports.issubset(set(dir(sidechannel_pkg)))

    for symbol in expected_reexports:
        assert getattr(sidechannel_pkg, symbol) is getattr(idbleed_pkg, symbol)

    with pytest.raises(AttributeError, match="has no attribute"):
        _ = sidechannel_pkg.nonexistent_idbleed_symbol  # type: ignore[attr-defined]

    # Verify every module in airtell.idbleed contains only pure library types and modules
    allowed_base_roots = {"builtins", "enum", "abc", "typing", "cryptography", "airtell"}
    allowed_import_roots = {
        "__future__",
        "builtins",
        "cryptography",
        "dataclasses",
        "enum",
        "hmac",
        "struct",
        "time",
        "typing",
        "airtell",
    }
    for mod_name in (
        "airtell.idbleed",
        "airtell.idbleed.models",
        "airtell.idbleed.evaluators",
        "airtell.idbleed.orchestrator",
        "airtell.idbleed.analyzer",
    ):
        mod = importlib.import_module(mod_name)
        for attr_name, obj in vars(mod).items():
            assert not attr_name.lower().startswith("test"), f"Unexpected test symbol {attr_name} in {mod_name}"
            if isinstance(obj, types.ModuleType):
                root_pkg = obj.__name__.split(".")[0]
                assert root_pkg in allowed_import_roots, f"Disallowed module {obj.__name__} in {mod_name}"
            elif inspect.isclass(obj):
                for base in obj.__mro__:
                    base_root = base.__module__.split(".")[0]
                    assert base_root in allowed_base_roots, f"Disallowed base {base} on {obj}"
