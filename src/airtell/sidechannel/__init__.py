"""Bluetooth Low Energy exclusive-use side-channel analysis and detection suite.

Subpackage for detecting and analyzing boolean side-channels bypassing
Resolvable Private Address (RPA) randomization (PoPETs 2025 / ACM CCS 2022).
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

from airtell.sidechannel.bat_allowlist import (
    BatAllowlistAnalyzer,
    PeripheralAllowlistState,
)
from airtell.sidechannel.csrk_counter import (
    CsrkCounterAnalyzer,
    SenderCounterState,
)
from airtell.sidechannel.differential_encryption import (
    DifferentialEncryptionAnalyzer,
    EncryptionSession,
    EncryptionSessionState,
)
from airtell.sidechannel.ll_dissector import (
    ATT_OPCODE_ERROR_RSP,
    ATT_OPCODE_HANDLE_VALUE_IND,
    ATT_OPCODE_HANDLE_VALUE_NTF,
    ATT_OPCODE_WRITE_CMD,
    ATT_OPCODE_WRITE_REQ,
    AttErrorFrame,
    AttSignedWriteFrame,
    DissectedAdvertisingPdu,
    DissectedDataPdu,
    LlControlFrame,
    dissect_advertising_pdu,
    dissect_att_pdu,
    dissect_ble_pdu,
    dissect_data_channel_pdu,
    dissect_ll_control_pdu,
)
from airtell.sidechannel.models import (
    AnalyzerReport,
    BatAllowlistFinding,
    BlePacketRecord,
    CsrkCounterFinding,
    EncryptionInitiationFinding,
    SideChannelAnalyzer,
    SideChannelFinding,
    SideChannelType,
    Verdict,
)
from airtell.sidechannel.runner import (
    DETECTION_VERDICTS,
    SideChannelAnalysisRunner,
    SideChannelSuiteReport,
    analyze_pcap,
    analyze_stream,
    generate_mock_stream,
)
from airtell.sidechannel.synthetic import (
    ATT_OPCODE_SIGNED_WRITE_CMD,
    ERROR_AUTHENTICATION_FAILURE,
    ERROR_MIC_FAILURE,
    ERROR_PIN_OR_KEY_MISSING,
    ERROR_REMOTE_USER_TERMINATED,
    ERROR_UNSUPPORTED_REMOTE_FEATURE,
    LL_CONTROL_OPCODE_NAMES,
    OPCODE_LL_CONNECTION_PARAM_REQ,
    OPCODE_LL_CONNECTION_PARAM_RSP,
    OPCODE_LL_CONNECTION_UPDATE_IND,
    OPCODE_LL_ENC_REQ,
    OPCODE_LL_ENC_RSP,
    OPCODE_LL_PAUSE_ENC_REQ,
    OPCODE_LL_PAUSE_ENC_RSP,
    OPCODE_LL_REJECT_EXT_IND,
    OPCODE_LL_REJECT_IND,
    OPCODE_LL_START_ENC_REQ,
    OPCODE_LL_START_ENC_RSP,
    OPCODE_LL_TERMINATE_IND,
    ConnectionParameters,
    SyntheticEvent,
    SyntheticTraceGenerator,
    build_adv_direct_ind,
    build_adv_ind,
    build_att_signed_write,
    build_connect_ind,
    build_ll_connection_update_ind,
    build_ll_enc_req,
    build_ll_enc_rsp,
    build_ll_header,
    build_ll_reject_ext_ind,
    build_ll_reject_ind,
    build_ll_start_enc_req,
    build_ll_start_enc_rsp,
    build_ll_terminate_ind,
    build_scan_req,
    build_scan_rsp,
    compute_csrk_mac,
    events_to_captured_packets,
    events_to_packet_messages,
    generate_bat_allowlist_trace,
    generate_csrk_trace,
    generate_encryption_trace,
    generate_synthetic_captured_stream,
    generate_synthetic_pcap,
    generate_synthetic_stream,
)

__all__ = [
    # Models and Findings
    "SideChannelType",
    "Verdict",
    "BlePacketRecord",
    "SideChannelFinding",
    "EncryptionInitiationFinding",
    "CsrkCounterFinding",
    "BatAllowlistFinding",
    "AnalyzerReport",
    "SideChannelAnalyzer",
    # Dissectors and Frames
    "LlControlFrame",
    "AttSignedWriteFrame",
    "AttErrorFrame",
    "DissectedDataPdu",
    "DissectedAdvertisingPdu",
    "dissect_ll_control_pdu",
    "dissect_att_pdu",
    "dissect_data_channel_pdu",
    "dissect_advertising_pdu",
    "dissect_ble_pdu",
    "ATT_OPCODE_ERROR_RSP",
    "ATT_OPCODE_WRITE_CMD",
    "ATT_OPCODE_WRITE_REQ",
    "ATT_OPCODE_HANDLE_VALUE_NTF",
    "ATT_OPCODE_HANDLE_VALUE_IND",
    # Analyzers
    "DifferentialEncryptionAnalyzer",
    "EncryptionSessionState",
    "EncryptionSession",
    "CsrkCounterAnalyzer",
    "SenderCounterState",
    "BatAllowlistAnalyzer",
    "PeripheralAllowlistState",
    # Runner & Reports
    "SideChannelSuiteReport",
    "SideChannelAnalysisRunner",
    "analyze_pcap",
    "analyze_stream",
    "generate_mock_stream",
    "DETECTION_VERDICTS",
    # Synthetic Generators & Builders
    "ATT_OPCODE_SIGNED_WRITE_CMD",
    "ERROR_AUTHENTICATION_FAILURE",
    "ERROR_MIC_FAILURE",
    "ERROR_PIN_OR_KEY_MISSING",
    "ERROR_REMOTE_USER_TERMINATED",
    "ERROR_UNSUPPORTED_REMOTE_FEATURE",
    "LL_CONTROL_OPCODE_NAMES",
    "OPCODE_LL_CONNECTION_PARAM_REQ",
    "OPCODE_LL_CONNECTION_PARAM_RSP",
    "OPCODE_LL_CONNECTION_UPDATE_IND",
    "OPCODE_LL_ENC_REQ",
    "OPCODE_LL_ENC_RSP",
    "OPCODE_LL_PAUSE_ENC_REQ",
    "OPCODE_LL_PAUSE_ENC_RSP",
    "OPCODE_LL_REJECT_EXT_IND",
    "OPCODE_LL_REJECT_IND",
    "OPCODE_LL_START_ENC_REQ",
    "OPCODE_LL_START_ENC_RSP",
    "OPCODE_LL_TERMINATE_IND",
    "ConnectionParameters",
    "SyntheticEvent",
    "SyntheticTraceGenerator",
    "build_adv_direct_ind",
    "build_adv_ind",
    "build_att_signed_write",
    "build_connect_ind",
    "build_ll_connection_update_ind",
    "build_ll_enc_req",
    "build_ll_enc_rsp",
    "build_ll_header",
    "build_ll_reject_ext_ind",
    "build_ll_reject_ind",
    "build_ll_start_enc_req",
    "build_ll_start_enc_rsp",
    "build_ll_terminate_ind",
    "build_scan_req",
    "build_scan_rsp",
    "compute_csrk_mac",
    "events_to_captured_packets",
    "events_to_packet_messages",
    "generate_bat_allowlist_trace",
    "generate_csrk_trace",
    "generate_encryption_trace",
    "generate_synthetic_captured_stream",
    "generate_synthetic_pcap",
    "generate_synthetic_stream",
    # IDBLEED Verification Specification
    "OracleResult",
    "LLOpcode",
    "ATTOpcode",
    "BLEFrame",
    "LLEncryptionReqPayload",
    "ATTSignedWritePayload",
    "LLEncryptionOracleEvaluator",
    "CSRKSigningOracleEvaluator",
    "AppAuthOracleEvaluator",
    "IdentityRecord",
    "ActiveRelayProbeOrchestrator",
    "IdbleedVerificationAnalyzer",
    "ble_packet_record_to_frame",
    "compute_csrk_cmac",
]

if TYPE_CHECKING:
    from airtell.idbleed import (
        ActiveRelayProbeOrchestrator,
        AppAuthOracleEvaluator,
        ATTOpcode,
        ATTSignedWritePayload,
        BLEFrame,
        CSRKSigningOracleEvaluator,
        IdbleedVerificationAnalyzer,
        IdentityRecord,
        LLEncryptionOracleEvaluator,
        LLEncryptionReqPayload,
        LLOpcode,
        OracleResult,
        ble_packet_record_to_frame,
        compute_csrk_cmac,
    )

_IDBLEED_REEXPORTS: frozenset[str] = frozenset(
    {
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
)


def __getattr__(name: str) -> object:
    """Lazily re-export the 14 public IDBLEED symbols from `airtell.idbleed` without circular imports."""
    if name in _IDBLEED_REEXPORTS:
        idbleed_mod = importlib.import_module("airtell.idbleed")
        for symbol in _IDBLEED_REEXPORTS:
            globals()[symbol] = getattr(idbleed_mod, symbol)
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Return sorted module attributes including lazy `airtell.idbleed` re-exports."""
    return sorted(set(globals()) | set(__all__))
