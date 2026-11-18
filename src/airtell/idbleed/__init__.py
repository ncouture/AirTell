"""IDBLEED Bluetooth Link-Layer Side-Channel Verification Subpackage.

Provides offline protocol state evaluators, bounds-checked Link-Layer and Attribute Protocol
(ATT) PDU serializers/deserializers, RFC 4493 64-bit AES-CMAC CSRK signature verification,
multi-window Resolvable Private Address (RPA) correlation auditing, AirTell stream analyzer
integration, and pure-library protocol invariant self-checks.
"""

from __future__ import annotations

from airtell.idbleed.analyzer import (
    IdbleedVerificationAnalyzer,
    ProtocolCheckResult,
    ble_packet_record_to_frame,
    run_idbleed_protocol_checks,
)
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
    IdentityRecord,
    LLEncryptionReqPayload,
    LLOpcode,
    OracleResult,
    compute_csrk_cmac,
)
from airtell.idbleed.orchestrator import ActiveRelayProbeOrchestrator

__all__ = [
    "L2CAP_CID_ATT",
    "FINDING_TYPE_IDBLEED",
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
    "ProtocolCheckResult",
    "run_idbleed_protocol_checks",
]
