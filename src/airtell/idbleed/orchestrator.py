"""Multi-window Resolvable Private Address (RPA) correlation orchestrator for IDBLEED."""

from __future__ import annotations

import time
from typing import Any

from airtell.idbleed.models import BLEFrame, IdentityRecord, OracleResult


class ActiveRelayProbeOrchestrator:
    """Models multi-window RPA correlation across BLE rotation intervals (~15 minutes)."""

    def __init__(
        self,
        canonical_target_id: str,
        rpa_rotation_window_sec: float = 900.0,
    ) -> None:
        """Initialize multi-window RPA privacy audit orchestrator.

        Args:
            canonical_target_id: Canonical label for the audited target session.
            rpa_rotation_window_sec: Expected BLE RPA rotation interval in seconds (default 900s).

        Raises:
            ValueError: If rpa_rotation_window_sec is not strictly positive.
        """
        if rpa_rotation_window_sec <= 0.0:
            raise ValueError(f"rpa_rotation_window_sec must be > 0, got {rpa_rotation_window_sec}")
        self.canonical_target_id: str = canonical_target_id
        self.rpa_rotation_window_sec: float = rpa_rotation_window_sec
        self.identity_record: IdentityRecord = IdentityRecord(
            canonical_id=canonical_target_id,
            observed_rpas=[],
            last_seen=0.0,
        )
        self.rotation_intervals: list[float] = []
        self._rpa_observations: list[tuple[str, float]] = []
        self.probe_count: int = 0

    def relay_probe_frame(self, captured_frame: BLEFrame, target_rpa: str) -> BLEFrame:
        """Construct an offline audit frame retargeted to a candidate rotating RPA.

        Args:
            captured_frame: Reference protocol frame from an earlier observation window.
            target_rpa: Candidate Resolvable Private Address under evaluation.

        Returns:
            New BLEFrame retargeted to target_rpa for evaluator simulation.
        """
        self.probe_count += 1
        return BLEFrame(
            timestamp=captured_frame.timestamp,
            channel=captured_frame.channel,
            rssi=captured_frame.rssi,
            source_mac=captured_frame.source_mac,
            dest_mac=target_rpa,
            pdu_type=captured_frame.pdu_type,
            payload=captured_frame.payload,
            crc_valid=captured_frame.crc_valid,
        )

    def evaluate_and_correlate(
        self,
        target_rpa: str,
        oracle_result: OracleResult,
        timestamp: float | None = None,
    ) -> bool:
        """Record correlation outcome and track cross-window RPA rotation intervals.

        Args:
            target_rpa: Candidate RPA evaluated by a side-channel oracle.
            oracle_result: Outcome returned by the side-channel evaluator.
            timestamp: Optional observation timestamp in seconds (defaults to current clock).

        Returns:
            True if target_rpa was confirmed PAIRED and correlated, False otherwise.
        """
        if oracle_result != OracleResult.PAIRED:
            return False

        obs_ts = float(timestamp) if timestamp is not None else time.time()
        already_seen = any(
            existing.upper() == target_rpa.upper() for existing in self.identity_record.observed_rpas
        )

        if not already_seen:
            if self._rpa_observations and obs_ts >= self.identity_record.last_seen:
                self.rotation_intervals.append(obs_ts - self.identity_record.last_seen)
            self.identity_record.observed_rpas.append(target_rpa)
            self._rpa_observations.append((target_rpa, obs_ts))

        if obs_ts >= self.identity_record.last_seen:
            self.identity_record.last_seen = obs_ts

        return True

    def correlation_summary(self) -> dict[str, Any]:
        """Summarize multi-window RPA linkability across Delta_RPA (~15 min) boundaries.

        Returns:
            Dictionary containing correlated RPA counts, intervals, and privacy leak status.
        """
        mean_interval = (
            sum(self.rotation_intervals) / len(self.rotation_intervals)
            if self.rotation_intervals
            else 0.0
        )
        tolerance = self.rpa_rotation_window_sec * 0.25
        aligned_rotations = sum(
            1 for dt in self.rotation_intervals if abs(dt - self.rpa_rotation_window_sec) <= tolerance
        )
        return {
            "canonical_id": self.canonical_target_id,
            "correlated_rpa_count": len(self.identity_record.observed_rpas),
            "observed_rpas": list(self.identity_record.observed_rpas),
            "rotation_intervals": list(self.rotation_intervals),
            "mean_rotation_interval_sec": mean_interval,
            "rpa_rotation_window_sec": self.rpa_rotation_window_sec,
            "aligned_15min_transitions": aligned_rotations,
            "last_seen": self.identity_record.last_seen,
            "privacy_leak_detected": len(self.identity_record.observed_rpas) > 1,
        }


__all__ = ["ActiveRelayProbeOrchestrator"]
