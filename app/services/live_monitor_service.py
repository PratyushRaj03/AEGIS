"""Application service governing authorized live telemetry capture and replay sessions."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.config.logging_config import get_logger
from app.core.exceptions import TelemetryError
from app.core.paths import ensure_within_directory
from app.database.database import DatabaseManager
from app.database.models.phase10 import LiveCaptureSessionRecord
from app.schemas.flow_schema import map_pcap_flow_to_standard
from app.telemetry.capture_authorization import CaptureAuthorizationPolicy
from app.telemetry.live_monitor import (
    LiveMonitorCapabilities,
    LiveMonitorSession,
    probe_live_monitor_capabilities,
    validate_capture_filter,
)
from app.telemetry.models import FlowRecord

logger = get_logger("services.live_monitor")


class LiveMonitorService:
    """Enforces capture authorization, persists monitor sessions, and ingests emitted flows."""

    def __init__(self, database: DatabaseManager, workspace_root: Path) -> None:
        self._db = database
        self._workspace_root = workspace_root.resolve()
        self._active_session: LiveMonitorSession | None = None
        self._active_meta: dict[str, str] = {}

    def get_capabilities(self) -> LiveMonitorCapabilities:
        """Probe Npcap status and interface list without starting capture."""
        return probe_live_monitor_capabilities()

    def get_active_stats(self) -> dict[str, Any] | None:
        """Return live telemetry session counters if active."""
        if self._active_session is None:
            return None
        return self._active_session.snapshot_stats()

    def start_session(
        self,
        *,
        interface_name: str,
        operator_authorized: bool,
        capture_filter: str = "",
        mode: str = "pcap_replay",
        replay_pcap_path: str | Path | None = None,
        queue_maxsize: int = 512,
        promiscuous_requested: bool = False,
        packet_delay_sec: float = 0.0,
        on_stats: Callable[[dict[str, Any]], None] | None = None,
    ) -> LiveCaptureSessionRecord:
        """Start an explicitly authorized monitoring or controlled replay session."""
        if self._active_session is not None and self._active_session.status in {
            "running",
            "paused",
        }:
            raise TelemetryError("A live monitoring session is already active.")

        if mode not in {"npcap_live", "pcap_replay"}:
            raise TelemetryError(f"Unsupported capture mode '{mode}'.")

        decision = CaptureAuthorizationPolicy.evaluate_live_interface_request(
            interface_name=interface_name,
            user_confirmed=operator_authorized,
            has_os_permission=True,
            promiscuous_requested=promiscuous_requested,
        )
        if not decision.allowed:
            raise TelemetryError(decision.reason)

        safe_filter = validate_capture_filter(capture_filter)
        safe_pcap: Path | None = None
        if replay_pcap_path is not None:
            safe_pcap = ensure_within_directory(
                Path(replay_pcap_path),
                self._workspace_root,
                label="controlled replay capture path",
            )

        session_uid = str(uuid.uuid4())
        self._active_meta = {
            "session_uid": session_uid,
            "interface_name": interface_name.strip(),
            "mode": mode,
            "source_path": str(safe_pcap or interface_name.strip()),
        }
        with self._db.session_scope() as session:
            rec = LiveCaptureSessionRecord(
                session_uid=session_uid,
                interface_name=interface_name.strip(),
                capture_filter=safe_filter,
                mode=mode,
                status="running",
                operator_authorized=True,
                queue_maxsize=max(16, int(queue_maxsize)),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)

        def _persist_flows(flows: list[FlowRecord]) -> None:
            if not flows:
                return
            try:
                flow_dicts = [fl.to_dict() for fl in flows]
                prov = "live_monitor" if mode == "npcap_live" else "controlled_replay"
                envelopes = []
                for fd in flow_dicts:
                    env = map_pcap_flow_to_standard(fd, source_provenance=prov)
                    envelopes.append(
                        {
                            "schema_version": env.metadata.schema_version,
                            "source_type": env.metadata.source_type,
                            "raw_features": env.raw_features,
                            "normalized_features": env.normalized_features.model_dump(),
                            "metadata": env.metadata.model_dump(),
                            "ground_truth_label": env.ground_truth_label,
                        }
                    )
                total_bytes = sum(int(fl.total_bytes) for fl in flows)
                total_pkts = sum(int(fl.total_packets) for fl in flows)
                digest = hashlib.sha256(f"{session_uid}:{len(flows)}".encode()).hexdigest()
                self._db.save_capture_results(
                    job_id=None,
                    file_name=f"{mode}_{interface_name.strip()}_{session_uid[:8]}.stream",
                    file_path=str(safe_pcap or interface_name.strip()),
                    file_format="live" if mode == "npcap_live" else "pcap",
                    file_size_bytes=total_bytes,
                    sha256_hash=digest,
                    source_provenance=prov,
                    packets_total=total_pkts,
                    packets_valid=total_pkts,
                    packets_malformed=0,
                    total_bytes=total_bytes,
                    flows=flow_dicts,
                    feature_envelopes=envelopes,
                    telemetry_buckets=[],
                )
            except Exception as exc:
                logger.warning("Failed persisting live monitor flow batch: %s", exc)

        monitor = LiveMonitorSession(
            session_uid=session_uid,
            interface_name=interface_name.strip(),
            capture_filter=safe_filter,
            mode=mode,
            replay_pcap_path=safe_pcap,
            queue_maxsize=queue_maxsize,
            packet_delay_sec=packet_delay_sec,
            on_flows=_persist_flows,
            on_stats=lambda st: self._sync_session_stats(st, on_stats),
        )
        self._active_session = monitor
        try:
            monitor.start()
        except Exception:
            self._sync_session_stats(monitor.snapshot_stats(), on_stats)
            self._active_session = None
            raise

        self._db.record_system_event(
            level="INFO",
            source="live_monitor",
            title=f"Authorized monitor session started ({mode})",
            detail=(
                f"Interface={interface_name}, Filter={safe_filter or 'none'}, "
                f"Session={session_uid}"
            ),
        )
        return rec

    def pause_session(self) -> dict[str, Any] | None:
        if self._active_session is None:
            return None
        self._active_session.pause()
        stats = self._active_session.snapshot_stats()
        self._sync_session_stats(stats, None)
        return stats

    def resume_session(self) -> dict[str, Any] | None:
        if self._active_session is None:
            return None
        self._active_session.resume()
        stats = self._active_session.snapshot_stats()
        self._sync_session_stats(stats, None)
        return stats

    def stop_session(self) -> dict[str, Any] | None:
        if self._active_session is None:
            return None
        stats = self._active_session.stop()
        self._sync_session_stats(stats, None)
        self._active_session = None
        return stats

    def list_sessions(self, limit: int = 30) -> list[LiveCaptureSessionRecord]:
        with self._db.session_scope() as session:
            stmt = (
                select(LiveCaptureSessionRecord)
                .order_by(LiveCaptureSessionRecord.id.desc())
                .limit(limit)
            )
            return list(session.scalars(stmt).all())

    def _sync_session_stats(
        self,
        stats: dict[str, Any],
        callback: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        try:
            with self._db.session_scope() as session:
                rec = session.scalar(
                    select(LiveCaptureSessionRecord).where(
                        LiveCaptureSessionRecord.session_uid == stats["session_uid"]
                    )
                )
                if rec is not None:
                    rec.status = str(stats["status"])
                    rec.packets_received = int(stats["packets_received"])
                    rec.packets_dropped = int(stats["packets_dropped"])
                    rec.flows_emitted = int(stats["flows_emitted"])
                    rec.error_message = stats.get("error_message")
                    if rec.status in {"stopped", "failed"} and rec.stopped_at is None:
                        rec.stopped_at = datetime.now(UTC)
        except Exception as exc:
            logger.debug("Live session stats sync skipped: %s", exc)
        if callback is not None:
            callback(stats)
