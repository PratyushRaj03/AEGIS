"""Application service governing authorized live telemetry capture and replay sessions."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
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
    """Enforces capture authorization, session lifecycle, stale guards, and persistence."""

    def __init__(self, database: DatabaseManager, workspace_root: Path) -> None:
        self._db = database
        self._workspace_root = workspace_root.resolve()
        self._lock = Lock()
        self._active_session: LiveMonitorSession | None = None
        self._active_session_uid: str | None = None
        self._last_error: str | None = None

    def get_capabilities(self) -> LiveMonitorCapabilities:
        """Probe Npcap status and interface list without starting capture."""
        return probe_live_monitor_capabilities()

    def get_active_stats(self) -> dict[str, Any] | None:
        """Return active telemetry session counters if running/paused/starting/stopping."""
        with self._lock:
            sess = self._active_session
        if sess is None:
            return None
        return sess.snapshot_stats()

    def get_diagnostics_summary(self) -> dict[str, Any]:
        """Return structured live-capture diagnostics for UI and System Logs."""
        caps = self.get_capabilities()
        active = self.get_active_stats()
        return {
            "npcap_available": caps.npcap_available,
            "npcap_service_state": caps.npcap_service_state,
            "wpcap_dll_path": caps.wpcap_dll_path or "Unavailable",
            "scapy_use_pcap": caps.scapy_use_pcap,
            "driver_summary": caps.driver_summary,
            "adapters_count": len(caps.interface_details),
            "adapters": [
                {
                    "device_id": d.device_id,
                    "name": d.name,
                    "kind": d.adapter_kind,
                    "ipv4": d.ipv4,
                    "label": d.display_label,
                }
                for d in caps.interface_details
            ],
            "active_session": active,
            "last_error": self._last_error,
        }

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
        with self._lock:
            if self._active_session is not None and self._active_session.status in {
                "starting",
                "running",
                "paused",
                "stopping",
            }:
                raise TelemetryError(
                    f"Capture session '{self._active_session.session_uid[:8]}' is already "
                    f"{self._active_session.status.upper()}."
                )

        if mode not in {"npcap_live", "pcap_replay"}:
            raise TelemetryError(f"Unsupported capture mode '{mode}'.")

        decision = CaptureAuthorizationPolicy.evaluate_live_interface_request(
            interface_name=interface_name,
            user_confirmed=operator_authorized,
            has_os_permission=True,
            promiscuous_requested=promiscuous_requested,
        )
        logger.info(
            "Authorization check for %s on '%s': allowed=%s reason=%s",
            mode,
            interface_name,
            decision.allowed,
            decision.reason,
        )
        if not decision.allowed:
            self._last_error = decision.reason
            raise TelemetryError(decision.reason)

        safe_filter = validate_capture_filter(capture_filter)
        safe_pcap: Path | None = None
        if replay_pcap_path is not None:
            safe_pcap = ensure_within_directory(
                Path(replay_pcap_path),
                self._workspace_root,
                label="controlled replay capture path",
            )

        caps = probe_live_monitor_capabilities()
        iface_clean = interface_name.strip()
        iface_info = next(
            (
                d
                for d in caps.interface_details
                if d.device_id == iface_clean or d.name == iface_clean
            ),
            None,
        )
        iface_label = iface_info.display_label if iface_info else iface_clean

        if mode == "npcap_live":
            if not caps.npcap_available:
                self._last_error = caps.driver_summary
                self._db.record_system_event(
                    level="ERROR",
                    source="live_monitor",
                    title="Npcap Live Capture Unavailable",
                    detail=caps.driver_summary,
                )
                raise TelemetryError(caps.driver_summary)
            if iface_clean == "loopback-replay" or (
                iface_info is None and iface_clean not in caps.interfaces
            ):
                msg = (
                    f"Interface '{iface_clean}' is not an available Npcap adapter. "
                    "Use Refresh Interfaces and select a valid Wi-Fi/Ethernet/Loopback adapter."
                )
                self._last_error = msg
                raise TelemetryError(msg)

        session_uid = str(uuid.uuid4())
        self._last_error = None
        with self._db.session_scope() as session:
            rec = LiveCaptureSessionRecord(
                session_uid=session_uid,
                interface_name=iface_clean,
                capture_filter=safe_filter,
                mode=mode,
                status="starting",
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
                    file_name=f"{mode}_{iface_clean[-18:]}_{session_uid[:8]}.stream",
                    file_path=str(safe_pcap or iface_clean),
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

        def _on_monitor_stats(st: dict[str, Any]) -> None:
            with self._lock:
                # Guard against delayed callbacks from previously stopped sessions.
                if (
                    self._active_session_uid is not None
                    and st["session_uid"] != self._active_session_uid
                ):
                    return
            self._sync_session_stats(st, on_stats)

        monitor = LiveMonitorSession(
            session_uid=session_uid,
            interface_name=iface_clean,
            interface_label=iface_label,
            capture_filter=safe_filter,
            mode=mode,
            replay_pcap_path=safe_pcap,
            queue_maxsize=queue_maxsize,
            packet_delay_sec=packet_delay_sec,
            on_flows=_persist_flows,
            on_stats=_on_monitor_stats,
        )
        with self._lock:
            self._active_session = monitor
            self._active_session_uid = session_uid
        try:
            monitor.start()
        except Exception as exc:
            self._last_error = str(exc)
            self._sync_session_stats(monitor.snapshot_stats(), on_stats)
            with self._lock:
                if self._active_session_uid == session_uid:
                    self._active_session = None
                    self._active_session_uid = None
            self._db.record_system_event(
                level="ERROR",
                source="live_monitor",
                title=f"Capture Start Failed ({mode})",
                detail=f"Interface={iface_label} | Error={exc}",
            )
            raise

        self._db.record_system_event(
            level="INFO",
            source="live_monitor",
            title=f"Authorized monitor session running ({mode})",
            detail=f"Adapter={iface_label}, Filter={safe_filter or 'none'}, Session={session_uid}",
        )
        with self._db.session_scope() as session:
            refreshed = session.scalar(
                select(LiveCaptureSessionRecord).where(
                    LiveCaptureSessionRecord.session_uid == session_uid
                )
            )
            return refreshed or rec

    def pause_session(self) -> dict[str, Any] | None:
        with self._lock:
            sess = self._active_session
        if sess is None:
            return None
        sess.pause()
        stats = sess.snapshot_stats()
        self._sync_session_stats(stats, None)
        self._db.record_system_event(
            level="INFO",
            source="live_monitor",
            title="Monitor Session Paused",
            detail=f"Session={sess.session_uid[:8]} mode={stats['pause_mode']}",
        )
        return stats

    def resume_session(self) -> dict[str, Any] | None:
        with self._lock:
            sess = self._active_session
        if sess is None:
            return None
        sess.resume()
        stats = sess.snapshot_stats()
        self._sync_session_stats(stats, None)
        self._db.record_system_event(
            level="INFO",
            source="live_monitor",
            title="Monitor Session Resumed",
            detail=f"Session={sess.session_uid[:8]} status={stats['status']}",
        )
        return stats

    def stop_session(self) -> dict[str, Any] | None:
        with self._lock:
            sess = self._active_session
            uid = self._active_session_uid
        if sess is None:
            return None
        stats = sess.stop()
        self._sync_session_stats(stats, None)
        with self._lock:
            if self._active_session_uid == uid:
                self._active_session = None
                self._active_session_uid = None
        self._db.record_system_event(
            level="INFO",
            source="live_monitor",
            title="Monitor Session Stopped",
            detail=(
                f"Session={sess.session_uid[:8]} pkts={stats['packets_received']} "
                f"dropped={stats['packets_dropped']} flows={stats['flows_emitted']}"
            ),
        )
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
        if stats.get("error_message"):
            self._last_error = str(stats["error_message"])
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
