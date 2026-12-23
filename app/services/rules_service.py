"""Service managing deterministic detection rules, versioning, persistence, and replay."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.config.logging_config import get_logger
from app.core.exceptions import ServiceError
from app.database.database import DatabaseManager
from app.database.models.phase9 import ThreatIntelIOCRecord
from app.database.models.phase10 import DetectionRuleRecord, RuleMatchRecord
from app.database.models.telemetry import NetworkFlow
from app.rules.engine import BUILTIN_RULES, DetectionRuleEngine, RuleEvaluationHit

logger = get_logger("services.rules")

_VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}


class DetectionRulesService:
    """Seeds, manages, evaluates, and persists deterministic behavioral detection rules."""

    def __init__(self, database: DatabaseManager) -> None:
        self._db = database
        self._engine = DetectionRuleEngine()

    def ensure_builtin_rules(self) -> list[DetectionRuleRecord]:
        """Idempotently seed all built-in defensive behavioral rules."""
        with self._db.session_scope() as session:
            for spec in BUILTIN_RULES:
                existing = session.scalar(
                    select(DetectionRuleRecord).where(DetectionRuleRecord.rule_uid == spec.rule_uid)
                )
                if existing is None:
                    session.add(
                        DetectionRuleRecord(
                            rule_uid=spec.rule_uid,
                            name=spec.name,
                            description=spec.description,
                            severity=spec.severity,
                            category=spec.category,
                            conditions_json=json.dumps(spec.conditions),
                            window_sec=spec.window_sec,
                            threshold_val=spec.threshold_val,
                            required_evidence_json=json.dumps(list(spec.required_evidence)),
                            version=spec.version,
                            enabled=True,
                            provenance=spec.provenance,
                            is_custom=False,
                        )
                    )
        return self.list_rules()

    def list_rules(self) -> list[DetectionRuleRecord]:
        with self._db.session_scope() as session:
            return list(
                session.scalars(
                    select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_uid.asc())
                ).all()
            )

    def create_or_update_rule(
        self,
        *,
        rule_uid: str,
        name: str,
        description: str,
        severity: str,
        category: str,
        conditions: dict[str, Any],
        window_sec: int,
        threshold_val: float,
        enabled: bool = True,
        is_custom: bool = True,
    ) -> DetectionRuleRecord:
        """Create a new custom rule or update an existing rule with version increment."""
        if severity not in _VALID_SEVERITIES:
            raise ServiceError(f"Unsupported severity '{severity}'.")
        if window_sec < 10 or window_sec > 86400:
            raise ServiceError("Rule window_sec must be between 10 and 86400.")
        if threshold_val <= 0:
            raise ServiceError("Rule threshold_val must be greater than 0.")
        clean_uid = rule_uid.strip()
        if not clean_uid:
            clean_uid = f"AEGIS-CUSTOM-{str(uuid.uuid4())[:6].upper()}"

        with self._db.session_scope() as session:
            rec = session.scalar(
                select(DetectionRuleRecord).where(DetectionRuleRecord.rule_uid == clean_uid)
            )
            if rec is None:
                rec = DetectionRuleRecord(
                    rule_uid=clean_uid,
                    name=name.strip(),
                    description=description.strip(),
                    severity=severity,
                    category=category.strip(),
                    conditions_json=json.dumps(conditions),
                    window_sec=int(window_sec),
                    threshold_val=float(threshold_val),
                    required_evidence_json=json.dumps(["src_ip", "dst_ip", "flow_id"]),
                    version=1,
                    enabled=bool(enabled),
                    provenance="analyst_custom" if is_custom else "aegis.builtin.v1",
                    is_custom=bool(is_custom),
                )
                session.add(rec)
            else:
                rec.name = name.strip()
                rec.description = description.strip()
                rec.severity = severity
                rec.category = category.strip()
                rec.conditions_json = json.dumps(conditions)
                rec.window_sec = int(window_sec)
                rec.threshold_val = float(threshold_val)
                rec.enabled = bool(enabled)
                rec.version = int(rec.version) + 1
                rec.updated_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def toggle_rule(self, rule_uid: str, enabled: bool) -> DetectionRuleRecord | None:
        with self._db.session_scope() as session:
            rec = session.scalar(
                select(DetectionRuleRecord).where(DetectionRuleRecord.rule_uid == rule_uid)
            )
            if rec is None:
                return None
            rec.enabled = bool(enabled)
            rec.updated_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def evaluate_stored_flows(
        self,
        *,
        limit: int = 500,
        capture_id: int | None = None,
        investigation_id: int | None = None,
        persist_matches: bool = True,
    ) -> list[RuleEvaluationHit]:
        """Evaluate enabled rules against stored SQLite flows and optional cached IOCs."""
        self.ensure_builtin_rules()
        rules = self.list_rules()
        with self._db.session_scope() as session:
            stmt = select(NetworkFlow).order_by(NetworkFlow.id.desc()).limit(limit)
            if capture_id is not None:
                stmt = stmt.where(NetworkFlow.capture_id == capture_id)
            flows = list(session.scalars(stmt).all())
            ioc_vals = {
                str(x).strip().lower()
                for x in session.scalars(
                    select(ThreatIntelIOCRecord.canonical_value).where(
                        ThreatIntelIOCRecord.is_active.is_(True)
                    )
                ).all()
            }

        flow_dicts = [
            {
                "id": f.id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "packet_count": f.total_packets,
                "total_bytes": f.total_bytes,
                "first_seen": f.first_seen,
            }
            for f in flows
        ]
        rule_dicts = [
            {
                "id": r.id,
                "rule_uid": r.rule_uid,
                "name": r.name,
                "severity": r.severity,
                "category": r.category,
                "conditions": r.conditions_json,
                "window_sec": r.window_sec,
                "threshold_val": r.threshold_val,
                "version": r.version,
                "enabled": r.enabled,
            }
            for r in rules
        ]
        hits = self._engine.evaluate(rules=rule_dicts, flows=flow_dicts, known_iocs=ioc_vals)
        if persist_matches and hits:
            uid_to_id = {r.rule_uid: r.id for r in rules}
            with self._db.session_scope() as session:
                for hit in hits:
                    session.add(
                        RuleMatchRecord(
                            match_uid=hit.match_uid,
                            rule_id=uid_to_id.get(hit.rule_uid),
                            rule_uid=hit.rule_uid,
                            rule_version=hit.rule_version,
                            flow_id=hit.flow_id,
                            investigation_id=investigation_id,
                            src_ip=hit.src_ip,
                            dst_ip=hit.dst_ip,
                            severity=hit.severity,
                            confidence=hit.confidence,
                            explanation=hit.explanation,
                            uncertainty_note=hit.uncertainty_note,
                            evidence_refs_json=json.dumps(hit.evidence_refs),
                        )
                    )
        return hits

    def replay_rules_on_sample(
        self,
        *,
        sample_flows: list[dict[str, Any]],
        known_iocs: set[str] | None = None,
    ) -> list[RuleEvaluationHit]:
        """Dry-run enabled rules against in-memory sample flows without DB writes."""
        self.ensure_builtin_rules()
        rules = [
            {
                "rule_uid": r.rule_uid,
                "name": r.name,
                "severity": r.severity,
                "category": r.category,
                "conditions": r.conditions_json,
                "window_sec": r.window_sec,
                "threshold_val": r.threshold_val,
                "version": r.version,
                "enabled": r.enabled,
            }
            for r in self.list_rules()
        ]
        return self._engine.evaluate(rules=rules, flows=sample_flows, known_iocs=known_iocs)

    def list_recent_matches(self, limit: int = 100) -> list[RuleMatchRecord]:
        with self._db.session_scope() as session:
            return list(
                session.scalars(
                    select(RuleMatchRecord).order_by(RuleMatchRecord.id.desc()).limit(limit)
                ).all()
            )
