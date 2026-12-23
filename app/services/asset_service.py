"""Entity & Asset Inventory Service extracting real endpoints, services, and relationships."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.database.database import DatabaseManager
from app.database.models.incident import IncidentRecord
from app.database.models.investigation import InvestigationRecord
from app.database.models.phase9 import ThreatIntelIOCRecord
from app.database.models.phase10 import AssetEntityRecord, EntityRelationRecord
from app.database.models.telemetry import NetworkFlow

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _classify_ip(value: str) -> tuple[bool, bool, str]:
    """Return (is_valid_ip, is_private, note) strictly without inventing external attribution."""
    try:
        ip_obj = ipaddress.ip_address(value.strip())
    except ValueError:
        return False, False, "Invalid IP"
    if ip_obj.is_loopback:
        return True, True, "Local Loopback Address (RFC 1122 / ::1)"
    if any(ip_obj in net for net in _PRIVATE_NETS):
        return True, True, "Private Internal Network Address (RFC 1918 / RFC 4193)"
    if ip_obj.is_link_local:
        return True, True, "Link-Local Address (RFC 3927 / fe80::/10)"
    return True, False, "Unknown Ownership (external/public endpoint)"


def _merge_json_list(existing_raw: str | None, new_items: set[str]) -> str:
    try:
        cur = set(json.loads(existing_raw or "[]"))
    except json.JSONDecodeError:
        cur = set()
    cur.update(x for x in new_items if x)
    return json.dumps(sorted(cur))


class AssetInventoryService:
    """Builds and queries deduplicated assets, services, and entity graphs from real records."""

    def __init__(self, database: DatabaseManager) -> None:
        self._db = database

    def sync_inventory_from_telemetry(
        self,
        *,
        flow_limit: int = 500,
        investigation_id: int | None = None,
        incident_id: int | None = None,
    ) -> dict[str, int]:
        """Extract and deduplicate observed IPs, services, and domains cleanly into SQLite."""
        now = datetime.now(UTC)
        created = 0
        updated = 0
        relations_added = 0

        with self._db.session_scope() as session:
            flows = list(
                session.scalars(
                    select(NetworkFlow).order_by(NetworkFlow.id.desc()).limit(flow_limit)
                ).all()
            )
            iocs = list(session.scalars(select(ThreatIntelIOCRecord).limit(300)).all())

            entity_cache: dict[str, AssetEntityRecord] = {
                row.entity_key: row for row in session.scalars(select(AssetEntityRecord)).all()
            }

            def _upsert_entity(
                *,
                entity_key: str,
                entity_type: str,
                display_name: str,
                ownership_note: str,
                is_private: bool,
                is_unknown: bool,
                protocols: set[str],
                services: set[str],
                provenance: str,
                confidence: float,
            ) -> AssetEntityRecord:
                nonlocal created, updated
                rec = entity_cache.get(entity_key)
                if rec is None:
                    rec = AssetEntityRecord(
                        entity_key=entity_key,
                        entity_type=entity_type,
                        display_name=display_name,
                        ownership_note=ownership_note,
                        is_private_ip=is_private,
                        is_unknown_asset=is_unknown,
                        protocols_json=json.dumps(sorted(protocols)),
                        services_json=json.dumps(sorted(services)),
                        confidence=confidence,
                        provenance=provenance,
                        analyst_corrected=False,
                        observation_count=1,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    session.add(rec)
                    session.flush()
                    entity_cache[entity_key] = rec
                    created += 1
                else:
                    rec.protocols_json = _merge_json_list(rec.protocols_json, protocols)
                    rec.services_json = _merge_json_list(rec.services_json, services)
                    rec.observation_count = int(rec.observation_count) + 1
                    rec.last_seen_at = now
                    if (
                        not rec.analyst_corrected
                        and ownership_note != "Unknown Ownership (external/public endpoint)"
                    ):
                        rec.is_private_ip = is_private
                    updated += 1
                return rec

            pair_seen: set[tuple[int, int, str]] = set()
            for fl in flows:
                proto = str(fl.protocol or "UNKNOWN").upper()
                svc_label = f"{proto}/{fl.dst_port}"
                src_ok, src_priv, src_note = _classify_ip(fl.src_ip)
                dst_ok, dst_priv, dst_note = _classify_ip(fl.dst_ip)
                src_rec = None
                dst_rec = None

                if src_ok:
                    src_rec = _upsert_entity(
                        entity_key=f"ip:{fl.src_ip.strip()}",
                        entity_type="ip",
                        display_name=fl.src_ip.strip(),
                        ownership_note=src_note,
                        is_private=src_priv,
                        is_unknown=not src_priv,
                        protocols={proto},
                        services=set(),
                        provenance="flow_observation",
                        confidence=0.95 if src_priv else 0.75,
                    )
                if dst_ok:
                    dst_rec = _upsert_entity(
                        entity_key=f"ip:{fl.dst_ip.strip()}",
                        entity_type="ip",
                        display_name=fl.dst_ip.strip(),
                        ownership_note=dst_note,
                        is_private=dst_priv,
                        is_unknown=not dst_priv,
                        protocols={proto},
                        services={svc_label},
                        provenance="flow_observation",
                        confidence=0.95 if dst_priv else 0.75,
                    )

                if src_rec is not None and dst_rec is not None:
                    sig = (src_rec.id, dst_rec.id, svc_label)
                    if sig not in pair_seen:
                        pair_seen.add(sig)
                        session.add(
                            EntityRelationRecord(
                                src_entity_id=src_rec.id,
                                dst_entity_id=dst_rec.id,
                                relation_type=f"communicated:{svc_label}",
                                source_ref=f"flow:{fl.id}",
                                investigation_id=investigation_id,
                                incident_id=incident_id,
                                weight=1.0,
                            )
                        )
                        relations_added += 1

            for ioc in iocs:
                val = str(ioc.canonical_value or "").strip().lower()
                if not val or not ioc.is_active:
                    continue
                if ioc.ioc_type == "domain":
                    _upsert_entity(
                        entity_key=f"domain:{val}",
                        entity_type="domain",
                        display_name=val,
                        ownership_note=(
                            f"IOC Cache ({ioc.source_feed}) - unverified external domain"
                        ),
                        is_private=False,
                        is_unknown=True,
                        protocols=set(),
                        services=set(),
                        provenance="threat_intel_ioc",
                        confidence=float(ioc.confidence or 0.80),
                    )
                elif ioc.ioc_type == "ip":
                    ok, priv, note = _classify_ip(val)
                    if ok:
                        _upsert_entity(
                            entity_key=f"ip:{val}",
                            entity_type="ip",
                            display_name=val,
                            ownership_note=note,
                            is_private=priv,
                            is_unknown=not priv,
                            protocols=set(),
                            services=set(),
                            provenance="threat_intel_ioc",
                            confidence=float(ioc.confidence or 0.85),
                        )

            # Link supplied correlated entities from investigations without inventing fields
            if investigation_id is not None:
                inv = session.get(InvestigationRecord, investigation_id)
                if inv is not None:
                    try:
                        ents = json.loads(inv.correlated_entities_json or "[]")
                    except json.JSONDecodeError:
                        ents = []
                    for ent in ents if isinstance(ents, list) else []:
                        if not isinstance(ent, dict):
                            continue
                        ip_val = str(ent.get("entity") or "").strip()
                        if ip_val:
                            key = f"ip:{ip_val}"
                            rec = entity_cache.get(key)
                            if rec is not None:
                                session.add(
                                    EntityRelationRecord(
                                        src_entity_id=rec.id,
                                        dst_entity_id=None,
                                        relation_type="observed_in_investigation",
                                        source_ref=inv.investigation_uid,
                                        investigation_id=inv.id,
                                        incident_id=incident_id,
                                        weight=1.0,
                                    )
                                )
                                relations_added += 1

        return {
            "entities_created": created,
            "entities_updated": updated,
            "relations_added": relations_added,
        }

    def register_supplied_host(
        self,
        *,
        hostname: str,
        entity_type: str = "device",
        ownership_note: str = "Analyst-supplied asset",
        ip_address: str | None = None,
    ) -> AssetEntityRecord:
        """Record an analyst- or telemetry-supplied hostname/device cleanly without guessing."""
        clean_host = hostname.strip().lower()
        key = f"{entity_type}:{clean_host}"
        now = datetime.now(UTC)
        with self._db.session_scope() as session:
            rec = session.scalar(
                select(AssetEntityRecord).where(AssetEntityRecord.entity_key == key)
            )
            if rec is None:
                rec = AssetEntityRecord(
                    entity_key=key,
                    entity_type=entity_type,
                    display_name=hostname.strip(),
                    ownership_note=ownership_note.strip() or "Analyst-supplied",
                    is_private_ip=False,
                    is_unknown_asset=False,
                    protocols_json="[]",
                    services_json="[]",
                    confidence=1.0,
                    provenance="analyst_supplied",
                    analyst_corrected=True,
                    observation_count=1,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(rec)
                session.flush()
            else:
                rec.ownership_note = ownership_note.strip() or rec.ownership_note
                rec.is_unknown_asset = False
                rec.analyst_corrected = True
                rec.last_seen_at = now
                session.flush()

            if ip_address:
                ip_rec = session.scalar(
                    select(AssetEntityRecord).where(
                        AssetEntityRecord.entity_key == f"ip:{ip_address.strip()}"
                    )
                )
                if ip_rec is not None:
                    session.add(
                        EntityRelationRecord(
                            src_entity_id=rec.id,
                            dst_entity_id=ip_rec.id,
                            relation_type="bound_to_ip",
                            source_ref="analyst_mapping",
                            weight=1.0,
                        )
                    )
            session.refresh(rec)
            return rec

    def correct_asset_annotation(
        self,
        entity_id: int,
        *,
        display_name: str | None = None,
        ownership_note: str | None = None,
        is_unknown_asset: bool | None = None,
    ) -> AssetEntityRecord | None:
        """Allow manual analyst correction of asset label/ownership cleanly."""
        with self._db.session_scope() as session:
            rec = session.get(AssetEntityRecord, entity_id)
            if rec is None:
                return None
            if display_name and display_name.strip():
                rec.display_name = display_name.strip()
            if ownership_note is not None:
                rec.ownership_note = ownership_note.strip() or "Unknown"
            if is_unknown_asset is not None:
                rec.is_unknown_asset = bool(is_unknown_asset)
            rec.analyst_corrected = True
            rec.last_seen_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def list_assets(
        self, *, entity_type: str | None = None, limit: int = 200
    ) -> list[AssetEntityRecord]:
        with self._db.session_scope() as session:
            stmt = (
                select(AssetEntityRecord)
                .order_by(
                    AssetEntityRecord.observation_count.desc(),
                    AssetEntityRecord.last_seen_at.desc(),
                )
                .limit(limit)
            )
            if entity_type and entity_type != "all":
                stmt = stmt.where(AssetEntityRecord.entity_type == entity_type)
            return list(session.scalars(stmt).all())

    def get_entity_graph_payload(self, *, limit: int = 40) -> dict[str, Any]:
        """Build node/edge payload for RelationshipGraphWidget from real asset relations."""
        with self._db.session_scope() as session:
            rels = list(
                session.scalars(
                    select(EntityRelationRecord)
                    .order_by(EntityRelationRecord.id.desc())
                    .limit(limit)
                ).all()
            )
            entities = {e.id: e for e in session.scalars(select(AssetEntityRecord)).all()}
            incidents = {i.id: i for i in session.scalars(select(IncidentRecord)).all()}

        nodes: list[dict[str, str]] = []
        edges: list[dict[str, str]] = []
        seen_nodes: set[str] = set()
        for rel in rels:
            src = entities.get(rel.src_entity_id)
            if src is None:
                continue
            src_nid = f"asset:{src.id}"
            if src_nid not in seen_nodes:
                seen_nodes.add(src_nid)
                nodes.append(
                    {
                        "id": src_nid,
                        "label": src.display_name,
                        "kind": "host"
                        if src.is_private_ip or src.entity_type == "device"
                        else "indicator",
                    }
                )
            if rel.dst_entity_id and rel.dst_entity_id in entities:
                dst = entities[rel.dst_entity_id]
                dst_nid = f"asset:{dst.id}"
                if dst_nid not in seen_nodes:
                    seen_nodes.add(dst_nid)
                    nodes.append(
                        {
                            "id": dst_nid,
                            "label": dst.display_name,
                            "kind": "host"
                            if dst.is_private_ip or dst.entity_type == "device"
                            else "indicator",
                        }
                    )
                edges.append({"source": src_nid, "target": dst_nid, "label": rel.relation_type})
            elif rel.incident_id and rel.incident_id in incidents:
                inc = incidents[rel.incident_id]
                inc_nid = f"inc:{inc.id}"
                if inc_nid not in seen_nodes:
                    seen_nodes.add(inc_nid)
                    nodes.append({"id": inc_nid, "label": inc.incident_uid, "kind": "incident"})
                edges.append({"source": src_nid, "target": inc_nid, "label": rel.relation_type})
        return {"nodes": nodes, "edges": edges}
