"""Offline-first Threat Intelligence catalog CRUD, import, and IOC enrichment service."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any
from urllib.parse import urlparse

from app.agents.schemas import AgentInput
from app.agents.threat_intel_agent import (
    LocalJsonThreatIntelAdapter,
    _is_private_or_reserved_ip,
)
from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.core.exceptions import AgentError, WorkerCancelledError
from app.core.paths import AppPaths, ensure_within_directory
from app.core.security import redact_url_for_display
from app.database.database import DatabaseManager
from app.intel.feeds import PUBLIC_FEED_SPECS, fetch_public_feed_bytes, parse_feed_payload
from app.services.agent_service import AgentService

logger = get_logger("services.threat_intel")

_MAX_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MB bounded local import
_VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def validate_and_classify_indicator(raw: str) -> tuple[str, str]:
    """Validate an IOC string and return (canonical_value, indicator_type)."""
    text = str(raw or "").strip()
    if not text or len(text) > 512:
        raise ValueError("Indicator must be between 1 and 512 characters.")
    if any(ch in text for ch in ("\n", "\r", "\t", "\x00")):
        raise ValueError("Indicator contains invalid control whitespace characters.")

    lower = text.lower()
    # 1. URL (http/https)
    if lower.startswith(("http://", "https://")):
        parsed = urlparse(text)
        if not parsed.netloc or any(c.isspace() for c in text):
            raise ValueError(f"Malformed URL indicator: '{text}'")
        clean_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or ''}"
        if parsed.query:
            clean_url += f"?{parsed.query}"
        return clean_url, "url"

    # 2. CIDR network
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
            return str(net), "cidr"
        except ValueError:
            pass

    # 3. IPv4 or IPv6
    try:
        ip_obj = ipaddress.ip_address(text)
        kind = "ipv4" if ip_obj.version == 4 else "ipv6"
        return ip_obj.compressed, kind
    except ValueError:
        pass

    # 4. Cryptographic File Hashes (MD5 / SHA-1 / SHA-256)
    if _HEX_RE.match(lower) and len(lower) in (32, 40, 64):
        return lower, "hash"

    # 5. Domain / Hostname
    if _DOMAIN_RE.match(lower):
        return lower, "domain"

    raise ValueError(
        f"Unsupported or invalid IOC format '{text}'. Supported: IPv4, IPv6, CIDR, Domain, "
        "HTTP(S) URL, MD5/SHA1/SHA256 hash."
    )


class ThreatIntelService:
    """Manages local JSON IOC catalogs and privacy-preserving enrichment workflows."""

    def __init__(
        self,
        *,
        database: DatabaseManager,
        paths: AppPaths,
        agent_service: AgentService,
    ) -> None:
        self._database = database
        self._paths = paths
        self._agent_service = agent_service
        self._ti_dir = Path(paths.threat_intel_dir).resolve()

    def _resolve_feed_path(self, feed_file: str = "local_indicators.json") -> Path:
        raw = (feed_file or "").strip() or "local_indicators.json"
        if "/" in raw or "\\" in raw or ".." in raw or ":" in raw:
            raise AgentError(
                "Invalid threat intel feed filename: path separators or traversal are blocked."
            )
        name = Path(raw).name
        if not name.lower().endswith(".json"):
            raise AgentError("Local threat intelligence feed file must use .json extension.")
        try:
            return ensure_within_directory(
                self._ti_dir / name,
                self._ti_dir,
                label="local threat intel catalog",
            )
        except ValueError as exc:
            raise AgentError(str(exc)) from exc

    def _read_raw_catalog(self, feed_path: Path) -> dict[str, Any]:
        adapter = LocalJsonThreatIntelAdapter(feed_path, allowed_dir=self._ti_dir)
        if adapter.load_error:
            raise AgentError(adapter.load_error)
        raw = json.loads(feed_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raw = {"schema_version": "aegis.ti.local.v1", "indicators": {}}
        indicators = raw.get("indicators")
        if isinstance(indicators, list):
            converted: dict[str, Any] = {}
            for item in indicators:
                if isinstance(item, dict) and item.get("indicator"):
                    key = str(item["indicator"]).strip().lower()
                    converted[key] = {k: v for k, v in item.items() if k != "indicator"}
            raw["indicators"] = converted
        elif not isinstance(indicators, dict):
            raw["indicators"] = {}
        raw.setdefault("schema_version", "aegis.ti.local.v1")
        raw.setdefault(
            "description",
            "Offline analyst-maintained IOC feed for AEGIS Threat Intelligence.",
        )
        return raw

    def _write_raw_catalog(self, feed_path: Path, doc: dict[str, Any]) -> None:
        resolved = ensure_within_directory(feed_path, self._ti_dir, label="threat intel catalog")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")

    # ------------------------------------------------------------------
    # Catalog Inspection & CRUD
    # ------------------------------------------------------------------

    def load_local_catalog(
        self,
        *,
        feed_file: str = "local_indicators.json",
        search_text: str = "",
        category_filter: str = "ALL",
        severity_filter: str = "ALL",
    ) -> dict[str, Any]:
        """Return validated local IOC catalog items, counts, and category breakdown."""
        feed_path = self._resolve_feed_path(feed_file)
        doc = self._read_raw_catalog(feed_path)
        entries_map: dict[str, Any] = doc.get("indicators", {})

        all_items: list[dict[str, Any]] = []
        categories: dict[str, int] = {}
        for key, meta in entries_map.items():
            meta_dict = meta if isinstance(meta, dict) else {"description": str(meta)}
            try:
                canonical, auto_type = validate_and_classify_indicator(key)
            except ValueError:
                canonical = str(key).strip().lower()
                auto_type = str(meta_dict.get("indicator_type", "other")).lower()
            ind_type = str(meta_dict.get("indicator_type") or auto_type).lower()
            categories[ind_type] = categories.get(ind_type, 0) + 1
            sev = str(meta_dict.get("severity", "high")).lower()
            if sev not in _VALID_SEVERITIES:
                sev = "high"
            all_items.append(
                {
                    "indicator": canonical,
                    "indicator_type": ind_type,
                    "severity": sev,
                    "threat_type": str(meta_dict.get("threat_type") or "ioc"),
                    "source": str(meta_dict.get("source") or "analyst_local"),
                    "confidence": float(meta_dict.get("confidence", 0.9)),
                    "description": str(
                        meta_dict.get("description") or meta_dict.get("summary") or ""
                    ),
                    "first_seen": str(meta_dict.get("first_seen") or ""),
                    "last_seen": str(meta_dict.get("last_seen") or ""),
                    "tags": (
                        meta_dict.get("tags")
                        if isinstance(meta_dict.get("tags"), list)
                        else []
                    ),
                    "private_scope": _is_private_or_reserved_ip(canonical),
                    "raw_metadata": redact_nested_value(meta_dict),
                }
            )

        term = search_text.strip().lower()
        filtered: list[dict[str, Any]] = []
        for item in all_items:
            if category_filter != "ALL" and item["indicator_type"] != category_filter.lower():
                continue
            if severity_filter != "ALL" and item["severity"] != severity_filter.lower():
                continue
            if term and not any(
                term in str(item[f]).lower()
                for f in ("indicator", "threat_type", "source", "description", "indicator_type")
            ):
                continue
            filtered.append(item)

        filtered.sort(key=lambda r: (r["last_seen"], r["indicator"]), reverse=True)
        return {
            "feed_path": str(feed_path),
            "total_indicators": len(all_items),
            "filtered_count": len(filtered),
            "category_counts": categories,
            "items": filtered,
        }

    @staticmethod
    def _build_indicator_entry(
        *,
        ind_type: str,
        severity: str,
        threat_type: str,
        source: str,
        confidence: float,
        description: str,
        first_seen: str,
        last_seen: str,
        tags: list[str] | None,
        prev: dict[str, Any] | None,
        now_iso: str,
    ) -> dict[str, Any]:
        sev = severity.strip().lower()
        if sev not in _VALID_SEVERITIES:
            raise ValueError(f"Severity must be one of {_VALID_SEVERITIES}.")
        conf = max(0.0, min(1.0, float(confidence)))
        prev_map = prev if isinstance(prev, dict) else {}
        return {
            "indicator_type": ind_type,
            "severity": sev,
            "threat_type": redact_sensitive_text(threat_type.strip() or "ioc"),
            "source": redact_sensitive_text(source.strip() or "analyst_curated"),
            "confidence": conf,
            "description": redact_sensitive_text(description.strip()),
            "first_seen": first_seen.strip() or str(prev_map.get("first_seen") or now_iso),
            "last_seen": last_seen.strip() or now_iso,
            "tags": [redact_sensitive_text(str(t).strip()) for t in (tags or []) if str(t).strip()],
            "updated_at": now_iso,
        }

    def upsert_indicator(
        self,
        *,
        indicator: str,
        severity: str = "high",
        threat_type: str = "malicious_infrastructure",
        source: str = "analyst_curated",
        confidence: float = 0.9,
        description: str = "",
        first_seen: str = "",
        last_seen: str = "",
        tags: list[str] | None = None,
        original_indicator: str | None = None,
        feed_file: str = "local_indicators.json",
    ) -> dict[str, Any]:
        """Validate and add or update a local JSON indicator entry."""
        canonical, ind_type = validate_and_classify_indicator(indicator)
        feed_path = self._resolve_feed_path(feed_file)
        doc = self._read_raw_catalog(feed_path)
        indicators: dict[str, Any] = doc["indicators"]

        now_iso = datetime.now(UTC).isoformat(timespec="seconds")
        if original_indicator and original_indicator.strip().lower() != canonical:
            indicators.pop(original_indicator.strip().lower(), None)

        entry = self._build_indicator_entry(
            ind_type=ind_type,
            severity=severity,
            threat_type=threat_type,
            source=source,
            confidence=confidence,
            description=description,
            first_seen=first_seen,
            last_seen=last_seen,
            tags=tags,
            prev=indicators.get(canonical),
            now_iso=now_iso,
        )
        indicators[canonical] = entry
        self._write_raw_catalog(feed_path, doc)

        self._database.record_system_event(
            level="INFO",
            source="services.threat_intel",
            title=f"Local IOC Saved: {canonical}",
            detail=f"type={ind_type} | severity={entry['severity']} | source={entry['source']}",
            is_demo=False,
        )
        return {"indicator": canonical, **entry}

    def delete_indicator(
        self, indicator: str, *, feed_file: str = "local_indicators.json"
    ) -> bool:
        """Delete an indicator cleanly from the local JSON catalog."""
        key = indicator.strip().lower()
        feed_path = self._resolve_feed_path(feed_file)
        doc = self._read_raw_catalog(feed_path)
        if key not in doc["indicators"]:
            return False
        doc["indicators"].pop(key)
        self._write_raw_catalog(feed_path, doc)
        self._database.record_system_event(
            level="INFO",
            source="services.threat_intel",
            title=f"Local IOC Removed: {key}",
            detail=f"Removed indicator '{key}' from {feed_path.name}.",
            is_demo=False,
        )
        return True

    def import_local_file(
        self,
        source_path: Path | str,
        *,
        feed_file: str = "local_indicators.json",
    ) -> dict[str, Any]:
        """Validate and import indicators from a local .json or .csv IOC file."""
        src = Path(source_path).expanduser().resolve()
        if not src.exists() or not src.is_file():
            raise AgentError(f"IOC import file not found: {src}")
        if src.suffix.lower() not in {".json", ".csv"}:
            raise AgentError("Supported local IOC import formats are .json and .csv.")
        if src.stat().st_size > _MAX_IMPORT_BYTES:
            raise AgentError("Local IOC import exceeds 10 MB safety limit.")

        rows_to_import: list[dict[str, Any]] = []
        if src.suffix.lower() == ".json":
            try:
                raw = json.loads(src.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise AgentError(f"Invalid JSON IOC file '{src.name}': {exc}") from exc
            entries = raw.get("indicators") if isinstance(raw, dict) else raw
            if isinstance(entries, dict):
                for k, v in entries.items():
                    item = dict(v) if isinstance(v, dict) else {"description": str(v)}
                    item["indicator"] = k
                    rows_to_import.append(item)
            elif isinstance(entries, list):
                rows_to_import = [r for r in entries if isinstance(r, dict)]
            else:
                raise AgentError("Imported JSON must contain a list or 'indicators' mapping.")
        else:
            try:
                with src.open("r", encoding="utf-8-sig", newline="") as handle:
                    reader = csv.DictReader(handle)
                    if not reader.fieldnames:
                        raise AgentError("CSV IOC file has no header columns.")
                    for row in reader:
                        rows_to_import.append(dict(row))
            except (UnicodeDecodeError, csv.Error, OSError) as exc:
                raise AgentError(f"Invalid CSV IOC file '{src.name}': {exc}") from exc

        feed_path = self._resolve_feed_path(feed_file)
        doc = self._read_raw_catalog(feed_path)
        indicators_map: dict[str, Any] = doc["indicators"]
        existing_keys = set(indicators_map.keys())
        now_iso = datetime.now(UTC).isoformat(timespec="seconds")

        imported = 0
        updated = 0
        skipped = 0
        errors: list[str] = []
        for idx, row in enumerate(rows_to_import, start=1):
            raw_ind = str(
                row.get("indicator") or row.get("ioc") or row.get("value") or ""
            ).strip()
            if not raw_ind:
                skipped += 1
                continue
            try:
                canonical, ind_type = validate_and_classify_indicator(raw_ind)
                was_present = canonical in existing_keys
                entry = self._build_indicator_entry(
                    ind_type=ind_type,
                    severity=str(row.get("severity") or "high"),
                    threat_type=str(row.get("threat_type") or row.get("category") or "ioc"),
                    source=str(row.get("source") or f"import:{src.name}"),
                    confidence=float(row.get("confidence") or 0.85),
                    description=str(row.get("description") or row.get("summary") or ""),
                    first_seen=str(row.get("first_seen") or ""),
                    last_seen=str(row.get("last_seen") or ""),
                    tags=None,
                    prev=indicators_map.get(canonical),
                    now_iso=now_iso,
                )
                indicators_map[canonical] = entry
                if was_present:
                    updated += 1
                else:
                    imported += 1
                    existing_keys.add(canonical)
            except (ValueError, AgentError) as exc:
                skipped += 1
                if len(errors) < 10:
                    errors.append(f"Row {idx}: {exc}")

        if imported or updated:
            self._write_raw_catalog(feed_path, doc)
            self._database.record_system_event(
                level="INFO",
                source="services.threat_intel",
                title=f"Local IOC Import Completed: {src.name}",
                detail=f"imported={imported} | updated={updated} | skipped={skipped}",
                is_demo=False,
            )

        return {
            "source_file": src.name,
            "imported": imported,
            "updated": updated,
            "skipped": skipped,
            "errors": errors,
        }

    # ------------------------------------------------------------------
    # IOC Enrichment & Persisted History
    # ------------------------------------------------------------------

    def enrich_indicators(
        self,
        indicators: list[str],
        *,
        enable_external: bool = False,
        external_url: str = "",
        feed_file: str = "local_indicators.json",
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Run ThreatIntelligenceAgent enrichment and normalize per-IOC status records."""
        validated: list[str] = []
        type_map: dict[str, str] = {}
        invalid_entries: list[dict[str, str]] = []
        for raw in indicators:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            try:
                canonical, kind = validate_and_classify_indicator(cleaned)
                if canonical not in type_map:
                    validated.append(canonical)
                    type_map[canonical] = kind
            except ValueError as exc:
                invalid_entries.append({"indicator": cleaned, "error": str(exc)})

        if not validated:
            raise AgentError(
                invalid_entries[0]["error"]
                if invalid_entries
                else "Provide at least one valid indicator to enrich."
            )

        feed_name = self._resolve_feed_path(feed_file).name
        agent_res = self._agent_service.run_agent(
            AgentInput(
                agent_id="threat_intelligence",
                parameters={
                    "indicators": validated,
                    "include_flow_endpoints": False,
                    "local_feed_file": feed_name,
                    "enable_external_adapter": bool(enable_external),
                    "external_adapter_url": external_url.strip(),
                },
                use_llm=False,
            ),
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )

        # Map exact status per validated indicator cleanly
        result_payload = agent_res.get("result") or {}
        ev_by_source: dict[str, dict[str, Any]] = {}
        for ev in result_payload.get("evidence") or []:
            ev_by_source[str(ev.get("source_id", "")).lower()] = {
                "source_type": str(ev.get("source_type", "")),
                "summary": str(ev.get("summary", "")),
                "details": ev.get("details") or {},
                "evidence_id": str(ev.get("evidence_id", "")),
            }

        now_iso = datetime.now(UTC).isoformat(timespec="seconds")
        enrichments: list[dict[str, Any]] = []
        for ind in validated:
            ev = ev_by_source.get(ind.lower())
            if _is_private_or_reserved_ip(ind) and ev is None:
                enrichments.append(
                    {
                        "indicator": ind,
                        "indicator_type": type_map[ind],
                        "source": "rfc1918_privacy_guard",
                        "match_status": "internal_private_scope",
                        "confidence": None,
                        "classification": "Private / Reserved IP (Not Sent Externally)",
                        "first_observed": "",
                        "last_observed": "",
                        "related_evidence": (
                            "Internal/private address retained offline; external lookup suppressed."
                        ),
                        "lookup_timestamp": now_iso,
                    }
                )
                continue

            if ev and ev["source_type"] == "local_threat_intel":
                d = ev["details"]
                enrichments.append(
                    {
                        "indicator": ind,
                        "indicator_type": type_map[ind],
                        "source": str(d.get("source") or f"local_json ({feed_name})"),
                        "match_status": "matched_local",
                        "confidence": float(d.get("confidence", 0.9)),
                        "classification": str(
                            f"{d.get('severity', 'high').upper()} · "
                            f"{d.get('threat_type', 'ioc')}"
                        ),
                        "first_observed": str(d.get("first_seen") or ""),
                        "last_observed": str(d.get("last_seen") or ""),
                        "related_evidence": f"{ev['evidence_id']}: {ev['summary']}",
                        "lookup_timestamp": now_iso,
                    }
                )
            elif ev and ev["source_type"] == "external_threat_intel":
                d = ev["details"]
                enrichments.append(
                    {
                        "indicator": ind,
                        "indicator_type": type_map[ind],
                        "source": str(
                            d.get("source")
                            or (redact_url_for_display(external_url) if external_url else "")
                            or "external_http"
                        ),
                        "match_status": "matched_external",
                        "confidence": float(d.get("confidence", 0.8)),
                        "classification": str(
                            d.get("threat_type") or d.get("category") or "External Match"
                        ),
                        "first_observed": str(d.get("first_seen") or ""),
                        "last_observed": str(d.get("last_seen") or ""),
                        "related_evidence": f"{ev['evidence_id']}: {ev['summary']}",
                        "lookup_timestamp": now_iso,
                    }
                )
            else:
                enrichments.append(
                    {
                        "indicator": ind,
                        "indicator_type": type_map[ind],
                        "source": f"local_json ({feed_name})",
                        "match_status": "unverified_unavailable",
                        "confidence": None,
                        "classification": "Unverified — No Match / External Unavailable",
                        "first_observed": "",
                        "last_observed": "",
                        "related_evidence": (
                            f"{ev['evidence_id']}: {ev['summary']}"
                            if ev
                            else "0 matches offline; external unavailable."
                        ),
                        "lookup_timestamp": now_iso,
                    }
                )

        return {
            "agent_result": agent_res,
            "enrichments": enrichments,
            "invalid_entries": invalid_entries,
        }

    def get_overview_and_history(
        self,
        *,
        indicator_filter: str = "",
        feed_file: str = "local_indicators.json",
        limit: int = 40,
    ) -> dict[str, Any]:
        """Summarize real local catalog metrics & persisted ThreatIntelligenceAgent run history."""
        catalog = self.load_local_catalog(feed_file=feed_file)
        runs = self._database.list_agent_runs(agent_id="threat_intelligence", limit=limit)

        recent_matches = 0
        unverified_lookups = 0
        recent_activity: list[dict[str, Any]] = []
        needle = indicator_filter.strip().lower()

        for run in runs:
            try:
                metrics = json.loads(run.metrics_json or "{}")
            except json.JSONDecodeError:
                metrics = {}
            if not isinstance(metrics, dict):
                metrics = {}
            m_hits = int(metrics.get("verified_matches", 0) or 0)
            m_unv = int(metrics.get("unverified_unavailable", 0) or 0)
            recent_matches += m_hits
            unverified_lookups += m_unv

            search_blob = (
                f"{run.input_json} {run.summary} {run.findings_json} {run.evidence_json}"
            ).lower()
            if needle and needle not in search_blob:
                continue

            recent_activity.append(
                {
                    "run_id": run.id,
                    "run_uid": run.run_uid,
                    "status": run.status,
                    "summary": run.summary,
                    "verified_matches": m_hits,
                    "unverified": m_unv,
                    "private_scope": int(metrics.get("internal_private_scope", 0) or 0),
                    "started_at": (
                        run.started_at.isoformat(timespec="seconds") if run.started_at else ""
                    ),
                }
            )

        return {
            "total_local_indicators": catalog["total_indicators"],
            "category_counts": catalog["category_counts"],
            "recent_matches": recent_matches,
            "unverified_lookups": unverified_lookups,
            "recent_activity": recent_activity,
            "cached_feed_iocs": self._database.count_active_cached_iocs(),
        }

    # ------------------------------------------------------------------
    # Phase 9.2: Free Public Feed Management & Deduplicated SQLite Cache
    # ------------------------------------------------------------------

    def ensure_default_feeds_registered(self) -> list[Any]:
        """Seed metadata for free/public no-key TI feeds cleanly without network access."""
        feeds = []
        for spec in PUBLIC_FEED_SPECS.values():
            rec = self._database.upsert_threat_intel_feed(
                feed_key=spec.feed_key,
                feed_name=spec.feed_name,
                source_url=spec.source_url,
                license_terms=spec.license_terms,
                ioc_types=list(spec.ioc_types),
                enabled=True,
                opt_in_required=spec.opt_in_required,
                cache_ttl_sec=spec.cache_ttl_sec,
            )
            feeds.append(rec)
        return feeds

    def list_public_feeds(self) -> list[dict[str, Any]]:
        """Return configured public TI feeds with sync timestamps and cache counts."""
        self.ensure_default_feeds_registered()
        rows = self._database.list_threat_intel_feeds()
        out: list[dict[str, Any]] = []
        for row in rows:
            spec = PUBLIC_FEED_SPECS.get(row.feed_key)
            try:
                ioc_types = json.loads(row.ioc_types_json or "[]")
            except json.JSONDecodeError:
                ioc_types = []
            out.append(
                {
                    "feed_key": row.feed_key,
                    "feed_name": row.feed_name,
                    "source_url": row.source_url,
                    "license_terms": row.license_terms,
                    "ioc_types": ioc_types,
                    "enabled": bool(row.enabled),
                    "opt_in_required": bool(row.opt_in_required),
                    "cache_ttl_sec": row.cache_ttl_sec,
                    "last_status": row.last_status,
                    "last_fetch_at": (
                        row.last_fetch_at.isoformat(timespec="seconds")
                        if row.last_fetch_at
                        else "never"
                    ),
                    "error_message": row.error_message or "",
                    "ioc_count": row.ioc_count,
                    "feed_sha256": row.feed_sha256,
                    "description": spec.description if spec else "",
                }
            )
        return out

    def set_public_feed_enabled(self, feed_key: str, enabled: bool) -> None:
        self.ensure_default_feeds_registered()
        self._database.set_threat_intel_feed_enabled(feed_key, enabled)

    def update_public_feed(
        self,
        feed_key: str,
        *,
        opt_in_external: bool = False,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Download and ingest one opted-in public feed into the deduplicated offline cache."""
        self.ensure_default_feeds_registered()
        spec = PUBLIC_FEED_SPECS.get(feed_key)
        if spec is None:
            raise AgentError(f"Unsupported public TI feed '{feed_key}'.")
        if not opt_in_external:
            raise AgentError(
                f"External sync for '{feed_key}' blocked: analyst opt-in is required."
            )

        if progress_callback:
            progress_callback(15, f"Fetching public feed '{spec.feed_name}'...")

        now_dt = datetime.now(UTC)
        try:
            raw_bytes, digest = fetch_public_feed_bytes(
                spec,
                opt_in_external=True,
                cancel_event=cancel_event,
            )
            if progress_callback:
                progress_callback(55, f"Parsing & normalizing IOCs from '{spec.feed_key}'...")
            parsed = parse_feed_payload(feed_key, raw_bytes, now=now_dt)
            counts = self._database.upsert_threat_intel_iocs(parsed)
            self._database.upsert_threat_intel_feed(
                feed_key=spec.feed_key,
                feed_name=spec.feed_name,
                source_url=spec.source_url,
                license_terms=spec.license_terms,
                ioc_types=list(spec.ioc_types),
                cache_ttl_sec=spec.cache_ttl_sec,
                last_status="ok",
                last_fetch_at=now_dt,
                error_message=None,
                ioc_count=len(parsed),
                feed_sha256=digest,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.threat_intel",
                title=f"TI Public Feed Updated: {spec.feed_key}",
                detail=(
                    f"parsed={len(parsed)} | inserted={counts['inserted']} "
                    f"updated={counts['updated']} | sha256={digest[:16]}"
                ),
                is_demo=False,
            )
            if progress_callback:
                progress_callback(100, f"Feed '{spec.feed_key}' cached ({len(parsed)} IOCs).")
            return {
                "feed_key": spec.feed_key,
                "status": "ok",
                "parsed": len(parsed),
                "inserted": counts["inserted"],
                "updated": counts["updated"],
                "sha256": digest,
            }
        except WorkerCancelledError as exc:
            self._database.upsert_threat_intel_feed(
                feed_key=spec.feed_key,
                feed_name=spec.feed_name,
                source_url=spec.source_url,
                license_terms=spec.license_terms,
                ioc_types=list(spec.ioc_types),
                last_status="cancelled",
                error_message=str(exc),
            )
            raise
        except Exception as exc:
            safe_err = redact_sensitive_text(str(exc))
            self._database.upsert_threat_intel_feed(
                feed_key=spec.feed_key,
                feed_name=spec.feed_name,
                source_url=spec.source_url,
                license_terms=spec.license_terms,
                ioc_types=list(spec.ioc_types),
                last_status="failed",
                last_fetch_at=now_dt,
                error_message=safe_err,
            )
            self._database.record_system_event(
                level="WARNING",
                source="services.threat_intel",
                title=f"TI Public Feed Unavailable: {spec.feed_key}",
                detail=f"{safe_err} (existing cached IOCs preserved cleanly).",
                is_demo=False,
            )
            raise AgentError(safe_err) from exc

    def ingest_local_feed_snapshot(
        self,
        feed_key: str,
        file_path: Path | str,
    ) -> dict[str, Any]:
        """Offline import of a downloaded CISA KEV / URLhaus / ThreatFox / Feodo file."""
        self.ensure_default_feeds_registered()
        spec = PUBLIC_FEED_SPECS.get(feed_key)
        if spec is None:
            raise AgentError(f"Unsupported feed format '{feed_key}'.")
        src = Path(file_path).expanduser().resolve()
        if not src.exists() or not src.is_file():
            raise AgentError(f"Offline feed snapshot not found: {src.name}")
        if src.stat().st_size > _MAX_IMPORT_BYTES:
            raise AgentError(f"Offline feed snapshot '{src.name}' exceeds 10 MB safety limit.")
        payload = src.read_bytes()
        parsed = parse_feed_payload(feed_key, payload)
        counts = self._database.upsert_threat_intel_iocs(parsed)
        now_dt = datetime.now(UTC)
        self._database.upsert_threat_intel_feed(
            feed_key=spec.feed_key,
            feed_name=spec.feed_name,
            source_url=spec.source_url,
            license_terms=spec.license_terms,
            ioc_types=list(spec.ioc_types),
            last_status="offline_imported",
            last_fetch_at=now_dt,
            error_message=None,
            ioc_count=len(parsed),
        )
        return {
            "feed_key": feed_key,
            "parsed": len(parsed),
            "inserted": counts["inserted"],
            "updated": counts["updated"],
        }

    def search_cached_iocs(
        self,
        *,
        query: str = "",
        ioc_type: str = "ALL",
        source_feed: str = "ALL",
        include_expired: bool = False,
        limit: int = 250,
    ) -> list[dict[str, Any]]:
        """Query deduplicated cached TI IOCs offline cleanly."""
        self._database.purge_expired_iocs()
        rows = self._database.search_threat_intel_iocs(
            query=query,
            ioc_type=ioc_type,
            source_feed=source_feed,
            include_expired=include_expired,
            limit=limit,
        )
        results: list[dict[str, Any]] = []
        now = datetime.now(UTC)
        for row in rows:
            expired = bool(
                row.expires_at is not None
                and (
                    row.expires_at.replace(tzinfo=UTC)
                    if row.expires_at.tzinfo is None
                    else row.expires_at
                )
                <= now
            )
            try:
                sources = json.loads(row.sources_json or "[]")
            except json.JSONDecodeError:
                sources = [row.source_feed]
            results.append(
                {
                    "id": row.id,
                    "ioc_type": row.ioc_type,
                    "canonical_value": row.canonical_value,
                    "severity": row.severity,
                    "confidence": row.confidence,
                    "source_feed": row.source_feed,
                    "sources": sources,
                    "provenance_url": row.provenance_url,
                    "description": row.description,
                    "first_seen_at": (
                        row.first_seen_at.isoformat(timespec="seconds") if row.first_seen_at else ""
                    ),
                    "last_seen_at": (
                        row.last_seen_at.isoformat(timespec="seconds") if row.last_seen_at else ""
                    ),
                    "expires_at": (
                        row.expires_at.isoformat(timespec="seconds") if row.expires_at else "never"
                    ),
                    "freshness": "expired" if expired else "fresh",
                }
            )
        return results
