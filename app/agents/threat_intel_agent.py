"""Agent 4: Threat Intelligence Agent with offline local JSON store and opt-in external adapter."""

from __future__ import annotations

import ipaddress
import json
import math
from abc import ABC, abstractmethod
from pathlib import Path
from threading import Event
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import (
    AgentFinding,
    AgentInput,
    AgentMetadata,
    EvidenceItem,
    SeverityLevel,
)
from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.core.exceptions import AgentError
from app.core.paths import ensure_within_directory
from app.core.security import (
    build_indicator_lookup_url,
    open_http_no_redirect,
    redact_url_for_display,
    validate_http_url,
)
from app.database.database import DatabaseManager

logger = get_logger("agents.threat_intel")
_MAX_TI_HTTP_BYTES = 1_048_576
_CIRCUIT_BREAKER_THRESHOLD = 3
_RESERVED_TI_DETAIL_KEYS = frozenset({"indicator", "source_type", "evidence_id"})

_VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class ThreatIntelAdapter(ABC):
    """Configurable Threat Intelligence provider adapter interface."""

    @property
    @abstractmethod
    def adapter_name(self) -> str:
        """Human-readable adapter name."""

    @abstractmethod
    def lookup(self, indicator: str) -> dict[str, Any] | None:
        """Return structured intelligence metadata if indicator matches, else None."""


class LocalJsonThreatIntelAdapter(ThreatIntelAdapter):
    """Offline-first local JSON indicator repository inside data/threat_intel/."""

    def __init__(self, feed_path: Path, *, allowed_dir: Path | None = None) -> None:
        resolved = Path(feed_path).expanduser().resolve()
        if allowed_dir is not None:
            resolved = ensure_within_directory(
                resolved, allowed_dir, label="local threat intel feed"
            )
        self.feed_path = resolved
        self.load_error: str | None = None
        self._indicators: dict[str, dict[str, Any]] = {}
        self._networks: list[tuple[ipaddress._BaseNetwork, dict[str, Any]]] = []
        self._load_feed()

    @property
    def adapter_name(self) -> str:
        return f"local_json ({self.feed_path.name})"

    def _load_feed(self) -> None:
        if not self.feed_path.exists():
            # Create empty local indicator schema file cleanly without fabricating fake IOCs.
            self.feed_path.parent.mkdir(parents=True, exist_ok=True)
            empty_doc = {
                "schema_version": "aegis.ti.local.v1",
                "description": (
                    "Offline analyst-maintained IOC feed. Populate 'indicators' with verified "
                    "malicious IPs, CIDRs, domains, or hashes for offline lookup."
                ),
                "indicators": {},
            }
            self.feed_path.write_text(json.dumps(empty_doc, indent=2), encoding="utf-8")
            return

        try:
            raw = json.loads(self.feed_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            self.load_error = (
                f"Failed to parse local threat intel JSON '{self.feed_path.name}': {exc}"
            )
            logger.warning(self.load_error)
            return

        entries = raw.get("indicators") if isinstance(raw, dict) else raw
        if isinstance(entries, dict):
            iterable = [
                {"indicator": k, **(v if isinstance(v, dict) else {"summary": str(v)})}
                for k, v in entries.items()
            ]
        elif isinstance(entries, list):
            iterable = [
                item for item in entries if isinstance(item, dict) and item.get("indicator")
            ]
        else:
            self.load_error = "Local threat intel JSON must contain an 'indicators' object or list."
            return

        for item in iterable:
            key = str(item["indicator"]).strip().lower()
            if not key:
                continue
            self._indicators[key] = item
            if "/" in key:
                try:
                    net = ipaddress.ip_network(key, strict=False)
                    self._networks.append((net, item))
                except ValueError as exc:
                    logger.warning(
                        "Skipped malformed CIDR '%s' in %s: %s",
                        key,
                        self.feed_path.name,
                        exc,
                    )
                    if not self.load_error:
                        self.load_error = f"Skipped malformed CIDR entry '{key}' in local feed."

    @property
    def indicator_count(self) -> int:
        return len(self._indicators)

    def lookup(self, indicator: str) -> dict[str, Any] | None:
        cleaned = indicator.strip().lower()
        if cleaned in self._indicators:
            return self._indicators[cleaned]
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            return None
        for net, item in self._networks:
            if ip_obj in net:
                return item
        return None


class OptionalHttpThreatIntelAdapter(ThreatIntelAdapter):
    """Opt-in unauthenticated HTTP(S) threat intel adapter (disabled unless configured)."""

    def __init__(self, endpoint_url: str, *, timeout_sec: int = 5) -> None:
        try:
            self.endpoint_url = validate_http_url(
                endpoint_url,
                allow_private_hosts=False,
                purpose="external Threat Intelligence URL",
            )
        except ValueError as exc:
            raise AgentError(str(exc)) from exc
        self.timeout_sec = max(2, min(30, int(timeout_sec)))
        self.last_error: str | None = None
        self.last_transport_failed: bool = False

    @property
    def adapter_name(self) -> str:
        safe_url = redact_url_for_display(self.endpoint_url)
        return f"optional_http ({urlparse(safe_url).netloc})"

    def lookup(self, indicator: str) -> dict[str, Any] | None:
        self.last_error = None
        self.last_transport_failed = False
        url = build_indicator_lookup_url(self.endpoint_url, indicator)
        req = Request(url, headers={"Accept": "application/json"}, method="GET")
        try:
            with open_http_no_redirect(
                req, timeout=self.timeout_sec, urlopen_fn=urlopen
            ) as resp:
                raw = resp.read(_MAX_TI_HTTP_BYTES + 1)
                if len(raw) > _MAX_TI_HTTP_BYTES:
                    self.last_error = "External TI response exceeded 1 MB limit."
                    self.last_transport_failed = True
                    return None
                data = json.loads(raw.decode("utf-8", errors="replace"))
        except (URLError, HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            self.last_error = redact_sensitive_text(
                f"External TI lookup unreachable ({exc.__class__.__name__})"
            )
            self.last_transport_failed = True
            return None
        if isinstance(data, dict) and data.get("matched"):
            sanitized = redact_nested_value(data)
            if isinstance(sanitized, dict):
                return {
                    k: v for k, v in sanitized.items() if k not in _RESERVED_TI_DETAIL_KEYS
                }
        return None


def _coerce_confidence(raw_value: Any, *, default: float) -> float:
    """Safely parse and clamp untrusted TI confidence floats into [0.0, 1.0]."""
    if isinstance(raw_value, bool) or raw_value is None:
        return default
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return max(0.0, min(1.0, round(val, 4)))


def _is_private_or_reserved_ip(value: str) -> bool:
    cleaned = value.strip().lower()
    if cleaned in {"localhost", "ip6-localhost", "ip6-loopback"} or cleaned.endswith(
        (".local", ".internal", ".localhost", ".localdomain")
    ):
        return True
    try:
        if "/" in cleaned:
            net_obj = ipaddress.ip_network(cleaned, strict=False)
            return bool(
                net_obj.is_private
                or net_obj.is_loopback
                or net_obj.is_link_local
                or net_obj.is_multicast
                or net_obj.is_reserved
                or net_obj.is_unspecified
            )
        ip_obj = ipaddress.ip_address(cleaned)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


class ThreatIntelligenceAgent(BaseSecurityAgent):
    """Enriches IPs/domains/hashes strictly distinguishing verified hits from unverified IOCs."""

    def __init__(
        self,
        *,
        database: DatabaseManager,
        threat_intel_dir: Path,
        external_enabled: bool = False,
        external_url: str = "",
        llm_client: OllamaClient | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client)
        self._database = database
        self._threat_intel_dir = Path(threat_intel_dir)
        self._external_enabled = external_enabled
        self._external_url = external_url

    @property
    def metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="threat_intelligence",
            name="Threat Intelligence Agent",
            role="Offline & Adapter IOC Enrichment Analyst",
            description=(
                "Enriches network endpoints or analyst-supplied indicators against offline JSON "
                "feeds and optional keyless HTTP adapters. Strictly separates verified hits, "
                "RFC1918 private addresses, and unavailable external reputation data."
            ),
            data_sources=(
                "data/threat_intel/local_indicators.json",
                "network_flows",
                "optional_http",
            ),
            default_parameters={
                "indicators": [],
                "include_flow_endpoints": True,
                "max_flow_indicators": 25,
                "local_feed_file": "local_indicators.json",
                "enable_external_adapter": False,
                "external_adapter_url": "",
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        self._parse_int_param(parameters, "max_flow_indicators", 25, min_val=1, max_val=500)
        indicators = parameters.get("indicators", [])
        if not isinstance(indicators, list):
            raise AgentError("'indicators' parameter must be a JSON list of strings.")
        feed_name = str(parameters.get("local_feed_file", "local_indicators.json")).strip()
        if feed_name and not feed_name.lower().endswith(".json"):
            raise AgentError("'local_feed_file' must reference a .json file.")
        ext_enabled = self._parse_bool_param(
            parameters, "enable_external_adapter", self._external_enabled
        )
        ext_url = str(parameters.get("external_adapter_url", self._external_url)).strip()
        if ext_enabled and ext_url:
            try:
                validate_http_url(
                    ext_url, allow_private_hosts=False, purpose="external Threat Intelligence URL"
                )
            except ValueError as exc:
                raise AgentError(str(exc)) from exc

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        params = agent_input.parameters
        raw_indicators = [str(x).strip() for x in params.get("indicators", []) if str(x).strip()]
        include_flows = self._parse_bool_param(params, "include_flow_endpoints", True)
        max_flow_ind = int(params.get("max_flow_indicators", 25))
        feed_name = (
            str(params.get("local_feed_file", "local_indicators.json")).strip()
            or "local_indicators.json"
        )
        use_external = self._parse_bool_param(
            params, "enable_external_adapter", self._external_enabled
        )
        ext_url = str(params.get("external_adapter_url", self._external_url)).strip()

        try:
            feed_path = ensure_within_directory(
                self._threat_intel_dir / feed_name,
                self._threat_intel_dir,
                label="threat intel feed path",
            )
        except ValueError as exc:
            raise AgentError(str(exc)) from exc

        local_adapter = LocalJsonThreatIntelAdapter(feed_path, allowed_dir=self._threat_intel_dir)
        warnings: list[str] = []
        if local_adapter.load_error:
            warnings.append(local_adapter.load_error)

        external_adapter: OptionalHttpThreatIntelAdapter | None = None
        if use_external and ext_url:
            external_adapter = OptionalHttpThreatIntelAdapter(ext_url)
        elif use_external and not ext_url:
            warnings.append(
                "External TI adapter enabled but no URL configured; offline lookup only."
            )
        else:
            warnings.append(
                "External Threat Intelligence adapters are disabled/offline; unverified indicators "
                "cannot be confirmed against remote feeds."
            )

        candidates: list[str] = list(dict.fromkeys(raw_indicators))
        if include_flows:
            flows = self._database.list_network_flows(limit=200)
            for flow in flows:
                for ip_val in (flow.src_ip, flow.dst_ip):
                    if ip_val and ip_val not in candidates:
                        candidates.append(ip_val)
                    if len(candidates) >= max_flow_ind + len(raw_indicators):
                        break
                if len(candidates) >= max_flow_ind + len(raw_indicators):
                    break

        ext_label = external_adapter.adapter_name if external_adapter else "disabled (offline)"
        reasoning_steps = [
            f"Loaded local offline TI adapter ({local_adapter.adapter_name}, "
            f"{local_adapter.indicator_count} local indicator(s)).",
            f"External TI adapter: {ext_label}.",
            f"Collected {len(candidates)} distinct indicator(s) for verification.",
        ]

        if not candidates:
            return AgentDraftOutput(
                summary=(
                    "No explicit indicators supplied and 0 network endpoints exist in SQLite."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=reasoning_steps,
                metrics={
                    "indicators_checked": 0,
                    "local_feed_count": local_adapter.indicator_count,
                    "verified_matches": 0,
                },
                warnings=warnings,
            )

        if progress_callback:
            progress_callback(
                55, f"[Threat Intelligence] Checking {len(candidates)} indicator(s)..."
            )

        findings: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []
        counts = {
            "matched_local": 0,
            "matched_external": 0,
            "internal_private_scope": 0,
            "unverified_unavailable": 0,
        }

        external_failures = 0
        circuit_open = False
        cached_rows = self._database.match_cached_iocs_bulk(candidates)
        cached_map = {row.canonical_value.strip().lower(): row for row in cached_rows}

        for idx, ind in enumerate(candidates, start=1):
            self._check_cancelled(cancel_event)
            local_hit = local_adapter.lookup(ind)
            if local_hit is not None:
                safe_local = redact_nested_value(local_hit)
                local_meta = safe_local if isinstance(safe_local, dict) else {}
                counts["matched_local"] += 1
                sev_raw = str(local_meta.get("severity", "high")).lower()
                sev: SeverityLevel = sev_raw if sev_raw in _VALID_SEVERITIES else "high"  # type: ignore[assignment]
                ev_id = f"ev_ti_local_{idx}"
                desc_txt = local_meta.get(
                    "description", local_meta.get("category", "Matched")
                )
                extra_meta = {
                    k: v
                    for k, v in local_meta.items()
                    if k not in _RESERVED_TI_DETAIL_KEYS
                }
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="local_threat_intel",
                        source_id=ind,
                        summary=f"Local IOC match for '{ind}': {desc_txt}",
                        details={
                            **extra_meta,
                            "indicator": ind,
                            "source": local_adapter.adapter_name,
                        },
                    )
                )
                findings.append(
                    AgentFinding(
                        finding_id=f"ti_hit_{idx}",
                        title=f"Verified Local Threat Intel Match: {ind}",
                        severity=sev,
                        confidence=_coerce_confidence(local_meta.get("confidence"), default=0.9),
                        category="verified_threat_intel_hit",
                        description=(
                            f"Matched offline store '{local_adapter.adapter_name}' for '{ind}' "
                            f"(tag: {local_meta.get('threat_type', 'ioc')})."
                        ),
                        reasoning=(
                            f"Exact/CIDR match in curated local feed; source attribution: "
                            f"{local_meta.get('source', 'local_feed')}."
                        ),
                        evidence_refs=[ev_id],
                        recommended_next_step="Correlate indicator across Investigation Timeline.",
                        metadata={"entity_ip": ind, "ti_status": "matched_local_intel"},
                    )
                )
                continue

            cached_hit = cached_map.get(ind.strip().lower())
            if cached_hit is not None:
                counts["matched_local"] += 1
                sev_raw = str(cached_hit.severity or "high").lower()
                sev_cached: SeverityLevel = (  # type: ignore[assignment]
                    sev_raw if sev_raw in _VALID_SEVERITIES else "high"
                )
                ev_id = f"ev_ti_cache_{idx}"
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="local_threat_intel",
                        source_id=ind,
                        summary=(
                            f"Cached feed ({cached_hit.source_feed}) match for '{ind}': "
                            f"{cached_hit.description}"
                        ),
                        details={
                            "indicator": ind,
                            "ioc_type": cached_hit.ioc_type,
                            "source": cached_hit.source_feed,
                            "provenance_url": cached_hit.provenance_url,
                        },
                    )
                )
                findings.append(
                    AgentFinding(
                        finding_id=f"ti_cache_{idx}",
                        title=f"Cached Threat Feed Match ({cached_hit.source_feed}): {ind}",
                        severity=sev_cached,
                        confidence=_coerce_confidence(cached_hit.confidence, default=0.8),
                        category="verified_threat_intel_hit",
                        description=(
                            f"Matched cached offline TI record from '{cached_hit.source_feed}' "
                            f"for '{ind}': {cached_hit.description}."
                        ),
                        reasoning=(
                            f"Offline SQLite TI cache match; provenance={cached_hit.provenance_url}"
                        ),
                        evidence_refs=[ev_id],
                        recommended_next_step="Correlate indicator across Investigation Timeline.",
                        metadata={
                            "entity_ip": ind,
                            "ti_status": "matched_cached_feed",
                            "source_feed": cached_hit.source_feed,
                        },
                    )
                )
                continue

            if _is_private_or_reserved_ip(ind):
                counts["internal_private_scope"] += 1
                continue

            if external_adapter is not None and not circuit_open:
                self._check_cancelled(cancel_event)
                ext_hit = external_adapter.lookup(ind)
                if external_adapter.last_error and external_adapter.last_error not in warnings:
                    warnings.append(external_adapter.last_error)
                if external_adapter.last_transport_failed:
                    external_failures += 1
                    if external_failures >= _CIRCUIT_BREAKER_THRESHOLD:
                        circuit_open = True
                        breaker_msg = (
                            f"External TI circuit breaker tripped after {external_failures} "
                            "consecutive transport failures; remaining indicators handled offline."
                        )
                        if breaker_msg not in warnings:
                            warnings.append(breaker_msg)
                else:
                    external_failures = 0

                if ext_hit is not None:
                    counts["matched_external"] += 1
                    ev_id = f"ev_ti_ext_{idx}"
                    evidence.append(
                        EvidenceItem(
                            evidence_id=ev_id,
                            source_type="external_threat_intel",
                            source_id=ind,
                            summary=(
                                f"External hit for '{ind}' via {external_adapter.adapter_name}."
                            ),
                            details={"indicator": ind, **ext_hit},
                        )
                    )
                    findings.append(
                        AgentFinding(
                            finding_id=f"ti_ext_{idx}",
                            title=f"External Threat Intel Match: {ind}",
                            severity="high",
                            confidence=_coerce_confidence(ext_hit.get("confidence"), default=0.8),
                            category="external_threat_intel_hit",
                            description=(
                                f"Indicator '{ind}' matched external feed "
                                f"{external_adapter.adapter_name}."
                            ),
                            reasoning=(
                                "Configured optional HTTP threat intel adapter matched indicator."
                            ),
                            evidence_refs=[ev_id],
                            metadata={"entity_ip": ind, "ti_status": "matched_external_intel"},
                        )
                    )
                    continue

            counts["unverified_unavailable"] += 1
            ev_id = f"ev_ti_unverified_{idx}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="threat_intel_status",
                    source_id=ind,
                    summary=(
                        f"Indicator '{ind}' had 0 matches in offline store "
                        f"({local_adapter.indicator_count} entries); status is UNAVAILABLE."
                    ),
                    details={
                        "indicator": ind,
                        "ti_status": "unverified_unavailable",
                        "external_checked": external_adapter is not None and not circuit_open,
                    },
                )
            )

        if counts["unverified_unavailable"] > 0 and (
            counts["matched_local"] + counts["matched_external"] == 0
        ):
            unverified_count = counts["unverified_unavailable"]
            findings.append(
                AgentFinding(
                    finding_id="ti_unverified_scope_1",
                    title=f"{unverified_count} Public Indicator(s) Unverified Offline",
                    severity="info",
                    confidence=1.0,
                    category="intelligence_unavailable",
                    description=(
                        f"{unverified_count} public indicator(s) did not match offline store "
                        f"({local_adapter.indicator_count} IOCs) and external feeds were offline "
                        "or disabled; reputation remains explicitly UNVERIFIED."
                    ),
                    reasoning=(
                        "AEGIS never fabricates clean or malicious classifications when external "
                        "intelligence sources are unavailable."
                    ),
                    evidence_refs=[
                        ev.evidence_id for ev in evidence if ev.source_type == "threat_intel_status"
                    ][:10],
                )
            )

        verified_total = counts["matched_local"] + counts["matched_external"]
        summary = (
            f"Checked {len(candidates)} indicator(s): {verified_total} verified IOC match(es), "
            f"{counts['internal_private_scope']} RFC1918/private IP(s), and "
            f"{counts['unverified_unavailable']} unverified public indicator(s)."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "indicators_checked": len(candidates),
                "local_feed_count": local_adapter.indicator_count,
                "verified_matches": verified_total,
                **counts,
            },
            warnings=warnings,
        )
