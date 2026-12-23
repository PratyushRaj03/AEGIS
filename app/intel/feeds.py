"""Free, no-API-key Threat Intelligence feed catalog, hardened parsers, and opt-in fetcher."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Event
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request

from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import AgentError, WorkerCancelledError
from app.core.security import open_http_no_redirect, validate_http_url

logger = get_logger("intel.feeds")

_MAX_FEED_DOWNLOAD_BYTES = 15 * 1024 * 1024  # 15 MB strict safety cap
_MAX_IOCS_PER_SYNC = 5_000
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True, slots=True)
class PublicFeedSpec:
    """Descriptor for an officially free, unauthenticated public Threat Intel feed."""

    feed_key: str
    feed_name: str
    source_url: str
    license_terms: str
    ioc_types: tuple[str, ...]
    cache_ttl_sec: int = 86_400
    opt_in_required: bool = True
    description: str = ""


PUBLIC_FEED_SPECS: dict[str, PublicFeedSpec] = {
    "cisa_kev": PublicFeedSpec(
        feed_key="cisa_kev",
        feed_name="CISA Known Exploited Vulnerabilities (KEV)",
        source_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        license_terms="US Government Public Domain (No API key required)",
        ioc_types=("cve",),
        cache_ttl_sec=86_400,
        description="Authoritative catalog of vulnerabilities actively exploited in the wild.",
    ),
    "urlhaus_recent": PublicFeedSpec(
        feed_key="urlhaus_recent",
        feed_name="abuse.ch URLhaus Recent Malicious URLs",
        source_url="https://urlhaus.abuse.ch/downloads/csv_recent/",
        license_terms="CC0 1.0 Public Domain (abuse.ch, no API key required)",
        ioc_types=("url", "domain", "ipv4"),
        cache_ttl_sec=21_600,
        description="Recently reported malware distribution URLs, hosts, and payload IPs.",
    ),
    "threatfox_recent": PublicFeedSpec(
        feed_key="threatfox_recent",
        feed_name="abuse.ch ThreatFox Recent IOCs",
        source_url="https://threatfox.abuse.ch/export/json/recent/",
        license_terms="CC0 1.0 Public Domain (abuse.ch, no API key required)",
        ioc_types=("ipv4", "ipv6", "domain", "url", "hash"),
        cache_ttl_sec=21_600,
        description="Community-shared C2 IPs, domains, URLs, and malware sample hashes.",
    ),
    "feodo_tracker": PublicFeedSpec(
        feed_key="feodo_tracker",
        feed_name="abuse.ch Feodo Tracker Botnet C2 Blocklist",
        source_url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        license_terms="CC0 1.0 Public Domain (abuse.ch, no API key required)",
        ioc_types=("ipv4",),
        cache_ttl_sec=43_200,
        description="Recommended active botnet command-and-control IPv4 blocklist.",
    ),
}


def normalize_cve_id(raw: str) -> str | None:
    text = str(raw or "").strip().upper()
    if _CVE_RE.match(text):
        return text
    return None


def classify_feed_ioc(raw_value: str) -> tuple[str, str] | None:
    """Strictly validate and canonicalize an external feed IOC without unsafe schemes."""
    text = str(raw_value or "").strip()
    if not text or len(text) > 512:
        return None
    if any(ord(ch) < 32 or ch in {"\n", "\r", "\t", "\x00"} for ch in text):
        return None

    cve = normalize_cve_id(text)
    if cve is not None:
        return "cve", cve.lower()

    lower = text.lower()
    if lower.startswith(("http://", "https://")):
        parsed = urlparse(text)
        if (
            not parsed.netloc
            or parsed.username
            or parsed.password
            or any(c.isspace() for c in text)
        ):
            return None
        clean_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path or ''}"
        if parsed.query:
            clean_url += f"?{parsed.query}"
        return "url", clean_url[:512]

    # Strip ip:port syntax used by ThreatFox / Feodo when classifying host IPv4
    host_candidate = text
    if ":" in text and text.count(":") == 1 and "." in text:
        host_part, port_part = text.split(":", 1)
        if port_part.isdigit():
            host_candidate = host_part

    try:
        ip_obj = ipaddress.ip_address(host_candidate)
        return ("ipv4" if ip_obj.version == 4 else "ipv6"), ip_obj.compressed
    except ValueError:
        pass

    if _HEX_RE.match(lower) and len(lower) in (32, 40, 64):
        return "hash", lower

    if _DOMAIN_RE.match(lower):
        return "domain", lower

    return None


def fetch_public_feed_bytes(
    spec: PublicFeedSpec,
    *,
    opt_in_external: bool = False,
    timeout_sec: int = 20,
    cancel_event: Event | None = None,
) -> tuple[bytes, str]:
    """Download a public TI feed over SSRF-checked HTTPS only when explicitly opted in."""
    if not opt_in_external:
        raise AgentError(
            f"External download for '{spec.feed_key}' is disabled until explicitly opted in."
        )
    safe_url = validate_http_url(
        spec.source_url,
        allow_private_hosts=False,
        purpose=f"public TI feed '{spec.feed_key}'",
    )
    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError(f"Feed sync cancelled for '{spec.feed_key}'.")

    req = Request(
        safe_url,
        method="GET",
        headers={
            "User-Agent": "AEGIS-ThreatIntel-Updater/0.9 (Defensive Local Workstation)",
            "Accept": "application/json, text/csv, text/plain;q=0.9",
        },
    )
    buf = bytearray()
    digest = hashlib.sha256()
    try:
        with open_http_no_redirect(req, timeout=timeout_sec) as resp:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise WorkerCancelledError(f"Feed download cancelled for '{spec.feed_key}'.")
                chunk = resp.read(65_536)
                if not chunk:
                    break
                if len(buf) + len(chunk) > _MAX_FEED_DOWNLOAD_BYTES:
                    raise AgentError(
                        f"Feed '{spec.feed_key}' exceeded 15 MB download safety cap."
                    )
                buf.extend(chunk)
                digest.update(chunk)
    except WorkerCancelledError:
        raise
    except HTTPError as exc:
        raise AgentError(f"Feed '{spec.feed_key}' HTTP {exc.code}: {exc.reason}") from exc
    except URLError as exc:
        raise AgentError(f"Feed '{spec.feed_key}' network error: {exc.reason}") from exc
    except Exception as exc:
        if isinstance(exc, AgentError):
            raise
        raise AgentError(f"Feed '{spec.feed_key}' download failed cleanly: {exc}") from exc

    return bytes(buf), digest.hexdigest()


def _parse_cisa_kev(
    payload: bytes, spec: PublicFeedSpec, expires_at: datetime
) -> list[dict[str, Any]]:
    doc = json.loads(payload.decode("utf-8"))
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        raise AgentError("Invalid CISA KEV JSON: missing 'vulnerabilities' list.")
    out: list[dict[str, Any]] = []
    for entry in vulns[:_MAX_IOCS_PER_SYNC]:
        if not isinstance(entry, dict):
            continue
        cve = normalize_cve_id(str(entry.get("cveID", "")))
        if cve is None:
            continue
        ransomware = str(entry.get("knownRansomwareCampaignUse", "")).lower() == "known"
        severity = "critical" if ransomware else "high"
        desc = (
            f"{entry.get('vendorProject', '')} {entry.get('product', '')}: "
            f"{entry.get('vulnerabilityName', '')}"
        ).strip(": ")
        out.append(
            {
                "ioc_type": "cve",
                "canonical_value": cve.lower(),
                "severity": severity,
                "confidence": 0.95,
                "source_feed": spec.feed_key,
                "provenance_url": spec.source_url,
                "description": redact_sensitive_text(desc)[:450],
                "tags": [t for t in ("cisa_kev", "ransomware" if ransomware else "") if t],
                "metadata": {
                    "cve_id": cve,
                    "date_added": entry.get("dateAdded"),
                    "due_date": entry.get("dueDate"),
                    "ransomware_campaign": ransomware,
                },
                "expires_at": expires_at,
            }
        )
    return out


def _parse_urlhaus_csv(
    payload: bytes, spec: PublicFeedSpec, expires_at: datetime
) -> list[dict[str, Any]]:
    text = payload.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(lines)
    out: list[dict[str, Any]] = []
    for row in reader:
        if len(out) >= _MAX_IOCS_PER_SYNC:
            break
        if len(row) < 6:
            continue
        raw_url = row[2].strip()
        classified = classify_feed_ioc(raw_url)
        if classified is None:
            continue
        ioc_type, canonical = classified
        status = row[3].strip().lower()
        threat = row[5].strip() or "malware_distribution"
        tags = [t.strip() for t in (row[6].split(",") if len(row) > 6 else []) if t.strip()][:8]
        out.append(
            {
                "ioc_type": ioc_type,
                "canonical_value": canonical,
                "severity": "high" if status == "online" else "medium",
                "confidence": 0.85 if status == "online" else 0.70,
                "source_feed": spec.feed_key,
                "provenance_url": spec.source_url,
                "description": f"URLhaus {threat} ({status or 'reported'})",
                "tags": tags,
                "metadata": {"url_status": status, "threat": threat},
                "expires_at": expires_at,
            }
        )
    return out


def _parse_threatfox_json(
    payload: bytes, spec: PublicFeedSpec, expires_at: datetime
) -> list[dict[str, Any]]:
    doc = json.loads(payload.decode("utf-8"))
    records: list[dict[str, Any]] = []
    if isinstance(doc, dict):
        data_val = doc.get("data")
        if isinstance(data_val, list):
            records = [r for r in data_val if isinstance(r, dict)]
        elif isinstance(data_val, dict):
            records = [r for r in data_val.values() if isinstance(r, dict)]
        else:
            for v in doc.values():
                if isinstance(v, list):
                    records.extend([r for r in v if isinstance(r, dict)])
    elif isinstance(doc, list):
        records = [r for r in doc if isinstance(r, dict)]

    out: list[dict[str, Any]] = []
    for item in records[:_MAX_IOCS_PER_SYNC]:
        raw_ioc = str(item.get("ioc") or item.get("ioc_value") or "").strip()
        classified = classify_feed_ioc(raw_ioc)
        if classified is None:
            continue
        ioc_type, canonical = classified
        raw_conf = item.get("confidence_level", 75)
        try:
            num_conf = float(raw_conf)
            scaled = num_conf / 100.0 if num_conf > 1.0 else num_conf
            conf = min(1.0, max(0.0, scaled))
        except (TypeError, ValueError):
            conf = 0.75
        malware = str(item.get("malware_printable") or item.get("malware") or "unknown")
        threat_type = str(item.get("threat_type") or "ioc")
        raw_tags = item.get("tags") or []
        tags = [str(t) for t in raw_tags[:8]] if isinstance(raw_tags, list) else []
        out.append(
            {
                "ioc_type": ioc_type,
                "canonical_value": canonical,
                "severity": "critical" if conf >= 0.9 else ("high" if conf >= 0.7 else "medium"),
                "confidence": round(conf, 4),
                "source_feed": spec.feed_key,
                "provenance_url": spec.source_url,
                "description": f"ThreatFox {threat_type}: {malware}",
                "tags": tags,
                "metadata": {"malware": malware, "threat_type": threat_type},
                "expires_at": expires_at,
            }
        )
    return out


def _parse_feodo_json(
    payload: bytes, spec: PublicFeedSpec, expires_at: datetime
) -> list[dict[str, Any]]:
    doc = json.loads(payload.decode("utf-8"))
    entries = doc if isinstance(doc, list) else []
    out: list[dict[str, Any]] = []
    for entry in entries[:_MAX_IOCS_PER_SYNC]:
        if not isinstance(entry, dict):
            continue
        ip_raw = str(entry.get("ip_address") or entry.get("dst_ip") or "").strip()
        classified = classify_feed_ioc(ip_raw)
        if classified is None:
            continue
        ioc_type, canonical = classified
        malware = str(entry.get("malware") or "botnet_c2")
        status = str(entry.get("status") or "online").lower()
        out.append(
            {
                "ioc_type": ioc_type,
                "canonical_value": canonical,
                "severity": "high" if status == "online" else "medium",
                "confidence": 0.90 if status == "online" else 0.70,
                "source_feed": spec.feed_key,
                "provenance_url": spec.source_url,
                "description": f"Feodo Tracker C2 ({malware}, status={status})",
                "tags": ["feodo", malware.lower()],
                "metadata": {
                    "port": entry.get("port"),
                    "country": entry.get("country"),
                    "as_number": entry.get("as_number"),
                    "malware": malware,
                },
                "expires_at": expires_at,
            }
        )
    return out


def parse_feed_payload(
    feed_key: str,
    payload: bytes,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Parse raw feed bytes safely into normalized deduplication-ready IOC dicts."""
    if b"\x00" in payload:
        raise AgentError(f"Rejected binary NUL bytes inside feed payload '{feed_key}'.")
    spec = PUBLIC_FEED_SPECS.get(feed_key)
    if spec is None:
        raise AgentError(f"Unsupported public TI feed '{feed_key}'.")
    ref_now = now or datetime.now(UTC)
    expires_at = ref_now + timedelta(seconds=spec.cache_ttl_sec)
    try:
        if feed_key == "cisa_kev":
            return _parse_cisa_kev(payload, spec, expires_at)
        if feed_key == "urlhaus_recent":
            return _parse_urlhaus_csv(payload, spec, expires_at)
        if feed_key == "threatfox_recent":
            return _parse_threatfox_json(payload, spec, expires_at)
        if feed_key == "feodo_tracker":
            return _parse_feodo_json(payload, spec, expires_at)
    except AgentError:
        raise
    except Exception as exc:
        raise AgentError(f"Malformed feed content for '{feed_key}': {exc}") from exc
    return []
