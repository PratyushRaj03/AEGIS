"""Shared security guards for SSRF prevention, URL sanitization, and safe ML deserialization."""

from __future__ import annotations

import io
import ipaddress
import math
import pickle
import re
import socket
import ssl
import urllib.request
from typing import Any
from urllib.error import URLError
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

import joblib.numpy_pickle as _npk

from app.config.logging_config import redact_sensitive_text
from app.core.exceptions import ModelCompatibilityError

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
)
_BLOCKED_EXACT_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)
_DNS_LABEL_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)$")
_OBFUSCATED_INT_OR_HEX_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")

# Exact allowlist of understood scikit-learn / NumPy / joblib pickle globals verified across
# all supported algorithms (RandomForest, ExtraTrees, HistGradientBoosting, IsolationForest)
# and preprocessors (ColumnTransformer, SimpleImputer, StandardScaler, RobustScaler, OneHotEncoder).
ALLOWED_PICKLE_GLOBALS: frozenset[tuple[str, str]] = frozenset(
    {
        ("builtins", "slice"),
        ("joblib.numpy_pickle", "NumpyArrayWrapper"),
        ("numpy", "dtype"),
        ("numpy", "float64"),
        ("numpy", "ndarray"),
        ("numpy._core.multiarray", "_reconstruct"),
        ("numpy._core.multiarray", "scalar"),
        ("numpy.core.multiarray", "_reconstruct"),
        ("numpy.core.multiarray", "scalar"),
        ("numpy.random._pcg64", "PCG64"),
        ("numpy.random._pickle", "__bit_generator_ctor"),
        ("numpy.random._pickle", "__generator_ctor"),
        ("numpy.random.bit_generator", "SeedSequence"),
        ("numpy.random.bit_generator", "__pyx_unpickle_SeedSequence"),
        ("sklearn._loss._loss", "CyHalfBinomialLoss"),
        ("sklearn._loss._loss", "CyHalfMultinomialLoss"),
        ("sklearn._loss._loss", "__pyx_unpickle_CyHalfBinomialLoss"),
        ("sklearn._loss._loss", "__pyx_unpickle_CyHalfMultinomialLoss"),
        ("sklearn._loss.link", "Interval"),
        ("sklearn._loss.link", "LogitLink"),
        ("sklearn._loss.link", "MultinomialLogit"),
        ("sklearn._loss.loss", "HalfBinomialLoss"),
        ("sklearn._loss.loss", "HalfMultinomialLoss"),
        ("sklearn.compose._column_transformer", "ColumnTransformer"),
        ("sklearn.ensemble._forest", "ExtraTreesClassifier"),
        ("sklearn.ensemble._forest", "RandomForestClassifier"),
        ("sklearn.ensemble._hist_gradient_boosting.binning", "_BinMapper"),
        (
            "sklearn.ensemble._hist_gradient_boosting.gradient_boosting",
            "HistGradientBoostingClassifier",
        ),
        ("sklearn.ensemble._hist_gradient_boosting.predictor", "TreePredictor"),
        ("sklearn.impute._base", "SimpleImputer"),
        ("sklearn.ensemble._iforest", "IsolationForest"),
        ("sklearn.pipeline", "Pipeline"),
        ("sklearn.preprocessing._data", "RobustScaler"),
        ("sklearn.preprocessing._data", "StandardScaler"),
        ("sklearn.preprocessing._encoders", "OneHotEncoder"),
        ("sklearn.preprocessing._label", "LabelEncoder"),
        ("sklearn.tree._classes", "DecisionTreeClassifier"),
        ("sklearn.tree._classes", "ExtraTreeClassifier"),
        ("sklearn.tree._classes", "ExtraTreeRegressor"),
        ("sklearn.tree._tree", "Tree"),
    }
)
_ALLOWED_MODEL_TYPES: frozenset[str] = frozenset({"supervised", "anomaly_detection"})


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects to prevent redirect-based SSRF bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise URLError(f"HTTP redirect ({code}) blocked by AEGIS security policy.")


def open_http_no_redirect(
    req: urllib.request.Request,
    *,
    timeout: float,
    urlopen_fn: Any | None = None,
    allow_private_hosts: bool = False,
):
    """Execute HTTP(S) blocking redirects and validating DNS fail-closed before socket open."""
    if urlopen_fn is not None and urlopen_fn is not urllib.request.urlopen:
        return urlopen_fn(req, timeout=timeout)
    parsed = urlparse(req.full_url)
    host = parsed.hostname or ""
    if not allow_private_hosts and is_ssrf_blocked_host(host, fail_closed_on_dns_error=True):
        raise URLError(f"Host '{host}' blocked or failed DNS resolution under SSRF policy.")
    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    return opener.open(req, timeout=timeout)


def _is_non_public_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_non_public_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _is_valid_hostname_or_ip(hostname: str) -> bool:
    clean = hostname.strip().rstrip(".")
    if not clean or len(clean) > 253:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ch in {"%", "/", "\\", "@", "?"} for ch in clean):
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Block obfuscated inet_aton integer/hex/octal IPv4 forms (2130706433, 0x7f000001, 0177.1, etc.)
    parts = clean.split(".")
    if _OBFUSCATED_INT_OR_HEX_RE.match(clean):
        return False
    all_numeric = True
    for part in parts:
        if not part:
            return False
        try:
            if part.lower().startswith("0x"):
                int(part, 16)
            elif part.startswith("0") and len(part) > 1:
                int(part, 8)
            else:
                int(part, 10)
        except ValueError:
            all_numeric = False
            break
    if all_numeric:
        return False
    try:
        ascii_host = clean.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = ascii_host.split(".")
    return all(bool(_DNS_LABEL_RE.match(lbl)) for lbl in labels)


def is_ssrf_blocked_host(
    hostname: str,
    *,
    fail_closed_on_dns_error: bool = True,
) -> bool:
    """Return True if hostname is malformed, local/private/metadata, or fails DNS checks."""
    clean = hostname.strip().rstrip(".").lower()
    if not _is_valid_hostname_or_ip(clean):
        return True
    if clean in _BLOCKED_EXACT_HOSTS:
        return True
    if any(clean.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        return True

    try:
        ip_obj = ipaddress.ip_address(clean)
        return _is_non_public_ip(ip_obj)
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    except OSError:
        return fail_closed_on_dns_error
    except Exception:
        return True

    if not infos:
        return fail_closed_on_dns_error

    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr)
        except ValueError:
            return True
        if _is_non_public_ip(resolved_ip):
            return True
    return False


def validate_http_url(
    raw_url: str,
    *,
    allow_private_hosts: bool,
    purpose: str = "HTTP endpoint",
    strict_dns: bool = False,
) -> str:
    """Validate an http(s) URL, rejecting credentials, malformed hosts, and SSRF targets."""
    cleaned = str(raw_url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(
            f"Invalid {purpose} '{cleaned}': expected http:// or https:// host."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            f"Security policy blocked embedded credentials in {purpose}."
        )
    hostname = parsed.hostname
    if not hostname or not _is_valid_hostname_or_ip(hostname):
        raise ValueError(f"Invalid {purpose}: malformed or missing hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in {purpose}: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid port {port} in {purpose}.")

    if not allow_private_hosts and is_ssrf_blocked_host(
        hostname, fail_closed_on_dns_error=strict_dns
    ):
        raise ValueError(
            f"Security policy blocked private, loopback, or metadata host '{hostname}' "
            f"for {purpose}."
        )
    return cleaned.rstrip("/")


def redact_url_for_display(raw_url: str) -> str:
    """Return an HTTP(S) URL with credentials and sensitive query parameters masked."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return redact_sensitive_text(cleaned)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_suffix = f":{parsed.port}" if parsed.port else ""
    if parsed.username or parsed.password:
        safe_netloc = f"***REDACTED***@{host}{port_suffix}"
    else:
        safe_netloc = f"{host}{port_suffix}"
    rebuilt = urlunparse((parsed.scheme, safe_netloc, parsed.path, parsed.params, parsed.query, ""))
    return redact_sensitive_text(rebuilt)


def build_indicator_lookup_url(endpoint_url: str, indicator: str) -> str:
    """Safely substitute {indicator} or append ?indicator=... without .format() injection."""
    encoded = quote(indicator.strip(), safe="")
    if "{indicator}" in endpoint_url:
        return endpoint_url.replace("{indicator}", encoded)
    parsed = urlparse(endpoint_url)
    query_pairs = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != "indicator"
    ]
    query_pairs.append(("indicator", indicator.strip()))
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(query_pairs), "")
    )


class RestrictedModelUnpickler(_npk.NumpyUnpickler):
    """Restricted joblib/numpy unpickler permitting only an exact allowlist of ML globals."""

    def find_class(self, module: str, name: str) -> Any:
        if (module, name) in ALLOWED_PICKLE_GLOBALS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(
            f"Security policy blocked untrusted pickle class '{module}.{name}'."
        )


def safe_load_model_bytes(raw_bytes: bytes, *, artifact_name: str = "model") -> dict[str, Any]:
    """Deserialize an in-memory joblib buffer through RestrictedModelUnpickler."""
    stream = io.BytesIO(raw_bytes)
    try:
        with _npk._validate_fileobject_and_memmap(stream, "", None) as (fobj, _):
            if isinstance(fobj, str):
                raise ModelCompatibilityError(
                    f"Legacy compatibility joblib container unsupported for '{artifact_name}'."
                )
            payload = RestrictedModelUnpickler("", fobj, ensure_native_byte_order=True).load()
    except ModelCompatibilityError:
        raise
    except Exception as exc:
        raise ModelCompatibilityError(
            f"Failed safe deserialization of model artifact '{artifact_name}': {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise ModelCompatibilityError(f"Invalid artifact container in '{artifact_name}'.")
    return payload


def validate_loaded_bundle_types(payload: dict[str, Any], *, artifact_name: str = "model") -> None:
    """Validate structural metadata and scikit-learn estimator/preprocessor types."""
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import (
        ExtraTreesClassifier,
        HistGradientBoostingClassifier,
        IsolationForest,
        RandomForestClassifier,
    )
    from sklearn.preprocessing import LabelEncoder

    model_type = str(payload.get("model_type", "")).strip()
    if model_type not in _ALLOWED_MODEL_TYPES:
        raise ModelCompatibilityError(
            f"Unsupported model_type '{model_type}' in '{artifact_name}'."
        )

    target_classes = payload.get("target_classes")
    if (
        not isinstance(target_classes, list)
        or not target_classes
        or not all(isinstance(c, str) and bool(c.strip()) for c in target_classes)
    ):
        raise ModelCompatibilityError(
            f"Model '{artifact_name}' has invalid or empty target_classes metadata."
        )

    threshold = payload.get("decision_threshold")
    if threshold is not None:
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise ModelCompatibilityError(
                f"Model '{artifact_name}' has non-numeric decision_threshold."
            )
        th_val = float(threshold)
        if not math.isfinite(th_val) or (model_type == "supervised" and not (0.0 <= th_val <= 1.0)):
            raise ModelCompatibilityError(
                f"Model '{artifact_name}' has out-of-range decision_threshold={threshold}."
            )

    if not isinstance(payload.get("preprocessor"), ColumnTransformer):
        raise ModelCompatibilityError(
            f"Model '{artifact_name}' preprocessor must be a scikit-learn ColumnTransformer."
        )

    allowed_estimators = (
        IsolationForest
        if model_type == "anomaly_detection"
        else (RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier)
    )
    if not isinstance(payload.get("estimator"), allowed_estimators):
        raise ModelCompatibilityError(
            f"Model '{artifact_name}' contains unexpected estimator type "
            f"'{type(payload.get('estimator')).__name__}' for model_type='{model_type}'."
        )

    label_encoder = payload.get("label_encoder")
    if label_encoder is not None and not isinstance(label_encoder, LabelEncoder):
        raise ModelCompatibilityError(
            f"Model '{artifact_name}' contains unexpected label_encoder type."
        )


def run_best_effort(logger_obj: Any, action_label: str, fn: Any, *args: Any, **kwargs: Any) -> None:
    """Invoke a cleanup/audit DB call without masking an active domain exception."""
    try:
        fn(*args, **kwargs)
    except Exception as exc:
        logger_obj.warning(
            "Best-effort cleanup '%s' failed cleanly: %s",
            action_label,
            redact_sensitive_text(str(exc)),
        )
