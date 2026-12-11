"""Privacy and explicit authorization policy for network telemetry acquisition."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Result of evaluating a network capture request against AEGIS privacy policy."""

    allowed: bool
    reason: str
    promiscuous_mode: bool = False


class CaptureAuthorizationPolicy:
    """Enforces explicit user consent and prevents unrequested background or promiscuous capture."""

    ALLOW_AUTOMATIC_CAPTURE = False
    ALLOW_DEFAULT_PROMISCUOUS = False

    @classmethod
    def evaluate_offline_pcap(cls) -> AuthorizationDecision:
        """Offline user-selected PCAP/PCAPNG analysis is always permitted."""
        return AuthorizationDecision(
            allowed=True,
            reason="Offline user-selected PCAP analysis authorized.",
            promiscuous_mode=False,
        )

    @classmethod
    def evaluate_live_interface_request(
        cls,
        *,
        interface_name: str | None,
        user_confirmed: bool,
        has_os_permission: bool,
        promiscuous_requested: bool = False,
    ) -> AuthorizationDecision:
        """Require explicit interface selection, user confirmation, and OS permissions."""
        if not interface_name or not interface_name.strip():
            return AuthorizationDecision(
                allowed=False,
                reason="Live capture requires an explicitly selected network interface.",
                promiscuous_mode=False,
            )
        if not user_confirmed:
            return AuthorizationDecision(
                allowed=False,
                reason=(
                    "Automatic background capture is disabled; "
                    "explicit user authorization required."
                ),
                promiscuous_mode=False,
            )
        if not has_os_permission:
            return AuthorizationDecision(
                allowed=False,
                reason="Insufficient operating-system permissions for live interface capture.",
                promiscuous_mode=False,
            )
        if promiscuous_requested:
            return AuthorizationDecision(
                allowed=False,
                reason="Promiscuous mode is disabled by AEGIS privacy policy.",
                promiscuous_mode=False,
            )
        return AuthorizationDecision(
            allowed=True,
            reason=f"Authorized non-promiscuous capture approved for interface '{interface_name}'.",
            promiscuous_mode=False,
        )
