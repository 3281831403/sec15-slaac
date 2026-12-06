"""SLAAC address formation and lifetime handling."""

from .address import (
    DEFAULT_POLICY,
    ERROR,
    LIFECYCLES,
    MODES,
    POLICIES,
    STAGES,
    eui64,
    form_address,
    lifecycle_at,
    parse_config,
    profile,
    render,
    run_lifecycle,
    stable_iid,
)

__all__ = [
    "DEFAULT_POLICY",
    "ERROR",
    "LIFECYCLES",
    "MODES",
    "POLICIES",
    "STAGES",
    "eui64",
    "form_address",
    "lifecycle_at",
    "parse_config",
    "profile",
    "render",
    "run_lifecycle",
    "stable_iid",
]