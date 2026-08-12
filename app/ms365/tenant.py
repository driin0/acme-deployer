"""Tenant validation helpers for OAuth/Graph wizards.

Wizards request tokens with broad scopes (Application.ReadWrite.All etc.).
We must verify that the token belongs to the expected tenant — otherwise an
admin authenticating against the wrong tenant could write into someone else's
Entra ID. The expected tenant is set via the MS365_TENANT_ID env var.
"""
import os

from fastapi import HTTPException

from app.i18n import t


def expected_tenant_id() -> str:
    return os.environ.get("MS365_TENANT_ID", "").strip()


def assert_tenant_match(tenant_id_from_token: str) -> None:
    """Raise HTTPException(403) if the token tenant does not match the configured one.

    No-op if MS365_TENANT_ID is not set (single-tenant install can pin it later).
    """
    expected = expected_tenant_id()
    if not expected:
        return
    actual = (tenant_id_from_token or "").strip()
    if actual.lower() != expected.lower():
        raise HTTPException(
            status_code=403,
            detail=t('err.tenant_mismatch', tid=actual),
        )
