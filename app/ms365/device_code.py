import os
import msal

_ARM_SCOPES = ["https://management.azure.com/.default"]


def _bootstrap_authority() -> str:
    tenant = os.environ.get("MS365_TENANT_ID", "").strip()
    if tenant:
        return f"https://login.microsoftonline.com/{tenant}"
    return "https://login.microsoftonline.com/organizations"


def _bootstrap_client_id() -> str:
    """The Azure AD application the device-code wizards sign in through.

    Deliberately without a default. Shipping one would make every installation
    consent to somebody else's app registration, show that stranger's name in
    their tenant, and break all of them the day it is deleted. Read at call
    time, not at import, so the app still starts without it — the Microsoft 365
    features are optional and everything else works.
    """
    client_id = os.environ.get("MS365_BOOTSTRAP_CLIENT_ID", "").strip()
    if not client_id:
        raise RuntimeError(
            "MS365_BOOTSTRAP_CLIENT_ID is not set. The Microsoft 365 wizards "
            "need an Azure AD app registration of your own: a public client "
            "with the device-code flow enabled. See README, § Microsoft 365."
        )
    return client_id


def _public_app() -> msal.PublicClientApplication:
    return msal.PublicClientApplication(
        _bootstrap_client_id(), authority=_bootstrap_authority()
    )


def initiate_device_flow(scopes: list[str]) -> dict:
    app = _public_app()
    flow = app.initiate_device_flow(scopes=scopes)
    if "user_code" not in flow:
        raise RuntimeError(f"Device flow error: {flow}")
    return flow


def acquire_token(flow: dict) -> dict:
    """
    Single-shot poll. Returns one of:
      {"status": "pending"}
      {"status": "complete", "access_token": ..., "id_token_claims": {...}}
      {"status": "redeemed"}   # AADSTS54005 — concurrent poll already redeemed
      {"status": "error", "error": ..., "error_description": ...}
    """
    app = _public_app()
    result = app.acquire_token_by_device_flow(flow, exit_condition=lambda r: True)
    if "access_token" in result:
        return {
            "status": "complete",
            "access_token": result["access_token"],
            "id_token_claims": result.get("id_token_claims", {}),
        }
    err = result.get("error", "")
    desc = result.get("error_description", "") or ""
    if err in ("authorization_pending", "slow_down"):
        return {"status": "pending"}
    if "AADSTS54005" in desc or "already redeemed" in desc.lower():
        return {"status": "redeemed"}
    return {"status": "error", "error": err, "error_description": desc}


def acquire_token_with_arm(flow: dict) -> dict:
    """
    Like acquire_token but also exchanges the refresh token for an ARM token.
    Returns {"status": "complete", "access_token": <Graph>, "arm_token": <ARM|None>, ...}
    """
    app = _public_app()
    result = app.acquire_token_by_device_flow(flow, exit_condition=lambda r: True)
    if "access_token" in result:
        arm_token = None
        refresh_token = result.get("refresh_token")
        if refresh_token:
            arm_result = app.acquire_token_by_refresh_token(refresh_token, scopes=_ARM_SCOPES)
            arm_token = arm_result.get("access_token")
        return {
            "status": "complete",
            "access_token": result["access_token"],
            "arm_token": arm_token,
            "id_token_claims": result.get("id_token_claims", {}),
        }
    err = result.get("error", "")
    desc = result.get("error_description", "") or ""
    if err in ("authorization_pending", "slow_down"):
        return {"status": "pending"}
    if "AADSTS54005" in desc or "already redeemed" in desc.lower():
        return {"status": "redeemed"}
    return {"status": "error", "error": err, "error_description": desc}
