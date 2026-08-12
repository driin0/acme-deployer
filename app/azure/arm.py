from __future__ import annotations
import uuid
import requests


_ARM_BASE = "https://management.azure.com"
_DNS_API_VERSION = "2018-05-01"
_ROLE_API_VERSION = "2022-04-01"
_SUB_API_VERSION = "2020-01-01"

DNS_ZONE_CONTRIBUTOR = "befefa01-2a29-4197-83a8-272ff33ce314"


class ArmError(RuntimeError):
    pass


class ArmClient:
    def __init__(self, token: str) -> None:
        self._token = token

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    def _check(self, resp) -> dict:
        if 200 <= resp.status_code < 300:
            try:
                return resp.json()
            except Exception:
                return {}
        try:
            msg = resp.json().get("error", {}).get("message", resp.text)
        except Exception:
            msg = resp.text
        raise ArmError(f"ARM {resp.status_code}: {msg}")

    def list_subscriptions(self) -> list[dict]:
        url = f"{_ARM_BASE}/subscriptions?api-version={_SUB_API_VERSION}"
        resp = requests.get(url, headers=self._headers(), timeout=30)
        data = self._check(resp)
        return data.get("value", [])

    def list_dns_zones(self, subscription_id: str) -> list[dict]:
        url = (
            f"{_ARM_BASE}/subscriptions/{subscription_id}/providers/"
            f"Microsoft.Network/dnsZones?api-version={_DNS_API_VERSION}"
        )
        zones: list[dict] = []
        while url:
            resp = requests.get(url, headers=self._headers(), timeout=30)
            data = self._check(resp)
            zones.extend(data.get("value", []))
            url = data.get("nextLink") or None
        return zones

    def create_role_assignment(self, *, scope: str, principal_id: str,
                               role_definition_id: str) -> dict:
        ra_id = str(uuid.uuid4())
        scope_clean = scope.lstrip("/")
        url = (
            f"{_ARM_BASE}/{scope_clean}"
            f"/providers/Microsoft.Authorization/roleAssignments/{ra_id}"
            f"?api-version={_ROLE_API_VERSION}"
        )
        parts = scope_clean.split("/")
        if len(parts) >= 2 and parts[0] == "subscriptions":
            full_role_def = (
                f"/subscriptions/{parts[1]}"
                f"/providers/Microsoft.Authorization/roleDefinitions/{role_definition_id}"
            )
        else:
            full_role_def = (
                f"/providers/Microsoft.Authorization/roleDefinitions/{role_definition_id}"
            )
        body = {
            "properties": {
                "principalId": principal_id,
                "roleDefinitionId": full_role_def,
                "principalType": "ServicePrincipal",
            }
        }
        resp = requests.put(url, headers=self._headers(), json=body, timeout=30)
        if resp.status_code == 409:
            try:
                code = resp.json().get("error", {}).get("code", "")
            except Exception:
                code = ""
            if code == "RoleAssignmentExists":
                return {"already_exists": True}
        return self._check(resp)


__all__ = ["ArmClient", "ArmError", "DNS_ZONE_CONTRIBUTOR"]
