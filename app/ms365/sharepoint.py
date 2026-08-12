import requests

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
SITES_SELECTED_ROLE_ID = "883ea226-0bf2-4a8f-9f9d-92c9162a727d"


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def add_sites_selected(token: str, sp_object_id: str) -> None:
    """Assigns Sites.Selected app role to the service principal."""
    r = requests.get(
        f"{GRAPH}/servicePrincipals?$filter=appId eq '{GRAPH_APP_ID}'",
        headers=_h(token),
    )
    r.raise_for_status()
    graph_sp_id = r.json()["value"][0]["id"]
    requests.post(
        f"{GRAPH}/servicePrincipals/{sp_object_id}/appRoleAssignments",
        headers=_h(token),
        json={
            "principalId": sp_object_id,
            "resourceId": graph_sp_id,
            "appRoleId": SITES_SELECTED_ROLE_ID,
        },
    ).raise_for_status()


def list_sites(token: str) -> list[dict]:
    """Returns [{id, name, url}, ...] deduplicated by ID, sorted by name."""
    r = requests.post(
        f"{GRAPH}/search/query",
        headers=_h(token),
        json={
            "requests": [
                {"entityTypes": ["site"], "query": {"queryString": "*"}, "size": 200}
            ]
        },
    )
    r.raise_for_status()
    seen: set[str] = set()
    sites: list[dict] = []
    for container in r.json().get("value", []):
        for bucket in container.get("hitsContainers", []):
            for hit in bucket.get("hits", []):
                res = hit.get("resource", {})
                site_id = res.get("id", "")
                if not site_id or site_id in seen:
                    continue
                seen.add(site_id)
                sites.append(
                    {
                        "id": site_id,
                        "name": res.get("displayName", "") or res.get("webUrl", ""),
                        "url": res.get("webUrl", ""),
                    }
                )
    return sorted(sites, key=lambda s: s["name"].lower())


def grant_site_access(token: str, site_id: str, client_id: str, display_name: str = "acme-deployer-sharepoint") -> str:
    """Grants write access to the app on the site. Returns first drive_id."""
    requests.post(
        f"{GRAPH}/sites/{site_id}/permissions",
        headers=_h(token),
        json={
            "roles": ["write"],
            "grantedToIdentities": [{"application": {"id": client_id, "displayName": display_name}}],
        },
    ).raise_for_status()
    r2 = requests.get(f"{GRAPH}/sites/{site_id}/drives", headers=_h(token))
    r2.raise_for_status()
    drives = r2.json().get("value", [])
    if not drives:
        raise RuntimeError(f"No document libraries found for site {site_id}")
    return drives[0]["id"]


def revoke_site_access(token: str, site_id: str, client_id: str) -> None:
    r = requests.get(f"{GRAPH}/sites/{site_id}/permissions", headers=_h(token))
    r.raise_for_status()
    for perm in r.json().get("value", []):
        for identity in perm.get("grantedToIdentities", []):
            if identity.get("application", {}).get("id") == client_id:
                requests.delete(
                    f"{GRAPH}/sites/{site_id}/permissions/{perm['id']}",
                    headers=_h(token),
                ).raise_for_status()
