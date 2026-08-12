import json
import uuid
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from app.templating import Jinja2Templates

from app.auth import require_auth
from app.config import DnsProviderCredential, decrypt_value, encrypt_value, load_config, save_config
from app.i18n import t, load_locale

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")

_PROVIDERS_PATH = Path("providers.json")


def _load_provider_types() -> list[dict]:
    return json.loads(_PROVIDERS_PATH.read_text())


def _ctx(request: Request) -> dict:
    cfg = load_config()
    load_locale(cfg.settings.language)
    return {
        "active": "dns_providers",
        "user_id": request.session.get("user_id") or request.session.get("user"),
        "t": t,
    }


_ACMEDNS_REQUIRED = ("username", "password", "subdomain", "fulldomain",
                     "server_url")


def parse_acmedns_account(raw: bytes) -> tuple[dict, str]:
    """Validate an uploaded acmedns.json. Returns (parsed, server_url).

    Raises ValueError with a message meant for the operator, in Italian:
    it is rendered straight into the form. Rejection belongs here rather
    than at renewal time -- a file accepted now and found broken by the
    scheduler at 03:00 is a certificate that stops renewing silently.
    """
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError(t('dns.acmedns.not_json'))
    if not isinstance(parsed, dict) or not parsed:
        raise ValueError(t('dns.acmedns.not_a_map'))

    server_urls = set()
    for domain, entry in parsed.items():
        if not isinstance(entry, dict):
            raise ValueError(t('dns.acmedns.entry_not_object', domain=domain))
        for field in _ACMEDNS_REQUIRED:
            if not entry.get(field):
                raise ValueError(t('dns.acmedns.entry_missing', domain=domain, field=field))
        server_urls.add(entry["server_url"].strip())

    if len(server_urls) > 1:
        # lego takes one ACME_DNS_API_BASE per run, so this file could never
        # work as a whole -- and this is the last moment anyone can be told.
        raise ValueError(t('dns.acmedns.many_servers',
                         urls=', '.join(sorted(server_urls))))

    return parsed, server_urls.pop()


def acmedns_domains(raw_decrypted: str) -> list[str]:
    """The domains an account file covers, for the form's readout. The keys
    and nothing else: every other field in that file is a credential."""
    try:
        parsed = json.loads(raw_decrypted)
    except (json.JSONDecodeError, TypeError):
        return []
    return sorted(parsed) if isinstance(parsed, dict) else []


def _is_custom_type(provider_type: str, provider_types: list[dict] | None = None) -> bool:
    """A type is 'custom' when no provider definition declares schema fields
    for it — either explicitly the __other__ sentinel or any other code that
    isn't in providers.json."""
    types = provider_types or _load_provider_types()
    prov = next((p for p in types if p["code"] == provider_type), None)
    if prov is None:
        return True
    return prov["code"] == "__other__" or not prov.get("fields")


def _build_credential_fields(provider_type: str, existing: DnsProviderCredential | None) -> list[dict]:
    """Return field list with current values for the edit form.

    For custom (free-form) providers, fields are derived from the actual
    saved credential keys; we conservatively treat every value as secret
    so we don't echo it back to the page.
    """
    provider_types = _load_provider_types()
    prov = next((p for p in provider_types if p["code"] == provider_type), None)
    fields = []
    stored = existing.credentials if existing else {}

    # Schema-driven (provider known): emit the documented fields.
    if prov and prov.get("fields"):
        for f in prov["fields"]:
            env = f["env"]
            raw_stored = stored.get(env, "")
            decrypted = decrypt_value(raw_stored) if raw_stored else ""
            fields.append({
                "env": env,
                # A missing kind means "text" — every field definition that
                # predates uploads stays valid untouched.
                "kind": f.get("kind", "text"),
                "accept": f.get("accept", ""),
                "label": f.get("label", env),
                "secret": f.get("secret", False),
                "required": f.get("required", True),
                "value": decrypted if not f.get("secret") else "",
                "is_set": bool(raw_stored),
            })
        return fields

    # Custom: build fields from whatever was saved.
    for env, raw_stored in stored.items():
        fields.append({
            "env": env,
            "kind": "text",
            "accept": "",
            "label": env,
            "secret": True,            # safer default for free-form
            "required": True,
            "value": "",
            "is_set": bool(raw_stored),
        })
    return fields


async def _read_upload(form, env: str) -> bytes | None:
    """The bytes of a `kind: file` field, or None when nothing was uploaded.

    A browser always sends the file part, empty filename and all, so an
    empty body is the ordinary "operator did not pick a file" case — which
    on the edit form means "keep what is stored", the same convention the
    secret text fields already follow.
    """
    part = form.get(env)
    if not hasattr(part, "read"):
        return None
    raw = await part.read()
    return raw or None


def _manual_value(form, env: str) -> str:
    """The path typed by hand for a `kind: file` field.

    Two accepted keys: the field's own name (a plain non-multipart post, as
    the API-style tests and any scripted client send it) and `<env>_manual`,
    the companion text input the form renders beside the file picker —
    needed because that name is already taken by the file part.
    """
    for key in (env, f"{env}_manual"):
        val = form.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


async def _apply_schema_fields(form, prov_def: dict, ptype: str,
                               credentials: dict[str, str]) -> str:
    """Fold a schema-driven provider's form fields into `credentials`.

    Returns the encrypted account file when one was uploaded, or "" when it
    was not — which on the edit form means "keep the stored one", never
    "clear it". Raises ValueError with an operator-facing message when an
    upload is refused, and writes nothing in that case: a profile pointing
    at a file that was rejected is worse than no profile at all.
    """
    typed = form.get("ACME_DNS_API_BASE")
    typed_api_base = typed.strip() if isinstance(typed, str) else ""

    account_file = ""
    for f in prov_def["fields"]:
        env = f["env"]
        if f.get("kind") == "file":
            raw = await _read_upload(form, env)
            if raw is not None:
                if ptype != "acmedns":
                    # The file mechanism is generic; the validation and the
                    # auto-fill below are not. A second provider with an
                    # uploadable file means writing its parser here.
                    raise ValueError(t('dns.upload_unsupported', field=ptype))
                _, server_url = parse_acmedns_account(raw)
                account_file = encrypt_value(raw.decode("utf-8"))
                # run_lego materialises the file and points the env var at
                # that temp copy, so any stored path is only a stale
                # duplicate of it — drop it rather than keep it around.
                credentials.pop(env, None)
                if not typed_api_base:
                    # The address is already inside the file as server_url,
                    # and lego refuses to start without it in the
                    # environment. An explicitly typed one still wins.
                    credentials["ACME_DNS_API_BASE"] = encrypt_value(server_url)
                continue
            val = _manual_value(form, env)
        else:
            raw_val = form.get(env)
            val = raw_val.strip() if isinstance(raw_val, str) else ""
        if val:
            credentials[env] = encrypt_value(val)
    return account_file


@router.get("/dns-providers", response_class=HTMLResponse)
async def dns_providers_list(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    cfg = load_config()
    ctx["providers"] = [c.model_dump() for c in cfg.dns_provider_credentials]
    ctx["azure_credentials"] = [c.model_dump() for c in cfg.azure_dns_credentials]
    return templates.TemplateResponse(request, "dns_providers/list.html", ctx)


def _safe_next(url: str) -> str:
    """Return url only if it's a safe local path."""
    return url if url and url.startswith("/") and not url.startswith("//") else ""


@router.get("/dns-providers/new", response_class=HTMLResponse)
async def dns_provider_new(request: Request, _=Depends(require_auth)):
    ctx = _ctx(request)
    ctx["provider"] = None
    ctx["provider_types"] = _load_provider_types()
    ctx["preselect_type"] = request.query_params.get("type", "")
    ctx["next_url"] = _safe_next(request.query_params.get("next", ""))
    return templates.TemplateResponse(request, "dns_providers/form.html", ctx)


def _collect_custom_fields(form) -> dict[str, str]:
    """Read the dynamic custom-field repeating block.

    Form posts pairs as `custom_env_<n>` and `custom_value_<n>` for arbitrary n.
    Empty rows (missing env or value) are skipped. Tolerant of gaps in n.
    """
    out: dict[str, str] = {}
    for key in list(form.keys()):
        if not key.startswith("custom_env_"):
            continue
        idx = key[len("custom_env_"):]
        env = (form.get(f"custom_env_{idx}") or "").strip()
        val = (form.get(f"custom_value_{idx}") or "").strip()
        if env and val:
            out[env] = val
    return out


@router.post("/dns-providers")
async def dns_provider_create(request: Request, _=Depends(require_auth)):
    form = await request.form()
    provider_types = _load_provider_types()
    ptype = (form.get("type") or "").strip()
    name = (form.get("name") or "").strip()
    next_url = _safe_next(form.get("next_url", ""))

    # If user picked the "Other / Manual" entry, swap the type for whatever
    # they typed in custom_type (e.g. 'bunny', 'desec', ...). lego will be
    # invoked with `--dns <ptype>`.
    if ptype == "__other__":
        ptype = (form.get("custom_type") or "").strip().lower()

    if not ptype or not name:
        ctx = _ctx(request)
        ctx["provider"] = None
        ctx["provider_types"] = provider_types
        ctx["preselect_type"] = ptype
        ctx["next_url"] = next_url
        ctx["error"] = t('dns.name_and_type_required')
        return templates.TemplateResponse(request, "dns_providers/form.html", ctx, status_code=422)

    prov_def = next((p for p in provider_types if p["code"] == ptype), None)
    credentials: dict[str, str] = {}
    account_file = ""
    if prov_def and prov_def.get("fields"):
        # Schema-driven provider — read the documented fields.
        try:
            account_file = await _apply_schema_fields(form, prov_def, ptype, credentials)
        except ValueError as e:
            ctx = _ctx(request)
            ctx["provider"] = None
            ctx["provider_types"] = provider_types
            ctx["preselect_type"] = ptype
            ctx["next_url"] = next_url
            ctx["error"] = str(e)
            return templates.TemplateResponse(request, "dns_providers/form.html", ctx, status_code=422)
    else:
        # Custom provider — read free-form custom_env_<n> / custom_value_<n>
        for env, val in _collect_custom_fields(form).items():
            credentials[env] = encrypt_value(val)

    cfg = load_config()
    cred = DnsProviderCredential(
        id=str(uuid.uuid4())[:8],
        name=name,
        type=ptype,
        credentials=credentials,
        account_file=account_file,
    )
    cfg.dns_provider_credentials.append(cred)
    save_config(cfg)
    return RedirectResponse(next_url or "/dns-providers", status_code=303)


def _provider_ctx(cred: DnsProviderCredential) -> dict:
    """The edit form's view of a credential.

    `account_domains` is the readout that confirms the right file was
    uploaded. The keys are the only part of that file that may reach a
    template — everything else in it is a credential.
    """
    return {
        **cred.model_dump(),
        "credential_fields": _build_credential_fields(cred.type, cred),
        "account_domains": acmedns_domains(decrypt_value(cred.account_file))
        if cred.account_file else [],
    }


@router.get("/dns-providers/{cred_id}/edit", response_class=HTMLResponse)
async def dns_provider_edit(cred_id: str, request: Request, _=Depends(require_auth)):
    cfg = load_config()
    cred = next((c for c in cfg.dns_provider_credentials if c.id == cred_id), None)
    if not cred:
        raise HTTPException(404)
    ctx = _ctx(request)
    ctx["provider"] = _provider_ctx(cred)
    ctx["provider_types"] = _load_provider_types()
    return templates.TemplateResponse(request, "dns_providers/form.html", ctx)


@router.post("/dns-providers/{cred_id}/edit")
async def dns_provider_update(cred_id: str, request: Request, _=Depends(require_auth)):
    cfg = load_config()
    existing = next((c for c in cfg.dns_provider_credentials if c.id == cred_id), None)
    if not existing:
        raise HTTPException(404)
    form = await request.form()
    provider_types = _load_provider_types()
    name = (form.get("name") or "").strip()
    if not name:
        ctx = _ctx(request)
        ctx["provider"] = _provider_ctx(existing)
        ctx["provider_types"] = provider_types
        ctx["error"] = t('dns.name_required')
        return templates.TemplateResponse(request, "dns_providers/form.html", ctx, status_code=422)

    prov_def = next((p for p in provider_types if p["code"] == existing.type), None)
    account_file = existing.account_file
    if prov_def and prov_def.get("fields"):
        # Schema-driven: only update fields present in the form
        credentials = dict(existing.credentials)
        try:
            uploaded = await _apply_schema_fields(form, prov_def, existing.type, credentials)
        except ValueError as e:
            # Nothing has been written yet: the stored file and credentials
            # survive a refused upload untouched.
            ctx = _ctx(request)
            ctx["provider"] = _provider_ctx(existing)
            ctx["provider_types"] = provider_types
            ctx["error"] = str(e)
            return templates.TemplateResponse(request, "dns_providers/form.html", ctx, status_code=422)
        # An empty file input means "unchanged", the same convention the
        # secret text fields already follow.
        account_file = uploaded or account_file
    else:
        # Custom: replace credentials wholesale with whatever rows the
        # form contains (the operator could have added/removed/renamed
        # entries since save).
        credentials = {
            env: encrypt_value(val)
            for env, val in _collect_custom_fields(form).items()
        }

    existing.name = name
    existing.credentials = credentials
    existing.account_file = account_file
    idx = next(i for i, c in enumerate(cfg.dns_provider_credentials) if c.id == cred_id)
    cfg.dns_provider_credentials[idx] = existing
    save_config(cfg)
    return RedirectResponse("/dns-providers", status_code=303)


@router.delete("/ui/dns-providers/{cred_id}")
async def dns_provider_delete(cred_id: str, _=Depends(require_auth)):
    cfg = load_config()
    cfg.dns_provider_credentials = [c for c in cfg.dns_provider_credentials if c.id != cred_id]
    save_config(cfg)
    return HTMLResponse("")
