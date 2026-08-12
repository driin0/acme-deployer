"""Integration tests for the dns_providers router, upload path included."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def authed_client(tmp_data_dir):
    from app.auth import hash_password
    from app.main import app
    from app.state import User, create_tables, get_engine
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("a-strong-passphrase"), totp_secret=None))
        db.commit()
    with TestClient(app) as c:
        c.post(
            "/auth/login",
            data={"username": "admin", "password": "a-strong-passphrase"},
            follow_redirects=False,
        )
        yield c


def _entry(server_url="https://acme-dns.example.com"):
    return {
        "username": "11111111-2222-4333-8444-555555555555",
        "password": "x" * 43,
        "subdomain": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "fulldomain": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.acme.example.com",
        "server_url": server_url,
        "allowfrom": [],
    }


def _account_file(*domains):
    return json.dumps({d: _entry() for d in domains}).encode()


def _reload():
    from app.config import _invalidate_config_cache, load_config
    _invalidate_config_cache()
    return load_config()


def _create_with_upload(client, name="megaddns", domains=("casa.example.com",)):
    resp = client.post(
        "/dns-providers",
        data={"type": "acmedns", "name": name},
        files={"ACME_DNS_STORAGE_PATH": ("acmedns.json", _account_file(*domains),
                                         "application/json")},
        follow_redirects=False,
    )
    return resp


def test_the_provider_form_can_actually_carry_a_file(authed_client):
    """Without multipart/form-data the browser posts the filename as a
    string and the upload silently does nothing -- there is no error to
    notice, which is why this is pinned rather than eyeballed."""
    body = authed_client.get("/dns-providers/new?type=acmedns").text
    assert 'enctype="multipart/form-data"' in body


def test_uploading_an_account_file_fills_the_api_base(authed_client):
    """The value is already inside the file as server_url, and lego refuses
    to start without it in the environment. Making the operator copy it
    across is the step this feature exists to remove."""
    from app.config import decrypt_value

    assert _create_with_upload(authed_client).status_code == 303
    cred = _reload().dns_provider_credentials[-1]
    assert decrypt_value(cred.credentials["ACME_DNS_API_BASE"]) == \
        "https://acme-dns.example.com"


def test_an_explicitly_typed_api_base_wins_over_the_file(authed_client):
    """Auto-fill is a convenience, not a rule: if the operator typed one in
    the same submission they meant it."""
    from app.config import decrypt_value

    authed_client.post(
        "/dns-providers",
        data={"type": "acmedns", "name": "megaddns",
              "ACME_DNS_API_BASE": "https://altro.example"},
        files={"ACME_DNS_STORAGE_PATH": ("acmedns.json", _account_file("casa.example.com"),
                                         "application/json")},
        follow_redirects=False,
    )
    cred = _reload().dns_provider_credentials[-1]
    assert decrypt_value(cred.credentials["ACME_DNS_API_BASE"]) == "https://altro.example"


def test_the_stored_account_file_is_encrypted(authed_client):
    from app.config import decrypt_value

    _create_with_upload(authed_client)
    cred = _reload().dns_provider_credentials[-1]
    assert cred.account_file.startswith("ENC:")
    assert "x" * 43 not in cred.account_file
    assert json.loads(decrypt_value(cred.account_file))["casa.example.com"]


def test_an_uploaded_file_leaves_no_storage_path_credential(authed_client):
    """run_lego computes the path from the file it materialises; a stored
    value would only be a stale duplicate of it."""
    _create_with_upload(authed_client)
    cred = _reload().dns_provider_credentials[-1]
    assert "ACME_DNS_STORAGE_PATH" not in cred.credentials


def test_a_rejected_file_is_not_stored_and_says_why(authed_client):
    """422 with the reason on the page, and nothing written -- a half-saved
    profile pointing at a file that was refused is worse than no profile."""
    resp = authed_client.post(
        "/dns-providers",
        data={"type": "acmedns", "name": "x"},
        files={"ACME_DNS_STORAGE_PATH": ("bad.json", b"nope", "application/json")},
    )
    assert resp.status_code == 422
    assert "JSON" in resp.text
    assert not _reload().dns_provider_credentials


def test_the_edit_form_lists_the_covered_domains_and_no_secret(authed_client):
    _create_with_upload(authed_client, domains=("casa.example.com", "ufficio.example.com"))
    cred_id = _reload().dns_provider_credentials[-1].id
    body = authed_client.get(f"/dns-providers/{cred_id}/edit").text
    assert "casa.example.com" in body
    assert "ufficio.example.com" in body
    assert "x" * 43 not in body


def test_editing_without_re_uploading_keeps_the_stored_file(authed_client):
    """Same convention the secret fields already follow: an empty input means
    'unchanged', not 'clear it'."""
    _create_with_upload(authed_client)
    cred = _reload().dns_provider_credentials[-1]
    before = cred.account_file

    resp = authed_client.post(
        f"/dns-providers/{cred.id}/edit",
        data={"type": "acmedns", "name": "rinominato"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    after = _reload().dns_provider_credentials[-1]
    assert after.name == "rinominato"
    assert after.account_file == before != ""


def test_editing_with_a_new_file_replaces_the_stored_one(authed_client):
    from app.config import decrypt_value

    _create_with_upload(authed_client)
    cred_id = _reload().dns_provider_credentials[-1].id

    authed_client.post(
        f"/dns-providers/{cred_id}/edit",
        data={"type": "acmedns", "name": "megaddns"},
        files={"ACME_DNS_STORAGE_PATH": ("acmedns.json", _account_file("nuovo.example.com"),
                                         "application/json")},
        follow_redirects=False,
    )
    cred = _reload().dns_provider_credentials[-1]
    assert list(json.loads(decrypt_value(cred.account_file))) == ["nuovo.example.com"]


def test_a_rejected_file_on_edit_leaves_the_stored_one_alone(authed_client):
    _create_with_upload(authed_client)
    cred = _reload().dns_provider_credentials[-1]
    before = cred.account_file

    resp = authed_client.post(
        f"/dns-providers/{cred.id}/edit",
        data={"type": "acmedns", "name": "megaddns"},
        files={"ACME_DNS_STORAGE_PATH": ("bad.json", b"nope", "application/json")},
    )
    assert resp.status_code == 422
    assert _reload().dns_provider_credentials[-1].account_file == before


def test_a_manual_storage_path_still_works(authed_client):
    """Decision 4 of the spec: uploading is a second path, not a
    replacement. Someone running a real acme-dns server with their own file
    must still be able to point at it."""
    from app.config import decrypt_value

    authed_client.post(
        "/dns-providers",
        data={"type": "acmedns", "name": "manuale",
              "ACME_DNS_STORAGE_PATH": "/data/mio.json",
              "ACME_DNS_API_BASE": "https://auth.acme-dns.io"},
        follow_redirects=False,
    )
    cred = _reload().dns_provider_credentials[-1]
    assert cred.account_file == ""
    assert decrypt_value(cred.credentials["ACME_DNS_STORAGE_PATH"]) == "/data/mio.json"


def test_a_manual_storage_path_survives_the_multipart_form(authed_client):
    """The browser posts the file part even when the operator picked no
    file; the typed path travels in its own input beside it."""
    from app.config import decrypt_value

    authed_client.post(
        "/dns-providers",
        data={"type": "acmedns", "name": "manuale",
              "ACME_DNS_STORAGE_PATH_manual": "/data/mio.json",
              "ACME_DNS_API_BASE": "https://auth.acme-dns.io"},
        files={"ACME_DNS_STORAGE_PATH": ("", b"", "application/octet-stream")},
        follow_redirects=False,
    )
    cred = _reload().dns_provider_credentials[-1]
    assert cred.account_file == ""
    assert decrypt_value(cred.credentials["ACME_DNS_STORAGE_PATH"]) == "/data/mio.json"


def test_the_upload_survives_the_csrf_middleware(tmp_data_dir, monkeypatch):
    """Production runs with CSRF on, and the middleware parses the multipart
    body itself to find the token. If it did not put the body back, the route
    would read an empty form and the file would vanish between the two —
    which no other test here would catch, since they all run CSRF off."""
    import re

    from app.auth import hash_password
    from app.config import decrypt_value
    from app.main import app
    from app.state import User, create_tables, get_engine

    monkeypatch.setenv("CSRF_DISABLED", "false")
    create_tables()
    with Session(get_engine()) as db:
        db.add(User(username="admin", password_hash=hash_password("a-strong-passphrase"), totp_secret=None))
        db.commit()

    with TestClient(app) as client:
        token = re.search(r'name="csrf-token"\s+content="([^"]+)"',
                          client.get("/login").text).group(1)
        client.post("/auth/login",
                    data={"username": "admin", "password": "a-strong-passphrase",
                          "csrf_token": token},
                    follow_redirects=False)
        token = re.search(r'name="csrf-token"\s+content="([^"]+)"',
                          client.get("/dns-providers/new").text).group(1)
        resp = client.post(
            "/dns-providers",
            data={"type": "acmedns", "name": "megaddns", "csrf_token": token},
            files={"ACME_DNS_STORAGE_PATH": ("acmedns.json",
                                             _account_file("casa.example.com"),
                                             "application/json")},
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text

    cred = _reload().dns_provider_credentials[-1]
    assert json.loads(decrypt_value(cred.account_file))["casa.example.com"]
    assert decrypt_value(cred.credentials["ACME_DNS_API_BASE"]) == \
        "https://acme-dns.example.com"


def test_another_provider_is_untouched_by_any_of_this(authed_client):
    from app.config import decrypt_value

    resp = authed_client.post(
        "/dns-providers",
        data={"type": "cloudflare", "name": "cf", "CF_DNS_API_TOKEN": "tok"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    cred = _reload().dns_provider_credentials[-1]
    assert cred.account_file == ""
    assert decrypt_value(cred.credentials["CF_DNS_API_TOKEN"]) == "tok"
