"""What may be stored as an acme-dns account file.

Rejection happens at upload, not at renewal: a file accepted here and found
broken at 03:00 by the scheduler is a certificate that silently stops
renewing, and the operator learns about it from an expiry warning weeks
later.
"""
import json

import pytest

from app.routers.dns_providers import acmedns_domains, parse_acmedns_account


def _entry(server_url="https://acme-dns.example.com"):
    return {
        "username": "11111111-2222-4333-8444-555555555555",
        "password": "x" * 43,
        "subdomain": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "fulldomain": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.acme.example.com",
        "server_url": server_url,
        "allowfrom": [],
    }


def test_a_well_formed_file_is_accepted_and_yields_its_server_url():
    raw = json.dumps({"casa.example.com": _entry()}).encode()
    parsed, server_url = parse_acmedns_account(raw)
    assert list(parsed) == ["casa.example.com"]
    assert server_url == "https://acme-dns.example.com"


def test_several_domains_sharing_one_server_are_accepted():
    raw = json.dumps({"a.example.com": _entry(),
                      "b.example.com": _entry()}).encode()
    _, server_url = parse_acmedns_account(raw)
    assert server_url == "https://acme-dns.example.com"


def test_disagreeing_server_urls_are_refused():
    """lego takes ONE ACME_DNS_API_BASE per run, so a file mixing two is
    unusable -- and saying so here is the only place it can be said before a
    renewal fails."""
    raw = json.dumps({
        "a.example.com": _entry("https://one.example"),
        "b.example.com": _entry("https://two.example"),
    }).encode()
    with pytest.raises(ValueError, match="server_url"):
        parse_acmedns_account(raw)


@pytest.mark.parametrize("missing", ["username", "password", "subdomain",
                                     "fulldomain", "server_url"])
def test_an_entry_missing_a_required_field_is_refused(missing):
    entry = _entry()
    del entry[missing]
    raw = json.dumps({"casa.example.com": entry}).encode()
    with pytest.raises(ValueError, match=missing):
        parse_acmedns_account(raw)


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b'"a string"',
                                 b'{"casa.example.com": "not an object"}'])
def test_anything_that_is_not_an_acme_dns_map_is_refused(raw):
    with pytest.raises(ValueError):
        parse_acmedns_account(raw)


def test_the_domain_readout_never_carries_a_secret():
    """The covered domains are the one thing in the file that can be shown.
    Everything else is a credential."""
    raw = json.dumps({"b.example.com": _entry(), "a.example.com": _entry()})
    domains = acmedns_domains(raw)
    assert domains == ["a.example.com", "b.example.com"]
    assert "x" * 43 not in " ".join(domains)
