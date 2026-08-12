from app.ms365.graph import generate_cert


def test_generate_cert_returns_three_parts():
    cert_pem, key_pem, thumbprint = generate_cert("test-app")
    assert cert_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert key_pem.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert len(thumbprint) == 40
    assert all(c in "0123456789ABCDEF" for c in thumbprint)


def test_generate_cert_4096_key():
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    _, key_pem, _ = generate_cert("test-app")
    key = load_pem_private_key(key_pem.encode(), password=None)
    assert key.key_size == 4096


def test_generate_cert_20_year_validity():
    from cryptography import x509
    cert_pem, _, _ = generate_cert("test-app", years=20)
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    delta = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert delta.days >= 365 * 20 - 1


def test_generate_cert_cn_matches_display_name():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    cert_pem, _, _ = generate_cert("my-app-name")
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "my-app-name"
