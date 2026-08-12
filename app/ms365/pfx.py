import subprocess
import tempfile
from pathlib import Path


def generate_legacy_pfx(cert_pem: str, key_pem: str, output_path: Path) -> None:
    """
    Create a PKCS#12 PFX with legacy SHA1/3DES algorithms required by lego's Go SDK.
    The PFX is written to output_path with no password.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cert_file = tmp / "cert.pem"
        key_file = tmp / "key.pem"
        cert_file.write_text(cert_pem)
        key_file.write_text(key_pem)
        result = subprocess.run(
            [
                "openssl", "pkcs12", "-export",
                "-out", str(output_path),
                "-inkey", str(key_file),
                "-in", str(cert_file),
                "-keypbe", "PBE-SHA1-3DES",
                "-certpbe", "PBE-SHA1-3DES",
                "-macalg", "SHA1",
                "-passout", "pass:",
            ],
            capture_output=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(f"openssl pkcs12 failed: {result.stderr.decode()}")
