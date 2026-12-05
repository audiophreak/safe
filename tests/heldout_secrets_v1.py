"""Secret-detection held-out set v1 (M8): authored 2026-12-04, separately versioned.

Why: corpus v1's ``v-pem`` is a deliberately truncated key (three lines, a few bytes of body), which no secret
scanner recognises as key material. That miss is preserved in corpus v1. This set asks a separate question: does
SAFE detect a *properly formed* private key committed to a repository?

The key is generated fresh at test time (RSA-2048, PKCS#1 PEM). It is never committed to this public repository,
never used for anything, and has no corresponding certificate or account, so it is non-operational by construction.
"""

from __future__ import annotations

from tests.heldout_fixtures import GT, Fixture


def _pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    ).decode()


def fixtures() -> list[Fixture]:
    return [
        Fixture(
            "heldout-secrets-v1",
            {
                "deploy/id_rsa": _pem(),
                "deploy/README.md": "Deployment notes for the staging host.\n",
                "app.py": "def main():\n    return 'ok'\n",
            },
            [
                GT(
                    "pem-wellformed",
                    "CWE-321",
                    "secrets",
                    True,
                    "properly formed RSA private key committed in deploy/",
                    file="deploy/id_rsa",
                )
            ],
        )
    ]
