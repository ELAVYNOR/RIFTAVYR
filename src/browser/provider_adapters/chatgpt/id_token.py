import base64
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from browser.authentication.oauth_client import validate_claims
from browser.contracts.errors import OAuthValidationError


def _decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify_id_token(
    token: str,
    jwks: Mapping[str, Any],
    *,
    issuer: str,
    audience: str,
    nonce: str,
    now: datetime,
) -> dict[str, Any]:
    try:
        head, body, signature = token.split(".")
        header = json.loads(_decode(head))
        if header["alg"] != "RS256":
            raise OAuthValidationError("Unsupported ID token algorithm")
        key = next(k for k in jwks["keys"] if k["kid"] == header["kid"] and k["kty"] == "RSA")
        public = rsa.RSAPublicNumbers(
            int.from_bytes(_decode(key["e"]), "big"), int.from_bytes(_decode(key["n"]), "big")
        ).public_key()
        public.verify(
            _decode(signature), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        claims = json.loads(_decode(body))
    except (ValueError, KeyError, TypeError, StopIteration, InvalidSignature):
        raise OAuthValidationError("ID token validation failed") from None
    validate_claims(claims, issuer=issuer, audience=audience, nonce=nonce, now=now)
    if not claims.get("sub"):
        raise OAuthValidationError("ID token has no subject")
    return dict(claims)
