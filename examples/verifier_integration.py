"""Prepare a candidate key for a separate JWT verifier. No token is verified here."""
from __future__ import annotations

from pyjwkcage import audit_jwks, audit_jwt_header, select_verification_key

from _example_keys import rsa_public_key


def main() -> int:
    # The application chooses the issuer, key source and algorithm independently
    # of the untrusted token. Use a local example key in place of that issuer's JWKS.
    jwks = {"keys": [rsa_public_key()]}
    allowed_algs = ["RS256"]
    header = {"alg": "RS256", "kid": "example-rsa-2026", "typ": "JWT"}

    key_report = audit_jwks(jwks)
    if not key_report.ok:
        raise ValueError(key_report.error_codes)
    header_report = audit_jwt_header(header)
    if not header_report.ok:
        raise ValueError(header_report.error_codes)
    candidate = select_verification_key(jwks, header, allowed_algs=allowed_algs)

    # Hand the original compact JWT and candidate to a separate verifier.
    # Require the configured algorithm, a valid signature, the expected issuer
    # and audience, and valid time claims before using any claims.
    print("Candidate key: {}. Signature and claims still unverified.".format(candidate["kid"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
