# Changelog

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Made the RSA modulus in the README quick-start example valid.

## 1.1.0

- A thumbprint shaped `kid` that holds `--` by chance is accepted, so it no longer fails its whole key set.
- `jku` and `x5u` hosts are read as IPv4 when the last label is a number. Names such as `abc.de` pass; names that end in a number are refused.
- `audit_jwks` and `select_verification_key` no longer refuse a key set because it also publishes an encryption key (`use: enc`). Encryption keys are still never selected for verification.
- Add `scripts/check_cli.py`, a standard-library-only CLI smoke test that CI now runs instead of inline shell logic.

## 1.0.0

Initial release.

- Strict RFC 7517 JWK and JWKS parsing and auditing.
- RFC 7518 algorithm family, key size, curve, key use and key operation policy checks.
- RFC 7638 SHA-256 thumbprints.
- JWS and JWE header firewall checks for key injection, remote key references, unsafe key identifiers and weak algorithms.
- Offline HTTPS endpoint policy checks for remote key references.
- Command line interface and runnable examples.
