# Changelog

## 1.1.4 - 2027-01-02

- The README shows which options must be passed by name, such as `allowed_algs=` of `select_verification_key`.
- The link to the verifier example works on the PyPI page.

## 1.1.3 - 2026-12-29

- `pyjwkcage audit-jwks --max-keys` with a number outside 1 to 1000 is refused as a usage error with exit code 2. Before, it looked like a refused key set, with exit code 1.
- The README shows how to hand the selected key to a JWT verifier, and CI runs that example. Contributed by @KaranDev316.
- The package names its license as SPDX and includes the MIT license file. Contributed by @KaranDev316.

## 1.1.2 - 2026-12-24

- Security: Ed25519 and Ed448 public keys of small order, or with a non-canonical encoding, are refused. Anyone can forge a signature that verifies under a small-order key.
- Security: an `oct` key whose `alg` is a list or an object gives a finding and no longer raises `TypeError`. A token header could trigger this through `epk`.
- `priv`, the private key member of RFC 9964, counts as private material: it is reported in public keys and removed by `strip_private_material`.
- A `jku` or `x5u` port with digits outside ASCII is refused.
- The README says what the URL audit, the `x5c` check and the RSA modulus check do not cover.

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
