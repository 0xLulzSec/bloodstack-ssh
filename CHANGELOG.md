# Changelog

## Unreleased

- Stage 2–3 transport/auth/channels (`session.blood`): a working
  SSH client and server profile — `curve25519-sha256` key exchange
  with exchange hash, KDF and rekeying, `chacha20-poly1305@openssh.com`
  encrypted packet cipher (OpenSSH alignment and key split),
  strict-kex sequence handling, host-key verification fail-closed
  on unknown/mismatch/revoked (Ed25519, RSA, ECDSA and host
  certificates), password and Ed25519 publickey authentication
  (unencrypted OpenSSH private-key containers; encrypted ones fail
  closed), and session channels with exec/shell, capped windows,
  data/stderr, exit-status, EOF/close. `examples/` is now a real
  TCP client/server; interop is verified against OpenSSH in both
  directions and wired into `ci-smoke.sh` when OpenSSH is present.
  Merged `main` (Blood 0.0.29 pin, v0.1.1) into `hardening/qc-pass`;
  the pinned `actions/checkout` SHA is kept.

- RSA/ECDSA certificate authorities now verify:
  `verify_host_certificate` accepts Ed25519, RSA
  (`rsa-sha2-256/512`, 2048–8192-bit modulus) and ECDSA
  (`nistp256/384/521`) CAs via new `verify_rsa_signature` /
  `verify_ecdsa_signature` (pure Blood over `std.bigint`;
  security-key CAs still fail closed). Certificate parsing now
  reads critical options / extensions / reserved in
  PROTOCOL.certkeys order — user certificates with extensions
  were previously rejected as carrying an unknown critical
  option. The certificate struct is re-parsed from its blob
  before verification, so forged fields cannot substitute a
  different signed body or validity window.

- Audit fix (breaking): certificates are fully parsed and
  verified — `CertAuthority` now requires a valid host
  certificate (principal, validity window at a caller-supplied
  time via `verify_host_key_at`, Ed25519 CA signature) and never
  fires for an opaque blob, a substring algorithm name, or the CA
  key presented plainly; plain `Mismatch` and `@revoked` (incl.
  revoked CA) win over it. Strict-kex markers are directional
  (`offers_strict_kex_as_client`/`_as_server`,
  `strict_kex_active`, `StrictKexGuard`; wrong-side markers fail
  negotiation; `offers_strict_kex` removed). Negotiation and
  `build_kexinit` enforce an algorithm allowlist floor (no
  `none`/SHA-1/MD5/arcfour/CBC/compression); empty MAC lists are
  accepted for AEAD peers; `negotiated_host_key_matches` binds
  the presented blob to the negotiated algorithm. RSA keys need
  a 2048–8192-bit modulus and `e < n`; ECDSA points are verified
  on-curve and signature `r`/`s` below the order; `ssh-rsa`
  signatures and unknown key algorithms are refused;
  security-key signatures parse flags/counter
  (`build_signature_sk`). `is_key_type`/`is_certificate_algorithm`
  match exact names; `authorized_keys` options are one validated
  field. Version lines count CRLF in the 255 limit and banner
  lines are handled (`parse_version_exchange`);
  `build_disconnect`/`build_service_request` return `Result` and
  refuse out-of-range values; packet block sizes are 8/16/32 only.

## [0.1.1] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.1.0] - 2026-12-31

- Audit fix: `mpint` zero must be the empty string (`[0x00]`
  rejected); RSA `e`/`n` and ECDSA signature `r`/`s` reject
  zero/negative components (RSA also `e < 3`, even modulus;
  ECDSA also over-order-size components); packet decoding
  enforces cipher-block alignment (`try_decode_packet_block` /
  `decode_packet_block` / `encode_packet_block`, 16 for AES,
  8 for ChaCha20-Poly1305); AEAD ciphers negotiate an implicit
  (empty) MAC via `is_aead_cipher`/`cipher_block_size` instead
  of a separately keyed HMAC.

- Priv-sealing (breaking): `Reader.data`/`Reader.pos` are now `priv`
  (bare fields were effectively public); read via `position()` /
  `remaining()`. New `ci-smoke.sh` with a consumer forge probe.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

## 0.1.0

Stage 1: protocol research and the parsing/framing foundation.

- `DESIGN.md`: feasibility assessment for SSH (RFC 4251–4254) in
  pure Blood — the modern algorithm profile
  (`curve25519-sha256` + `ssh-ed25519` +
  `chacha20-poly1305@openssh.com`), standard-library coverage,
  per-primitive implementation notes, protocol traps, and the
  staged route to a transport, authentication and channels.
- Wire layer: strict base64/hex, RFC 4251 types (`string`, `mpint`,
  `name-list`, `boolean`, `uint32`), version-exchange parse/build,
  binary packet framing with streaming decode and length bounds.
- Key exchange: `SSH_MSG_KEXINIT` build/parse, RFC 4253 §7.1
  negotiation with strict-kex marker handling, curve25519 exchange
  message codecs, NEWKEYS, disconnect and service messages.
- Keys: host-key and signature blob parsing (Ed25519, security-key
  Ed25519, RSA, ECDSA; certificates opaque), Ed25519 signature
  verification, OpenSSH SHA256 fingerprints.
- Trust files: `known_hosts` (wildcards, negation, `[host]:port`,
  hashed entries, `@cert-authority`, `@revoked`) with five-way
  verification verdicts, and `authorized_keys` with options.
- SHA-1/HMAC-SHA1 in pure Blood, solely for hashed `known_hosts`.
- 27 tests, including OpenSSH-generated fixtures.
