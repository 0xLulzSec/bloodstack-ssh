# Changelog

## [Unreleased]

## [0.1.2] - 2027-01-02

### Changed

- Workspace toolchain pin moved from Blood 0.0.29 to Blood 0.0.30; package patch version bumped for the 0.0.30 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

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

### Known limitations

- Stage 1 only: this is not yet an SSH client or server. Transport
  encryption, authentication, and channels are later stages in
  `DESIGN.md`; the package opens no sockets, reads no files, and
  handles no secret material. Certificates are parsed as opaque blobs.

Tested with Blood toolchain 0.0.28.
