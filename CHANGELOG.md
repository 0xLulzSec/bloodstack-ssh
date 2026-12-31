# Changelog

## Unreleased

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
