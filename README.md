# bloodstack-ssh

SSH in **pure Blood Lang**: the version exchange, binary packet
framing, key-exchange negotiation, host-key and signature parsing,
`known_hosts` / `authorized_keys` verification — and, since stage
2–3, a working encrypted transport, user authentication and
session channels for one modern profile:

`curve25519-sha256` + `chacha20-poly1305@openssh.com` + `none`
compression, strict kex, Ed25519 publickey or password auth,
session channel with exec/shell, window flow control and
exit-status. Both client and server sides are implemented as pure
functions over byte vectors (callers own sockets and randomness);
`examples/` wires them to TCP. Interoperability is exercised
against OpenSSH in both directions: this client runs a command on
a real `sshd`, and the OpenSSH `ssh` client runs a command on this
server (see `ci-smoke.sh`, which runs the interop checks when
OpenSSH is present).

Anything outside the profile is refused, never negotiated down.
The client refuses unknown, mismatched and revoked host keys —
there is no trust-on-first-use path; pin the key in `known_hosts`
first. See [DESIGN.md](DESIGN.md) for the layer-by-layer route and
the remaining stage 4 breadth.

## Install

No release tag exists yet for this package (local development version 0.1.0), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as a path dependency in `package.blood`:

```blood
Dep { name: "bloodstack_ssh", source: .Path { path: "../bloodstack-ssh" }, caps: [] }
```

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../bloodstack-ssh` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "bloodstack-ssh"]
    toolchain: "0.0.29"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `bloodstack-ssh/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.

## Quick start

```blood
namespace app

pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    // Frame a KEXINIT payload as a binary packet and decode it back.
    let cookie = match bloodstack_ssh.hex_decode(
        "000102030405060708090a0b0c0d0e0f") {
        .Ok(v) => v, .Err(_) => Vec.new<u8>(),
    }
    let client = bloodstack_ssh.default_kexinit(cookie)
    let payload = match bloodstack_ssh.build_kexinit(client) {
        .Ok(v) => v, .Err(_) => Vec.new<u8>(),
    }
    let pad_len = bloodstack_ssh.padding_len_for(payload.len(), 8)
    let padding = Vec.new<u8>()
    let i: u64 = 0
    loop {
        if i >= pad_len { break }
        padding.push(0) // random bytes in a live connection
        i = i + 1
    }
    let packet = match bloodstack_ssh.encode_packet(payload, padding) {
        .Ok(v) => v, .Err(_) => Vec.new<u8>(),
    }
    let decoded = bloodstack_ssh.try_decode_packet(packet)
    std.sys.Stdio.write_out(
        "packet ${packet.len()} bytes, state ${decoded.state}\n")?
}
```

## What is implemented

**Wire layer** (`wire.blood`)
- Strict canonical base64 and hex codecs.
- A bounds-checked `Reader` and append-style writers for the RFC 4251
  types: `byte`, `boolean`, `uint32`, `string`, `mpint` (canonical
  minimal two's complement, with `u64`/`i64` conversion) and
  `name-list` (charset-validated).
- Version exchange: parse and build `SSH-2.0-...` identification
  lines, refusing SSH-1 and over-long or malformed lines.
- Binary packet framing (RFC 4253 §6): encode with caller-supplied
  padding, exact decode, and a streaming decoder that reports
  need-more / ok / error and refuses out-of-bounds length headers
  immediately instead of buffering towards them.

**Key exchange** (`kex.blood`)
- `SSH_MSG_KEXINIT` build/parse with all ten name-lists, the
  `first_kex_packet_follows` flag and reserved-field checking.
- Negotiation per RFC 4253 §7.1: first algorithm on the client's
  list that the server also offers, per category, subject to a
  hard allowlist floor — weak or `none` algorithms
  (`diffie-hellman-group1-sha1`, `ssh-rsa` host keys, `arcfour`,
  `hmac-md5`, compression other than `none`, …) are never
  selected, and `build_kexinit` refuses to offer them. Strict-kex
  markers are directional (`offers_strict_kex_as_client` /
  `offers_strict_kex_as_server`); a wrong-side marker fails
  negotiation, and `StrictKexGuard` enforces the initial-kex
  message restriction and sequence-number reset after NEWKEYS.
- A default client profile targeting modern servers:
  `curve25519-sha256`, `ssh-ed25519` host keys,
  `chacha20-poly1305@openssh.com`, `hmac-sha2-256`, no compression,
  strict kex signalled. No weaker suites are offered.
- curve25519 exchange message codecs (`SSH_MSG_KEX_ECDH_INIT` /
  `REPLY`, RFC 8731), NEWKEYS, and the generic transport messages
  (disconnect, service request/accept).

**Keys and trust files** (`keys.blood`, `sha1.blood`)
- Host-key blob parsing for `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`,
  `ssh-rsa` (2048–8192-bit modulus, `3 <= e < n`) and
  `ecdsa-sha2-nistp256/384/521` (point verified on the curve), each
  field-checked and required to end exactly. Unrecognised
  algorithms — including `rsa-sha2-*` presented as a key blob —
  are refused.
- OpenSSH certificates (`*-cert-v01@openssh.com`) are parsed in
  full: nonce, key fields, serial, type, key id, principals,
  validity window, critical options (unknown ones refused),
  extensions, signing key and signature.
  `verify_host_certificate` checks host type, principal,
  validity at a caller-supplied time, and the CA signature
  (Ed25519, RSA `rsa-sha2-256/512`, and ECDSA
  `nistp256/384/521` CAs; security-key and other CA types fail
  closed).
- Signature blob parsing (ECDSA `r`/`s` below the curve order,
  RSA length bounds, security-key flags/counter; `ssh-rsa`
  SHA-1 signatures refused) and signature verification over
  caller-supplied data: Ed25519, RSA PKCS#1 v1.5
  (`verify_rsa_signature`, full encoded-message reconstruction
  compared in constant time), and ECDSA (`verify_ecdsa_signature`,
  Jacobian point arithmetic over `std.bigint`).
- OpenSSH SHA256 fingerprints (`SHA256:...`, padding stripped) and
  fingerprint matching.
- `known_hosts` parsing: plain hosts, comma lists, `*`/`?` wildcards,
  `!` negation, `[host]:port`, hashed `|1|salt|hash` entries
  (HMAC-SHA1, implemented in pure Blood for this one legacy format),
  `@cert-authority` and `@revoked` markers, comments.
- Host-key verification with explicit verdicts — `Match`,
  `Mismatch` (key changed), `Unknown` (first contact), `Revoked`,
  `CertAuthority` — where revocation wins over everything, a plain
  mismatch wins over a certificate, and `CertAuthority` is
  returned only by `verify_host_key_at` for a certificate that
  fully validates at the supplied time under a matching
  `@cert-authority` entry. A plain pattern covers only port 22
  while `[host]:port` covers only that port.
- `authorized_keys` parsing with the options field validated
  against the known OpenSSH option names (unknown options and
  unquoted spaces in option values are refused) and returned
  verbatim for the caller to enforce.

**Transport, auth and channels** (`session.blood`)
- curve25519 key exchange with the RFC 4253 exchange hash and key
  derivation; host-key signature verification for Ed25519,
  `rsa-sha2-256/512`, ECDSA `nistp256/384/521` and host
  certificates of those types (security-key host keys fail
  closed), bound to a `known_hosts` verdict of `Match` or
  `CertAuthority` only.
- `chacha20-poly1305@openssh.com` packet cipher: encrypted length
  bounds-checked before buffering, Poly1305 tag verified in
  constant time before plaintext is released or the sequence
  number advances, OpenSSH packet-length alignment, rekey
  packet/byte caps (rekeying keeps the session id).
- User authentication: `none`, password and Ed25519 publickey
  (query and signed, session-bound signature), unencrypted
  OpenSSH private-key container parsing (encrypted containers
  fail closed), server-side verification against
  `authorized_keys` (options-bearing entries fail closed) and an
  attempt cap. Keyboard-interactive, hostbased and
  password-change are refused.
- Connection protocol: session channel open/confirm/failure,
  exec/shell/exit-status requests, data and stderr extended data,
  window adjust with capped windows in both directions, EOF and
  close, and a connection-wide channel count cap. Other channel
  types (direct-tcpip, x11, agent) and request types (pty, env,
  subsystem/SFTP, forwarding) are refused.

Every parser fails closed: truncated input, lengths beyond the
remaining bytes, non-canonical base64 or mpints, a key blob whose
embedded algorithm disagrees with the file's key-type field, and
trailing bytes all return `.Err` with a reason.

## Example client and server

```bash
cd examples
# client: run a command on a real sshd (key pinned in known_hosts)
blood run -- client 127.0.0.1 22 alice ~/.ssh/id_ed25519 \
    ~/.ssh/known_hosts "echo hello"
# password auth instead: BLOOD_SSH_PASSWORD=... blood run -- client \
#     127.0.0.1 22 alice - ~/.ssh/known_hosts "echo hello"
# server: one connection; exec is answered with a canned line,
# not executed — an interop demo, not a shell
blood run -- server 2222 host_key authorized_keys alice
```

## Scope boundary

Stage 4 breadth is not implemented: no SFTP subsystem, port/agent/
X11 forwarding, keyboard-interactive or hostbased auth, RSA/ECDSA
signing (verification only), encrypted private keys
(`bcrypt_pbkdf`), security-key signing or host keys, PQ hybrid key
exchange, AES ciphers, or compression. Each is refused at
negotiation or parse time rather than half-handled. The library
itself opens no sockets and reads no files; the example owns I/O.

## Tests

```bash
blood test .
```

50 tests cover RFC 4251 mpint examples, RFC 3174 / RFC 2202 hash
vectors, packet framing bytes and refusal cases, KEXINIT round-trip
and negotiation preference, trust-file behaviour against fixtures
generated with OpenSSH tooling, RFC 7748 curve25519 vectors,
packet-cipher tamper/rekey refusal, RSA/ECDSA host-signature
fixtures, a full in-memory mock handshake with auth and channel
exec, host-key fail-closed cases (unknown/mismatch/revoked/
tampered transcript), auth replay and attempt caps, channel
window/packet caps, private-key container refusal, and rekeying.
`bash ci-smoke.sh` additionally runs the suite, a consumer
priv-sealing probe, and — when OpenSSH is installed — live interop
in both directions plus wrong-host-key and wrong-password
refusal.

## Security posture

Unaudited. Secret material (ephemeral keys, session keys, Ed25519
seeds, passwords) is handled in memory as plain byte vectors; the
package does not zeroize caller copies. SHA-1 appears
only inside hashed `known_hosts` checking, where the input is a
hostname; fingerprints and all future transcript hashing use SHA-256.
Algorithms outside the implemented profile are refused by never
being offered.

## License

MIT. See [LICENSE](LICENSE).
