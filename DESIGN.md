# Design: SSH in pure Blood

Research notes and feasibility assessment for building SSH (RFC 4251–4254)
support in pure Blood Lang, and the staging plan this package follows.
This document records what the protocol demands at each layer, what the
Blood standard library already provides, what would have to be written
from scratch, and where the honest limits are. It is the map; the code
in this package is stages 1–3 of the route below (stage 4 breadth
remains open).

## What SSH actually is

SSH is four stacked protocols, and a usable client or server needs all
of them working together over one TCP connection:

1. **Transport layer** (RFC 4253) — version-string exchange, binary
   packet framing, algorithm negotiation (`SSH_MSG_KEXINIT`), key
   exchange, then encrypted + integrity-protected packets with
   periodic rekeying.
2. **User authentication** (RFC 4252) — publickey, password,
   keyboard-interactive, hostbased; runs inside the encrypted
   transport, bound to the session id from key exchange.
3. **Connection protocol** (RFC 4254) — multiplexed channels over the
   one connection: session channels (shell, exec, subsystem such as
   SFTP), direct-tcpip (port forwarding), x11, agent forwarding, with
   per-channel flow-control windows.
4. **Key formats and trust files** — the wire encoding of public keys
   and signatures (RFC 4253 §6.6, RFC 8709 for Ed25519), OpenSSH
   private-key files, certificates (`*-cert-v01@openssh.com`), and the
   `known_hosts` / `authorized_keys` file formats that anchor trust.

Layers 2 and 3 are "just" message codecs plus state machines once
layer 1 exists. Layer 1 is where the cryptography lives, and it is
the feasibility question. Layer 4 is parsing and comparison, with no
secret material involved on the verification side.

## The cryptographic bill for a modern connection

A connection to a current OpenSSH server negotiates roughly this set
(preference order as OpenSSH ships it):

| Slot | Modern choice | Primitive needed |
| --- | --- | --- |
| Key exchange | `curve25519-sha256` (also `sntrup761x25519-sha512`, `mlkem768x25519-sha256` on new builds) | X25519 scalar multiplication + SHA-256 (or SHA-512) exchange hash |
| Host key | `ssh-ed25519` (also `rsa-sha2-512`, `ecdsa-sha2-nistp256`) | Ed25519 verify (or RSA / ECDSA verify) over the exchange hash |
| Cipher | `chacha20-poly1305@openssh.com` (also `aes256-gcm@openssh.com`, `aes256-ctr`) | ChaCha20 stream + Poly1305 MAC, or AES + GHASH |
| MAC | implicit with AEAD ciphers; otherwise `hmac-sha2-256` | HMAC-SHA-256 |
| Key derivation | KDF over shared secret `K` and exchange hash `H` | SHA-256 |
| Publickey auth | `ssh-ed25519` | Ed25519 sign over a session-bound blob |
| Private key file | OpenSSH format, `bcrypt` KDF + `aes256-ctr` | bcrypt_pbkdf + AES |

Post-quantum hybrid key exchange is now the default first choice in
recent OpenSSH, but `curve25519-sha256` remains universally offered,
so a client that speaks only that still connects everywhere. The same
holds for `ssh-ed25519` host keys and `chacha20-poly1305@openssh.com`:
all three are near-universal on servers from the last decade. A
minimal modern profile is therefore:

`curve25519-sha256` + `ssh-ed25519` + `chacha20-poly1305@openssh.com`
(+ `none` compression, publickey auth with Ed25519).

That profile is the target. Everything else (RSA, ECDSA, AES modes,
diffie-hellman groups, password auth, certificates, agent protocol,
SFTP) is compatibility breadth added later, in that order of value.

## What the Blood standard library already provides

Probed against toolchain 0.0.28, the relevant surface is:

- `std.crypto.sha256`, `std.crypto.hmac_sha256` — exchange hash, KDF,
  fingerprints, `hmac-sha2-256` MACs: covered.
- `std.crypto.ed25519_public`, `ed25519_sign_bytes`,
  `ed25519_verify_bytes` — `ssh-ed25519` host-key verification and
  publickey authentication signing: covered.
- `std.crypto.ct_eq` — constant-time comparison for MACs and key
  blobs: covered.
- `std.crypto.argon2id`, `std.hash.blake3` — not SSH primitives.
- `std.sys.Random.bytes` — cookies, padding, ephemeral keys: covered.
- `std.sys.Net` / `std.os` TCP — the socket itself: covered.
- Base64 and hex encoders (`std.enc`) — key files and fingerprints:
  covered (decoding is strict enough to warrant an in-package
  canonical check, which stage 1 does).

Also present (probed against the 0.0.28 `std.sig`): X25519,
ChaCha20-Poly1305, AES-GCM, SHA-1 and SHA-384/SHA-512 in
`std.crypto`, and `std.bigint` arbitrary-precision arithmetic.
Not present as direct primitives: RSA, ECDSA, bcrypt — RSA/ECDSA
verification is built in-package over `std.bigint` (below);
bcrypt would be written in pure Blood or not offered.

## Feasibility, primitive by primitive

**SHA-1** (needed only for hashed `known_hosts` entries, HMAC-SHA1
over the hostname) — small, well-specified, no secret input. Pure
Blood implementation is straightforward and testable against RFC 3174
vectors. Stage 1 includes it for exactly this one use. It must never
be used for anything security-bearing beyond that legacy format.

**X25519** — field arithmetic modulo 2^255−19 with a Montgomery
ladder. Pure Blood can express this with 64-bit limbs (the classic
10×26-bit or 5×51-bit radix layouts). The risks are not correctness
— RFC 7748 test vectors settle that — but side channels: the ladder
must be constant-time, which in a high-level language means no
secret-dependent branches or memory access, and trusting the compiler
not to reintroduce them. That is achievable to a reasonable standard
(mask-based conditional swaps, fixed iteration count), with the
honest caveat that it will not match an audited assembly
implementation. Performance is a non-issue: one scalar multiplication
per connection (plus rekeys).

**ChaCha20-Poly1305** (the OpenSSH construction encrypts the packet
length with a separate ChaCha20 stream) — ChaCha20 is adds, xors and
rotations on 32-bit words: easy in pure Blood, naturally
constant-time. Poly1305 needs 130-bit modular multiplication,
expressed with 64-bit limbs (26-bit radix). Both are very doable and
vector-testable (RFC 8439). This is the right first cipher: no
tables, no AES S-box timing exposure.

**AES-GCM / AES-CTR** — AES in pure software invites cache-timing
attacks with table-based implementations; a bitsliced implementation
avoids that but is a bigger lift. Deferred: ChaCha20-Poly1305 covers
modern servers, so AES is compatibility breadth, not a blocker.

**SHA-512** — needed for `curve25519-sha256`? No: that profile is
SHA-256 throughout. The toolchain's `std.crypto` does provide
SHA-384/SHA-512 (probed on 0.0.28), and stage 1 now uses them for
`rsa-sha2-512` and ECDSA P-384/P-521 certificate verification;
`diffie-hellman-group18-sha512` and the PQ hybrids' hash remain
transport-stage work.

**RSA verify / ECDSA verify** — implemented in stage 1 over
`std.bigint` (probed on toolchain 0.0.28: `mul`/`rem`/`parse_radix`
plus `std.crypto` SHA-256/384/512): RSA PKCS#1 v1.5 for
`rsa-sha2-256/512` with the full encoded message reconstructed and
compared via `ct_eq`, and ECDSA P-256/P-384/P-521 with Jacobian
point arithmetic and Fermat inverses. All inputs are public data;
key components and signature shapes are re-validated inside the
verifiers and sizes capped (RSA 2048–8192-bit modulus, exponent at
most 33 bits) before any arithmetic. This covers RSA/ECDSA host
keys and certificate authorities; security-key signatures, whose
signed-data construction differs, still fail closed.

**bcrypt_pbkdf + AES-CTR** for encrypted OpenSSH private keys — the
heaviest lift on the list (Blowfish EksBlowfish key schedule). An
unencrypted-key or agent-held-key story comes first; passphrase-
protected key files are a later stage. Note the asymmetry: parsing
the OpenSSH private-key *container* is easy; decrypting it is the
work.

**Certificates** (`ssh-ed25519-cert-v01@openssh.com` and friends) —
parsing and host-certificate verification are stage 1: fields,
principals, validity window, critical options (unknown ones
refused), and the CA signature over the cert body for Ed25519, RSA
and ECDSA CAs, with the CA key from a `@cert-authority`
known_hosts entry. User-certificate verification policy (a
`verify_user_certificate` analogue) and security-key CAs remain
open.

## Protocol traps worth naming early

- **Packet length is encrypted, payload is not framed in clear.**
  With ChaCha20-Poly1305 the 4-byte length is encrypted under a
  separate key stream, so the receiver decrypts the length first,
  sanity-checks it against a maximum (OpenSSH uses 256 KiB), then
  reads the rest. A decoder that trusts an unchecked length is a
  memory-exhaustion hole; stage 1's framing enforces bounds before
  any allocation sized by the peer.
- **The exchange hash binds everything.** `H` covers both version
  strings, both KEXINIT payloads, the host key blob, both ephemeral
  public keys and the shared secret. Any byte-level deviation in
  re-serialising those inputs (rather than hashing the exact wire
  bytes) silently breaks host-key signature verification — or worse,
  verifies against the wrong transcript. Stage 1 therefore keeps raw
  payloads intact and parses without re-encoding.
- **Negotiation is client-preference, first match wins** (RFC 4253
  §7.1), per category, with the `first_kex_packet_follows` guess
  mechanism that can require discarding a guessed packet. Getting
  the choice rule backwards produces connections that work against
  one server and fail against another.
- **Strict key exchange** (`kex-strict-c-v00@openssh.com`, the
  Terrapin countermeasure): sequence numbers reset after NEWKEYS and
  unexpected messages during initial kex abort the connection. A new
  implementation should implement strict kex from the start rather
  than retrofit it; it is mostly discipline about message ordering,
  which the state machine must have anyway.
- **Rekeying** by time and by volume (OpenSSH defaults: 1 GiB / 1 h
  class limits) must be part of the transport loop, not an
  afterthought, or long-lived connections die against servers that
  enforce it.
- **Channel windows** are 32-bit and wrap-adjacent arithmetic bugs
  stall transfers; flow control needs care but no cryptography.
- **`known_hosts` matching is exact about ports**: a plain hostname
  pattern matches only the default port, `[host]:port` matches only
  that port (verified against `ssh-keygen -F`), hashed entries hash
  the same string forms, and `@revoked` must win over a plain match
  for the same key. Stage 1 implements and tests these rules.
- **Fail closed on parse.** Every length prefix is checked against
  the remaining input, name-lists are charset-validated, base64 must
  be canonical, and a key blob whose embedded algorithm disagrees
  with the file's key-type field is refused. SSH parsers have a long
  CVE history; the defence is boring strictness.

## Staging plan

**Stage 1 — this package (pure parsing, framing, verification
inputs).** Version-string parse/build; binary packet framing
encode/decode with bounds; wire types (`string`, `mpint`,
`name-list`, `boolean`, `uint32`); `SSH_MSG_KEXINIT` build/parse and
RFC 4253 §7.1 negotiation; curve25519 key-exchange message codecs
(`SSH_MSG_KEX_ECDH_INIT` / `REPLY`); host-key and signature blob
parsing for Ed25519, RSA and ECDSA shapes; OpenSSH SHA256
fingerprints; `known_hosts` parsing (plain, wildcard, negated,
`[host]:port`, hashed, `@cert-authority`, `@revoked`) with host-key
verification verdicts; `authorized_keys` parsing including the
options field; SHA-1/HMAC-SHA1 solely for hashed host entries. No
sockets, no secret material, no claim of a working client — these
are the verified building blocks the transport will stand on, each
pinned by tests against RFC examples and real OpenSSH-generated
fixtures.

**Stage 2 — transport. Done.** curve25519-sha256 over
`std.crypto.x25519_shared` (low-order points refused by the std
primitive and re-checked), exchange hash and RFC 4253 §7.2 KDF,
`chacha20-poly1305@openssh.com` packet cipher over
`std.crypto.chacha20_xor_into` / `poly1305_mac` (header key is the
second half of the 64-byte derived key, nonce is the sequence
number as a 64-bit big-endian integer, and — the trap that cost a
debugging round against real `sshd` — `packet_length` itself is a
multiple of 8, the length field not counted), NEWKEYS with
strict-kex sequence reset, rekey packet/byte caps with
session-id-preserving re-exchange, and host-key verification
fail-closed on unknown/mismatch/revoked. Exit criterion met
against OpenSSH 10.0 `sshd`: key exchange, host key verified
against a pinned `known_hosts` entry, encrypted service-request
traffic.

**Stage 3 — authentication and channels. Done.** Publickey auth
with an Ed25519 key (unencrypted OpenSSH private-key container
parsing; encrypted containers fail closed), password auth,
server-side verification against `authorized_keys` with an
attempt cap, session channel open/confirm/failure, exec/shell,
window management with caps in both directions, data/stderr,
exit-status, EOF/close, channel count cap. Exit criterion met in
both directions: this client runs `echo` on a real `sshd` and
streams its output and exit status; the OpenSSH `ssh` client
authenticates to this server and runs an exec request. Password
auth is exercised client↔server in-package; wrong-password and
wrong-host-key refusal are covered in `ci-smoke.sh`.

**Stage 4 — breadth (open).** Keyboard-interactive auth, SFTP
subsystem, direct-tcpip/agent/X11 forwarding, RSA/ECDSA signing
(verification already works, including host certificates),
encrypted private keys (`bcrypt_pbkdf`), security-key signing and
host keys, user-certificate policy, PQ hybrid key exchange, AES
ciphers, compression. Ordered by demand, each behind the same
fail-closed parsing discipline; until then each is refused at
negotiation or parse time.

## Security posture

- Unaudited. Stages 2–3 handle secrets (ephemeral and session
  keys, Ed25519 seeds, passwords) as plain byte vectors without
  zeroization of caller copies; the constant-time caveats above
  apply in full. MAC and password comparison use `std.crypto.ct_eq`.
- Nothing in the library opens a socket or reads a file; callers own
  I/O and supply exact wire bytes. The example program owns TCP,
  files and randomness, with stall timeouts and buffer caps.
- Verification verdicts are explicit values (`Match`, `Mismatch`,
  `Unknown`, `Revoked`, `CertAuthority`), never booleans that could
  collapse "unknown host" and "key changed" into one answer.
- Algorithms outside the implemented profile are refused at
  negotiation time by simply not being offered; there is no fallback
  to weaker suites (`diffie-hellman-group1`, CBC ciphers, `ssh-rsa`
  SHA-1 signatures) at any stage.
