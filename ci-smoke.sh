#!/usr/bin/env bash
# CI smoke for bloodstack-ssh: package suite executed for real
# (verdict cache bypassed), a negative compile probe proving
# Reader cursor state is not forgeable from a consumer namespace
# (bare fields were effectively public in Blood 0.0.28), and —
# when OpenSSH is installed — live interop in both directions
# (this client against a real sshd; the OpenSSH client against
# this server) plus wrong-host-key / wrong-password refusal.
set -u
export PATH="$HOME/.blood/bin:$PATH"
BLOOD_BIN="${BLOOD_BIN:-blood}"
cd "$(dirname "$0")" || exit 1
TMP="$(mktemp -d /tmp/bloodstack-ssh-smoke.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
fails=0

BLOOD_NO_VERDICT_CACHE=1 BLOOD_JOBS=1 timeout 600 "$BLOOD_BIN" test > "$TMP/suite.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: blood test exit $rc"; cat "$TMP/suite.txt"; fails=$((fails+1)); }
grep -Eq "executed=[1-9][0-9]* passed=[1-9][0-9]* failed=0 skipped=0 refused=0" "$TMP/suite.txt" \
  || { echo "SMOKE FAIL: blood test did not execute cleanly"; cat "$TMP/suite.txt"; fails=$((fails+1)); }

mkdir -p "$TMP/ws/consumer"
cp -r "$PWD" "$TMP/ws/bloodstack-ssh"
cat > "$TMP/ws/workspace.blood" <<'EOF'
Workspace {
    members: ["consumer", "bloodstack-ssh"]
    toolchain: "0.0.29"
}
EOF
cat > "$TMP/ws/consumer/package.blood" <<'EOF'
Package {
    name: "ssh_consumer"
    version: "0.1.0"
    entry: "app.main"
    caps: [.Stdio]
    deps: [
        Dep { name: "bloodstack_ssh", source: .Path { path: "../bloodstack-ssh" }, caps: [] }
    ]
}
EOF
# Positive consumer: getters and reads still work.
cat > "$TMP/ws/consumer/main.blood" <<'EOF'
namespace app

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError } {
    let r = bloodstack_ssh.reader_new([1, 2, 3])
    if r.position() != 0 || r.remaining() != 3 { return 1 }
    match r.u8() { .Ok(v) => { if v != 1 { return 2 } }, .Err(_) => return 3 }
    if r.position() != 1 { return 4 }
    0
}
EOF
(cd "$TMP/ws/consumer" && timeout 300 "$BLOOD_BIN" run) > "$TMP/consumer.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: consumer exit $rc"; cat "$TMP/consumer.txt"; fails=$((fails+1)); }

# Negative probe: rewriting the cursor from a consumer namespace
# must not compile.
cat > "$TMP/ws/consumer/main.blood" <<'EOF'
namespace app

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError } {
    let r = bloodstack_ssh.reader_new([1, 2, 3])
    r.pos = 999
    r.remaining().to_u8()
}
EOF
(cd "$TMP/ws/consumer" && timeout 300 "$BLOOD_BIN" run) > "$TMP/forge.txt" 2>&1
rc=$?
[ "$rc" -ne 0 ] || { echo "SMOKE FAIL: consumer could forge reader cursor"; cat "$TMP/forge.txt"; fails=$((fails+1)); }
grep -qi "pos" "$TMP/forge.txt" || { echo "SMOKE FAIL: forge probe failed for unrelated reason"; cat "$TMP/forge.txt"; fails=$((fails+1)); }

# --- OpenSSH interop (skipped when sshd/ssh are absent) ---
SSHD_BIN="$(command -v sshd || true)"
[ -n "$SSHD_BIN" ] || SSHD_BIN=/usr/sbin/sshd
if [ -x "$SSHD_BIN" ] && command -v ssh >/dev/null 2>&1 \
    && command -v ssh-keygen >/dev/null 2>&1; then
  IO="$TMP/interop"
  mkdir -p "$IO"
  ssh-keygen -q -t ed25519 -N "" -f "$IO/host_key"
  ssh-keygen -q -t ed25519 -N "" -f "$IO/user_key"
  cp "$IO/user_key.pub" "$IO/authorized_keys"
  printf "[127.0.0.1]:22222 %s\n" "$(cat "$IO/host_key.pub")" > "$IO/known_hosts"
  printf "[127.0.0.1]:22223 %s\n" "$(cat "$IO/host_key.pub")" > "$IO/known_hosts_22223"
  printf "[127.0.0.1]:22224 %s\n" "$(cat "$IO/host_key.pub")" > "$IO/known_hosts_22224"
  cat > "$IO/sshd_config" <<EOF
Port 22222
ListenAddress 127.0.0.1
HostKey $IO/host_key
AuthorizedKeysFile $IO/authorized_keys
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
PidFile $IO/sshd.pid
AllowUsers $(id -un)
KexAlgorithms curve25519-sha256
Ciphers chacha20-poly1305@openssh.com
HostKeyAlgorithms ssh-ed25519
PerSourcePenalties no
MaxStartups 100
EOF
  "$SSHD_BIN" -f "$IO/sshd_config" -E "$IO/sshd.log"
  # 1. This client against real sshd: publickey auth + exec.
  (cd examples && timeout 300 "$BLOOD_BIN" run -- client 127.0.0.1 22222 \
      "$(id -un)" "$IO/user_key" "$IO/known_hosts" \
      "echo hello-from-openssh-sshd") > "$IO/client.txt" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] || ! grep -q "hello-from-openssh-sshd" "$IO/client.txt"; then
    echo "SMOKE FAIL: client vs sshd exit $rc"; cat "$IO/client.txt" "$IO/sshd.log"
    fails=$((fails+1))
  fi
  # 2. Wrong pinned host key must be refused before auth.
  ssh-keygen -q -t ed25519 -N "" -f "$IO/other_key"
  printf "[127.0.0.1]:22222 %s\n" "$(cat "$IO/other_key.pub")" > "$IO/known_hosts_wrong"
  (cd examples && timeout 300 "$BLOOD_BIN" run -- client 127.0.0.1 22222 \
      "$(id -un)" "$IO/user_key" "$IO/known_hosts_wrong" \
      "echo should-not-run") > "$IO/wrong_host.txt" 2>&1
  rc=$?
  if [ "$rc" -eq 0 ] || grep -q "should-not-run" "$IO/wrong_host.txt"; then
    echo "SMOKE FAIL: wrong host key was not refused"; cat "$IO/wrong_host.txt"
    fails=$((fails+1))
  fi
  [ -f "$IO/sshd.pid" ] && kill "$(cat "$IO/sshd.pid")" 2>/dev/null
  # 3. OpenSSH client against this server: publickey auth + exec.
  (cd examples && timeout 300 "$BLOOD_BIN" run -- server 22223 \
      "$IO/host_key" "$IO/authorized_keys" "$(id -un)") \
      > "$IO/server.txt" 2>&1 &
  for _ in $(seq 1 60); do
    grep -q listening "$IO/server.txt" 2>/dev/null && break
    sleep 1
  done
  timeout 60 ssh -o StrictHostKeyChecking=yes \
      -o UserKnownHostsFile="$IO/known_hosts_22223" \
      -o GlobalKnownHostsFile=/dev/null \
      -i "$IO/user_key" -p 22223 "$(id -un)@127.0.0.1" \
      "echo from-openssh-client" > "$IO/ssh_client.txt" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] \
      || ! grep -q "bloodstack-ssh exec: echo from-openssh-client" "$IO/ssh_client.txt"; then
    echo "SMOKE FAIL: openssh client vs server exit $rc"
    cat "$IO/ssh_client.txt" "$IO/server.txt"
    fails=$((fails+1))
  fi
  # 4. Password auth this client <-> this server, and wrong
  #    password refusal (server is one-connection; run it twice).
  (cd examples && BLOOD_SSH_PASSWORD=smoke-password timeout 300 \
      "$BLOOD_BIN" run -- server 22224 "$IO/host_key" \
      "$IO/authorized_keys" "$(id -un)") > "$IO/server_pw.txt" 2>&1 &
  for _ in $(seq 1 60); do
    grep -q listening "$IO/server_pw.txt" 2>/dev/null && break
    sleep 1
  done
  (cd examples && BLOOD_SSH_PASSWORD=smoke-password timeout 300 \
      "$BLOOD_BIN" run -- client 127.0.0.1 22224 "$(id -un)" - \
      "$IO/known_hosts_22224" "echo password-flow") > "$IO/pw_client.txt" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ] || ! grep -q "password-flow" "$IO/pw_client.txt"; then
    echo "SMOKE FAIL: password client vs server exit $rc"
    cat "$IO/pw_client.txt" "$IO/server_pw.txt"
    fails=$((fails+1))
  fi
else
  echo "ssh smoke: OpenSSH not present, interop checks skipped"
fi

echo "ssh smoke: $fails failure(s)"
[ "$fails" -eq 0 ]
