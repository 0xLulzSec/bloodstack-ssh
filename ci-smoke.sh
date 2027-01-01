#!/usr/bin/env bash
# CI smoke for bloodstack-ssh: package suite executed for real
# (verdict cache bypassed), plus a negative compile probe proving
# Reader cursor state is not forgeable from a consumer namespace
# (bare fields were effectively public in Blood 0.0.28).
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

echo "ssh smoke: $fails failure(s)"
[ "$fails" -eq 0 ]
