#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# EDIT: RUN the test runner that mayhem/build.sh produced, then map its output to counts.
#   ctest:        (cd build-tests && ctest) ; parse "<P> tests passed, <F> failed out of <T>"
#   gtest binary: ./build-tests/<prog> ; parse "[==========] N ... ran." / "[  PASSED  ] P" / "[ SKIPPED ] S"
#   make/minunit: ./out/<runner> ; parse its pass/fail/total
# Do NOT compile here — if the runner is absent, fail (build.sh should have produced it).

T="$SRC/build/mayhem-test"
pass=0; fail=0
check() {  # name, then the command; the command must print the expected marker
  local name="$1"; shift
  if "$@"; then echo "PASS $name"; pass=$((pass+1)); else echo "FAIL $name"; fail=$((fail+1)); fi
}
for b in cidr-trie_test socket-table_test ptrace-ops_test reaped-child_test "$T/graftcp_cli" "$T/graftcp-replay"; do
  [ -x "$b" ] || [ -x "./$b" ] || { echo "missing $b: run mayhem/build.sh first" >&2; exit 1; }
done

# Upstream's own C unit tests (Makefile test-c), each must print its success line.
check cidr-trie   bash -c './cidr-trie_test   | grep -qx "cidr-trie tests passed"'
check socket-table bash -c './socket-table_test | grep -qx "socket-table tests passed"'
check ptrace-ops  bash -c './ptrace-ops_test  | grep -qx "ptrace-ops tests passed"'
for m in stop-first death-first unqueued overlap untraced-vfork seccomp-filter dns-rewrite; do
  check "reaped-child-$m" bash -c "./reaped-child_test $m >/tmp/rc.$$ 2>&1; rc=\$?; cat /tmp/rc.$$; rm -f /tmp/rc.$$; [ \$rc -eq 0 ]"
done

# CLI: the IP list loader reports exactly the invalid lines, by number.
tmp=$(mktemp -d)
printf '10.0.0.0/8\nnot-an-ip\n  \n192.168.1.1\n300.1.1.1/8\nfe80::/10\n1.2.3.4/33\n' > "$tmp/ips.txt"
check iplist-invalid-lines bash -c "'$T/graftcp_cli' -b '$tmp/ips.txt' /bin/echo graftcp-ok >'$tmp/out' 2>'$tmp/err';
  grep -qx graftcp-ok '$tmp/out' &&
  [ \"\$(grep -o 'ips.txt:[0-9]*: invalid CIDR entry' '$tmp/err' | cut -d: -f2 | tr '\n' ' ')\" = '2 5 7 ' ]"
# CLI: a traced connect to loopback is rewritten to the local proxy port and restored;
# the replay tracee runs to completion (exit 0) and the child's output passes through.
printf '\x00\x00\x02\x00\x00\x00' > "$tmp/ops"   # socket(AF_INET, STREAM); connect(fds[0], 127.x)
check trace-connect bash -c "'$T/graftcp_cli' --replay-input '$tmp/ops' -n -p 1 '$T/graftcp-replay' && '$T/graftcp_cli' -n -p 1 /bin/sh -c 'echo traced-\$((6*7))' | grep -qx traced-42"
rm -rf "$tmp"

# Upstream's Go unit tests for package local (the HTTP CONNECT and SOCKS5 clients the Go fuzz
# targets fuzz, plus the relay/router/DNS/UDP code), each top-level test counted on its own.
# A run that prints no test result at all, or exits non-zero without a counted failure, is a fail.
gout=$(mktemp)
(cd "$SRC/local" && "$T/local.test" -test.v -test.count=1 -test.timeout=600s) >"$gout" 2>&1
grc=$?
cat "$gout"
gpass=$(grep -c '^--- PASS: ' "$gout")
gfail=$(grep -c '^--- FAIL: ' "$gout")
gskip=$(grep -c '^--- SKIP: ' "$gout")
if [ "$grc" -ne 0 ] && [ "$gfail" -eq 0 ]; then gfail=1; fi
if [ "$gpass" -eq 0 ]; then gfail=$((gfail+1)); fi
# Every test of the two fuzzed files (http_proxy.go, socks5_udp.go) must run and pass, not skip.
for t in $(sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' local/http_proxy_test.go local/socks5_udp_test.go); do
  grep -q "^--- PASS: $t " "$gout" || { echo "FAIL go: $t did not pass"; gfail=$((gfail+1)); }
done
rm -f "$gout"
pass=$((pass+gpass)); fail=$((fail+gfail))

# Upstream's Go tests for local/cmd/mgraftcp: the config parser and the real graftcp.c tracer
# driven through the cgo bridge (testdata/*.c probes compiled at run time with $CC). Tests that
# need strace, IPv6 or x86-64 may skip themselves; every config_test.go test must pass.
[ -x "$T/mgraftcp.test" ] || { echo "missing $T/mgraftcp.test: run mayhem/build.sh first" >&2; exit 1; }
export CC="${CC:-clang}"
mout=$(mktemp)
(cd "$SRC/local/cmd/mgraftcp" && "$T/mgraftcp.test" -test.v -test.count=1 -test.timeout=600s) >"$mout" 2>&1
mrc=$?
cat "$mout"
mpass=$(grep -c '^--- PASS: ' "$mout")
mfail=$(grep -c '^--- FAIL: ' "$mout")
mskip=$(grep -c '^--- SKIP: ' "$mout")
if [ "$mrc" -ne 0 ] && [ "$mfail" -eq 0 ]; then mfail=1; fi
if [ "$mpass" -eq 0 ]; then mfail=$((mfail+1)); fi
for t in $(sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' local/cmd/mgraftcp/config_test.go); do
  grep -q "^--- PASS: $t " "$mout" || { echo "FAIL go: $t did not pass"; mfail=$((mfail+1)); }
done
rm -f "$mout"
pass=$((pass+mpass)); fail=$((fail+mfail)); gskip=$((gskip+mskip))

emit_ctrf "graftcp-c-and-go-tests" "$pass" "$fail" "$gskip"
