#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

VERSION_DEF='-DVERSION="mayhem"'
FUZZ_DIR="$SRC/build/mayhem-fuzz"      # /build/ is gitignored upstream
AFL_DIR="$SRC/build/mayhem-afl"
TEST_DIR="$SRC/build/mayhem-test"
mkdir -p "$FUZZ_DIR" "$AFL_DIR" "$TEST_DIR"
LIB_SRCS="graftcp.c util.c ptrace-ops.c cidr-trie.c"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$FUZZ_DIR/lsan_off.o"

# 1) The project's C sources, instrumented (ASan+UBSan + SanCov for libFuzzer).
for s in $LIB_SRCS; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 $VERSION_DEF -I. \
      -c "$s" -o "$FUZZ_DIR/${s%.c}.o"
done

# 2) In-process libFuzzer harnesses (+ standalone reproducers; the driver is compiled as C so its
#    LLVMFuzzerTestOneInput reference is not C++-mangled by the clang++ link).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_DIR/standalone_main.o"
for h in cidr_trie:cidr-trie socket_table:util; do
  name="fuzz_${h%%:*}"; obj="$FUZZ_DIR/${h##*:}.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -I. -c "mayhem/harnesses/$name.c" -o "$FUZZ_DIR/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_DIR/$name.o" "$obj" \
      "$FUZZ_DIR/lsan_off.o" -o "/mayhem/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FUZZ_DIR/standalone_main.o" "$FUZZ_DIR/$name.o" "$obj" \
      "$FUZZ_DIR/lsan_off.o" -o "/mayhem/$name-standalone"
done

# 3) The tracer CLI (client_main + stubs for the Go callbacks), AFL-instrumented, used as a
#    file-input target (it forks/ptraces, exits on errors: not in-process material). Its own reproducer.
for s in $LIB_SRCS; do
  afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $VERSION_DEF -I. -c "$s" -o "$AFL_DIR/${s%.c}.o"
done
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -c mayhem/harnesses/graftcp_cli.c -o "$AFL_DIR/graftcp_cli.o"
afl-clang-fast++ $SANITIZER_FLAGS $DEBUG_FLAGS "$AFL_DIR"/*.o "$FUZZ_DIR/lsan_off.o" -o /mayhem/graftcp_cli
# The tracee for the replay target: deliberately uninstrumented (the tracer is what is fuzzed).
$CC -O1 $DEBUG_FLAGS mayhem/harnesses/graftcp_replay.c -o /mayhem/graftcp-replay

# 4) Upstream's C unit tests + an unsanitized CLI for the oracle, with the project's NORMAL flags.
env CFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" make -j"$MAYHEM_JOBS" CC="$CC" \
    cidr-trie_test socket-table_test ptrace-ops_test reaped-child_test libgraftcp.a
$CC -O2 $COVERAGE_FLAGS mayhem/harnesses/graftcp_cli.c graftcp.o util.o ptrace-ops.o cidr-trie.o \
    -o "$TEST_DIR/graftcp_cli"
$CC -O2 $COVERAGE_FLAGS mayhem/harnesses/graftcp_replay.c -o "$TEST_DIR/graftcp-replay"

# 5) Go proxy-client targets (package local) with go-fuzz-build -libfuzzer. The harness needs the
#    package's unexported parsers, so it is built in a scratch COPY of local/ under the gitignored
#    build/ dir (go-fuzz-build also adds go-fuzz-dep to that copy's go.mod); upstream files are
#    never touched. GOPROXY reads the in-image module cache first, so the re-run works offline.
export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-file://$(go env GOMODCACHE)/cache/download,https://proxy.golang.org,direct}"
# Upstream's Go tests for local/cmd/mgraftcp (config parser + the real graftcp.c tracer through the
# cgo bridge), built from the real tree with normal flags: main.go links -L../../.. -lgraftcp, the
# $SRC/libgraftcp.a step 4 built. test.sh runs it from local/cmd/mgraftcp (testdata/*.c probes).
(cd "$SRC/local" && go test -c -o "$TEST_DIR/mgraftcp.test" ./cmd/mgraftcp)
GO_DIR="$SRC/build/mayhem-go"
rm -rf "$GO_DIR/local"; mkdir -p "$GO_DIR"
cp -r "$SRC/local" "$GO_DIR/local"
rm -rf "$GO_DIR/local/cmd" "$GO_DIR/local/.cache"
cp mayhem/go/fuzz_local.go "$GO_DIR/local/zz_mayhem_fuzz.go"
(
  cd "$GO_DIR/local"
  # Upstream's Go unit tests (local/*_test.go) for test.sh, built with normal flags before
  # go-fuzz-build touches the copy's go.mod (the harness is //go:build gofuzz, so not in it).
  go test -c -o "$TEST_DIR/local.test" .
  go get github.com/dvyukov/go-fuzz/go-fuzz-dep
  # Debug info: Go 1.25 emits DWARF 5 unless GOEXPERIMENT=nodwarf5; cgo's C parts take
  # CGO_CFLAGS, so they get $DEBUG_FLAGS (DWARF 3) like every other C object.
  export GOEXPERIMENT=nodwarf5 CGO_CFLAGS="-O2 $DEBUG_FLAGS"
  for fn in FuzzHTTPConnect:fuzz_go_http_connect FuzzSocks5UDP:fuzz_go_socks5_udp; do
    go-fuzz-build -libfuzzer -func "${fn%%:*}" -o "$GO_DIR/${fn##*:}.a" .
  done
)
for t in fuzz_go_http_connect fuzz_go_socks5_udp; do
  # The archive already exports LLVMFuzzerInitialize (go-fuzz-build's cgo main waits for the Go
  # runtime there), so the template's go_runtime_ready.c shim is not linked.
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $DEBUG_FLAGS \
      "$GO_DIR/$t.a" "$FUZZ_DIR/lsan_off.o" -o "/mayhem/$t"
  nm "/mayhem/$t" | grep ' T LLVMFuzzerInitialize$' >/dev/null \
    || { echo "build.sh: init-ordering shim missing from /mayhem/$t" >&2; exit 1; }
done
echo "build.sh: done"
