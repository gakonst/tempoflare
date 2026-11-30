# Test-only code (docs/ARCHITECTURE.md, "Test-only code"): a file under
# src-tl/tests/, or one whose first line is "// @test_only", is linked only
# by test builds. Sourced by the node builds (scripts/node-devnet/
# build-validator.sh, scripts/node-follow/build.sh; the offline builder
# bench, scripts/node-build/build.sh, links test fronts on purpose) just
# before tlc build0, with the build's whole file list:
#
#   testonly_refuse NAME FILE...   exits 1, naming each test-only FILE, when
#                                  the list holds any
#
# CANARIES=1 (a test build, node/sources.sh): the canaries' test-only halves
# (src-tl/tests/canary.tl, tempo_canary.tl, xe_canary.tl) in place of their
# no-op seams are allowed; any other test-only file is still refused.
#
# TL_NODE_LIST=PATH (scripts/meter.d/testonly.sh): the build writes its list
# there, one path a line, and stops before the check and the compile.
testonly_is() {
  case "$1" in src-tl/tests/*|*/src-tl/tests/*) return 0;; esac
  [ -f "$1" ] && [ "$(head -n 1 "$1")" = "// @test_only" ]
}
testonly_seam() {
  [ "${CANARIES:-0}" = 1 ] || return 1
  case "$1" in */tests/canary.tl|*/tests/tempo_canary.tl|*/tests/xe_canary.tl) return 0;; esac
  return 1
}
testonly_refuse() {
  _to_name=$1; shift
  if [ -n "${TL_NODE_LIST:-}" ]; then
    for _to_f in "$@"; do echo "$_to_f"; done > "$TL_NODE_LIST"
    exit 0
  fi
  _to_bad=0
  for _to_f in "$@"; do
    if testonly_is "$_to_f" && ! testonly_seam "$_to_f"; then
      echo "$_to_name: refused: links test-only $_to_f (docs/ARCHITECTURE.md, \"Test-only code\": node builds link its no-op seam)" >&2
      _to_bad=1
    fi
  done
  [ "$_to_bad" = 0 ] || exit 1
}
