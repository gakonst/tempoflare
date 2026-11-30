#!/bin/sh
set -eu
[ "$#" = 10 ] || exit 94
[ "$1" = -sf ] && [ "$2" = -m ] && [ "$3" = 5 ] || exit 94
[ "$4" = -X ] && [ "$5" = POST ] && [ "$6" = -H ] || exit 94
[ "$7" = 'content-type: application/json' ] && [ "$8" = --data ] || exit 94
[ "$9" = '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' ] || exit 94
shift 9
n=0; [ ! -f "$MF_FIXTURE/probe-count" ] || read -r n < "$MF_FIXTURE/probe-count"
printf '%s\n' "$((n + 1))" > "$MF_FIXTURE/probe-count"
printf '{"kind":"probe","url":"%s"}\n' "$1" >> "$MF_FIXTURE/events"
[ "$1" = http://good ] && [ "$n" -ge "$MF_PROBE_FAILURES" ]
