#!/bin/sh
set -eu
[ "$#" = 1 ] || exit 94
case "$1" in 1|5) ;; *) exit 94;; esac
printf '{"kind":"sleep","argv":["%s"]}\n' "$1" >> "$MF_FIXTURE/events"
