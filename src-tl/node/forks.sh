#!/bin/sh
# The chain spec's hardfork schedule as V lines for the node drivers:
#   V <fork ordinal> <activation timestamp>
# from genesis.json config.t<N>Time (ordinals as import.tl's: T0 = 1, T1 = 2,
# T1A..T1C = 3..5, T2..T15 = 6..19). Forks the spec leaves out stay
# unscheduled, as do those it sets to null. Then
#   V g <gas>
# for config.generalGasLimit, the chainspec's general gas limit override.
# usage: forks.sh <genesis.json>
set -eu
jq -r '
  def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
  .config | to_entries[]
  | (.key | capture("^t(?<n>[0-9]+)(?<s>[a-c]?)Time$")?) as $m
  | select($m != null and .value != null)
  | ($m.n | tonumber) as $n
  | (if $n == 0 then 1 elif $n == 1 then 2 + ({"": 0, "a": 1, "b": 2, "c": 3}[$m.s]) else $n + 4 end) as $o
  | select($o < 20)
  | "V \($o) \(.value | num)"' "$1"
jq -r '
  def num: if type == "number" then . else (ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 elif $c >= 65 then $c - 55 else $c - 48 end))) end;
  .config.generalGasLimit // empty | "V g \(num)"' "$1"
