#!/bin/sh
# Stops the devnet nodes started by scripts/node-devnet/start.sh (every
# "tempo node" whose datadir is under DEVNET). Datadirs are kept; RESET=1
# also deletes them, so the next start.sh begins again from genesis.
# usage: scripts/node-devnet/stop.sh
set -eu
DEVNET=${DEVNET:-$HOME/devnet}
pkill -f "tempo node --chain $DEVNET/localnet" || true
sleep 2
pkill -9 -f "tempo node --chain $DEVNET/localnet" || true
if [ "${RESET:-0}" = 1 ]; then rm -rf "$DEVNET"/localnet/*:*/data; fi
echo stopped
