# tests/node/pipe_devnet: end-to-end correctness of a (pipelined) validator

The harness the W3 pipelined node is judged by (SPEC tests 3 and 4): a lone
tl validator, its chain verified by the full-state node, a validator +
follower devnet, and SIGKILL/restart, for any validator ELF or packed
bundle. Numbers it prints are timings of the harness, never performance
results.

    bash tests/node/pipe_devnet/run.sh                      # main's disk3 validator, built from this tree
    VAL_STATE=full bash tests/node/pipe_devnet/run.sh       # main's full-state validator
    VAL=<elf|bundle> [VAL_STATE=disk3|full] VAL_ENV="TL_PIPE=1" bash tests/node/pipe_devnet/run.sh
    CANARY=1 ...   # also: the verifier must refuse a one-byte-off dump and a changed state root
    CANARY=2 ...   # also: a follower on the one-byte-off dump must not follow

The header of run.sh lists every step, check and knob. Files:

- run.sh: the harness (bash, python3 for the dump, jq, curl, flock; no Rust,
  no network).
- genesis.json.gz, signing.key, signing.share: a one-validator genesis
  (tests/node/tlnet's tempo v1.18.3 localnet with a one-player DKG outcome
  for slot 2, epoch length 302400, 1000 funded drivers/node_keys.tl accounts).
  Test keys. Made once by gen_genesis.py (needs py_ecc, pycryptodome,
  cryptography: see its header); run.sh only reads them. Rust tempo never
  ran on this genesis: it is for tl nodes only.

## Pointing it at a pipelined build

The validator under test is VAL (an ELF from scripts/node-devnet/build-validator.sh,
or a scripts/harness/pack.sh bundle, whose bin/DATADIR_V2 makes it disk3; disk2 is retired);
VAL_ENV is passed to it, so the same script runs a pipelined build
(VAL_ENV="TL_PIPE=1"; TL_PIPE_TS=<ms> and TL_PIPE_REFUSE=<k> are its test knobs; its PP lines are ignored, P lines' t= still counted) and the
non-pipelined one. REF (the verifier) stays main's STATE_FILES=full validator
unless set. For example, with agent B's and A's branches built:

    # w3/prop: build switch PIPE_PROPOSE=1 (PIPE_ST picks the store file), runtime switch TL_PIPE=1
    PIPE_PROPOSE=1 STATE_FILES=disk3 sh scripts/node-devnet/build-validator.sh seed/tlc /tmp/pipe-disk3
    PIPE_PROPOSE=1 STATE_FILES=full sh scripts/node-devnet/build-validator.sh seed/tlc /tmp/pipe-full
    VAL=/tmp/pipe-disk3 VAL_ENV="TL_PIPE=1" CANARY=1 bash tests/node/pipe_devnet/run.sh
    VAL=/tmp/pipe-disk3 bash tests/node/pipe_devnet/run.sh     # same binary, pipeline off
    VAL=/tmp/pipe-full VAL_STATE=full VAL_ENV="TL_PIPE=1" bash tests/node/pipe_devnet/run.sh   # the full-mode fake
    FOL=/tmp/pipe-disk3 FOL_STATE=disk3 FOL_ENV="TL_PIPE=1" ...   # a disk3 follower in step 3
    # disk3 (node/state_disk3_pipe.tl): the same datadir v2; its roots defer only through r3
    PIPE_PROPOSE=1 STATE_FILES=disk3 sh scripts/node-devnet/build-validator.sh seed/tlc /tmp/pipe-disk3
    VAL=/tmp/pipe-disk3 VAL_STATE=disk3 VAL_ENV="TL_PIPE=1 TL_D3_R3=1" bash tests/node/pipe_devnet/run.sh   # PD lines: r3's roots attached

The chain differs between runs (block timestamps are the wall clock), so
pipelined and non-pipelined runs are compared by what each must satisfy:
every transfer included, every block re-executed by REF with every root
checked, the follower's chain identical, and the restart losing no finalized
block. The lone validator is the pipeline's first target (one validator,
no subblocks); block 1 carries the validator's own DKG dealer log (extra
data), which the pipeline carries (node/pipe.tl "Extra data"; block 1 is
empty, so it goes the old way as an empty block: the PP line's empty=).
After step 4's restart the validator proposes its log again in its next
two blocks; the step requires a pipelined VAL to defer blocks again after
the restart, and to execute blocks ahead (pre=3) when the pool held more
than a block (PIPE_RUN heights in a row with transactions; the default
load drains in one block, so for that run
PER=60 CHUNK=3000 KILL_AT=8 STEPS=4).

## Mixnet with Rust tempo (SPEC test 4)

Not run by run.sh. scripts/mixnet runs Rust tempo validators next to tl ones;
a tl validator there takes the full-state path only
(scripts/node-devnet/tl-validator-full.sh, its node input from val-input.sh:
no disk2 datadir), and with more than one validator the pipeline's first
version stays idle, so the mixnet checks that a pipelined build still agrees
with Rust tempo when the switch is on. It needs:

- Rust tempo: the public v1.18.3 release binary (the localnet's version),
  downloaded from GitHub (no cargo, no box):
  https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv1.18.3/tempo-v1.18.3-x86_64-unknown-linux-gnu.tar.gz
- a generate-localnet directory: tests/node/rpconly/localnet.tar.gz (tempo
  v1.18.3 generate-localnet --seed 1, 7 slots on 127.0.0.1:8000 + 100 i,
  chain 1337; the tempo slots' keys age-encrypted with the localnet's
  passphrase, slots 5 and 6 plain, so the tl validator takes slot 5).
  Another one comes from scripts/mixnet/genesis.sh box, which builds
  tempo-xtask and needs a boxctl box.
- for load (scripts/mixnet/load.sh, rpc-only.sh): cast (foundry 1.8.7
  release); zempo only when VALS or FOLS name it.
- CPU: five tempo validators and a tl one; on this shared 5-vCPU Hand it
  fits a short run (tests/node/rpconly does it in CI), a soak wants a box
  (scripts/mixnet/soak.sh).

Commands, with the validator ELF to test in V (STATE_FILES=full build):

    TV=1.18.3; T=$HOME/.cache/tempo-v$TV
    [ -x $T/tempo ] || { mkdir -p $T; curl -sSfL https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz | tar -xz -C $T; mv $T/tempo-v$TV-x86_64-unknown-linux-gnu $T/tempo; }
    L=$(mktemp -d); tar -xzf tests/node/rpconly/localnet.tar.gz -C $L
    export MIXNET=$HOME/mixnet/pipe TEMPO_BIN=$T/tempo TL_VAL_BIN=$V TL_HTTP=1
    export VALS="tempo tempo tempo tempo tempo tl" FOLS="tempo tl"
    export TL_PIPE=1                       # the pipeline's switch, inherited by the tl validator
    sh scripts/mixnet/up.sh $L/localnet    # registry in $MIXNET/run, logs per node
    bash scripts/mixnet/check.sh --watch 30 &   # cross-client hash + stateRoot per height; exit 1 on a mismatch
    sh scripts/mixnet/load.sh "$(cat $MIXNET/run/*/http | head -1)" 120   # transfers into the tl validator's RPC (cast)
    bash scripts/mixnet/check.sh; bash scripts/mixnet/check.sh --summary
    sh scripts/mixnet/tl-audit.sh "$(cat $MIXNET/run/tempo*/rpc | head -1)"   # every tl F digest vs tempo
    RESET=1 sh scripts/mixnet/down.sh

or the CI form: RPCONLY_BIN=$V TL_PIPE=1 sh tests/node/rpconly/run.sh seed/tlc
(transactions sent only to the tl validator land in blocks it built, and the
tempo validators finalize them). Pass: check.sh's rounds hash_mm=0 state_mm=0
with live=yes, tl-audit all ok, and the tl validator's P lines show blocks
it proposed with transactions.
