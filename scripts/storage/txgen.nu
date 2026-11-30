# txgen and node argv for scripts/storage/load.sh, from tempo's own bench-e2e.nu
# (the reference's e2e benchmark), so the load axis drives both implementations
# with the reference's txgen pipeline, presets and node flags rather than copies.
# Run it in the reference's source tree (setup.sh bin checks it out at $SD/src/tempo):
#   cd $SD/src/tempo && nu -I $SD/src/tempo <tempolang>/scripts/storage/txgen.nu <subcommand> ...
source bench-e2e.nu

# A lone validator's `tempo node` argv, one argument per line after a line ARGV: bench-e2e.nu's
# base args and E2E_LOCAL_RETH_ARGS (those the binary's `node --help` lists;
# each it lacks goes to stderr as "REMOVED <arg>"), consensus on
# 127.0.0.1:<port> with the keys in <keys>, no peers, and the e2e gas limit.
def "main node-args" [
    --tempo-bin: string
    --genesis: string
    --datadir: string
    --log-dir: string
    --keys: string                 # holds signing.key and signing.share (plain, as startup.sh writes them)
    --http-port: int
    --http-addr: string = "127.0.0.1"   # the RPC and metrics bind address (load.sh: 0.0.0.0 when txgen runs on another box)
    --port: int = 8000
] {
    let filter = (supported-node-arg-filter $tempo_bin $E2E_LOCAL_RETH_ARGS)
    for r in $filter.removed { print -e $"REMOVED ($r)" }
    # The faucet (tempo_fundAddress, which txgen's fund step calls for
    # fixture presets such as public-mix) submits its mints to
    # --faucet.node-address, default http://localhost:8545, not to this
    # node's RPC on http-port: point it there (dropped like any other arg the
    # binary lacks).
    let faucet = (supported-node-arg-filter $tempo_bin ["--faucet.node-address" $"http://127.0.0.1:($http_port)"])
    for r in $faucet.removed { print -e $"REMOVED ($r)" }
    let args = (build-base-args $genesis $datadir $log_dir $http_addr $http_port ($http_port + 2))
        | append [
            "--consensus.signing-key" $"($keys)/signing.key"
            "--consensus.signing-share" $"($keys)/signing.share"
            "--consensus.listen-address" $"127.0.0.1:($port)"
            "--consensus.metrics-address" $"127.0.0.1:($port + 2)"
            "--port" $"($port + 1)" "--discovery.port" $"($port + 1)" "--discovery.v5.port" $"($port + 4)"
            "--authrpc.port" $"($port + 3)"
            "--consensus.use-local-defaults" "--consensus.bypass-ip-check"
        ]
        | append $filter.supported
        | append $faucet.supported
        | append (log-filter-args false)
        | append ["--builder.gaslimit" $E2E_GAS_LIMIT]
    # supported-node-arg-filter prints its own notes to stdout: the argv
    # follows the ARGV line
    print "ARGV"
    $args | str join "\n" | print
}

# The txgen spec path for a preset (the workflow's "Render txgen spec" step).
def "main render-spec" [--preset: string, --out-dir: string] {
    let spec = (txgen-resolve-bench-spec $preset $out_dir)
    print $spec.spec_path
}

# 1 when the preset (aliases.json resolved) deploys fixtures at fixed nonces in
# its setup, else 0: helpers.nu's public-mix family and the vault presets,
# whose pipeline refuses a chain where that setup already ran, so they run once
# per node (load.sh: one phase, one pipeline).
def "main fixture-preset" [--preset: string] {
    let name = ($preset | str trim)
    let aliases = (open ([ (txgen-presets-dir) "aliases.json" ] | path join))
    let resolved = ($aliases | get -o $name | default $name)
    print (if $resolved in $TXGEN_HELPER_PUBLIC_MIX_PRESETS or $resolved in ["vault-deposit" "vault-withdraw"] { 1 } else { 0 })
}

# One txgen phase against one node: txgen-run-preset-pipeline with the
# arguments bench-e2e.nu's run-local-e2e-phase passes. TXGEN_TEMPO_BIN and
# TXGEN_BENCH_BIN select the binaries.
def "main pipeline" [
    --preset: string
    --preset-path: string
    --rpc-url: string
    --metrics-url: string
    --report-path: string
    --tps: int
    --duration: int
    --accounts: int = 1000
    --max-concurrent-requests: int = 500
    --bloat-mib: int
    --token-count: int = 4
    --phase: string
    --git-ref: string
] {
    let txgen = txgen-resolve-binaries
    let result = (txgen-run-preset-pipeline
        --txgen-tempo-bin $txgen.txgen_tempo_bin
        --txgen-bench-bin $txgen.txgen_bench_bin
        --preset-path $preset_path
        --generate-rpc-url $rpc_url
        --submit-rpc-url $rpc_url
        --metrics-url [$metrics_url]
        --report-path $report_path
        --tps $tps
        --duration $duration
        --accounts $accounts
        --max-concurrent-requests $max_concurrent_requests
        --bench-args ""
        --bench-env ""
        --git-ref $git_ref
        --git-ref-label $git_ref
        --build-profile $DEFAULT_PROFILE
        --benchmark-mode "e2e"
        --benchmark-id $"storage-load-($phase)"
        --benchmark-run $phase
        --run-type "local"
        --platform "tempo"
        --scenario $preset
        --bloat-mib $bloat_mib
        --tip20-token-count $token_count
        --bloat-token-count ($TIP20_TOKEN_IDS | length)
        --victoriametrics-url ""
        --clickhouse-url ""
        --skip-funding=($bloat_mib > 0))
    if not $result.ok { exit $result.exit_code }
}
