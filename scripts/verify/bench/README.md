# Verification bench scripts (2026-11-30)

The scripts the Rust cross-check in docs/VERIFICATION.md ran, as they ran. They assume one m4-metal-large box laid out as:

- /home/ubuntu/tl: a tempolang checkout (git archive of the commit under test)
- /home/ubuntu/*.sh, *.py: these scripts
- /home/ubuntu/bin: tempo-reth 1.19.0, tempo-xtask, txgen-tempo and bench (stage100.sh's BIN_FROM)
- /home/ubuntu/bundles: pack.sh bundles, copied to /data/storage/bundle by pm_setup.sh (full-main, xe-main, xe-br, disk3-main, full-verify)

| script | what |
|---|---|
| pm_setup.sh DS SIZE_MIB | xe_box.sh setup (governor, loopback NOTRACK), stage100 prep + data, the three imports (reth, tempolang@mem, tempolang@disk3) |
| vf_run.sh TAG ARM[:MEM_CAP[:ref]] | one stage100 load of one arm (reth, full, xe, xe2, xebr, disk3); `:ref` is tempo bench-e2e.nu's budget (CPUS 0-7,16-23); keeps the block store (LOAD_STORE) |
| rounds.sh PREFIX N ARM... | N rounds, the arm order rotated every round |
| vfw_run.sh / roundsw.sh | the same with a fixed pre-signed workload file (scripts/verify/workload.sh) |
| vf_sum.py TAG | load_sum tps, busy-window tps (blocks with >= 1,000 txs), cgroup CPU per tx over load_sum's window, block p50/p99, cgroup peak, OOM |
| xp_sum.py LOG | xe's hot-path share and x3_why counts from the node log |
| aggregate.py, pm_table.py | medians and per-run tables |
| rr_batch.sh, rr_chains.sh, rr_queue2.sh | Rust re-execution of kept block stores with scripts/verify/rust_replay.sh |
| pm_plan.sh, pm10_plan.sh, pm_runs.sh | the public-mix plans (bloat1gf both budgets, bloat10gf) |
| aws/ | the networked runs: drive.sh dispatches one tempo-multi-region-benchmark run, analyze.py and aggregate.py read txgen's reports, mixshare.py and pmgas.py read the public-mix mix and gas |
