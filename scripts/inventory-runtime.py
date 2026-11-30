#!/usr/bin/env python3
"""Regenerate the pinned, curated node runtime-language inventory (audit tool only).

Uses only the Python standard library and read-only local Git objects. Does not
import repository code, execute a node/compiler, resolve PATH tools, or prove a
complete dynamic call graph. Requires the fixed BASE commit locally; never fetches.
Run from any working directory. --check compares output without writing files.
"""
from pathlib import Path
import argparse
import ast
import csv
import hashlib
import io
import json
import re
import subprocess

BASE = "f19ffd3abacddc610e3eacff540e0c5eaa51b027"
TREE = "1ea53b2d626ccb65f283ebcb4131645981204b3c"
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path("docs/node-source-inventory/expanded-runtime")
URL = "https://github.com/tempoxyz/tempolang/blob/" + BASE + "/"
CACHE = {}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def read_bytes(path):
    if path not in CACHE:
        CACHE[path] = git("show", BASE + ":" + path)
    return CACHE[path]


def read_text(path):
    return read_bytes(path).decode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_url(path, line=None):
    return URL + path + ("#L" + str(line) if line else "")


def render_csv(rows, fields):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare, do not write")
    args = parser.parse_args()
    assert git("rev-parse", BASE + "^{tree}").decode().strip() == TREE
    ledger=list(csv.DictReader(io.StringIO(read_text('docs/node-source-inventory/runtime-orchestration.csv'))))
    assert len(ledger) == 16 and sum(int(x['physical_lines']) for x in ledger) == 628
    for row in ledger:
     data = read_bytes(row['path'])
     assert digest(data) == row['sha256'] and len(data.splitlines()) == int(row['physical_lines']), row['path']
    records={}
    def add(path,tier,kind,reason,bootstrap_candidate=False):
     data=read_bytes(path); records[path]=dict(path=path,tier=tier,kind=kind,physical_lines=len(data.splitlines()),bytes=len(data),sha256=digest(data),source_url=source_url(path),in_old_ledger=any(x['path']==path for x in ledger),bootstrap_candidate=bootstrap_candidate,exception_approved=False,reason=reason)
    for row in ledger:
     path=row['path']; cold=path in ['build-fetch-live.sh','build-mixnet-follow.sh','scripts/node-devnet/build-launcher.sh']
     pure=path in ['src-tl/node/fetch_witness_fix.sh','scripts/node-devnet/tl-validator-full.sh','scripts/mixnet/tl-follow.sh','scripts/node-follow/fetch-live.sh'] or cold
     add(path,'core_entrypoint_closure','cold_build' if cold else ('cache_build_exec_bootstrap' if pure else 'runtime_policy'),row['provenance'],pure)
    for path,kind,reason,boot in [
     ('scripts/node-follow/run.sh','runtime_policy','RPC follower executable root; optional awk proof_miss feedback',False),
     ('scripts/node-devnet/build-validator.sh','runtime_triggered_build_generator','launcher vl_build cold path; source selection/filtering and code framing',False),
     ('scripts/node-follow/build.sh','runtime_triggered_build_generator','mixnet cold follower build and RPC/P2P run cold paths; rewrites state-interface names',False),
     ('scripts/node-follow/build-p2p.sh','runtime_triggered_build','P2P follower cold FETCH build',True),
     ('scripts/build0.sh','runtime_triggered_build','shared framing/compiler/atomic-output helper; runtime cold-cache dependency',True),
     ('src-tl/node/sources.sh','runtime_triggered_source_generator','sourced by core builds; selects/globs modules and generates/renames TL stubs/state hooks',False),
     ('src-tl/node/rpc_files.sh','runtime_triggered_build_selection','sourced by validator/follower build; selects full/sparse RPC modules',False),
     ('tests/crypto/tlc.sh','runtime_triggered_compiler_frontend','Despite tests/ location, default TLC for mixnet and P2P follower builds',True)]: add(path,'core_entrypoint_closure',kind,reason,boot)
    for path,reason in [
     ('scripts/node-replay/run.sh','Real full-state replay -> live-follow root, not benchmark-only; Q/L input policy, snapshots and optional RPC/sender workers'),
     ('scripts/node-replay/fetch.sh','Actual node input producer called by replay/run and tempo-snap,76 lines; batching/retry/cache/concurrency algorithm'),
     ('scripts/node-replay/senders.sh','SENDERS optional build/run split/merge FIFO worker algorithm'),
     ('scripts/node-devnet/follow.sh','Local-chain follower root; chain/fork config and live stream, no Rust node started here')]: add(path,'operational_node_entrypoint_extension','runtime_policy',reason)
    for path,reason in [
     ('scripts/node-replay/box-run.sh','Optional deployed follower supervisor, snapshot retention and log/lifecycle policy; calls run,tempo-snap,run-id'),
     ('scripts/node-replay/tempo-snap.sh','Optional START=tempo snapshot acquisition/conversion preparation; not core steady-state; about40GB input warning'),
     ('scripts/node-replay/state-lines.sh','Snapshot data transform/static-file ordering, both default static path and TEXT=1 awk policy'),
     ('scripts/run-id.sh','Runtime telemetry record helper called by box-run, not consensus algorithm'),
     ('scripts/node-witness/fetch-recent.sh','Standalone sparse vector materialization producer consumed by import driver, not automatic default core path'),
     ('scripts/node-witness/fetch-rolling.sh','Standalone repeated sparse materialization; scheduling/window/retry policy')]: add(path,'optional_runtime_data_and_supervision','runtime_policy',reason)
    add('tests/spf/tlc.sh','explicitly_configured_frontend','compiler_frontend','Supported explicit TLC file-list frontend in accepted witness bootstrap tests, NOT default selected production path',True)
    for path,reason in [
     ('scripts/node-replay/box-setup.sh','One-time deployment/install helper; calls core builds/senders; optional external tempo node, not recurrent node invocation'),
     ('scripts/mixnet/up.sh','Mixed-client experimental deployment caller constructs runtime command registry, not called by four core roots'),
     ('scripts/mixnet/node.sh','Mixed-client registry/lifecycle executor; runs generated cmd with sh-c, dynamically extensible, not core-root descendant'),
     ('scripts/mixnet/genesis.sh','One-time localnet config/key generator; external tempo-xtask and optional downloads/cargo, not core-root descendant'),
     ('scripts/mixnet/profile.sh','One-time profile generator rewrites genesis JSON and emits shell wrapper/profile.env; generated foreign runtime remains visible here')]: add(path,'deployment_and_config_generation_adjacent','deployment_or_config_policy',reason)
    for path,reason in [
     ('scripts/node-witness/build-import.sh','Standalone import-driver build tool referenced in fetch-recent instructions only, not called by runtime producer'),
     ('scripts/node-witness/build-voter.sh','Standalone voter driver build, not core-root dependency'),
     ('scripts/node-witness/build-valrpc.sh','Standalone valrpc build tool; not scoped full validator entrypoint'),
     ('src-tl/node/check.sh','Offline import/check driver harness, not production root descendant'),
     ('scripts/node-follow/fetch-fin.sh','Header explicitly says offline fin-test capture; not called by live follower')]: add(path,'offline_build_or_fixture_excluded','offline_tool','EXCLUDED from runtime subtotal: '+reason)
    for path in sorted(p for p in git('ls-tree','-r','--name-only',BASE,'--','src-tl/exec/build.d').decode().splitlines() if p.endswith('.list')): add(path,'build_configuration_data','ordered_source_manifest','Read by node/sources.sh; non-executable data, source selection logic remains in sources.sh')
    for path,reason in [('src-tl/tests/sx_validator.files','Read at runtime cold build by build-validator despite tests-named path; list not reference algorithm'),('src-tl/witness_fix/sources.list','Read/hashed by canonical witness-fix bootstrap; ordered TL input data')]:add(path,'build_configuration_data','ordered_source_manifest',reason)
    # Evidence edges are manually resolved shell/TL call sites, never comments alone.
    edges=[]
    def edge(source,target,pattern,phase,condition='always',resolution='resolved repository target'):
     lines=read_text(source).splitlines(); found=[(i+1,l) for i,l in enumerate(lines) if re.search(pattern,l) and not l.lstrip().startswith(('#','//'))]
     if not found: raise ValueError((source,target,pattern))
     edges.append(dict(source=source,target=target,phase=phase,condition=condition,resolution=resolution,evidence=[dict(line=i,text=l,source_url=source_url(source,i)) for i,l in found]))
    edge('scripts/node-devnet/tl-validator-full.sh','scripts/node-devnet/build-launcher.sh','/build-launcher.sh','bootstrap')
    edge('src-tl/drivers/validator_launcher.tl','scripts/node-devnet/build-validator.sh',r'bufaddr\(v_build\)','runtime cold build','validator BIN absent')
    edge('src-tl/drivers/validator_launcher.tl','scripts/node-devnet/val-input.sh',r'bufaddr\(v_val_input\)','startup input')
    edge('src-tl/drivers/validator_launcher.tl','scripts/mixnet/tl-follow.sh',r'bufaddr\(v_follow_script\)','runtime','follower/stream path')
    edge('src-tl/drivers/validator_launcher.tl','scripts/node-devnet/mempool-feed.sh',r'bufaddr\(v_feed\)','runtime','MEMPOOL enabled')
    edge('scripts/mixnet/tl-follow.sh','build-mixnet-follow.sh','/build-mixnet-follow.sh','bootstrap')
    edge('src-tl/mixnet_follow/follow.tl','scripts/node-follow/build.sh',r'bufaddr\(mf_build\)','runtime cold build','follower BIN missing')
    edge('src-tl/mixnet_follow/follow.tl','tests/crypto/tlc.sh','mf_tlcdefault.*=','compiler default','TLC unset/empty','default path declaration plus TLC call at mf_build')
    edge('src-tl/mixnet_follow/follow.tl','src-tl/node/genesis.sh',r'bufaddr\(mf_genpath\)','startup input','next<=1')
    edge('src-tl/mixnet_follow/follow.tl','scripts/node-follow/fetch-live.sh',r'bufaddr\(mf_fetchpath\)','runtime')
    edge('scripts/node-follow/fetch-live.sh','build-fetch-live.sh','/build-fetch-live.sh','bootstrap')
    for source in ['build-fetch-live.sh','build-mixnet-follow.sh']:
     edge(source,'scripts/build0.sh','/scripts/build0.sh','bootstrap')
    for source in ['scripts/node-devnet/build-validator.sh','scripts/node-follow/build.sh']:
     edge(source,'src-tl/node/sources.sh',r'^\. .*node/sources.sh','runtime cold build')
     edge(source,'src-tl/node/rpc_files.sh',r'^\. .*node/rpc_files.sh','runtime cold build')
    edge('scripts/node-devnet/build-validator.sh','src-tl/tests/sx_validator.files','cat .*sx_validator.files','runtime cold build')
    edge('src-tl/node/sources.sh','src-tl/exec/build.d/*.list','sed .*build.d/','runtime cold build','default EXEC_DIR; override remains unknown','resolved default glob')
    for f,pat in [('fetch.sh','fls_fetch'),('fetch_witness.sh','fls_witness'),('fetch_state.sh','fls_state'),('fetch_witness_fix.sh','fls_fix')]:
     edge('src-tl/fetch_live/live.tl','src-tl/node/'+f,r'bufaddr\('+pat+r'\)','runtime','fetch PRE/full or optional WITNESS path')
    edge('src-tl/fetch_live/live.tl','scripts/node-witness/fetch-proofs.sh',r'bufaddr\(fls_proofpath\)','runtime','PROOF_MISSES/proof refresh')
    edge('src-tl/fetch_live/live.tl','scripts/build0.sh',r'bufaddr\(fls_buildpath\)','runtime cold build','WITNESS + explicit TL0C, no TLC')
    edge('src-tl/node/fetch_witness_fix.sh','scripts/build0.sh','/scripts/build0.sh','bootstrap','stdin compiler mode')
    edge('src-tl/node/fetch_witness_fix.sh','src-tl/witness_fix/sources.list',r'^L=','bootstrap')
    edge('src-tl/node/fetch_witness.sh','src-tl/node/fetch.sh','PRE=1 FROM=1 sh','runtime')
    for f in ['genesis.sh','fetch.sh']:edge('scripts/node-devnet/val-input.sh','src-tl/node/'+f,'sh .*'+re.escape('/'+f),'startup input')
    for f in ['forks.sh','fetch.sh']:edge('src-tl/node/genesis.sh','src-tl/node/'+f,'sh .*'+re.escape('/'+f),'startup input')
    for f in ['build.sh','fetch-live.sh']:edge('scripts/node-follow/run.sh','scripts/node-follow/'+f,'sh .*'+re.escape('/'+f),'runtime/cold build')
    for f in ['build.sh','build-p2p.sh']:edge('scripts/node-follow/p2p.sh','scripts/node-follow/'+f,'sh .*'+re.escape('/'+f),'runtime cold build')
    edge('scripts/node-follow/p2p.sh','tests/crypto/tlc.sh',r'^TLC=','runtime cold build','TLC default')
    edge('scripts/node-follow/p2p.sh','src-tl/node/genesis.sh','sh .*node/genesis.sh','startup input')
    for f in ['fetch.sh','senders.sh']:edge('scripts/node-replay/run.sh','scripts/node-replay/'+f,'sh .*'+re.escape('/'+f),'replay/live runtime')
    for f in ['build.sh','fetch-live.sh']:edge('scripts/node-replay/run.sh','scripts/node-follow/'+f,'sh .*'+re.escape('/'+f),'replay/live runtime')
    for f in ['build.sh','fetch-live.sh']:edge('scripts/node-devnet/follow.sh','scripts/node-follow/'+f,'sh .*'+re.escape('/'+f),'localchain runtime')
    edge('scripts/node-devnet/follow.sh','src-tl/node/forks.sh','sh .*forks.sh','localchain runtime')
    for f in ['fetch.sh','state-lines.sh']:edge('scripts/node-replay/tempo-snap.sh','scripts/node-replay/'+f,'sh .*'+re.escape('/'+f),'snapshot preparation')
    for f in ['run.sh','tempo-snap.sh']:edge('scripts/node-replay/box-run.sh','scripts/node-replay/'+f,'sh .*'+re.escape('/'+f),'optional node supervisor')
    edge('scripts/node-replay/box-run.sh','scripts/run-id.sh','sh scripts/run-id.sh','optional node supervisor')
    edge('scripts/node-witness/fetch-rolling.sh','scripts/node-witness/fetch-recent.sh','sh .*fetch-recent.sh','sparse materialization')
    for f in ['fetch_witness.sh','fetch_state.sh','fetch_witness_fix.sh']:edge('scripts/node-witness/fetch-recent.sh','src-tl/node/'+f,'sh .*'+re.escape('/'+f),'sparse materialization')
    edge('scripts/mixnet/up.sh','scripts/mixnet/node.sh',r'^N=','adjacent deployment','registry initialized then invoked as $N','resolved variable declaration; dynamic generated command edge separately unknown')
    edge('scripts/mixnet/up.sh','scripts/node-devnet/tl-validator-full.sh','c=.*tl-validator-full.sh|"exec env .*tl-validator-full.sh','adjacent deployment','TL_VAL=full')
    edge('scripts/mixnet/up.sh','scripts/mixnet/tl-follow.sh','exec env .*tl-follow.sh','adjacent deployment','tl follower')
    edge('scripts/node-replay/senders.sh','src-tl/node/sources.sh',r'^  \. .*sources.sh','sender worker cold build','SENDERS enabled, build mode')
    edge('tests/spf/tlc.sh','scripts/build0.sh',r'^exec .*scripts/build0.sh','configured frontend')
    # Embedded jq in TL must not disappear behind .tl extension/function-line meter.
    embedded=[]
    for name,prefix in [('src-tl/fetch_live/config.tl','fls_q_'),('src-tl/mixnet_follow/follow.tl','mf_q')]:
     for i,line in enumerate(read_text(name).splitlines(),1):
      m=re.match(r'var (\w+):.*= (".*");$',line)
      if m and m.group(1).startswith(prefix):
       payload=ast.literal_eval(m.group(2)); embedded.append(dict(container=name,line=i,symbol=m.group(1),language='jq',payload=payload,payload_bytes=len(payload.encode()),physical_definition_lines=1,classification='our_handwritten_foreign_runtime_policy_embedded_in_TL',source_url=source_url(name,i),exception_approved=False,port_required=True))
    unknowns=[
     dict(kind='compiler_and_frontend_overrides',sites=['scripts/node-follow/build.sh:10,32','src-tl/mixnet_follow/follow.tl:132','src-tl/node/fetch_witness_fix.sh:6–8,33–35','scripts/node-replay/run.sh:28–35'],input='TLC/TL0C and compiler positional arguments',status='UNKNOWN if configured away from reviewed seed/frontends; may execute OUR or outside wrappers; do not infer absence'),
     dict(kind='executable_overrides',sites=['scripts/node-follow/p2p.sh:30–32,58','src-tl/mixnet_follow/follow.tl:129,112–113','src-tl/drivers/validator_launcher.tl:253–275,356–369'],input='BIN/FETCH/TL_FOLLOW_BIN/AGE/state and grind executable arguments',status='UNKNOWN provenance when overridden; default generated TL executable expected, age external tool not repository source'),
     dict(kind='module_graph_overrides',sites=['src-tl/node/sources.sh:6–7,42–64,103–157','scripts/node-follow/build.sh:34'],input='CRYPTO_DIR/STORE_DIR/EXEC_DIR/PC_FILES/STATE_FILES/HANDLER_FILES/DRIVER',status='default repository TL graph only; configured outside trees or emitted modules UNKNOWN until pinned'),
     dict(kind='PATH_command_resolution',sites=['src-tl/fetch_live/config.tl:28,50,136','src-tl/mixnet_follow/follow.tl:35,39,48','scripts/node-devnet/build-validator.sh:51'],input='jq/curl/sleep/compiler command names, shell utilities, inherited wrappers',status='External tool implementation LOC excluded by scope, but OUR replacements cannot be ruled out without exact resolved executable pins'),
     dict(kind='registry_generated_shell_command',sites=['scripts/mixnet/up.sh:130–158','scripts/mixnet/node.sh:31,42'],input='MIXNET/run/*/cmd arbitrary generated/user-provided shell text',status='UNKNOWN extensible dependency closure; full TL branches visible, other clients intentionally outside scoped node; fail closed for whole-repo-zero claim'),
     dict(kind='snapshot_external_tool',sites=['scripts/node-replay/tempo-snap.sh:21–39,47–53'],input='TEMPO/CONV executable positional arguments',status='tempo binary is outside-repository product dependency, converter expected built TL; provenance unknown if replaced')]
    counts={}
    for r in records.values():
     c=counts.setdefault(r['tier'],dict(files=0,physical_lines=0,bytes=0)); c['files']+=1;c['physical_lines']+=r['physical_lines'];c['bytes']+=r['bytes']
    core=counts['core_entrypoint_closure']; ext=counts['operational_node_entrypoint_extension']; opt=counts['optional_runtime_data_and_supervision']
    # Require an argument-use site for each embedded program, not just its declaration.
    uses = ['src-tl/fetch_live/live.tl', 'src-tl/drivers/fetch_live.tl', 'src-tl/mixnet_follow/follow.tl']
    for row in embedded:
     row['use_sites'] = []
     for path in uses:
      for line, text in enumerate(read_text(path).splitlines(), 1):
       if re.search(r'bufaddr\(' + re.escape(row['symbol']) + r'\)', text) and not text.lstrip().startswith('//'):
        row['use_sites'].append(dict(path=path,line=line,source_url=source_url(path,line),text=text))
     assert row['use_sites'], row['symbol']
     row['dispatch_source_url'] = source_url('src-tl/fetch_live/live.tl',71) if row['symbol'].startswith('fls_') else row['use_sites'][0]['source_url']
    for unknown in unknowns:
     unknown['source_urls'] = [source_url(site.split(':',1)[0],int(re.search(r':(\d+)',site).group(1))) for site in unknown['sites']]
    summary = dict(base=BASE,tree=TREE,old_scoped_ledger=dict(files=16,physical_lines=628,complete=False),counts_by_tier=counts,known_root_closure_plus_operational=dict(files=core['files']+ext['files']+opt['files'],physical_lines=core['physical_lines']+ext['physical_lines']+opt['physical_lines']),embedded_foreign=dict(programs=len(embedded),physical_definition_lines=len(embedded),payload_bytes=sum(x['payload_bytes'] for x in embedded)),evidence_edges=len(edges),unknown_dynamic_call_groups=len(unknowns),closure_proven=False,whole_repo_foreign_runtime_total=None)
    assert core['files']==24 and core['physical_lines']==988
    assert summary['known_root_closure_plus_operational']==dict(files=34,physical_lines=1506)
    assert summary['embedded_foreign']==dict(programs=11,physical_definition_lines=11,payload_bytes=625)
    obj = dict(**summary,generator='scripts/inventory-runtime.py',generator_role='audit-only; not production runtime source',collection='curated static default/optional call graph; not automatic whole-repository dependency discovery',root_entrypoints=['scripts/node-devnet/tl-validator-full.sh','scripts/mixnet/tl-follow.sh','scripts/node-follow/run.sh','scripts/node-follow/p2p.sh'],extended_operational_roots=['scripts/node-replay/run.sh','scripts/node-devnet/follow.sh','scripts/node-replay/box-run.sh','scripts/node-witness/fetch-rolling.sh','scripts/node-witness/fetch-recent.sh'],scope='Repository-owned scripts and manifests in reviewed default/optional modes, with adjacent deployment generators labeled separately. External utility implementation source is excluded; our embedded programs are not.',embedded_source_containers={name:dict(sha256=digest(read_bytes(name)),physical_lines=len(read_bytes(name).splitlines()),source_url=source_url(name),counted_as_whole_foreign_file=False) for name in sorted(set(row['container'] for row in embedded))},historical_ledger_source_url=source_url('docs/node-source-inventory/runtime-orchestration.csv'),rows=sorted(records.values(),key=lambda row:(row['tier'],row['path'])),edges=edges,embedded_foreign_programs=embedded,unknown_dynamic_calls=unknowns,exclusions=[dict(path='oracle/**',reason='Rust reference/oracle implementations not called by scoped TL node entrypoints'),dict(path='tests/** except listed compiler frontends and manifest data',reason='ordinary fixtures, reference implementations and harnesses are not production dependencies merely because they invoke production code'),dict(path='scripts/test.sh scripts/mutate.sh scripts/scorecard.sh scripts/meter.sh and load/fault/benchmark scripts',reason='CI/measurement/fault workloads, not descendants of reviewed production roots'),dict(path='scripts/node-devnet/start.sh genesis.sh genesis-box.sh',reason='separate Rust reference devnet; src-tl/node/genesis.sh is instead included production source'),dict(path='scripts/node-replay/bench*.sh synth.sh sample.sh',reason='benchmark/synthetic roots; operational replay/run.sh and fetch.sh ARE included'),dict(path='scripts/mixnet/zempo-*.sh rust-follow-check.sh',reason='other-client adapters/reference comparisons, not scoped TL node')],claim='Known static lower-bound inventory, not full dynamic closure, whole-repository zero foreign code, behavior acceptance, or approval of FFI/bootstrap exceptions. Opaque JIT literals and unchecked/trusted TL are separate trust inventories.')
    files = {'inventory.json':json.dumps(obj,indent=2)+'\n','counts.json':json.dumps(summary,indent=2)+'\n','files.csv':render_csv(obj['rows'],list(next(iter(records.values())).keys()))}
    embedded_csv = [dict(row,use_sites=json.dumps(row['use_sites'],separators=(',',':'))) for row in embedded]
    files['embedded-jq.csv'] = render_csv(embedded_csv,list(embedded_csv[0]))
    edge_rows=[]
    for item in edges:
     edge_rows.append({**{k:item[k] for k in ['source','target','phase','condition','resolution']},'source_lines':';'.join(str(x['line']) for x in item['evidence']),'source_url':source_url(item['source'],item['evidence'][0]['line']),'target_source_url':source_url(item['target']) if '*' not in item['target'] else URL+'src-tl/exec/build.d','evidence':json.dumps(item['evidence'],separators=(',',':'))})
    files['edges.csv'] = render_csv(edge_rows,list(edge_rows[0]))
    # Deterministic source data only: no host paths, timestamps, local receipts or tool logs.
    failed=[]
    for name,text in sorted(files.items()):
     data=text.encode('utf-8'); path=ROOT/OUTPUT/name
     if args.check:
      if not path.exists() or path.read_bytes()!=data: failed.append(str(OUTPUT/name))
     else:
      path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data)
    if failed: raise SystemExit('inventory differs: '+', '.join(failed))
    print(json.dumps(summary,sort_keys=True))


if __name__ == "__main__":
    main()
