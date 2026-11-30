#!/usr/bin/env python3
"""STATIC controls only: compiler selection/argv and REAL source-byte assembly.

No compiler, child process, TL executable, RPC, or mock compiler is run here.
Passing these tests is not native compilation or proof evidence.
"""
import ast
import hashlib
from contextlib import nullcontext
import json
import re
import importlib.util
from pathlib import Path
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('wf_build', ROOT / 'tests/node/witness_fix/build.py')
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)

EXPECTED_SOURCES = (
    'src-tl/rt.tl', 'src-tl/sys.tl', 'src-tl/exec/span.tl', 'src-tl/lib/json.tl',
    'src-tl/crypto/keccak.tl', 'src-tl/crypto/keccak_f.tl',
    'src-tl/witness_fix/bytes.tl', 'src-tl/witness_fix/policy.tl', 'src-tl/witness_fix/text.tl', 'src-tl/witness_fix/process.tl',
    'src-tl/witness_fix/rpc.tl', 'src-tl/witness_fix/rewrite.tl',
    'src-tl/witness_fix/collapse.tl', 'src-tl/witness_fix/files.tl',
    'src-tl/drivers/fetch_witness_fix.tl',
)


class BuildContract(unittest.TestCase):
    def test_nonempty_tlc_always_wins_without_mutating_environment(self):
        env = {'TLC': '/frontend ; literal', 'TL0C': '/backend',
               'SHIPPY_REMOTE': '', 'RUSTC_WRAPPER': 'literal = ; $(x)\n',
               'CARGO_BUILD_RUSTC_WRAPPER': '/wrapper'}
        before = dict(env)
        self.assertEqual(build.select_compiler(env), ('file-list', env['TLC']))
        self.assertEqual(build.select_compiler(env, '/override'), ('file-list', env['TLC']))
        self.assertEqual(env, before)

    def test_only_explicit_tl0c_selects_stdin(self):
        self.assertEqual(build.select_compiler({'TL0C': '/backend'}), ('stdin', '/backend'))
        self.assertEqual(build.select_compiler({'TLC': '', 'TL0C': '/backend'}), ('stdin', '/backend'))
        self.assertEqual(build.select_compiler({}, Path('/explicit')), ('stdin', '/explicit'))
        for env in ({}, {'TLC': '', 'TL0C': ''}, {'TLC': ''}):
            with self.assertRaises(ValueError):
                build.select_compiler(env)

    def test_file_list_frontend_exact_literal_argv(self):
        root = Path('/repo space;literal$(no-command)')
        out = root / 'out literal; partial'
        compiler = '/frontend literal; space'
        self.assertEqual(build.build_plan('file-list', compiler, out, root),
                         [compiler, 'build0', *(str(root / f) for f in EXPECTED_SOURCES), '-o', str(out)])

    def test_stdin_compiler_exact_argv_no_files_or_output_flag(self):
        self.assertEqual(build.build_plan('stdin', '/backend literal', Path('/out')),
                         ['/backend literal', 'build0'])
        with self.assertRaises(ValueError):
            build.build_plan('guess', '/backend', Path('/out'))

    def test_real_source_order_and_per_file_separator(self):
        self.assertEqual(build.ROOT, ROOT)
        self.assertEqual(build.SOURCES, EXPECTED_SOURCES)
        self.assertEqual(len(build.SOURCES), len(set(build.SOURCES)))
        stream = build.source_stream()
        expected = b''.join((ROOT / f).read_bytes() + b'\n\x1c' for f in EXPECTED_SOURCES)
        self.assertEqual(stream, expected)
        self.assertEqual(stream.count(b'\x1c'), len(EXPECTED_SOURCES))
        for path, chunk in zip(EXPECTED_SOURCES, stream.split(b'\x1c')[:-1], strict=True):
            self.assertEqual(chunk, (ROOT / path).read_bytes() + b'\n')
        self.assertIn(b'fn wf_collapse()', stream)
        self.assertIn(b'fn keccak256(', stream)
        self.assertIn(b'fn j_parse()', stream)
        self.assertEqual(sum((ROOT / f).read_text().count('fn main(') for f in EXPECTED_SOURCES), 1)

    def test_build_has_one_process_launch_no_env_rewriting_or_mode_probe(self):
        tree = ast.parse((ROOT / 'tests/node/witness_fix/build.py').read_text())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'Popen']
        self.assertEqual(len(calls), 1)
        self.assertNotIn('env', {kw.arg for kw in calls[0].keywords})
        # Compilation is explicit main-only; importing this helper never runs it.
        self.assertTrue(hasattr(build, 'main'))


class CacheContract(unittest.TestCase):
    # Pure file/hash controls; never executes a compiler or the bootstrap.
    def test_all_production_control_and_compiler_inputs_invalidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = (*build.SOURCES, 'tests/node/witness_fix/build.py',
                     'src-tl/node/fetch_witness_fix.sh', 'src-tl/witness_fix/sources.list', 'scripts/build0.sh', 'tests/node/pcvec/native_gate.py')
            for name in paths:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b'fixture')
            snap = {'resolved': '/literal/compiler path;$(none)', 'sha256': 'a' * 64}
            with patch.object(build, 'compiler_snapshot', return_value=snap):
                key = build.cache_key('stdin', '/unused', root)
                self.assertRegex(key, r'^[0-9a-f]{64}$')
                self.assertEqual(key, build.cache_key('stdin', '/unused', root))
                self.assertNotEqual(key, build.cache_key('file-list', '/unused', root))
                for name in paths:
                    p = root / name
                    p.write_bytes(b'changed')
                    self.assertNotEqual(key, build.cache_key('stdin', '/unused', root), name)
                    p.write_bytes(b'fixture')
                snap['sha256'] = 'b' * 64
                self.assertNotEqual(key, build.cache_key('stdin', '/unused', root))
                (root / paths[0]).write_bytes(b'x' * 8388609)
                with self.assertRaises(ValueError):
                    build.cache_key('stdin', '/unused', root)

    def test_launcher_is_only_quoted_build_cache_exec_no_algorithm_fallback(self):
        source = (ROOT / 'tests/node/witness_fix/bootstrap.proposed.sh').read_text()
        self.assertEqual((ROOT / 'src-tl/node/fetch_witness_fix.sh').read_bytes(),
                         (ROOT / 'tests/node/witness_fix/bootstrap.proposed.sh').read_bytes())
        self.assertEqual(hashlib.sha256((ROOT / 'tests/node/witness_fix/reference.sh').read_bytes()).hexdigest(),
                         '3c83acf82f7c1b7106f24acc4685c0fdc6fde900a63607e9ad6bd0815e82e277')
        self.assertIn('exec "$B" "$@"', source)
        self.assertIn('while IFS= read -r f;', source)
        self.assertIn('flock 9', source)
        self.assertIn('TL0C="$C" /bin/sh "$R/scripts/build0.sh"', source)
        self.assertNotRegex(source, r'\b(?:python3?|curl|jq|awk|eval)\b')
        self.assertNotIn('unset ', source)
        self.assertNotIn('kill ', source)
        self.assertEqual(tuple((ROOT / 'src-tl/witness_fix/sources.list').read_text().splitlines()), EXPECTED_SOURCES)



class OwnedCleanupControls(unittest.TestCase):
    # These are process-object/OS-call mocks ONLY. No fork, subprocess, native
    # compiler, subreaper activation, or actual signal is performed.
    def fixture(self, cleanup=None):
        tree = SimpleNamespace(active=False, proc=None)
        tree.start = Mock(side_effect=lambda: setattr(tree, 'active', True))
        tree.cleanup = Mock(return_value=cleanup or {
            'confirmed': True, 'unexpected_survivors': False, 'term': 0, 'kill': 0,
            'remaining': [], 'error': ''})
        owner = SimpleNamespace(OwnedTree=Mock(return_value=tree),
                                interrupt_handlers=lambda: nullcontext(), check_interrupt=Mock())
        child = Mock(pid=876543, returncode=0, stdin=None, stdout=None, stderr=None)
        child.communicate.return_value = (b'out', b'err')
        return owner, tree, child

    def test_completed_reaped_child_never_numeric_signal_even_if_pgid_reused(self):
        owner, tree, child = self.fixture()
        with patch.object(build, 'load_owner', return_value=owner), patch.object(build.subprocess, 'Popen', return_value=child), patch('os.killpg') as pgkill, patch('os.kill') as pidkill:
            self.assertEqual(build.owned_communicate(['/literal'], 3), (0, b'out', b'err'))
            pgkill.assert_not_called()
            pidkill.assert_not_called()
        child.communicate.assert_called_once_with(input=None, timeout=3)
        tree.cleanup.assert_called_once()
        # No wrapper launch/cleanup code contains even a numeric signal API.
        for rel in ['tests/node/witness_fix/build.py', 'tests/node/witness_fix/run.py']:
            source = (ROOT / rel).read_text()
            self.assertNotIn('killpg(', source)
            self.assertNotIn('os.kill(', source)

    def test_existing_owner_normal_completion_sends_no_signal(self):
        owner = build.load_owner()
        tree = owner.OwnedTree.__new__(owner.OwnedTree)
        tree.active = False
        tree.proc = Mock(returncode=0)
        tree.children = Mock(return_value=iter(()))
        with patch.object(owner.signal, 'pidfd_send_signal') as send, patch.object(owner.os, 'killpg') as pgkill:
            report = tree.cleanup()
            self.assertTrue(report['confirmed'])
            self.assertEqual((report['term'], report['kill']), (0, 0))
            send.assert_not_called()
            pgkill.assert_not_called()

    def test_existing_owner_identity_change_after_pidfd_open_never_signals(self):
        owner = build.load_owner()
        for changed in [(11, 202, 'S'), (12, 101, 'S')]:
            tree = owner.OwnedTree.__new__(owner.OwnedTree)
            tree.pid = 11
            tree.proc = None
            tree.before = Mock()
            tree.children = Mock(return_value=[(876543, (11, 101, 'S'))])
            tree.read_stat = Mock(return_value=changed)
            report = {'term': 0, 'kill': 0}
            with patch.object(owner.os, 'pidfd_open', return_value=321), patch.object(owner.os, 'close') as close, patch.object(owner.signal, 'pidfd_send_signal') as send:
                tree.scan(1, signal.SIGKILL, report)
                send.assert_not_called()
                close.assert_called_once_with(321)
            self.assertEqual(report, {'term': 0, 'kill': 0})

    def test_timeout_preserved_and_owned_cleanup_receipt_written(self):
        owner, tree, child = self.fixture()
        timeout = subprocess.TimeoutExpired(['/literal'], 3)
        child.communicate.side_effect = timeout
        child.stdin = Mock()
        child.stdin.close.side_effect = BrokenPipeError('synthetic closed pipe')
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / 'owned.json'
            with patch.object(build, 'load_owner', return_value=owner), patch.object(build.subprocess, 'Popen', return_value=child):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    build.owned_communicate(['/literal'], 3, receipt=receipt)
            self.assertIs(caught.exception, timeout)
            result = json.loads(receipt.read_text())
            self.assertTrue(result['timed_out'])
            self.assertTrue(result['pipe_close_error'])
            self.assertTrue(result['cleanup']['confirmed'])
            tree.cleanup.assert_called_once()

    def test_adopted_survivor_or_unconfirmed_cleanup_cannot_be_success(self):
        for cleanup in [
            {'confirmed': True, 'unexpected_survivors': True, 'term': 1, 'kill': 1},
            {'confirmed': False, 'unexpected_survivors': False, 'term': 0, 'kill': 0},
        ]:
            owner, tree, child = self.fixture(cleanup)
            with tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp) / 'owned.json'
                with patch.object(build, 'load_owner', return_value=owner), patch.object(build.subprocess, 'Popen', return_value=child):
                    with self.assertRaises(RuntimeError):
                        build.owned_communicate(['/literal'], 3, receipt=receipt)
                self.assertEqual(json.loads(receipt.read_text())['cleanup'], cleanup)

    def test_ambiguous_preexisting_children_refuse_launch(self):
        owner, tree, child = self.fixture()
        tree.start.side_effect = RuntimeError('preexisting child')
        with patch.object(build, 'load_owner', return_value=owner), patch.object(build.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(RuntimeError, 'preexisting child'):
                build.owned_communicate(['/literal'], 3)
            spawn.assert_not_called()
            tree.cleanup.assert_not_called()

    def test_selected_compiler_before_after_snapshot_detects_content_change(self):
        # Inert data file: NEVER executed or used as a compiler fixture.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'compiler identity inert bytes'
            path.write_bytes(b'first content')
            before = build.compiler_snapshot(path)
            self.assertEqual(before, build.compiler_snapshot(path))
            path.write_bytes(b'other content')
            self.assertNotEqual(before, build.compiler_snapshot(path))
        tree = ast.parse((ROOT / 'tests/node/witness_fix/build.py').read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        snapshots = [n for n in ast.walk(main) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'compiler_snapshot']
        self.assertEqual(len(snapshots), 2)
        text = (ROOT / 'tests/node/witness_fix/build.py').read_text()
        self.assertIn('if compiler_before != compiler_after:', text)
        self.assertLess(text.index('compiler_before = compiler_snapshot('), text.index('returncode, _, _ = owned_communicate('))
        self.assertLess(text.index('returncode, _, _ = owned_communicate('), text.index('compiler_after = compiler_snapshot('))


class CapacityContracts(unittest.TestCase):
    # Lexical declaration/write checks + integer boundary model only. These
    # do NOT invoke TL, prove intervals or certify compiler acceptance.
    def check_counter(self, counter, cap, value, declaration, writer, function, arrays):
        source = '\n'.join((ROOT / p).read_text() for p in EXPECTED_SOURCES)
        declared = (ROOT / ('src-tl/witness_fix/' + declaration)).read_text()
        self.assertEqual(declared.count(f'@capacity({cap}, fatal) var {counter}: u64;'), 1)
        self.assertRegex(source, rf'const {cap} = {value};')
        for array in arrays:
            self.assertRegex(source, rf'var {array}: \[u64; {cap}\];')
        writer_source = (ROOT / ('src-tl/witness_fix/' + writer)).read_text()
        tail = writer_source.split(f'fn {function}(', 1)[1].split('{', 1)[1]
        depth, end = 1, 0
        for end, char in enumerate(tail):
            depth += (char == '{') - (char == '}')
            if depth == 0:
                break
        body = tail[:end]
        guard = f'if {counter} >= {cap} {{ wf_die(3); }}'
        increment = f'{counter} = {counter} + 1;'
        self.assertIn(guard, body)
        self.assertEqual(body.count(increment), 1)
        first_write = min(body.index(f'{array}[{counter}] =') for array in arrays)
        self.assertLess(body.index(guard), first_write)
        self.assertLess(first_write, body.index(increment))
        # No hidden counter assignments other than zero resets or this single
        # guarded +1. Counter N is a valid full state, NOT a valid index.
        stores = re.findall(rf'\b{counter}\s*=(?!=)\s*([^;]+);', source)
        self.assertEqual(stores.count(f'{counter} + 1'), 1)
        self.assertTrue(all(rhs.strip() in ('0', f'{counter} + 1') for rhs in stores))
        for count in (0, value - 1, value, value + 1):
            if count >= value:
                self.assertFalse(count < value)  # fatal branch, no write/+1
            else:
                self.assertTrue(0 <= count < value)
                self.assertTrue(count + 1 <= value)  # inclusive capacity

    def test_need_count_capacity(self):
        # The pointer-bearing three-array table was replaced, not relabeled.
        # Check both the legacy inclusive counter store and actual owned table.
        source = (ROOT / 'src-tl/witness_fix/collapse.tl').read_text()
        self.assertIn('@capacity(WF_ITEMS, fatal) var wf_needn: u64;', source)
        self.assertIn('var wf_needs: [u8; WFP_NEED_BYTES];', source)
        self.assertIn('var wf_need_scratch: [u8; 136];', source)
        for removed in ('wf_nb', 'wf_na', 'wf_np'):
            self.assertNotRegex(source, rf'\b{removed}\b')
        body = source.split('fn wf_need(', 1)[1].split('fn wf_need_at(', 1)[0]
        parts = ('wfp_need_add(bufaddr(wf_needs), WFP_NEED_BYTES, wf_needn, bufaddr(wf_need_scratch))',
                 'if index == U64_ALL { wf_die(3); }', 'if index == wf_needn',
                 'if wf_needn >= WF_ITEMS { wf_die(3); }', 'wf_needn = wf_needn + 1;')
        positions = [body.index(part) for part in parts]
        self.assertEqual(positions, sorted(positions))
        stores = re.findall(r'\bwf_needn\s*=(?!=)\s*([^;]+);', source)
        self.assertEqual(stores.count('wf_needn + 1'), 1)
        self.assertTrue(all(rhs.strip() in ('0', 'wf_needn + 1') for rhs in stores))
        policy = (ROOT / 'src-tl/witness_fix/policy.tl').read_text()
        self.assertIn('const WFP_NEEDS = 4096;', policy)
        self.assertIn('const WFP_NEED_BYTES = 557056;', policy)
        self.assertEqual(4096 * 136, 557056)
        add = policy.split('fn wfp_need_add(', 1)[1].split('fn wfp_need_swap(', 1)[0]
        self.assertLess(add.index('if order == 0 { return i; }'), add.index('if n >= WFP_NEEDS'))
        self.assertLess(add.index('if n >= WFP_NEEDS'), add.index('store8(table + dst'))
        self.assertIn('if cap < 136 || off > cap - 136', add)
        for count in (0, 4095, 4096):
            if count < 4096:
                self.assertLessEqual((count + 1) * 136, 557056)
            else:
                self.assertEqual(count * 136, 557056)  # full state, no append

    def test_add_count_capacity(self):
        self.check_counter('wf_addn', 'WF_SLOTS', 16384, 'rewrite.tl', 'rewrite.tl', 'wf_add', ('wf_ab', 'wf_ak', 'wf_at'))

    def test_epoch_count_capacity(self):
        self.check_counter('wf_en', 'WF_ITEMS', 4096, 'rewrite.tl', 'rewrite.tl', 'wf_initial', ('wf_epochs',))

    def test_seen_count_capacity(self):
        self.check_counter('wf_seen_n', 'WF_SLOTS', 16384, 'rewrite.tl', 'rewrite.tl', 'wf_initial', ('wf_seen_kind', 'wf_seen_addr', 'wf_seen'))

    def test_file_count_capacity(self):
        self.check_counter('wf_fn', 'WF_FILES', 16, 'rewrite.tl', 'files.tl', 'wf_load', ('wf_paths', 'wf_orig', 'wf_olen', 'wf_files', 'wf_lens', 'wf_dev', 'wf_ino', 'wf_mode'))

    def test_request_count_capacity(self):
        self.check_counter('wf_reqn', 'WF_ITEMS', 4096, 'rpc.tl', 'rpc.tl', 'wf_req', ('wf_rb', 'wf_ra'))

    def test_slot_count_capacity(self):
        self.check_counter('wf_sn', 'WF_SLOTS', 16384, 'rpc.tl', 'rpc.tl', 'wf_slot', ('wf_sr', 'wf_ss'))


class DynamicCapacityExtent(unittest.TestCase):
    # Source and integer models ONLY: no TL/compiler/native execution.
    def test_append_commits_explicitly_checked_local_extent(self):
        text = (ROOT / 'src-tl/witness_fix/text.tl').read_text()
        body = text.split('fn wf_bytes(', 1)[1].split('fn wf_text(', 1)[0]
        self.assertIn('@capacity(WF_CAP, fatal) var wf_n: u64;', text)
        parts = ('if n > WF_CAP { wf_die(3); }',
                 'let end = wfb_append(wf_buf, WF_CAP, wf_n, p, n);',
                 'if end > WF_CAP { wf_die(3); }', 'wf_n = end;')
        positions = [body.index(part) for part in parts]
        self.assertEqual(positions, sorted(positions))
        kernel = (ROOT / 'src-tl/witness_fix/bytes.tl').read_text()
        append = kernel.split('fn wfb_append(', 1)[1].split('fn wfb_digit(', 1)[0]
        self.assertLess(append.index('if used > cap'), append.index('cap - used'))
        self.assertLess(append.index('if n > cap - used'), append.index('store8'))
        self.assertIn('@span(dst, cap, src, n)', kernel)
        self.assertNotIn('@trusted', kernel)

    def test_checked_extent_preserves_inclusive_boundary_and_overflow_rejection(self):
        cap = 8388608
        for count in (0, 1, cap - 1, cap):
            for size in (0, 1, cap - 1, cap, cap + 1, 18446744073709551615):
                old_accepts = size <= cap and count <= cap - size
                new_accepts = old_accepts and count + size <= cap
                self.assertEqual(old_accepts, new_accepts)
                if new_accepts:
                    self.assertLessEqual(count + size, cap)
                    self.assertLess(count + size, 18446744073709551616)
        self.assertEqual((cap - 1) + 1, cap)  # a full state is allowed

    def test_all_eight_candidate_capacity_store_forms_audited(self):
        files = sorted((ROOT / 'src-tl/witness_fix').glob('*.tl')) + [ROOT / 'src-tl/drivers/fetch_witness_fix.tl']
        text = '\n'.join(p.read_text() for p in files)
        counters = re.findall(r'@capacity\(\w+, fatal\) var (\w+): u64;', text)
        self.assertEqual(set(counters), {'wf_n', 'wf_needn', 'wf_addn', 'wf_en', 'wf_seen_n', 'wf_fn', 'wf_reqn', 'wf_sn'})
        self.assertEqual(len(counters), 8)
        for counter in counters:
            stores = re.findall(rf'\b{counter}\s*=(?!=)\s*([^;]+);', text)
            allowed = {'0', f'{counter} + 1'}
            if counter == 'wf_n':
                allowed.add('end')
                self.assertEqual(stores.count('end'), 1)
            self.assertTrue(all(rhs.strip() in allowed for rhs in stores), (counter, stores))


class ParserInputHandoff(unittest.TestCase):
    # Static guards/provenance and numeric boundary models, NOT mapped-memory
    # execution, TL compilation, a region proof or new trusted assumptions.
    def test_guarded_local_snapshots_precede_each_ranged_parser_store(self):
        rpc = (ROOT / 'src-tl/witness_fix/rpc.tl').read_text()
        body = rpc.split('fn wf_schema(', 1)[1].split('fn wf_post(', 1)[0]
        local = 'let data = wf_capture; let size = wf_captured;'
        guard = 'if data == 0 || data >= 140737488355328 || size >= WF_CAP { wf_die(1); }'
        parts = (local, guard, 'js_in = data;', 'j_in = data;', 'js_len = size;', 'let root = j_parse();')
        positions = [body.index(part) for part in parts]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn('js_in = wf_capture;', body)
        self.assertNotIn('js_len = wf_captured;', body)
        self.assertNotIn('@trusted', body)
        json_source = (ROOT / 'src-tl/lib/json.tl').read_text()
        self.assertIn('@range(140737488355328) var js_in: u64;', json_source)
        self.assertIn('@range(140737488355328) var j_in: u64;', json_source)
        self.assertIn('@range(JS_CAP) var js_len: u64;', json_source)

    def test_existing_capture_mapping_extent_matches_json_span_contract(self):
        source = '\n'.join((ROOT / p).read_text() for p in EXPECTED_SOURCES)
        # Do not invent a span for an 8 MiB allocation: this is the full
        # JS_CAP block (plus wf_mem's slack), with a smaller capture/read
        # acceptance cap.
        self.assertEqual(re.findall(r'\bwf_capture\s*=(?!=)\s*([^;]+);', source), ['rt_alloc(WF_CAPTURE_MAP)'])
        self.assertIn('const WF_CAPTURE_MAP = 276824072;', source)
        self.assertGreaterEqual(276824072, 268435456 + 8388608)
        self.assertIn('const JS_CAP = 268435456;', source)
        self.assertIn('const WF_CAP = 8388608;', source)
        self.assertIn('@span(return, JS_CAP) fn js_ib()', source)
        self.assertIn('@span(return, JS_CAP) fn j_ib()', source)

    def test_parser_range_and_capture_boundary_model(self):
        top, cap, json_cap = 140737488355328, 8388608, 268435456
        for address in (0, 1, top - 1, top, 18446744073709551615):
            for size in (0, cap - 1, cap, json_cap, 18446744073709551615):
                accepted = address != 0 and address < top and size < cap
                if accepted:
                    self.assertTrue(0 < address < top)
                    self.assertTrue(0 <= size < cap < json_cap)
        self.assertFalse(0 != 0 and 0 < top)
        self.assertFalse(cap < cap)  # capture's exact cap remains rejected


if __name__ == '__main__':
    unittest.main()
