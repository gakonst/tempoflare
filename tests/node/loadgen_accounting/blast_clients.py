#!/usr/bin/env python3
"""Exercise blast's actual wait/summary gate with owned synthetic shell clients.
No compiler, native loadgen, network, signing or benchmark is invoked.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest
from check import sample_output

SCRIPT = Path(__file__).resolve().parents[3] / 'scripts/mixnet/blast.sh'
TEXT = SCRIPT.read_text()
GATE = TEXT.split('# client-completeness: begin\n')[1].split('# client-completeness: end')[0]

class Gate(unittest.TestCase):
    def run_gate(self, output=None, status=0, gate=GATE):
        with tempfile.TemporaryDirectory(prefix='blast-gate-') as tmp:
            path = Path(tmp)
            valid = sample_output()
            (path / 'out0').write_bytes(valid if output is None else output)
            (path / 'out1').write_bytes(valid)
            # The failed first sender cannot make the gate skip reaping second.
            shell = gate + '''
W=$1; SENDERS=2; pids=()
(exit "$2") & pids+=("$!")
(sleep 0.02; echo reaped > "$W/second-done") > /dev/null 2>&1 & pids+=("$!")
blast_wait_clients; status=$?
# Observe BEFORE test cleanup or communicate() can mask an early return.
if [ -f "$W/second-done" ]; then echo yes; else echo no; fi > "$W/waited-at-return"
for pid in "${pids[@]}"; do wait "$pid" || :; done
exit "$status"
'''
            result = subprocess.run(['bash', '-u', '-c', shell, '_', tmp, str(status)],
                                    capture_output=True, timeout=2)
            self.assertEqual((path / 'waited-at-return').read_text(), 'yes\n',
                             'second child not waited by gate')
            return result

    def test_wait_oracle_rejects_early_return(self):
        with self.assertRaisesRegex(AssertionError, "second child not waited by gate"):
            self.run_gate(gate="blast_wait_clients() { return 0; }\n")

    def test_complete(self):
        self.assertEqual(self.run_gate().returncode, 0)

    def test_exit_failure_even_with_T(self):
        self.assertNotEqual(self.run_gate(status=13).returncode, 0)

    def test_invalid_or_incomplete_T(self):
        valid = sample_output()
        for output in (b'', b'B 1 sent=0 ok=0 err=0 wait_ms=0\n', valid+valid,
                       valid.replace(b'wr_txs=7', b'wr_txs=6'),
                       valid.replace(b'wr_sat=0', b'wr_sat=1'),
                       valid.replace(b'wr_calls=4', b'wr_calls=-4'),
                       valid.replace(b' ok=7', b' ok=6'),
                       valid.replace(b' wr_sat=0', b'')):
            with self.subTest(output=output):
                self.assertNotEqual(self.run_gate(output=output).returncode, 0)

if __name__ == '__main__':
    unittest.main(verbosity=2)
