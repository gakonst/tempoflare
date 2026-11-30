#!/usr/bin/python3
"""Offline helper only: no compiler/network/real sleeping; bounded by runner."""
import json
import os
from pathlib import Path
import sys

root = Path(os.environ['MF_FIXTURE'])
name = Path(sys.argv[0]).name
if name == 'node-follow':
    name = 'follower'
args = sys.argv[1:]
statepath = root / 'state.json'
config = json.loads((root / 'case.json').read_text())

def log(kind, **values):
    # Actual parent env wrappers must be retained, not synthesized by the test.
    with (root / 'events').open('a') as f:
        f.write(json.dumps(dict(kind=kind, **values), sort_keys=True) + '\n')

if name == 'jq':
    log('jq', argv=args)
    if args[1] == '.config.epochLength':
        print(12)
    elif args[1] == '"C \\(.config.chainId)"':
        print('C 42431')
    else:
        sys.exit(93)
elif name == 'genesis':
    log('genesis', argv=args)
    # Includes retained single G, lookalike, consecutive G, >64KiB chunk edge.
    sys.stdout.write('G ignored\nC 42431\nG\nGG keep\n' + 'A ' + 'a' * 65535 + '\nG ignored2\nS keep\n')
elif name == 'fetch':
    log('fetch', argv=args, PRE=os.getenv('PRE'), EPOCH=os.getenv('EPOCH'),
        TLC=os.getenv('TLC'), marker=os.getenv('WRAPPER_MARKER'), POLL=os.getenv('POLL'),
        BATCH=os.getenv('BATCH'), WITNESS=os.getenv('WITNESS'))
    print('B ' + args[1])
    sys.exit(config.get('fetch_status', 0))
elif name == 'follower':
    # Only followers use state, and each fixture runs them sequentially. Other
    # helpers run concurrently and must not read while this file is truncated.
    state = json.loads(statepath.read_text()) if statepath.exists() else {}
    i = state.get('followers', 0)
    state['followers'] = i + 1
    statepath.write_text(json.dumps(state))
    stream = sys.stdin.buffer.read()
    (root / ('stream-' + str(i))).write_bytes(stream)
    log('follower', argv=args)
    statuses = config.get('statuses', [0])
    sys.exit(statuses[min(i, len(statuses)-1)])
elif name == 'build':
    log('build', argv=args, cwd=os.getcwd(), STATE_FILES=os.getenv('STATE_FILES'),
        TLC=os.getenv('TLC'))
    # Copy an executable fixture, never a real compiler or native binary.
    import shutil
    shutil.copyfile(root / 'helpers/follower', args[1])
    os.chmod(args[1], 0o755)
    sys.exit(config.get('build_status', 0))
else:
    raise AssertionError(name)
