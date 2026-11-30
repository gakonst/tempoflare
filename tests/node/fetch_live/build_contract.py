"""Sentinel inputs for offline build0 argument/framing assertions only."""
ORACLE_COMMON_SOURCES = [
    'rt.tl', 'node/hex.tl', 'crypto/keccak.tl', 'crypto/keccak_f.tl',
    'lib/mem.tl', 'node/rlp.tl', 'node/vectors.tl',
]
ORACLE_BUILD_SOURCES = {
    'node_state': ORACLE_COMMON_SOURCES + [
        'node/iface.tl', 'node/witness.tl', 'node/state_store.tl', 'node/state_api.tl',
        'drivers/node_state.tl',
    ],
    'grind': ORACLE_COMMON_SOURCES + ['drivers/node_state_grind.tl'],
}


# The unchanged historical shell oracle predates shared RLP and Nonce.
COMMON_SOURCES = ORACLE_COMMON_SOURCES.copy()
COMMON_SOURCES.insert(COMMON_SOURCES.index('node/rlp.tl'), 'rlp.tl')
BUILD_SOURCES = {
    'node_state': COMMON_SOURCES + ['fetch_live/state_units.tl'] + ORACLE_BUILD_SOURCES['node_state'][len(ORACLE_COMMON_SOURCES):],
    'grind': COMMON_SOURCES + ['drivers/node_state_grind.tl'],
}


def source_bytes(relative):
    return ('// fetch-live fixture: ' + relative + '\n').encode()


def source_stream(sources):
    return b''.join(source_bytes(x) + b'\n\x1c' for x in sources)
