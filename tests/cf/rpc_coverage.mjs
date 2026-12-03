// tests/cf/rpc_coverage.mjs NODE_URL [--ref URL]: which JSON-RPC methods
// the reference (https://rpc.tempo.xyz) serves and which of them the node
// serves. A method is served when it answers anything but "method not
// found" (-32601) or HTTP 403 (the reference's "method not allowed").
// Params are valid ones at the head (so an error is the method's own, not
// a parse failure). Prints a table and "rpc_coverage: S of T".
const NODE = process.argv[2];
const i = process.argv.indexOf('--ref');
const REF = i > 0 ? process.argv[i + 1] : 'https://rpc.tempo.xyz';
const post = async (url, method, params) => {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const t = await r.text();
  try { return { http: r.status, j: JSON.parse(t) }; } catch { return { http: r.status, j: { error: { code: 0, message: t.slice(0, 80) } } }; }
};
const ref0 = await post(REF, 'eth_getBlockByNumber', ['latest', true]);
const blk = ref0.j.result;
const tx = blk.transactions[blk.transactions.length - 1] || {};
const T = '0x20c0000000000000000000000000000000000000';
const call = { to: T, data: '0x18160ddd' };
const B = blk.number, H = blk.hash, X = tx.hash || H;
const M = [
  ['web3_clientVersion', []], ['web3_sha3', ['0x00']], ['net_version', []], ['net_listening', []], ['net_peerCount', []],
  ['eth_chainId', []], ['eth_blockNumber', []], ['eth_syncing', []], ['eth_gasPrice', []], ['eth_maxPriorityFeePerGas', []],
  ['eth_feeHistory', ['0x4', B, [25, 75]]], ['eth_blobBaseFee', []], ['eth_accounts', []], ['eth_hashrate', []], ['eth_protocolVersion', []],
  ['eth_coinbase', []], ['eth_mining', []],
  ['eth_getBalance', [T, B]], ['eth_getTransactionCount', [T, B]], ['eth_getCode', [T, B]], ['eth_getStorageAt', [T, '0x0', B]],
  ['eth_getStorageValues', [{ [T]: ['0x0'] }, B]], ['eth_getAccount', [T, B]], ['eth_getAccountInfo', [T, B]], ['eth_getProof', [T, [], B]],
  ['eth_call', [call, B]], ['eth_estimateGas', [call, B]], ['eth_createAccessList', [call, B]], ['eth_simulateV1', [{ blockStateCalls: [{ calls: [call] }] }, B]],
  ['eth_callMany', [[{ transactions: [call] }], { blockNumber: B }]],
  ['eth_getBlockByNumber', [B, false]], ['eth_getBlockByHash', [H, false]], ['eth_getHeaderByNumber', [B]], ['eth_getHeaderByHash', [H]],
  ['eth_getBlockTransactionCountByNumber', [B]], ['eth_getBlockTransactionCountByHash', [H]], ['eth_getUncleCountByBlockNumber', [B]], ['eth_getUncleCountByBlockHash', [H]],
  ['eth_getUncleByBlockNumberAndIndex', [B, '0x0']], ['eth_getUncleByBlockHashAndIndex', [H, '0x0']],
  ['eth_getTransactionByHash', [X]], ['eth_getTransactionByBlockNumberAndIndex', [B, '0x0']], ['eth_getTransactionByBlockHashAndIndex', [H, '0x0']],
  ['eth_getRawTransactionByHash', [X]], ['eth_getRawTransactionByBlockNumberAndIndex', [B, '0x0']], ['eth_getRawTransactionByBlockHashAndIndex', [H, '0x0']],
  ['eth_getTransactionReceipt', [X]], ['eth_getBlockReceipts', [B]], ['eth_getLogs', [{ fromBlock: B, toBlock: B }]],
  ['eth_newFilter', [{ fromBlock: B }]], ['eth_newBlockFilter', []], ['eth_newPendingTransactionFilter', []], ['eth_getFilterChanges', ['0x1']], ['eth_getFilterLogs', ['0x1']], ['eth_uninstallFilter', ['0x1']],
  ['eth_sendRawTransaction', ['0x00']], ['eth_sendRawTransactionSync', ['0x00']],
  ['debug_getRawBlock', [B]], ['debug_getRawHeader', [B]], ['debug_getRawReceipts', [B]], ['debug_getRawTransaction', [X]],
  ['debug_traceTransaction', [X, {}]], ['debug_traceCall', [call, B, {}]], ['debug_traceBlockByNumber', [B, {}]], ['debug_traceBlockByHash', [H, {}]],
  ['trace_block', [B]], ['trace_transaction', [X]], ['trace_call', [call, ['trace'], B]], ['trace_callMany', [[[call, ['trace']]], B]],
  ['trace_replayTransaction', [X, ['trace']]], ['trace_replayBlockTransactions', [B, ['trace']]], ['trace_filter', [{ fromBlock: B, toBlock: B }]], ['trace_get', [X, ['0x0']]],
  ['txpool_status', []], ['txpool_content', []], ['eth_subscribe', ['newHeads']],
  ['consensus_getLatest', []], ['consensus_getFinalization', ['latest']], ['tempo_forkSchedule', []],
];
const served = (r) => r.http !== 403 && !(r.j && r.j.error && r.j.error.code === -32601);
let t = 0, s = 0;
const rows = [];
for (const [m, p] of M) {
  const [a, b] = await Promise.all([post(REF, m, p), post(NODE, m, p)]);
  const rs = served(a), ns = served(b);
  if (rs) { t++; if (ns) s++; }
  rows.push({ method: m, ref: rs, node: ns, node_error: b.j && b.j.error ? b.j.error.code + ' ' + String(b.j.error.message).slice(0, 50) : null });
  console.log(m.padEnd(44) + ' ref ' + (rs ? 'yes' : 'no ') + ' node ' + (ns ? 'yes' : 'no ') + (b.j && b.j.error ? '  (' + b.j.error.code + ' ' + String(b.j.error.message).slice(0, 50) + ')' : ''));
}
console.log('rpc_coverage: ' + s + ' of ' + t + ' methods the reference serves');
console.log(JSON.stringify({ served: s, total: t, missing: rows.filter((r) => r.ref && !r.node).map((r) => r.method) }));
