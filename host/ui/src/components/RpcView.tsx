import { useState } from 'react'
import { LOCAL_RPC, UPSTREAM, type SpotCheckResult, fmt, rpc } from '../data'

const PRESETS: { label: string; method: string; params: (head: number) => unknown[] }[] = [
  { label: 'eth_blockNumber', method: 'eth_blockNumber', params: () => [] },
  { label: 'eth_chainId', method: 'eth_chainId', params: () => [] },
  { label: 'eth_getBlockByNumber', method: 'eth_getBlockByNumber', params: (h) => ['0x' + Math.max(0, h - 1).toString(16), false] },
  { label: 'eth_getLogs (10 blks)', method: 'eth_getLogs', params: (h) => [{ fromBlock: '0x' + Math.max(0, h - 11).toString(16), toBlock: '0x' + Math.max(0, h - 1).toString(16) }] },
  { label: 'eth_gasPrice', method: 'eth_gasPrice', params: () => [] },
]

export function RpcView(props: { head: number | null; spot: { v: SpotCheckResult | null; err: string | null } }) {
  const { head, spot } = props
  const [method, setMethod] = useState('eth_getBlockByNumber')
  const [paramsText, setParamsText] = useState('["latest", false]')
  const [running, setRunning] = useState(false)
  const [res, setRes] = useState<{
    tf?: { ms: number; data: unknown; err?: string }
    up?: { ms: number; data: unknown; err?: string }
    exact?: boolean
  } | null>(null)

  const runBoth = async (m: string, pRaw: string) => {
    setRunning(true)
    try {
      const parsed = JSON.parse(pRaw || '[]')
      const [tfR, upR] = await Promise.all([
        rpc(LOCAL_RPC, m, parsed).then((r): { ms: number; data: unknown; err?: string } => ({ ms: r.ms, data: r.result })).catch((e): { ms: number; data: unknown; err?: string } => ({ ms: 0, data: null, err: String(e?.message || e) })),
        rpc(UPSTREAM, m, parsed).then((r): { ms: number; data: unknown; err?: string } => ({ ms: r.ms, data: r.result })).catch((e): { ms: number; data: unknown; err?: string } => ({ ms: 0, data: null, err: String(e?.message || e) })),
      ])
      const exact = !tfR.err && !upR.err && JSON.stringify(tfR.data) === JSON.stringify(upR.data)
      setRes({ tf: tfR, up: upR, exact })
    } catch (e: any) {
      setRes({ tf: { ms: 0, data: null, err: 'Invalid JSON params: ' + String(e?.message || e) } })
    } finally {
      setRunning(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <section className="tf-card">
        <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
          <span className="tf-card-title">Live Side-by-Side JSON-RPC Parity Console</span>
          <span className="tf-card-sub">Fires simultaneously against Tempoflare and https://rpc.tempo.xyz</span>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {PRESETS.map((p) => (
            <button
              key={p.label}
              type="button"
              className="tf-btn ghost"
              onClick={() => {
                const pStr = JSON.stringify(p.params(head ?? 52245000))
                setMethod(p.method)
                setParamsText(pStr)
                runBoth(p.method, pStr)
              }}
            >
              {p.label}
            </button>
          ))}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
          <input
            type="text"
            className="tf-input"
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            style={{ width: 220 }}
            aria-label="RPC method"
          />
          <input
            type="text"
            className="tf-input"
            value={paramsText}
            onChange={(e) => setParamsText(e.target.value)}
            style={{ flex: 1, minWidth: 240 }}
            aria-label="RPC params JSON"
          />
          <button type="button" className="tf-btn" disabled={running} onClick={() => runBoth(method, paramsText)}>
            {running ? 'Running…' : 'Compare Live'}
          </button>
        </div>

        {res && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span className={res.exact ? 'tf-badge ok' : 'tf-badge warn'}>
                {res.exact ? 'BYTE-FOR-BYTE MATCH' : 'RESPONSES DIFFER'}
              </span>
              <span className="mono" style={{ fontSize: 11, color: '#8E909D' }}>
                Tempoflare: <strong style={{ color: '#1CE7C2' }}>{res.tf?.ms ?? 0} ms</strong> · rpc.tempo.xyz: <strong>{res.up?.ms ?? 0} ms</strong>
              </span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 10 }}>
              <div>
                <div className="tf-stat-label">Tempoflare ({res.tf?.ms} ms)</div>
                <pre className="tf-pre">
                  {res.tf?.err ? 'ERROR: ' + res.tf.err : JSON.stringify(res.tf?.data, null, 2)}
                </pre>
              </div>
              <div>
                <div className="tf-stat-label">rpc.tempo.xyz ({res.up?.ms} ms)</div>
                <pre className="tf-pre">
                  {res.up?.err ? 'ERROR: ' + res.up.err : JSON.stringify(res.up?.data, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        )}
      </section>

      {spot.v && (
        <section className="tf-card">
          <div className="tf-card-head">
            <span className="tf-card-title">Automatic Background Verification (every 10s)</span>
            <span className="tf-card-sub">Block #{fmt(spot.v.n)}</span>
          </div>
          <div className="tf-table-wrap">
            <table className="tf-table">
              <thead>
                <tr>
                  <th>Field</th>
                  <th>Tempoflare</th>
                  <th>rpc.tempo.xyz</th>
                  <th className="num">Verdict</th>
                </tr>
              </thead>
              <tbody>
                {spot.v.fields.map((f) => (
                  <tr key={f.f}>
                    <td className="mono" style={{ color: '#8E909D' }}>{f.f}</td>
                    <td className="mono">{f.a}</td>
                    <td className="mono" style={{ color: '#8E909D' }}>{f.b}</td>
                    <td className="num" style={{ color: f.ok ? '#3CFF73' : '#E5484D', fontWeight: 600 }}>
                      {f.ok ? 'MATCH' : 'DIFF'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  )
}
