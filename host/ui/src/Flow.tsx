// The Cloudflare infrastructure one block went through, stage by stage,
// with what the block probe measured at each (host/worker.js BlockProbe),
// animated when a new block arrives. The animation is not to scale; the
// numbers are.
import { Badge, StatusIndicator, style } from '@tempoxyz/ds'
import { useEffect, useRef } from 'react'
import { type Block, type Commit, type Probe, CHECKS, bytes, fmt, ms, passes } from './data.js'

// Short names for the check grid inside a card
const SHORT: Record<string, string> = { fin: 'Certificate', link: 'Parent link', hdr: 'Header', body: 'Body', txroot: 'Tx root', senders: 'Senders', exec: 'Execution', gas: 'Gas used', rcpt: 'Receipts', bloom: 'Bloom', state: 'State root' }
// What flows from each stage to the next one
const ARROW: Record<string, string> = { alarm: '→', fetch: '→', wasm: '⇄', sqlite: '→', commit: '→' }

type Line = [string, string]
type Node = { key: string; n: number; kind: string; title: string; sub: string; lines: Line[]; checks?: string[]; time: number | null; timeLabel: string; inflow?: string; off?: boolean }

function nodes(b: Block, p: Probe, c: Commit | undefined): Node[] {
  const s = b.step
  const k = Math.max(1, s.k)
  const p2p = b.src && b.src.kind === 'p2p'
  const out: Node[] = [
    { key: 'alarm', n: 1, kind: 'Durable Object alarm', title: 'Chain DO alarm', sub: 'One alarm drives the core for up to 20 s; a TICK every 250 ms polls for the next block.', lines: [['Alarm', '#' + fmt(b.alarm)], ['DO colo', p.colo || '–'], ['Single writer', p.chain]], time: null, timeLabel: 'poll' },
    p2p
      ? { key: 'fetch', n: 2, kind: 'Durable Object', title: 'Peer DO (p2p)', sub: 'The block and its certificate from a p2p peer object.', lines: [['Peer', b.src?.peer || b.src?.host || '–'], ['Bytes in', bytes(b.src?.bytes)], ['Status', String(b.src?.status ?? '–')]], time: b.src?.ms ?? null, timeLabel: 'receive', inflow: 'block + certificate' }
      : { key: 'fetch', n: 2, kind: 'Subrequest', title: (b.src?.host || 'rpc.tempo.xyz'), sub: 'eth_getBlockByNumber and consensus_getFinalization: the block and its certificate. No witnesses.', lines: [['Calls', fmt(b.src?.calls)], ['Parts', fmt(b.src?.parts)], ['Bytes in', bytes(b.src?.bytes)], ['HTTP', String(b.src?.status ?? '–') + (b.src?.tries ? ', ' + b.src.tries + ' retries' : '')]], time: b.src?.ms ?? null, timeLabel: 'round trip', inflow: 'JSON-RPC batch' },
    { key: 'wasm', n: 3, kind: 'Wasm in the DO', title: 'Verify and execute', sub: k > 1 ? 'One step ran ' + k + ' blocks; times are the step divided by ' + k + '.' : 'Decode, certificate verify, execute, root checks: one synchronous step, timed by the first I/O after it.', lines: [['Event in', bytes(s.in_b)], ['Transactions', fmt(b.txs)], ['Actions out', bytes(s.out_b)]], checks: CHECKS.map(([key]) => key), time: s.ms == null ? null : s.ms / k, timeLabel: 'step', inflow: bytes(s.in_b) + ' into tf_in' },
    { key: 'sqlite', n: 4, kind: 'DO SQLite', title: 'State pages', sub: 'Cache misses read pages synchronously in the same thread; writes wait for the batch.', lines: [['pg_get', fmt(s.gets) + (s.gets ? ' (' + fmt(s.hits) + ' hits)' : '')], ['Bytes read', bytes(s.get_b)], ['Rows read', fmt(s.rows_read)], ['Rows written', fmt(s.rows_written)]], time: null, timeLabel: 'in step', inflow: fmt(s.gets) + ' reads' },
    { key: 'commit', n: 5, kind: 'transactionSync', title: 'Commit batch', sub: c ? 'Blocks ' + fmt(c.from) + ' to ' + fmt(c.to) + ' committed in one transaction.' : 'Commits every ' + p.commit_blocks + ' blocks; this block waits in the write-back buffer.', lines: c ? [['Batch', '#' + c.seq + ', ' + fmt(c.blocks) + ' blocks'], ['Rows written', fmt(c.rows_written)], ['pg_put', fmt(c.puts) + ' (' + bytes(c.put_b) + ')'], ['pg_del', fmt(c.dels)]] : [['Pending', fmt(p.pending) + ' of ' + p.commit_blocks], ['Rows written', '0 until the commit']], time: b.ms.batch_wait ?? null, timeLabel: c ? 'waited' : 'pending', inflow: c ? fmt(c.puts) + ' dirty rows' : 'buffered' },
    { key: 'durable', n: 6, kind: 'DO storage', title: 'Durable', sub: 'The commit is acknowledged once 3 of 5 nearby replicas have it. Timed from the commit step to storage.sync().', lines: [['Database', bytes(p.db_bytes)], ['R2', p.r2 ? 'bound' : 'not bound'], ['Replica DOs', String(p.replicas)]], time: c?.step_ms ?? null, timeLabel: 'commit and sync', inflow: c ? fmt(c.rows_written) + ' rows' : '–', off: !c },
  ]
  return out
}

export function Flow(props: { block: Block; probe: Probe; follow: boolean }) {
  const { block: b, probe: p } = props
  const c = b.commit != null ? p.commits.find((x) => x.seq === b.commit) : undefined
  const ns = nodes(b, p, c)
  const root = useRef<HTMLOListElement>(null)
  // light each stage in turn when a new block arrives
  useEffect(() => {
    const el = root.current
    if (!el || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const bars = [...el.querySelectorAll<HTMLElement>('[data-bar]')]
    let at = 0
    const anims = bars.map((bar, i) => {
      const t = ns[i]?.time
      const dur = t == null ? 300 : Math.max(250, Math.min(1400, 250 + Math.log10(1 + t) * 350))
      const a = bar.animate([{ transform: 'scaleX(0)', opacity: 1 }, { transform: 'scaleX(1)', opacity: 1 }], { duration: dur, delay: at, fill: 'both', easing: 'ease-out' })
      at += dur * 0.85
      return a
    })
    return () => anims.forEach((a) => a.cancel())
  }, [b.n])
  const total = (b.ms.fetch || 0) + (b.ms.step || 0) + (b.ms.batch_wait || 0) + (b.ms.commit_step || 0)
  return (
    <ol ref={root} {...styles.flow()} aria-label={'Stages of block ' + b.n}>
      {ns.map((x) => (
        <li key={x.key} data-off={x.off ? '' : undefined} {...styles.node()}>
          <div {...styles.track()}>
            <span data-bar="" {...styles.bar()} />
          </div>
          <div {...styles.head()}>
            <span {...styles.num()}>{x.n}</span>
            <Badge size="small" variant="outlined">{x.kind}</Badge>
          </div>
          <h3 {...styles.title()}>{x.title}</h3>
          <p {...styles.sub()}>{x.sub}</p>
          <p {...styles.time()}>
            {x.time == null ? (x.key === 'wasm' || x.key === 'fetch' ? 'measuring' : x.timeLabel) : ms(x.time)}
            {x.time != null && <span {...styles.unit()}> {x.timeLabel}</span>}
          </p>
          <dl {...styles.lines()}>
            {x.lines.map(([k, v]) => (
              <div key={k} {...styles.line()}>
                <dt {...styles.dt()}>{k}</dt>
                <dd {...styles.dd()}>{v}</dd>
              </div>
            ))}
          </dl>
          {x.checks && (
            <ul {...styles.checks()} aria-label="Checks against the header">
              {CHECKS.map(([k, label]) => {
                const v = b.checks[k]
                const ok = passes(k, v)
                return (
                  <li key={k} {...styles.check()} title={label + ': ' + (v ?? 'not reported')}>
                    <StatusIndicator intent={v == null ? 'neutral' : ok ? 'positive' : 'negative'}>{SHORT[k] + (v == null ? '' : ok ? '' : ': ' + v)}</StatusIndicator>
                  </li>
                )
              })}
            </ul>
          )}
          {x.inflow && <p {...styles.inflow()}>In: {x.inflow}</p>}
          {ARROW[x.key] && <span aria-hidden="true" {...styles.arrow()}>{ARROW[x.key]}</span>}
        </li>
      ))}
      <li {...styles.total()}>
        <span>Measured for block {fmt(b.n)}: fetch {ms(b.ms.fetch)}, step {ms(b.ms.step)}{c ? ', waited ' + ms(b.ms.batch_wait) + ' for the batch, committed and durable in ' + ms(c.step_ms) : ', commit pending'}{total ? '. Total ' + ms(total) + '.' : '.'}</span>
      </li>
    </ol>
  )
}

namespace styles {
  export const flow = style({
    display: 'grid',
    gap: '12',
    gridTemplateColumns: '1fr !custom',
    listStyle: 'none',
    margin: '0',
    padding: '0',
    '@media 640': { gridTemplateColumns: 'repeat(2, minmax(0, 1fr)) !custom' },
    '@media 1024': { gridTemplateColumns: 'repeat(3, minmax(0, 1fr)) !custom' },
    '@media 1280': { gridTemplateColumns: '1fr 1fr 1.5fr 1fr 1fr 1fr !custom' },
  })
  export const node = style({
    backgroundColor: 'background.elevated',
    borderRadius: 'sm',
    boxShadow: '0 0 0 1px light-dark(#0000001a, #ffffff1f) !custom',
    display: 'flex',
    flexDirection: 'column',
    minWidth: '0',
    padding: '16',
    paddingBlockStart: '20',
    position: 'relative',
    rowGap: '8',
    selectors: { '&[data-off]': { opacity: '0.7 !custom' } },
  })
  export const track = style({ backgroundColor: 'light-dark(#0000000d, #ffffff14) !custom', borderTopLeftRadius: 'sm', borderTopRightRadius: 'sm', height: '4', insetInline: '0', overflow: 'hidden', position: 'absolute', top: '0' })
  export const arrow = style({
    alignItems: 'center',
    backgroundColor: 'background.primary',
    borderRadius: 'full',
    bottom: '-18px !custom',
    boxShadow: '0 0 0 1px light-dark(#0000001a, #ffffff1f) !custom',
    color: 'content.secondary',
    display: 'flex',
    height: '24',
    justifyContent: 'center',
    left: '50% !custom',
    position: 'absolute',
    transform: 'translateX(-50%) rotate(90deg) !custom',
    typography: 'body.b3',
    width: '24',
    zIndex: '1 !custom',
    '@media 640': { display: 'none' },
    '@media 1280': { bottom: 'auto !custom', display: 'flex', left: 'auto !custom', right: '-18px !custom', top: '50% !custom', transform: 'translateY(-50%) !custom' },
  })
  export const bar = style({ backgroundColor: 'accent.blue.background', display: 'block', height: '100% !custom', transformOrigin: 'left !custom', width: '100% !custom' })
  export const head = style({ alignItems: 'center', columnGap: '8', display: 'flex', justifyContent: 'space-between' })
  export const num = style({ color: 'content.secondary', typography: 'mono.m1' })
  export const title = style({ margin: '0', overflowWrap: 'anywhere', typography: 'body.b2Strong' })
  export const sub = style({ color: 'content.secondary', margin: '0', overflowWrap: 'anywhere', typography: 'body.b3' })
  export const time = style({ fontVariantNumeric: 'tabular-nums !custom', margin: '0', typography: 'heading.h3' })
  export const unit = style({ color: 'content.secondary', typography: 'body.b3' })
  export const lines = style({ display: 'flex', flexDirection: 'column', margin: '0', rowGap: '4' })
  export const line = style({ columnGap: '8', display: 'flex', justifyContent: 'space-between' })
  export const dt = style({ color: 'content.secondary', typography: 'body.b3' })
  export const dd = style({ fontVariantNumeric: 'tabular-nums !custom', margin: '0', textAlign: 'end', typography: 'body.b3' })
  export const checks = style({ display: 'grid', gap: '2', gridTemplateColumns: 'repeat(2, minmax(0, 1fr)) !custom', listStyle: 'none', margin: '0', padding: '0' })
  export const check = style({ minWidth: '0', overflow: 'hidden' })
  export const inflow = style({ color: 'content.secondary', marginBlock: 'auto 0 !custom', typography: 'body.b3' })
  export const total = style({ color: 'content.secondary', gridColumn: '1 / -1 !custom', typography: 'body.b3' })
}
