import { useEffect, useState } from 'react'
import { type Probe, fmt } from '../data'

export type NavTab = 'overview' | 'blocks' | 'rpc'

export function Header(props: {
  tab: NavTab
  setTab: (t: NavTab) => void
  railOpen: boolean
  setRailOpen: (v: boolean) => void
  probe: Probe | null
  status: any
  err: string | null
  lastNewBlockAt: number
}) {
  const { tab, setTab, railOpen, setRailOpen, probe, status, err, lastNewBlockAt } = props
  const [ageMs, setAgeMs] = useState(0)

  useEffect(() => {
    const id = window.setInterval(() => setAgeMs(Math.max(0, Date.now() - lastNewBlockAt)), 100)
    return () => clearInterval(id)
  }, [lastNewBlockAt])

  const head = probe?.blocks?.length ? probe.blocks[probe.blocks.length - 1].n : status?.height ?? null
  const lag = status?.lag_blocks ?? 0
  const healthy = !err && (status?.bad ?? 0) === 0 && ageMs < 8000
  const pillClass = err || (status?.bad ?? 0) > 0 ? 'err' : ageMs > 4000 || lag > 3 ? 'warn' : ''
  const wMode = probe?.commit_blocks ?? 1

  return (
    <header className="tf-header">
      <div className={railOpen ? 'tf-header-brand' : 'tf-header-brand collapsed'}>
        <button
          type="button"
          className="tf-icon-btn"
          onClick={() => setRailOpen(!railOpen)}
          title={railOpen ? 'Collapse block rail' : 'Expand block rail'}
          aria-label="Toggle block rail"
        >
          {railOpen ? '◂' : '▸'}
        </button>
        <a href="/" className="tf-logo-wrap" onClick={(e) => { e.preventDefault(); setTab('overview') }}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <rect width="24" height="24" rx="5" fill="#101725" stroke="rgba(28,231,194,0.45)" strokeWidth="1.2" />
            <path d="M5.5 6.8h13v2.9h-4.9v8.5h-3.2V9.7H5.5V6.8z" fill="#1CE7C2" />
            <circle cx="17.8" cy="17.2" r="2.2" fill="#3CFF73" />
          </svg>
          <span className="tf-wordmark">TEMPOFLARE</span>
        </a>
        <span className="tf-cluster-pill">MAINNET</span>
      </div>

      <nav className="tf-nav" aria-label="Primary">
        <button type="button" className={tab === 'overview' ? 'tf-nav-btn active' : 'tf-nav-btn'} onClick={() => setTab('overview')}>
          Overview
        </button>
        <button type="button" className={tab === 'blocks' ? 'tf-nav-btn active' : 'tf-nav-btn'} onClick={() => setTab('blocks')}>
          Blocks
        </button>
        <button type="button" className={tab === 'rpc' ? 'tf-nav-btn active' : 'tf-nav-btn'} onClick={() => setTab('rpc')}>
          JSON-RPC
        </button>
      </nav>

      <div className="tf-header-right">
        <div className="tf-id-chip" title="Chain Durable Object identity and Cloudflare colocation">
          <span style={{ color: '#8E909D' }}>DO</span>
          <span style={{ color: '#F7F8F8', fontWeight: 600 }}>{probe?.chain || '–'}</span>
          <span className="tf-id-sep">·</span>
          <span style={{ color: '#8E909D' }}>COLO</span>
          <span style={{ color: '#BDF3FF' }}>{probe?.colo || '–'}</span>
          {probe?.edge_colo && (
            <>
              <span className="tf-id-sep">→</span>
              <span>{probe.edge_colo}</span>
            </>
          )}
          <span className="tf-id-sep">·</span>
          <span style={{ color: '#1CE7C2' }}>W={wMode}</span>
        </div>

        <div className={pillClass ? 'tf-live-pill ' + pillClass : 'tf-live-pill'} title="Live block stream heartbeat">
          <span className="tf-pulse-dot" />
          <span>{err ? 'RECONNECTING' : healthy ? 'LIVE' : 'LAGGING'}</span>
          {head != null && (
            <>
              <span style={{ opacity: 0.45 }}>|</span>
              <span>#{fmt(head)}</span>
            </>
          )}
          <span style={{ opacity: 0.65, fontWeight: 400 }}>{(ageMs / 1000).toFixed(1)}s</span>
        </div>
      </div>
    </header>
  )
}
