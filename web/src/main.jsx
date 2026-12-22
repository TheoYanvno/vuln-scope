import { Fragment, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

const day = (t) => (t ? new Date(t).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '—');
const get = (u) => fetch(u).then((r) => { if (!r.ok) throw new Error(); return r.json(); });
const TIERS = ['fix now', 'this week', 'this month', 'plan'];
const Tier = ({ t }) => <span className={`tier ${t.replace(' ', '-')}`}>{t}</span>;

function Detail({ id, reload }) {
  const [f, setF] = useState(null);
  const [status, setStatus] = useState('in-progress');
  const [note, setNote] = useState('');
  const [err, setErr] = useState('');
  const load = () => get(`/api/findings/${id}`).then((d) => { setF(d); setStatus(d.status === 'open' ? 'in-progress' : d.status); });
  useEffect(() => { setF(null); setErr(''); load(); }, [id]);
  if (!f) return <section className="card"><p className="muted">Loading…</p></section>;
  const save = () => fetch(`/api/findings/${id}/status`, { method: 'POST', headers: { 'X-VulnScope': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ status, note }) })
    .then((r) => r.json()).then((d) => { if (d.error) setErr(d.error); else { setErr(''); setNote(''); load(); reload(); } });
  return (
    <section className="card">
      <h2><Tier t={f.tier} /> {f.vuln}{f.kev ? <span className="kev">known exploited</span> : null}</h2>
      <div className="kv">
        <span className="muted">Asset</span><span>{f.host}</span><span className="muted">Software</span><span>{f.target} {f.version}</span>
        <span className="muted">CVSS / priority</span><span>{f.cvss ?? '?'} ({f.severity}) · priority {f.priority}</span>
        <span className="muted">Fix</span><span>{f.fixed_in ? `upgrade to ${f.fixed_in} or later` : 'see the advisory'}</span>
        <span className="muted">Status</span><span>{f.status}{f.note ? ` · ${f.note}` : ''}</span>
        {Object.entries(f.evidence).map(([k, v]) => <Fragment key={k}><span className="muted">{k}</span><span>{String(v)}</span></Fragment>)}
      </div>
      <h2>History</h2>
      <table><tbody>{f.history.map((h, i) => <tr key={i}><td>{day(h.at)}</td><td>{h.status}</td><td>{h.note}</td></tr>)}</tbody></table>
      <div className="form">
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">{['open', 'in-progress', 'fixed', 'accepted'].map((s) => <option key={s}>{s}</option>)}</select>
        <input value={note} onChange={(e) => setNote(e.target.value)} placeholder={status === 'accepted' ? 'Why the risk is accepted (required)' : 'Note (ticket, who, when)'} aria-label="Note" />
        <button onClick={save}>Save</button>
      </div>
      {err && <p className="err">{err}</p>}
    </section>
  );
}

function App() {
  const [s, setS] = useState(null);
  const [error, setError] = useState('');
  const [pick, setPick] = useState(null);
  const [status, setStatus] = useState('active');
  const [tierF, setTier] = useState('');
  const load = () => get('/api/status').then((d) => { setS(d); setError(''); }).catch(() => setError('The dashboard needs the local server: python -m vulnscope serve'));
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, []);
  if (error) return <main className="wrap"><h1>🔍 VulnScope</h1><p className="err">{error}</p></main>;
  if (!s) return <main className="wrap"><p>Loading…</p></main>;
  const rows = s.findings.filter((f) => (status === 'all' || (status === 'active' ? ['open', 'in-progress'].includes(f.status) : f.status === status)) && (!tierF || f.tier === tierF));
  return (
    <main className="wrap">
      <header><h1>🔍 VulnScope</h1><p className="muted">{s.assets.length} assets · {s.data.cves} vulnerability records · {s.data.kev} known exploited · matched {day(s.data.matched)} · <a href="/report" target="_blank" rel="noreferrer">printable report</a></p></header>
      <div className={`banner ${s.tiers['fix now'] ? 'bad' : 'good'}`}>{s.tiers['fix now'] ? <b>{s.tiers['fix now']} to fix now{s.kev ? `, ${s.kev} of them known to be exploited` : ''}.</b> : <b>Nothing urgent. {s.fixedThisMonth} fixed this month.</b>}</div>
      <div className="tiles">{TIERS.map((t) => <div key={t}><b>{s.tiers[t]}</b><span>{t}</span></div>)}</div>
      <div className="cols">
        <section className="card">
          <h2>Findings</h2>
          <div className="filters">
            <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">{['active', 'open', 'in-progress', 'fixed', 'accepted', 'all'].map((x) => <option key={x}>{x}</option>)}</select>
            <select value={tierF} onChange={(e) => setTier(e.target.value)} aria-label="When"><option value="">any time</option>{TIERS.map((t) => <option key={t}>{t}</option>)}</select>
          </div>
          <div className="scroll"><table><thead><tr><th>When</th><th>Asset</th><th>Software</th><th>Vulnerability</th><th>Status</th></tr></thead>
            <tbody>{rows.map((f) => <tr key={f.id} className={`pick ${pick === f.id ? 'on' : ''}`} onClick={() => setPick(f.id)}>
              <td><Tier t={f.tier} /></td><td>{f.host}</td><td>{f.target} {f.version}</td><td>{f.vuln}{f.kev ? <span className="kev">KEV</span> : null}<div className="muted">CVSS {f.cvss ?? '?'} · {f.priority}</div></td><td className="st">{f.status}</td></tr>)}</tbody></table>
            {rows.length === 0 && <p className="muted">No findings match.</p>}</div>
        </section>
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          {pick ? <Detail id={pick} reload={load} /> : <section className="card"><p className="muted">Pick a finding to see the evidence, the fix and its history.</p></section>}
          <section className="card"><h2>Assets</h2><table><thead><tr><th>Host</th><th>Name</th><th>Matters</th><th>Exposure</th><th>Open</th></tr></thead>
            <tbody>{s.assets.map((a) => <tr key={a.host}><td>{a.host}</td><td>{a.name}</td><td>{a.criticality}</td><td>{a.exposure}</td><td>{a.open}</td></tr>)}</tbody></table></section>
          <section className="card"><h2>Services</h2><table><thead><tr><th>Host</th><th>Port</th><th>Product</th><th>How</th></tr></thead>
            <tbody>{s.services.map((x) => <tr key={`${x.host}${x.port}${x.proto}`}><td>{x.host}</td><td>{x.port}/{x.proto}</td><td>{x.product} {x.version}</td><td>{x.how}</td></tr>)}</tbody></table></section>
        </div>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
