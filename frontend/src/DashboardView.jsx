import React, { useMemo } from 'react';
import {
  LineChart, Line, BarChart, Bar, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Area, AreaChart
} from 'recharts';
import { ShieldAlert, CheckCircle, Globe, Zap, Target, TrendingUp } from 'lucide-react';

/* ── Mock Data ── */
const TIMELINE = Array.from({ length: 30 }, (_, i) => {
  const d = new Date(); d.setDate(d.getDate() - (29 - i));
  const label = d.toLocaleDateString('en', { month: 'short', day: 'numeric' });
  return {
    date: label,
    phishing: Math.floor(Math.random() * 8),
    safe: Math.floor(Math.random() * 25 + 10),
  };
});

const TOP_DOMAINS = [
  { domain: 'secure-paypa1.com', first: '2026-04-01', score: 97, status: '🔴 Active' },
  { domain: 'netflix-billing.xyz', first: '2026-03-28', score: 89, status: '🔴 Active' },
  { domain: 'g00gle-verify.net', first: '2026-04-10', score: 82, status: '🟡 Monitor' },
  { domain: 'amazon-security.tk', first: '2026-04-15', score: 76, status: '🟡 Monitor' },
  { domain: 'apple-id-login.ru', first: '2026-04-18', score: 91, status: '🔴 Active' },
];

const STATS = [
  { label: 'Total Scanned', value: '1,247', cls: 'c', sub: '+23 today', icon: Target },
  { label: 'Phishing Caught', value: '89', cls: 'd', sub: '7.1% rate', icon: ShieldAlert },
  { label: 'Safe Emails', value: '1,158', cls: 's', sub: '92.9% clean', icon: CheckCircle },
  { label: 'Domains Flagged', value: '34', cls: 'a', sub: '↑5 this week', icon: Globe },
];

const METRICS = [
  { name: 'Precision', val: '97.4%' },
  { name: 'Recall', val: '96.1%' },
  { name: 'F1-Score', val: '96.7%' },
  { name: 'Accuracy', val: '98.2%' },
];

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{ background: 'var(--surface2)', border: '1px solid var(--border)', borderRadius: 6, padding: '10px 14px', fontSize: '.78rem' }}>
      <div style={{ color: 'var(--text3)', marginBottom: 6, fontFamily: 'JetBrains Mono' }}>{label}</div>
      {payload.map((p, i) => (
        <div key={i} style={{ color: p.color }}>
          {p.name}: <b>{p.value}</b>
        </div>
      ))}
    </div>
  );
};

export default function DashboardView() {
  return (
    <div className="view" style={{ overflowY: 'auto', flex: 1 }}>

      {/* Stats Cards */}
      <div className="dash-grid">
        {STATS.map(({ label, value, cls, sub, icon: Icon }, i) => (
          <div className="stat-card" key={i}>
            <div className="stat-label"><Icon size={13} />{label}</div>
            <div className={`stat-value ${cls}`}>{value}</div>
            <div className="stat-sub">{sub}</div>
          </div>
        ))}
      </div>

      {/* Timeline Chart */}
      <div className="chart-card">
        <div className="chart-title"><TrendingUp size={14} /> Phishing Attempts — Last 30 Days</div>
        <ResponsiveContainer width="100%" height={220}>
          <AreaChart data={TIMELINE} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="phishGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="safeGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10b981" stopOpacity={0.15} />
                <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,.04)" />
            <XAxis dataKey="date" tick={{ fill: '#475569', fontSize: 10, fontFamily: 'JetBrains Mono' }} tickLine={false} axisLine={false} interval={4} />
            <YAxis tick={{ fill: '#475569', fontSize: 10 }} tickLine={false} axisLine={false} />
            <Tooltip content={<CustomTooltip />} />
            <Area type="monotone" dataKey="safe" stroke="#10b981" strokeWidth={1.5} fill="url(#safeGrad)" name="Safe" />
            <Area type="monotone" dataKey="phishing" stroke="#ef4444" strokeWidth={2} fill="url(#phishGrad)" name="Phishing" dot={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Bottom row: domains + model metrics */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>

        {/* Top Malicious Domains */}
        <div className="chart-card" style={{ marginBottom: 0 }}>
          <div className="chart-title"><ShieldAlert size={14} /> Top Malicious Domains</div>
          <table className="threat-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>First Seen</th>
                <th>Risk</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {TOP_DOMAINS.map((d, i) => (
                <tr key={i}>
                  <td className="mono" style={{ fontSize: '.75rem', color: 'var(--danger)' }}>{d.domain}</td>
                  <td className="mono" style={{ fontSize: '.72rem', color: 'var(--text3)' }}>{d.first}</td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <div style={{ width: 36, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
                        <div style={{ width: `${d.score}%`, height: '100%', background: d.score > 80 ? 'var(--danger)' : 'var(--amber)', borderRadius: 2 }} />
                      </div>
                      <span className="mono" style={{ fontSize: '.7rem', color: 'var(--text2)' }}>{d.score}</span>
                    </div>
                  </td>
                  <td style={{ fontSize: '.75rem' }}>{d.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Model Performance */}
        <div className="chart-card" style={{ marginBottom: 0 }}>
          <div className="chart-title"><Zap size={14} /> Model Performance</div>
          <ResponsiveContainer width="100%" height={120}>
            <BarChart data={METRICS} margin={{ left: -20, right: 10 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,.04)" />
              <XAxis dataKey="name" tick={{ fill: '#475569', fontSize: 10 }} tickLine={false} axisLine={false} />
              <YAxis domain={[90, 100]} tick={{ fill: '#475569', fontSize: 10 }} tickLine={false} axisLine={false} tickFormatter={v => `${v}%`} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="val" fill="#00d4ff" radius={[3, 3, 0, 0]} name="Score"
                label={{ position: 'top', fill: '#94a3b8', fontSize: 10 }}
              />
            </BarChart>
          </ResponsiveContainer>

          <div className="metrics-grid">
            {METRICS.map((m, i) => (
              <div className="metric-box" key={i}>
                <div className="metric-name">{m.name}</div>
                <div className="metric-val">{m.val}</div>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* Bottom padding */}
      <div style={{ height: 24 }} />
    </div>
  );
}
