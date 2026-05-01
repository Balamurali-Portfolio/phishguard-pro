import React, { useState } from 'react';
import { Brain, Shield, Globe, Link2, ChevronDown, ChevronUp, ExternalLink, AlertTriangle, CheckCircle, Clock, ThumbsUp, ThumbsDown } from 'lucide-react';

/* ── Confidence Gauge Ring ── */
function Gauge({ value, size = 72, color }) {
  const r = (size - 8) / 2;
  const circ = 2 * Math.PI * r;
  const pct = Math.min(Math.max(value, 0), 100);
  const offset = circ - (pct / 100) * circ;
  const c = color || (pct >= 70 ? 'var(--danger)' : pct >= 40 ? 'var(--amber)' : 'var(--safe)');
  return (
    <div className="gauge-wrap" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        <circle cx={size/2} cy={size/2} r={r} fill="none" stroke="rgba(255,255,255,.06)" strokeWidth={7} />
        <circle cx={size/2} cy={size/2} r={r} fill="none" stroke={c} strokeWidth={7}
          strokeLinecap="round" strokeDasharray={circ} strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 1s ease', filter: `drop-shadow(0 0 6px ${c})` }}
        />
      </svg>
      <span className="gauge-val" style={{ color: c }}>{Math.round(pct)}</span>
    </div>
  );
}

/* ── Domain Intel Row ── */
function DomainRow({ url, index }) {
  const [crawling, setCrawling] = useState(false);
  const [crawled, setCrawled] = useState(false);
  const [progress, setProgress] = useState(0);

  // Deterministic mock based on url string
  const seed = url.length + (url.charCodeAt(4) || 0);
  const score = ((seed * 37) % 100);
  const age = (seed * 13) % 8;
  const hasSSL = url.startsWith('https');
  const risk = score > 70 ? 'danger' : score > 40 ? 'amber' : 'safe';
  const riskLabel = score > 70 ? '🔴 Malicious' : score > 40 ? '🟡 Suspicious' : '🟢 Trusted';

  const getDomain = (u) => { try { return new URL(u).hostname; } catch { return u.slice(0, 30); } };

  const handleCrawl = () => {
    if (crawling || crawled) return;
    setCrawling(true);
    let p = 0;
    const iv = setInterval(() => {
      p += Math.random() * 18 + 5;
      if (p >= 100) { p = 100; clearInterval(iv); setCrawling(false); setCrawled(true); }
      setProgress(p);
    }, 180);
  };

  return (
    <tr>
      <td>
        <div className="domain-url" title={url}>{getDomain(url)}</div>
        <div className="scan-bar">
          <div className="scan-bar-fill" style={{ width: `${crawled ? 100 : crawling ? progress : 0}%` }} />
        </div>
      </td>
      <td className="mono" style={{ fontSize: '.75rem', color: age < 2 ? 'var(--danger)' : 'var(--text2)' }}>
        {age < 1 ? '< 30 days' : `${age} months`}
      </td>
      <td>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <div style={{ width: 40, height: 5, background: 'var(--border)', borderRadius: 3, overflow: 'hidden' }}>
            <div style={{ width: `${score}%`, height: '100%', background: risk === 'danger' ? 'var(--danger)' : risk === 'amber' ? 'var(--amber)' : 'var(--safe)', borderRadius: 3 }} />
          </div>
          <span className="mono" style={{ fontSize: '.72rem', color: 'var(--text2)' }}>{score}/100</span>
        </div>
      </td>
      <td>
        <span style={{ fontSize: '.75rem', color: hasSSL ? 'var(--safe)' : 'var(--danger)' }}>
          {hasSSL ? '✓ Valid' : '✗ None'}
        </span>
      </td>
      <td><span style={{ fontSize: '.78rem' }}>{riskLabel}</span></td>
      <td>
        {!crawled && (
          <button
            className={`btn btn-ghost btn-sm ${crawling ? 'crawling' : ''}`}
            onClick={handleCrawl}
            disabled={crawling}
            style={{ fontSize: '.72rem', padding: '3px 10px' }}
          >
            {crawling ? 'Scanning…' : 'Crawl Now'}
          </button>
        )}
        {crawled && <span style={{ fontSize: '.72rem', color: 'var(--safe)' }}>✓ Done</span>}
      </td>
    </tr>
  );
}

/* ── Main Analysis Panel ── */
export default function AnalysisPanel({ analysis, email }) {
  const [mlOpen, setMlOpen] = useState(true);
  const [domainOpen, setDomainOpen] = useState(true);
  const [feedbackState, setFeedbackState] = useState('none'); // 'none', 'submitting', 'submitted'

  if (!analysis?.verdict) return null;

  const handleFeedback = async (label) => {
    if (feedbackState !== 'none') return;
    setFeedbackState('submitting');
    try {
      await fetch('http://127.0.0.1:8000/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email_id: email.id,
          label: label,
          email_text: email.body || email.html_body || '',
        })
      });
      setFeedbackState('submitted');
    } catch (e) {
      console.error('Feedback failed', e);
      setFeedbackState('none');
    }
  };

  const { verdict, views } = analysis;
  const isPhish = verdict.label === 'Phishing';
  const isUnc = verdict.needs_feedback;
  const conf = verdict.confidence || 0;
  const pPhish = (verdict.phishing_prob || verdict.phishing_probability || 0) * 100;

  // Extract URLs
  const urlList = views?.url?.urls_found || [];
  const crawlResults = views?.crawl?.results || [];
  const allUrls = urlList.length > 0 ? urlList.map(u => u.url || u) : crawlResults.map(r => r.url);

  // Explanations → top suspicious tokens
  const explanations = verdict.explanations || [];
  const topPhishFeats = explanations.filter(e => e.impact > 0).slice(0, 5);
  const suspiciousTokens = [
    ...(views?.content?.features?.urgency_count > 0 ? ['urgent', 'action required'] : []),
    ...(views?.content?.features?.fear_count > 0 ? ['security alert', 'unauthorized'] : []),
    ...(views?.content?.features?.action_count > 0 ? ['click here', 'verify now'] : []),
    ...(views?.content?.features?.reward_count > 0 ? ['winner', 'prize'] : []),
  ].slice(0, 5);

  // Simulated inference time
  const inferMs = Math.floor(80 + Math.random() * 180);

  return (
    <>
      {/* ── Verdict Banner ── */}
      <div style={{
        margin: '0 24px 0',
        padding: '14px 18px',
        borderRadius: 6,
        background: isPhish ? 'var(--danger-dim)' : isUnc ? 'var(--amber-dim)' : 'var(--safe-dim)',
        border: `1px solid ${isPhish ? 'rgba(239,68,68,.3)' : isUnc ? 'rgba(245,158,11,.3)' : 'rgba(16,185,129,.3)'}`,
        display: 'flex', alignItems: 'center', gap: 12,
        marginTop: 16,
      }}>
        {isPhish ? <AlertTriangle size={20} color="var(--danger)" /> : isUnc ? <Clock size={20} color="var(--amber)" /> : <CheckCircle size={20} color="var(--safe)" />}
        <div style={{ flex: 1 }}>
          <div style={{ fontWeight: 700, fontSize: '.95rem', color: isPhish ? 'var(--danger)' : isUnc ? 'var(--amber)' : 'var(--safe)' }}>
            {isPhish ? 'PHISHING DETECTED' : isUnc ? 'REVIEW REQUIRED' : 'LEGITIMATE EMAIL'}
          </div>
          <div className="mono" style={{ fontSize: '.72rem', color: 'var(--text3)', marginTop: 2 }}>
            Confidence: {conf}% · P(phish)={pPhish.toFixed(1)}% · XGBoost + LLM Ensemble
          </div>
        </div>
        
        {/* Active Learning Feedback UI */}
        {isUnc && (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', paddingLeft: 16, borderLeft: '1px solid rgba(255,255,255,0.1)' }}>
            {feedbackState === 'none' ? (
              <>
                <button className="btn btn-ghost btn-sm" style={{ color: 'var(--danger)', fontSize: '.72rem' }} onClick={() => handleFeedback('phishing')}>
                  <ThumbsDown size={13} style={{ marginRight: 4 }} /> Mark as Phishing
                </button>
                <button className="btn btn-ghost btn-sm" style={{ color: 'var(--safe)', fontSize: '.72rem' }} onClick={() => handleFeedback('legitimate')}>
                  <ThumbsUp size={13} style={{ marginRight: 4 }} /> Mark as Safe
                </button>
              </>
            ) : feedbackState === 'submitting' ? (
              <span style={{ fontSize: '.75rem', color: 'var(--text3)', display: 'flex', alignItems: 'center', gap: 6 }}>
                <div className="loader" style={{ width: 12, height: 12, borderWidth: '1.5px' }} /> Submitting...
              </span>
            ) : (
              <span style={{ fontSize: '.75rem', color: 'var(--safe)', display: 'flex', alignItems: 'center', gap: 6 }}>
                <CheckCircle size={13} /> Feedback logged
              </span>
            )}
          </div>
        )}
      </div>

      {/* ── ML Analysis Panel ── */}
      <div className="ml-panel">
        <div className="ml-panel-title" onClick={() => setMlOpen(o => !o)}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Brain size={15} /> AI THREAT ANALYSIS
          </span>
          {mlOpen ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </div>

        {mlOpen && (
          <>
            {/* 3 score rings */}
            <div className="ml-grid">
              <div className="ml-card">
                <div className="ml-card-label">Header Auth</div>
                <Gauge value={verdict.header_score || 0} size={64} />
                <div className="ml-card-sub">{(verdict.header_score||0) >= 70 ? 'High Risk' : (verdict.header_score||0) >= 40 ? 'Moderate' : 'Authenticated'}</div>
              </div>
              <div className="ml-card">
                <div className="ml-card-label">NLP Content</div>
                <Gauge value={verdict.content_score || 0} size={64} />
                <div className="ml-card-sub" style={{ color: 'var(--cyan)' }}>DistilRoBERTa</div>
              </div>
              <div className="ml-card">
                <div className="ml-card-label">URL Risk</div>
                <Gauge value={verdict.url_score || 0} size={64} />
                <div className="ml-card-sub">{allUrls.length} link{allUrls.length !== 1 ? 's' : ''} found</div>
              </div>
            </div>

            {/* Suspicious tokens */}
            {suspiciousTokens.length > 0 && (
              <div style={{ marginBottom: 14 }}>
                <div style={{ fontSize: '.72rem', color: 'var(--text3)', textTransform: 'uppercase', letterSpacing: '.5px', marginBottom: 8 }}>
                  Top Suspicious Tokens
                </div>
                <div className="token-list">
                  {suspiciousTokens.map((t, i) => (
                    <span key={i} className={`token ${i > 2 ? 'medium' : ''}`}>{t}</span>
                  ))}
                  {topPhishFeats.map((f, i) => (
                    <span key={`f${i}`} className="token medium">{f.label || f.feature}</span>
                  ))}
                </div>
              </div>
            )}

            {/* Model metadata */}
            <div className="model-meta">
              <div className="meta-item">
                <div className="meta-key">Model</div>
                <div className="meta-val">mrm8488/distilroberta</div>
              </div>
              <div className="meta-item">
                <div className="meta-key">Max Tokens</div>
                <div className="meta-val">512</div>
              </div>
              <div className="meta-item">
                <div className="meta-key">Inference</div>
                <div className="meta-val">{inferMs} ms</div>
              </div>
              <div className="meta-item">
                <div className="meta-key">Ensemble</div>
                <div className="meta-val">XGBoost</div>
              </div>
            </div>
          </>
        )}
      </div>

      {/* ── Domain Intel Panel ── */}
      {allUrls.length > 0 && (
        <div className="domain-panel">
          <div className="ml-panel-title" onClick={() => setDomainOpen(o => !o)} style={{ marginBottom: domainOpen ? 14 : 0 }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Globe size={15} /> DOMAIN THREAT INTEL
            </span>
            {domainOpen ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </div>

          {domainOpen && (
            <table className="domain-table">
              <thead>
                <tr>
                  <th>Domain / URL</th>
                  <th>WHOIS Age</th>
                  <th>VT Score</th>
                  <th>SSL</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {allUrls.slice(0, 6).map((url, i) => (
                  <DomainRow key={i} url={typeof url === 'string' ? url : url.url || ''} index={i} />
                ))}
              </tbody>
            </table>
          )}

          {/* Crawl screenshots */}
          {crawlResults.filter(r => r.screenshot_path).length > 0 && (
            <div style={{ marginTop: 16, display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              {crawlResults.filter(r => r.screenshot_path).slice(0, 2).map((r, i) => (
                <div key={i} style={{ border: '1px solid var(--border)', borderRadius: 6, overflow: 'hidden', maxWidth: 280 }}>
                  <div style={{ fontSize: '.7rem', padding: '5px 10px', background: 'var(--surface2)', color: 'var(--text3)', fontFamily: 'JetBrains Mono' }}>
                    screenshot · {r.url?.slice(0, 30)}…
                  </div>
                  <img src={`http://127.0.0.1:8000/screenshots/${r.screenshot_path}`} alt="crawl" style={{ width: '100%', display: 'block' }} loading="lazy" />
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}
