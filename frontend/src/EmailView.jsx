import React, { useState, useEffect } from 'react';
import { RefreshCw, Mail, ShieldAlert, CheckCircle, Clock, Scan } from 'lucide-react';
import AnalysisPanel from './AnalysisPanel';

function threatClass(result) {
  if (!result) return '';
  if (result.verdict?.label === 'Phishing') return 'phishing';
  if (result.verdict?.needs_feedback) return 'suspicious';
  return 'safe';
}

function ThreatChip({ result }) {
  if (!result) return null;
  const isPhish = result.verdict?.label === 'Phishing';
  const isUnc = result.verdict?.needs_feedback;
  if (isPhish) return <span className="chip chip-danger">⚠ PHISHING</span>;
  if (isUnc) return <span className="chip chip-amber">? SUSPICIOUS</span>;
  return <span className="chip chip-safe">✓ SAFE</span>;
}

export default function EmailView({ folder }) {
  const [emails, setEmails] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedId, setSelectedId] = useState(null);
  const [analyzingId, setAnalyzingId] = useState(null);
  const [results, setResults] = useState({});

  useEffect(() => { fetchEmails(); }, [folder]);

  const fetchEmails = async () => {
    setLoading(true); setError(null);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/emails');
      if (!res.ok) throw new Error('Failed to fetch');
      const data = await res.json();
      setEmails(data.emails || []);
    } catch (e) { setError(e.message); }
    finally { setLoading(false); }
  };

  const analyzeEmail = async (email) => {
    if (analyzingId) return;
    setAnalyzingId(email.id);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          subject: email.subject,
          body: email.body || email.html_body || '',
          sender: email.sender || '',
          email_id: email.id,
          raw_headers: email.raw_headers || {},
          crawl_urls: true,
        }),
      });
      if (!res.ok) throw new Error('Analysis failed');
      const data = await res.json();
      setResults(prev => ({ ...prev, [email.id]: data }));
    } catch (e) { setError(e.message); }
    finally { setAnalyzingId(null); }
  };

  const selected = emails.find(e => e.id === selectedId);
  const selectedResult = selectedId ? results[selectedId] : null;

  return (
    <div className="email-shell" style={{ flex: 1 }}>
      {/* ── Email List Column ── */}
      <div className="email-list-col">
        <div className="email-list-header">
          <span>
            <Mail size={13} style={{ marginRight: 6, verticalAlign: 'middle' }} />
            {emails.length} messages
          </span>
          <button className="btn btn-ghost btn-sm" onClick={fetchEmails} disabled={loading} id="refresh-emails-btn">
            <RefreshCw size={13} className={loading ? 'spinning' : ''} />
          </button>
        </div>

        {loading && (
          <div style={{ display: 'flex', justifyContent: 'center', padding: 32 }}>
            <div className="loader" />
          </div>
        )}

        {error && (
          <div style={{ margin: 12, padding: '10px 14px', background: 'var(--danger-dim)', color: 'var(--danger)', borderRadius: 6, fontSize: '.8rem' }}>
            {error}
          </div>
        )}

        {emails.map((email, i) => {
          const result = results[email.id];
          const cls = threatClass(result);
          const isActive = selectedId === email.id;
          return (
            <div
              key={email.id}
              className={`email-item ${cls} ${isActive ? 'active' : ''}`}
              style={{ animationDelay: `${i * 0.04}s` }}
              onClick={() => setSelectedId(email.id)}
            >
              <div className="email-item-top">
                <span className="email-sender">{email.sender?.split('<')[0].trim() || 'Unknown'}</span>
                <span className="email-time">{email.date ? new Date(email.date).toLocaleDateString() : ''}</span>
              </div>
              <div className="email-subject">{email.subject}</div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 4 }}>
                <span className="email-preview">{(email.body || '').slice(0, 60)}...</span>
                <ThreatChip result={result} />
              </div>
            </div>
          );
        })}
      </div>

      {/* ── Email Detail + Analysis ── */}
      <div className="email-detail">
        {!selected ? (
          <div className="email-detail-empty">
            <Mail size={48} strokeWidth={1} />
            <span style={{ fontSize: '.88rem' }}>Select an email to inspect</span>
          </div>
        ) : (
          <>
            {/* Header */}
            <div className="email-detail-header">
              <div className="email-detail-subject">{selected.subject}</div>
              <div className="email-detail-meta">
                <span className="email-detail-sender">
                  <span style={{ color: 'var(--text3)' }}>From:</span> {selected.sender}
                </span>
                <ThreatChip result={selectedResult} />
                {!selectedResult && (
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={() => analyzeEmail(selected)}
                    disabled={!!analyzingId}
                    id={`scan-btn-${selected.id}`}
                  >
                    {analyzingId === selected.id
                      ? <><div className="loader" style={{ width: 12, height: 12, borderWidth: '1.5px' }} /> Scanning...</>
                      : <><Scan size={13} /> Deep Scan</>
                    }
                  </button>
                )}
              </div>
            </div>

            {/* Body */}
            <div className="email-body">{selected.body || selected.html_body || 'No body content.'}</div>

            {/* Analysis */}
            {analyzingId === selected.id && (
              <div style={{ padding: '20px 24px', display: 'flex', alignItems: 'center', gap: 12, color: 'var(--cyan)', fontSize: '.85rem' }}>
                <div className="loader" /> Running multi-modal analysis...
              </div>
            )}
            {selectedResult && <AnalysisPanel analysis={selectedResult} email={selected} />}
          </>
        )}
      </div>
    </div>
  );
}
