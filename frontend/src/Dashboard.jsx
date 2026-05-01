import React, { useState, useEffect } from 'react';
import { RefreshCw, LayoutDashboard, ShieldAlert, Cpu, Activity, Mail } from 'lucide-react';
import AnalysisPanel from './AnalysisPanel';

function Dashboard({ feedbackStats }) {
  const [emails, setEmails] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [analyzingId, setAnalyzingId] = useState(null);
  const [analysisResults, setAnalysisResults] = useState({});
  const [expandedId, setExpandedId] = useState(null);

  useEffect(() => {
    fetchEmails();
  }, []);

  const fetchEmails = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/emails');
      if (!res.ok) throw new Error('Failed to fetch messages');
      const data = await res.json();
      setEmails(data.emails);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const analyzeEmail = async (email) => {
    setAnalyzingId(email.id);
    setExpandedId(email.id); // Expand immediately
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
      if (!res.ok) throw new Error('Analysis processing failed');
      const data = await res.json();
      setAnalysisResults(prev => ({ ...prev, [email.id]: data }));
    } catch (err) {
      setError(`Analysis pipeline halted: ${err.message}`);
      setExpandedId(null);
    } finally {
      setAnalyzingId(null);
    }
  };

  // Status Metrics
  const total = emails.length;
  const analyzed = Object.keys(analysisResults).length;
  const threats = Object.values(analysisResults).filter(r => r.verdict?.label === 'Phishing').length;
  const uncertain = Object.values(analysisResults).filter(r => r.verdict?.needs_feedback).length;

  return (
    <div className="dashboard-grid">
      
      {/* Upper Status Tiles (Bento layout) */}
      <div className="bento-box status-tile">
        <div className="bento-header">
          <Activity size={14} /> THREAT INTEL ENGINE
        </div>
        <div className="status-value val-emerald">ACTIVE</div>
        <div className="status-label">XGBoost & DistilBERT Ready</div>
      </div>

      <div className="bento-box status-tile">
        <div className="bento-header">
          <Mail size={14} /> LIVE INGESTION
        </div>
        <div className="status-value">{total}</div>
        <div className="status-label">MESSAGES LOADED</div>
      </div>

      <div className="bento-box status-tile">
        <div className="bento-header">
          <ShieldAlert size={14} /> THREATS DETECTED
        </div>
        <div className="status-value val-danger">{threats}</div>
        <div className="status-label">QUARANTINE RECOMMENDED</div>
      </div>

      <div className="bento-box status-tile" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
        <button 
          className="btn btn-outline" 
          onClick={fetchEmails} 
          disabled={loading}
          style={{ width: '100%', padding: '16px' }}
        >
          <RefreshCw size={16} className={loading ? 'spinning' : ''} />
          {loading ? 'PULLING FEEDS...' : 'SYNC FEED'}
        </button>
      </div>

      {/* Main Threat Feed Area */}
      <div className="bento-box main-feed">
        <div className="bento-header">
          <LayoutDashboard size={14} /> LIVE THREAT FEED
        </div>

        {error && (
          <div style={{ padding: '12px', background: 'var(--crimson)', color: '#fff', borderRadius: '4px', fontSize: '0.85rem' }}>
            [SYS_ERR] {error}
          </div>
        )}

        {emails.map((email) => {
          const result = analysisResults[email.id];
          const isAnalyzing = analyzingId === email.id;
          const isExpanded = expandedId === email.id;
          const isPhish = result?.verdict?.label === 'Phishing';
          const isUncertain = result?.verdict?.needs_feedback;
          
          let rowClass = '';
          if (result) {
             if (isPhish) rowClass = 'flagged';
             else if (isUncertain) rowClass = 'uncertain';
             else rowClass = 'safe';
          }

          return (
            <div key={email.id} className="email-row-container">
              <div 
                className={`email-row ${rowClass}`}
                onClick={() => setExpandedId(isExpanded ? null : email.id)}
              >
                <div className="row-header">
                  <div className="row-sender">{email.sender}</div>
                  <div className="row-meta">
                    {!result && !isAnalyzing && (
                      <button 
                        className="btn btn-primary btn-sm"
                        onClick={(e) => { e.stopPropagation(); analyzeEmail(email); }}
                      >
                        [ INSTIATE SCAN ]
                      </button>
                    )}
                    {isAnalyzing && <span className="mono" style={{color: 'var(--amber)'}}><div className="loader" style={{width: '10px', height: '10px', borderWidth: '1px'}}></div> SCANNING</span>}
                    {result && isPhish && <span className="mono val-danger">[ THREAT ]</span>}
                    {result && !isPhish && isUncertain && <span className="mono" style={{color: 'var(--amber)'}}>[ UNCERTAIN ]</span>}
                    {result && !isPhish && !isUncertain && <span className="mono val-emerald">[ SECURE ]</span>}
                  </div>
                </div>
                <div className="row-subject">{email.subject}</div>
              </div>

              {/* Nested Bento Analysis Panel */}
              {isExpanded && result && (
                <AnalysisPanel analysis={result} />
              )}
            </div>
          );
        })}
        {emails.length === 0 && !loading && (
          <div className="mono" style={{color: 'var(--text-muted)', textAlign: 'center', padding: '40px'}}>
             NO MESSAGES IN FEED.
          </div>
        )}
      </div>

      <div className="bento-box" style={{ gridColumn: 'span 4' }}>
        <div className="bento-header">
          <Cpu size={14} /> SYSTEM TELEMETRY
        </div>
        <div className="mono" style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', lineHeight: '1.8' }}>
          <div>[+] DB STATUS: <span className="val-emerald">ONLINE</span></div>
          <div>[+] MODEL: DISTILBERT_V2</div>
          <div>[+] ENSEMBLE: XGBOOST</div>
          <div>[+] UNCERTAIN QUEUE: <span style={{color: 'var(--amber)'}}>{uncertain}</span></div>
          <div style={{ marginTop: '16px', color: 'var(--text-muted)' }}>
            System awaiting manual review logs for Active Learning loop initialization.
          </div>
        </div>
      </div>

    </div>
  );
}

export default Dashboard;
