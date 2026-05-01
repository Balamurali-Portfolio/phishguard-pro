import React, { useState, useEffect } from 'react';
import { RefreshCw, ShieldCheck, Activity } from 'lucide-react';

function FeedbackPanel({ feedbackStats, onFeedbackSubmitted }) {
  const [uncertainEmails, setUncertainEmails] = useState([]);
  const [loading, setLoading] = useState(true);
  const [feedbackLoading, setFeedbackLoading] = useState({});

  useEffect(() => {
    fetchUncertain();
  }, []);

  const fetchUncertain = async () => {
    setLoading(true);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/feedback/uncertain');
      const data = await res.json();
      setUncertainEmails(data.emails || []);
    } catch (e) {
      console.error('Failed to fetch triage queue:', e);
    } finally {
      setLoading(false);
    }
  };

  const submitFeedback = async (emailId, label) => {
    setFeedbackLoading(prev => ({ ...prev, [emailId]: true }));
    try {
      const email = uncertainEmails.find(e => e.email_id === emailId);
      const res = await fetch('http://127.0.0.1:8000/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email_id: emailId,
          label: label,
          email_text: email?.subject || '',
        }),
      });
      if (res.ok) {
        // Remove from list immediately in triage mode
        setUncertainEmails(prev => prev.filter(e => e.email_id !== emailId));
        if (onFeedbackSubmitted) onFeedbackSubmitted();
      }
    } catch (err) {
      console.error('Triage action failed:', err);
    } finally {
      setFeedbackLoading(prev => ({ ...prev, [emailId]: false }));
    }
  };

  return (
    <div className="dashboard-grid">
      
      {/* Upper Status Tile */}
      <div className="bento-box status-tile" style={{ gridColumn: 'span 4' }}>
        <div className="bento-header">
          <Activity size={14} /> TRIAGE QUEUE STATUS
        </div>
        <div className="status-value val-amber">{uncertainEmails.length}</div>
        <div className="status-label">PENDING REVIEW</div>
      </div>

      <div className="bento-box status-tile" style={{ gridColumn: 'span 8', display: 'flex', flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div className="mono" style={{ color: 'var(--text-secondary)' }}>
            ACTION REQUIRED: Emails within 40-70% XGBoost confidence require manual SOC classification.
          </div>
          <div className="mono" style={{ fontSize: '0.8rem', color: 'var(--cobalt-blue)', marginTop: '4px' }}>
            [+] ACTIVE LEARNING DB: {feedbackStats ? 'CONNECTED' : 'STANDBY'}
          </div>
        </div>
        <button className="btn btn-outline" onClick={fetchUncertain} disabled={loading}>
          <RefreshCw size={14} className={loading ? 'spinning' : ''} />
          RELOAD QUEUE
        </button>
      </div>

      {/* Main Triage Table */}
      <div className="bento-box" style={{ gridColumn: 'span 12', padding: 0, overflow: 'hidden' }}>
        <div className="bento-header" style={{ padding: '20px 20px 0', border: 'none' }}>
           MANUAL CLASSIFICATION TABLE
        </div>
        
        {loading ? (
          <div style={{ textAlign: 'center', padding: '40px' }}>
            <div className="loader loader-lg"></div>
          </div>
        ) : uncertainEmails.length === 0 ? (
          <div className="mono" style={{ textAlign: 'center', padding: '60px', color: 'var(--text-muted)' }}>
            [ SYS ] TRIAGE QUEUE EMPTY. ALL THREATS RESOLVED.
          </div>
        ) : (
          <table className="triage-table">
            <thead>
              <tr>
                <th style={{ width: '15%' }}>TIMESTAMP</th>
                <th style={{ width: '25%' }}>SENDER</th>
                <th style={{ width: '30%' }}>SUBJECT / CONTEXT</th>
                <th style={{ width: '10%' }}>CONFIDENCE</th>
                <th style={{ width: '20%', textAlign: 'right' }}>ACTION</th>
              </tr>
            </thead>
            <tbody>
              {uncertainEmails.map((email) => {
                const isLoading = feedbackLoading[email.email_id];
                const confidence = (email.confidence || 0).toFixed(1);
                
                return (
                  <tr key={email.email_id}>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {new Date().toISOString().substring(11,19)}Z
                    </td>
                    <td>
                      <div className="triage-sender">{email.sender || 'UNKNOWN'}</div>
                    </td>
                    <td>
                      <div className="triage-subject">{email.subject || 'NO SUBJECT'}</div>
                    </td>
                    <td className="triage-conf">
                      {confidence}%
                    </td>
                    <td>
                      <div className="triage-actions" style={{ justifyContent: 'flex-end' }}>
                        <button 
                          className="btn btn-sm btn-whitelabel"
                          onClick={() => submitFeedback(email.email_id, 'legitimate')}
                          disabled={isLoading}
                        >
                          {isLoading ? '...' : '[ WHITELABEL ]'}
                        </button>
                        <button 
                          className="btn btn-sm btn-quarantine"
                          onClick={() => submitFeedback(email.email_id, 'phishing')}
                          disabled={isLoading}
                        >
                          {isLoading ? '...' : '[ QUARANTINE ]'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

    </div>
  );
}

export default FeedbackPanel;
