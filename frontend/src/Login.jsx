import React, { useState } from 'react';
import { ShieldCheck, ArrowRight, Radar, Cpu, Globe } from 'lucide-react';

const GOOGLE_SVG = (
  <svg width="20" height="20" viewBox="0 0 48 48">
    <path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.6 33.1 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.1 7.9 2.9l5.7-5.7C34.5 6.5 29.5 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.6-.4-3.9z"/>
    <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 15.1 18.9 12 24 12c3.1 0 5.8 1.1 7.9 2.9l5.7-5.7C34.5 6.5 29.5 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/>
    <path fill="#4CAF50" d="M24 44c5.2 0 9.9-1.9 13.5-5.1l-6.2-5.3C29.3 35.3 26.7 36 24 36c-5.3 0-9.6-2.9-11.3-7l-6.5 5C9.6 39.6 16.3 44 24 44z"/>
    <path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.4-2.4 4.4-4.5 5.8l6.2 5.3C36.9 41.2 44 36 44 24c0-1.3-.1-2.6-.4-3.9z"/>
  </svg>
);

export default function Login({ onAuthSuccess }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleConnect = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/auth/connect');
      const data = await res.json();
      if (data.authenticated) {
        onAuthSuccess();
      } else {
        setError('Authentication failed. Please try again.');
      }
    } catch {
      setError('Cannot reach server. Make sure the backend is running on port 8000.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-logo">
          <ShieldCheck size={36} color="#0a0e1a" strokeWidth={2.5} />
        </div>
        <h1 className="auth-title">PhishGuard AI</h1>
        <p className="auth-sub">
          Production-grade phishing detection.<br />
          Multi-modal · Real-time · Explainable AI
        </p>

        {error && (
          <div style={{ background: 'var(--danger-dim)', border: '1px solid rgba(239,68,68,.3)', color: 'var(--danger)', borderRadius: '6px', padding: '10px 14px', fontSize: '.83rem', marginBottom: '16px' }}>
            {error}
          </div>
        )}

        <button className="google-btn" onClick={handleConnect} disabled={loading} id="google-sso-btn">
          {loading ? <div className="loader" style={{ borderTopColor: '#0077ff' }}></div> : GOOGLE_SVG}
          {loading ? 'Authenticating...' : 'Sign in with Google'}
        </button>

        <div className="auth-features">
          <div className="auth-feat">
            <div className="auth-feat-icon"><Radar size={18} /></div>
            Header Analysis
          </div>
          <div className="auth-feat">
            <div className="auth-feat-icon"><Cpu size={18} /></div>
            LLM Detection
          </div>
          <div className="auth-feat">
            <div className="auth-feat-icon"><Globe size={18} /></div>
            URL Crawling
          </div>
        </div>
      </div>
    </div>
  );
}
