import React, { useState, useEffect } from 'react';
import { Shield, Cpu, Database, Globe, LogOut, RefreshCw, CheckCircle, AlertTriangle, Brain } from 'lucide-react';

function SettingRow({ label, description, children }) {
  return (
    <div style={{
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      padding: '16px 0', borderBottom: '1px solid var(--border)',
    }}>
      <div>
        <div style={{ fontSize: '.88rem', fontWeight: 600, marginBottom: 3 }}>{label}</div>
        {description && <div style={{ fontSize: '.78rem', color: 'var(--text3)' }}>{description}</div>}
      </div>
      <div style={{ flexShrink: 0, marginLeft: 24 }}>{children}</div>
    </div>
  );
}

function Toggle({ value, onChange }) {
  return (
    <button
      onClick={() => onChange(!value)}
      style={{
        width: 44, height: 24, borderRadius: 12, border: 'none', cursor: 'pointer',
        background: value ? 'var(--cyan)' : 'var(--border2)',
        position: 'relative', transition: 'background .2s',
      }}
    >
      <div style={{
        position: 'absolute', top: 3, left: value ? 23 : 3,
        width: 18, height: 18, borderRadius: '50%',
        background: '#fff', transition: 'left .2s',
      }} />
    </button>
  );
}

export default function SettingsView({ onLogout, userProfile = {} }) {
  const [modelStatus, setModelStatus] = useState(null);
  const [settings, setSettings] = useState({
    crawlUrls: true,
    showScreenshots: true,
    autoScan: false,
    shap: true,
  });
  const [feedbackStats, setFeedbackStats] = useState(null);
  const [retrainStatus, setRetrainStatus] = useState(null);

  useEffect(() => {
    fetch('http://127.0.0.1:8000/api/model/status')
      .then(r => r.json())
      .then(setModelStatus)
      .catch(() => {});
      
    const fetchStats = () => {
      fetch('http://127.0.0.1:8000/api/feedback/stats')
        .then(r => r.json())
        .then(setFeedbackStats)
        .catch(() => {});
      fetch('http://127.0.0.1:8000/api/retrain/status')
        .then(r => r.json())
        .then(setRetrainStatus)
        .catch(() => {});
    };
    
    fetchStats();
    const interval = setInterval(fetchStats, 3000);
    return () => clearInterval(interval);
  }, []);

  const set = (k) => (v) => setSettings(s => ({ ...s, [k]: v }));

  return (
    <div className="view" style={{ overflowY: 'auto' }}>

      {/* ── Account ── */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header"><Shield size={14} /> Account</div>

        <SettingRow label="Google Account" description="Connected Gmail account used to fetch emails">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div className="user-avatar" style={{ width: 28, height: 28, fontSize: '.72rem' }}>
              {userProfile.initials || '?'}
            </div>
            <div>
              <div style={{ fontSize: '.82rem', fontWeight: 600 }}>{userProfile.name || '—'}</div>
              <div style={{ fontSize: '.72rem', color: 'var(--text3)' }}>{userProfile.email || '—'}</div>
            </div>
          </div>
        </SettingRow>

        <SettingRow label="Session Token" description="OAuth2 token stored locally in token.json">
          <span className="chip chip-safe" style={{ fontSize: '.7rem' }}>
            <CheckCircle size={11} /> Active
          </span>
        </SettingRow>

        <SettingRow label="Sign Out" description="Deletes the stored token. You will need to re-authenticate with Google.">
          <button className="btn btn-danger btn-sm" onClick={onLogout} id="settings-logout-btn">
            <LogOut size={13} /> Sign Out
          </button>
        </SettingRow>
      </div>

      {/* ── Active Learning Engine ── */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header"><Brain size={14} /> Active Learning Engine</div>

        <SettingRow label="User Feedback Collected" description="Total human-in-the-loop labels provided">
          <div className="mono" style={{ fontSize: '.82rem' }}>{feedbackStats?.total_feedback || 0}</div>
        </SettingRow>

        <SettingRow label="Pending Retrain" description={`Threshold: ${retrainStatus?.retrain_threshold || 50} new labels`}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{ width: 60, height: 4, background: 'var(--border)', borderRadius: 2 }}>
              <div style={{ width: `${Math.min(100, ((feedbackStats?.since_last_retrain || 0) / (retrainStatus?.retrain_threshold || 50)) * 100)}%`, height: '100%', background: 'var(--cyan)', borderRadius: 2 }} />
            </div>
            <div className="mono" style={{ fontSize: '.82rem' }}>{feedbackStats?.since_last_retrain || 0} / {retrainStatus?.retrain_threshold || 50}</div>
          </div>
        </SettingRow>

        <SettingRow label="Manual Retrain" description="Force model retraining with current datasets">
          {retrainStatus?.is_retraining ? (
            <div style={{ fontSize: '.75rem', color: 'var(--cyan)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <div className="loader" style={{ width: 12, height: 12, borderWidth: '1.5px', borderTopColor: 'var(--cyan)' }} />
              {retrainStatus.retrain_progress || 'Retraining...'}
            </div>
          ) : (
            <button 
              className="btn btn-primary btn-sm" 
              onClick={() => fetch('http://127.0.0.1:8000/api/retrain', { method: 'POST' })}
              disabled={!feedbackStats || feedbackStats.since_last_retrain === 0}
            >
              <RefreshCw size={13} /> Retrain Now
            </button>
          )}
        </SettingRow>
      </div>

      {/* ── Detection Engine ── */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header"><Cpu size={14} /> Detection Engine</div>

        <SettingRow label="URL Crawling" description="Actively visit extracted URLs using headless Chromium (Playwright)">
          <Toggle value={settings.crawlUrls} onChange={set('crawlUrls')} />
        </SettingRow>

        <SettingRow label="SHAP Explanations" description="Generate feature contribution explanations for each verdict">
          <Toggle value={settings.shap} onChange={set('shap')} />
        </SettingRow>

        <SettingRow label="Auto-Scan on Open" description="Automatically run Deep Scan when an email is selected">
          <Toggle value={settings.autoScan} onChange={set('autoScan')} />
        </SettingRow>

        <SettingRow label="Show Screenshots" description="Display Playwright browser screenshots in the Domain Intel panel">
          <Toggle value={settings.showScreenshots} onChange={set('showScreenshots')} />
        </SettingRow>
      </div>

      {/* ── System Status ── */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header"><Database size={14} /> System Status</div>

        {modelStatus ? (
          <>
            <SettingRow label="Transformer Model" description={modelStatus.transformer_model || 'Unknown'}>
              <span className={`chip ${modelStatus.transformer_loaded ? 'chip-safe' : 'chip-danger'}`} style={{ fontSize: '.7rem' }}>
                {modelStatus.transformer_loaded ? '✓ Loaded' : '✗ Not Loaded'}
              </span>
            </SettingRow>

            <SettingRow label="Ensemble Mode" description="Fusion model combining header, NLP, and URL scores">
              <span className="chip chip-cyan" style={{ fontSize: '.7rem' }}>
                {modelStatus.ensemble_mode === 'xgboost' ? 'XGBoost' : 'Rule-Based'}
              </span>
            </SettingRow>

            <SettingRow label="URL Crawler" description="Playwright headless Chromium">
              <span className={`chip ${modelStatus.crawler_available ? 'chip-safe' : 'chip-danger'}`} style={{ fontSize: '.7rem' }}>
                {modelStatus.crawler_available ? '✓ Ready' : '✗ Unavailable'}
              </span>
            </SettingRow>

            <SettingRow label="Database" description="SQLite — stores analysis results and feedback">
              <span className={`chip ${modelStatus.database_connected ? 'chip-safe' : 'chip-amber'}`} style={{ fontSize: '.7rem' }}>
                {modelStatus.database_connected ? '✓ Connected' : '⚠ Offline'}
              </span>
            </SettingRow>
          </>
        ) : (
          <div style={{ padding: '20px 0', display: 'flex', alignItems: 'center', gap: 10, color: 'var(--text3)', fontSize: '.85rem' }}>
            <div className="loader" style={{ width: 14, height: 14, borderWidth: '1.5px' }} />
            Loading system status...
          </div>
        )}
      </div>

      {/* ── About ── */}
      <div className="card" style={{ marginBottom: 24 }}>
        <div className="card-header"><Globe size={14} /> About</div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          {[
            ['Version', 'v3.0.0'],
            ['Engine', 'Multi-Modal Fusion'],
            ['NLP Model', 'DistilRoBERTa / Llama-3 8B'],
            ['Crawler', 'Playwright + Chromium'],
            ['Ensemble', 'XGBoost + SHAP'],
            ['Build', new Date().toLocaleDateString()],
          ].map(([k, v]) => (
            <div key={k} style={{ background: 'var(--surface2)', border: '1px solid var(--border)', borderRadius: 6, padding: '12px 14px' }}>
              <div style={{ fontSize: '.68rem', color: 'var(--text3)', textTransform: 'uppercase', letterSpacing: '.5px', marginBottom: 4 }}>{k}</div>
              <div className="mono" style={{ fontSize: '.82rem', color: 'var(--cyan)' }}>{v}</div>
            </div>
          ))}
        </div>
      </div>

    </div>
  );
}
