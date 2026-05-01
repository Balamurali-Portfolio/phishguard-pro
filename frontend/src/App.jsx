import React, { useState, useEffect, useRef } from 'react';
import {
  ShieldAlert, Inbox, Send, AlertTriangle, Flag, Settings,
  BarChart3, LogOut, X, Bell, Shield, Database, Cpu, Globe
} from 'lucide-react';
import Login from './Login';
import EmailView from './EmailView';
import DashboardView from './DashboardView';
import SettingsView from './SettingsView';

const NAV_MAIL = [
  { id: 'inbox',      label: 'Inbox',      icon: Inbox },
  { id: 'sent',       label: 'Sent',        icon: Send },
  { id: 'quarantine', label: 'Quarantine',  icon: AlertTriangle },
  { id: 'flagged',    label: 'Flagged',     icon: Flag },
];

export default function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [activeNav, setActiveNav] = useState('inbox');
  const [activeView, setActiveView] = useState('email');
  const [loggingOut, setLoggingOut] = useState(false);
  const [userProfile, setUserProfile] = useState({ name: '', email: '', initials: '?' });

  useEffect(() => { checkAuth(); }, []);

  const checkAuth = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/api/auth/status');
      const data = await res.json();
      if (data.authenticated) {
        setIsAuthenticated(true);
        fetchProfile();
      }
    } catch {
      setIsAuthenticated(false);
    } finally {
      setLoading(false);
    }
  };

  const fetchProfile = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/api/auth/profile');
      if (res.ok) {
        const data = await res.json();
        setUserProfile(data);
      }
    } catch {}
  };

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await fetch('http://127.0.0.1:8000/api/auth/logout', { method: 'POST' });
    } catch {}
    finally {
      setLoggingOut(false);
      setIsAuthenticated(false);
      setUserProfile({ name: '', email: '', initials: '?' });
      setActiveNav('inbox');
      setActiveView('email');
    }
  };

  if (loading) return (
    <div style={{ display: 'flex', height: '100vh', alignItems: 'center', justifyContent: 'center', flexDirection: 'column', gap: 16 }}>
      <div className="loader loader-lg" />
      <span className="mono" style={{ color: 'var(--text3)', fontSize: '.8rem' }}>INITIALIZING...</span>
    </div>
  );

  if (!isAuthenticated) {
    return <Login onAuthSuccess={() => {
      setIsAuthenticated(true);
      setActiveView('email');
      setActiveNav('inbox');
      fetchProfile();
    }} />;
  }

  return (
    <div className="shell">
      {/* ── SIDEBAR ── */}
      <aside className="sidebar">
        {/* Brand */}
        <div className="sidebar-logo">
          <div className="sidebar-logo-icon">
            <ShieldAlert size={18} color="#0a0e1a" strokeWidth={2.5} />
          </div>
          <div>
            <div className="sidebar-logo-text">PhishGuard</div>
            <div className="sidebar-logo-sub">AI · v3.0</div>
          </div>
        </div>

        {/* Mail nav */}
        <div className="nav-group-label">Mail</div>
        {NAV_MAIL.map(({ id, label, icon: Icon }) => (
          <div
            key={id}
            className={`nav-item ${activeNav === id && activeView === 'email' ? 'active' : ''}`}
            onClick={() => { setActiveNav(id); setActiveView('email'); }}
            id={`nav-${id}`}
          >
            <Icon size={15} />
            {label}
          </div>
        ))}

        {/* Analysis nav */}
        <div className="nav-group-label" style={{ marginTop: 8 }}>Analysis</div>
        <div
          className={`nav-item ${activeView === 'dashboard' ? 'active' : ''}`}
          onClick={() => setActiveView('dashboard')}
          id="nav-dashboard"
        >
          <BarChart3 size={15} />
          Dashboard
        </div>
        <div
          className={`nav-item ${activeView === 'settings' ? 'active' : ''}`}
          onClick={() => setActiveView('settings')}
          id="nav-settings"
        >
          <Settings size={15} />
          Settings
        </div>

        {/* Footer: user profile + logout */}
        <div className="sidebar-footer">
          <div className="user-row">
            <div className="user-avatar">{userProfile.initials || '?'}</div>
            <div style={{ minWidth: 0 }}>
              <div className="user-name">{userProfile.name || 'Loading...'}</div>
              <div className="user-email">{userProfile.email || ''}</div>
            </div>
            <button
              title="Sign out"
              onClick={handleLogout}
              disabled={loggingOut}
              style={{
                marginLeft: 'auto', background: 'none', border: 'none',
                cursor: loggingOut ? 'not-allowed' : 'pointer',
                color: 'var(--text3)', padding: 4, flexShrink: 0,
                display: 'flex', alignItems: 'center',
                opacity: loggingOut ? 0.5 : 1,
                transition: 'color .15s'
              }}
              onMouseEnter={e => e.currentTarget.style.color = 'var(--danger)'}
              onMouseLeave={e => e.currentTarget.style.color = 'var(--text3)'}
              id="logout-btn"
            >
              {loggingOut
                ? <div className="loader" style={{ width: 14, height: 14, borderWidth: '1.5px' }} />
                : <LogOut size={15} />
              }
            </button>
          </div>
        </div>
      </aside>

      {/* ── MAIN ── */}
      <div className="main">
        {/* Topbar */}
        <div className="topbar">
          <span className="topbar-title">
            {activeView === 'dashboard' && 'Threat Intelligence Dashboard'}
            {activeView === 'settings' && 'Settings'}
            {activeView === 'email' && (NAV_MAIL.find(n => n.id === activeNav)?.label || 'Inbox')}
          </span>
          <div className="topbar-right">
            <div className="status-dot" />
            <span className="mono" style={{ color: 'var(--text3)', fontSize: '.72rem' }}>ENGINE ACTIVE</span>
          </div>
        </div>

        {/* View area */}
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex' }}>
          {activeView === 'email'     && <EmailView folder={activeNav} />}
          {activeView === 'dashboard' && <DashboardView />}
          {activeView === 'settings'  && <SettingsView onLogout={handleLogout} userProfile={userProfile} />}
        </div>
      </div>
    </div>
  );
}
