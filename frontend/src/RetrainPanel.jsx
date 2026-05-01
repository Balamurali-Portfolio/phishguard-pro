import React, { useState, useEffect } from 'react';
import {
  BarChart3, RefreshCw, Play, Clock, TrendingUp,
  Database, Cpu, CheckCircle, AlertTriangle, Zap, Activity
} from 'lucide-react';

function RetrainPanel({ feedbackStats }) {
  const [retrainStatus, setRetrainStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [retrainMessage, setRetrainMessage] = useState(null);

  useEffect(() => {
    fetchRetrainStatus();
    const interval = setInterval(fetchRetrainStatus, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchRetrainStatus = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/api/retrain/status');
      const data = await res.json();
      setRetrainStatus(data);
      setRetraining(data.is_retraining);
    } catch (e) {
      console.error('Failed to fetch retrain status:', e);
    } finally {
      setLoading(false);
    }
  };

  const triggerRetrain = async () => {
    setRetraining(true);
    setRetrainMessage(null);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/retrain', {
        method: 'POST',
      });
      const data = await res.json();
      if (res.ok) {
        setRetrainMessage({ type: 'success', text: data.message });
      } else {
        setRetrainMessage({ type: 'error', text: data.detail || 'Retrain failed' });
        setRetraining(false);
      }
    } catch (err) {
      setRetrainMessage({ type: 'error', text: err.message });
      setRetraining(false);
    }
  };

  const sinceRetrain = feedbackStats?.since_last_retrain || 0;
  const threshold = 50;
  const progressPercent = Math.min((sinceRetrain / threshold) * 100, 100);
  const totalFeedback = feedbackStats?.total_feedback || 0;
  const totalScanned = feedbackStats?.total_scanned || 0;
  const corrections = feedbackStats?.model_corrections || 0;
  const correctionRate = totalFeedback > 0 ? ((corrections / totalFeedback) * 100).toFixed(1) : '0.0';

  const history = retrainStatus?.retrain_history || [];

  // Calculate the circular progress
  const radius = 70;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (progressPercent / 100) * circumference;

  return (
    <div className="retrain-panel">
      {/* Header */}
      <div className="retrain-header glass glass-elevated">
        <div>
          <h2 className="retrain-title">
            <Activity size={22} />
            Active Learning Dashboard
          </h2>
          <p className="retrain-subtitle">
            Model improvement through human feedback. Auto-retrains after {threshold} labels.
          </p>
        </div>
        <button className="btn btn-sm" onClick={fetchRetrainStatus} disabled={loading}>
          <RefreshCw size={15} className={loading ? 'spinning' : ''} />
        </button>
      </div>

      {/* Stats Grid */}
      <div className="retrain-stats-grid">
        <div className="retrain-stat-card glass">
          <div className="retrain-stat-icon blue">
            <Database size={20} />
          </div>
          <div className="retrain-stat-value">{totalScanned}</div>
          <div className="retrain-stat-label">Emails Analyzed</div>
        </div>
        <div className="retrain-stat-card glass">
          <div className="retrain-stat-icon green">
            <CheckCircle size={20} />
          </div>
          <div className="retrain-stat-value">{totalFeedback}</div>
          <div className="retrain-stat-label">Total Labels</div>
        </div>
        <div className="retrain-stat-card glass">
          <div className="retrain-stat-icon amber">
            <TrendingUp size={20} />
          </div>
          <div className="retrain-stat-value">{correctionRate}%</div>
          <div className="retrain-stat-label">Correction Rate</div>
        </div>
        <div className="retrain-stat-card glass">
          <div className="retrain-stat-icon purple">
            <Cpu size={20} />
          </div>
          <div className="retrain-stat-value">{history.length}</div>
          <div className="retrain-stat-label">Retrain Sessions</div>
        </div>
      </div>

      {/* Main Content: Progress Ring + Retrain Button */}
      <div className="retrain-main glass">
        <div className="retrain-ring-section">
          <div className="retrain-ring-container">
            <svg className="retrain-ring" width="180" height="180" viewBox="0 0 180 180">
              {/* Background circle */}
              <circle
                cx="90" cy="90" r={radius}
                fill="none"
                stroke="rgba(255,255,255,0.05)"
                strokeWidth="8"
              />
              {/* Progress arc */}
              <circle
                cx="90" cy="90" r={radius}
                fill="none"
                stroke={progressPercent >= 100 ? 'var(--success)' : 'var(--primary)'}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                transform="rotate(-90 90 90)"
                style={{ transition: 'stroke-dashoffset 0.8s ease-in-out' }}
              />
              {/* Center text */}
              <text x="90" y="78" textAnchor="middle" fill="var(--text-primary)" fontSize="28" fontWeight="700">
                {sinceRetrain}
              </text>
              <text x="90" y="98" textAnchor="middle" fill="var(--text-dim)" fontSize="12">
                / {threshold} labels
              </text>
              <text x="90" y="115" textAnchor="middle" fill="var(--text-muted)" fontSize="10">
                until retrain
              </text>
            </svg>
          </div>

          <div className="retrain-action-section">
            {retraining ? (
              <div className="retrain-progress-status">
                <div className="loader loader-lg"></div>
                <p className="retrain-progress-text">
                  {retrainStatus?.retrain_progress || 'Retraining model...'}
                </p>
              </div>
            ) : (
              <>
                <button
                  className="btn btn-primary btn-retrain"
                  onClick={triggerRetrain}
                  id="manual-retrain-btn"
                >
                  <Play size={18} />
                  Retrain Now
                </button>
                <p className="retrain-hint">
                  Manually trigger retraining with all available user feedback.
                </p>
              </>
            )}

            {retrainMessage && (
              <div className={`retrain-message ${retrainMessage.type}`}>
                {retrainMessage.type === 'success' ?
                  <CheckCircle size={14} /> : <AlertTriangle size={14} />
                }
                {retrainMessage.text}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Retrain History Table */}
      {history.length > 0 && (
        <div className="retrain-history glass">
          <h3 className="retrain-history-title">
            <Clock size={16} />
            Retraining History
          </h3>
          <div className="retrain-table-wrapper">
            <table className="retrain-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Trigger</th>
                  <th>Samples</th>
                  <th>New Labels</th>
                  <th>Accuracy</th>
                  <th>F1</th>
                  <th>Duration</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry, i) => (
                  <tr key={i}>
                    <td className="retrain-date">
                      {entry.created_at ? new Date(entry.created_at).toLocaleDateString('en-US', {
                        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
                      }) : '—'}
                    </td>
                    <td>
                      <span className={`retrain-trigger-badge ${entry.trigger_type}`}>
                        {entry.trigger_type === 'auto' ? '⚡ Auto' : '▶ Manual'}
                      </span>
                    </td>
                    <td>{entry.total_samples?.toLocaleString() || '—'}</td>
                    <td>{entry.num_new_labels || '—'}</td>
                    <td className="retrain-metric">
                      {entry.accuracy_after ? `${(entry.accuracy_after * 100).toFixed(2)}%` : '—'}
                    </td>
                    <td className="retrain-metric">
                      {entry.f1_after ? `${(entry.f1_after * 100).toFixed(2)}%` : '—'}
                    </td>
                    <td>{entry.duration_secs ? `${entry.duration_secs.toFixed(0)}s` : '—'}</td>
                    <td>
                      <span className={`retrain-status-badge ${entry.status}`}>
                        {entry.status === 'completed' ? '✓' : '✗'} {entry.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Label Breakdown */}
      {feedbackStats?.label_breakdown && Object.keys(feedbackStats.label_breakdown).length > 0 && (
        <div className="label-breakdown glass">
          <h3 className="label-breakdown-title">
            <BarChart3 size={16} />
            Label Distribution
          </h3>
          <div className="label-bars">
            {Object.entries(feedbackStats.label_breakdown).map(([label, count]) => {
              const maxCount = Math.max(...Object.values(feedbackStats.label_breakdown));
              const barWidth = (count / maxCount) * 100;
              return (
                <div key={label} className="label-bar-row">
                  <span className="label-bar-name">{label}</span>
                  <div className="label-bar-track">
                    <div
                      className={`label-bar-fill ${label}`}
                      style={{ width: `${barWidth}%` }}
                    ></div>
                  </div>
                  <span className="label-bar-count">{count}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

export default RetrainPanel;
