import React from 'react';

function ConfidenceRing({ value, size = 64, strokeWidth = 5, color }) {
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.min(Math.max(value, 0), 100);
  const offset = circumference - (progress / 100) * circumference;

  // Auto color based on value if not provided
  const ringColor = color || (value >= 70 ? 'var(--danger)' : value >= 40 ? 'var(--warning)' : 'var(--success)');

  return (
    <div className="confidence-ring-wrapper" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        {/* Background circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(255,255,255,0.06)"
          strokeWidth={strokeWidth}
        />
        {/* Progress circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={ringColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{
            transition: 'stroke-dashoffset 1s cubic-bezier(0.16, 1, 0.3, 1)',
            filter: `drop-shadow(0 0 6px ${ringColor})`,
          }}
        />
      </svg>
      <span className="confidence-ring-value" style={{ color: ringColor }}>
        {Math.round(value)}
      </span>
    </div>
  );
}

export default ConfidenceRing;
