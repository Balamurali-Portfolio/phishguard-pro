import React from 'react';

function ShapChart({ explanations }) {
  if (!explanations || explanations.length === 0) return null;

  const maxImpact = Math.max(...explanations.map(e => Math.abs(e.impact)), 0.01);

  return (
    <div className="explanation-list">
      {explanations.map((exp, i) => {
        const isPositive = exp.impact > 0;
        const barWidth = Math.min((Math.abs(exp.impact) / maxImpact) * 100, 100);

        return (
          <div
            key={i}
            className="explanation-item"
            style={{ animationDelay: `${i * 0.05}s` }}
          >
            <div className="explanation-bar-container">
              <div
                className={`explanation-bar ${isPositive ? 'positive' : 'negative'}`}
                style={{ width: `${barWidth}%` }}
              />
            </div>
            <span className="explanation-label">{exp.label}</span>
            <span className={`explanation-impact ${isPositive ? 'positive' : 'negative'}`}>
              {isPositive ? '+' : ''}{exp.impact.toFixed(3)}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export default ShapChart;
