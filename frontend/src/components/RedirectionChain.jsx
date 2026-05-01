import React from 'react';
import { ArrowRight } from 'lucide-react';

function RedirectionChain({ chain, finalUrl }) {
  if (!chain || chain.length === 0) return null;

  // Extract domains for display
  const getDomain = (url) => {
    try {
      return new URL(url).hostname;
    } catch {
      return url?.substring(0, 30) || 'unknown';
    }
  };

  return (
    <div className="redirect-chain">
      {chain.map((hop, i) => (
        <React.Fragment key={i}>
          <div className="redirect-hop">
            <span style={{ color: 'var(--text-dim)', fontSize: '0.65rem' }}>
              {hop.status}
            </span>
            {getDomain(hop.from)}
          </div>
          <span className="redirect-arrow">
            <ArrowRight size={12} />
          </span>
        </React.Fragment>
      ))}
      <div className="redirect-hop final">
        {getDomain(finalUrl)}
      </div>
    </div>
  );
}

export default RedirectionChain;
