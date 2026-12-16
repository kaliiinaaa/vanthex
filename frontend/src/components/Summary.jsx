import { useEffect, useState } from "react";

function CountUp({ value }) {
  const [n, setN] = useState(0);
  useEffect(() => {
    let raf;
    const start = performance.now();
    const duration = 700;
    const tick = (now) => {
      const p = Math.min((now - start) / duration, 1);
      setN(Math.round(value * p));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <>{n}</>;
}

export default function Summary({ summary }) {
  const path = summary?.attack_path || [];
  const hubs = summary?.hubs || [];

  return (
    <div className="summary">
      <div className="summary-block">
        <div className="summary-title">likely attack path</div>
        {path.length ? (
          <div className="attack-path">
            {path.map((node, i) => (
              <div className="path-node" key={i}>
                {i > 0 && <span className="path-arrow">→</span>}
                <span className="path-label">{node}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty">no path found</div>
        )}
      </div>

      <div className="summary-block">
        <div className="summary-title">top hubs</div>
        <div className="hubs">
          {hubs.map((h) => (
            <div className="hub-row" key={h.node}>
              <span className="hub-node">{h.node}</span>
              <span className="hub-score">
                {Number(h.centrality).toFixed(3)}
              </span>
            </div>
          ))}
        </div>
      </div>

      <div className="summary-stats">
        <div className="stat">
          <span className="stat-value"><CountUp value={summary.node_count} /></span>
          <span className="stat-label">nodes</span>
        </div>
        <div className="stat">
          <span className="stat-value"><CountUp value={summary.edge_count} /></span>
          <span className="stat-label">edges</span>
        </div>
        <div className="stat">
          <span className="stat-value"><CountUp value={summary.attack_path_length} /></span>
          <span className="stat-label">hops</span>
        </div>
      </div>
    </div>
  );
}
