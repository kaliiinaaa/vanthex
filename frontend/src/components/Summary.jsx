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
          <div className="empty">
            no directed path from external IP to sensitive file was found in
            this case. the graph contains these nodes, but no recorded event
            edge links them. see top hubs below for the most connected
            entities.
          </div>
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

      <div className="summary-block">
        <div className="summary-title">confidence score</div>
        <div style={{ fontSize: 11, color: "#8da2b8", lineHeight: 1.4 }}>
          each detection rule has a fixed confidence weight (e.g. sensitive
          file modification 0.80, brute force 0.75, sudo elevation 0.70).
          the dashboard shows the highest weight among matched rules. this is
          a severity indicator, not a statistical probability.
        </div>
      </div>

      <div className="summary-stats">
        <div className="stat">
          <span className="stat-value">{summary.node_count}</span>
          <span className="stat-label">nodes</span>
        </div>
        <div className="stat">
          <span className="stat-value">{summary.edge_count}</span>
          <span className="stat-label">edges</span>
        </div>
        <div className="stat">
          <span className="stat-value">{summary.attack_path_length}</span>
          <span className="stat-label">hops</span>
        </div>
      </div>
    </div>
  );
}

