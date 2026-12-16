import { useState } from "react";

export default function Detections({ detections }) {
  const [openId, setOpenId] = useState(null);

  if (!detections || !detections.length) {
    return <div className="empty">no detections</div>;
  }

  return (
    <div className="detections">
      {detections.map((d) => {
        const open = openId === d.rule_id;
        const matched = d.matched_events || [];
        return (
          <div
            className={`det-card ${open ? "det-card-open" : ""}`}
            key={d.rule_id}
            onClick={() => setOpenId(open ? null : d.rule_id)}
            style={{
              cursor: "pointer",
              borderLeftColor: open ? "#22d3ee" : "#fb7185",
            }}
          >
            <div className="det-head">
              <span className="det-id">{d.rule_id}</span>
              <span className="det-name">{d.name}</span>
              <span className="mitre-badge">{d.mitre}</span>
            </div>
            <div className="det-confidence">
              <div className="conf-bar">
                <div
                  className="conf-fill"
                  style={{ width: `${Math.round(d.confidence * 100)}%` }}
                />
              </div>
              <span className="conf-value">
                {Math.round(d.confidence * 100)}%
              </span>
            </div>
            <div className="det-reason">{d.explanation}</div>
            <div className="det-matched">
              matched events: {matched.length} ·{" "}
              {open ? "click to collapse" : "click to expand"}
            </div>
            {open && (
              <div
                className="det-details"
                style={{
                  marginTop: 8,
                  borderTop: "1px solid #1c2a38",
                  paddingTop: 6,
                }}
              >
                <div style={{ fontSize: 10, color: "#64748b", marginBottom: 4 }}>
                  MITRE: {d.mitre} · confidence {Math.round(d.confidence * 100)}%
                </div>
                {matched.length === 0 && (
                  <div className="empty">no matched events returned</div>
                )}
                {matched.map((e) => (
                  <div
                    key={e.event_id}
                    style={{
                      fontSize: 10,
                      fontFamily: "JetBrains Mono, monospace",
                      color: "#94a3b8",
                      marginBottom: 2,
                    }}
                  >
                    {new Date(e.timestamp).toISOString().slice(11, 19)} ·{" "}
                    {e.event_type} · {e.user || "-"} ·{" "}
                    {e.remote_ip || e.file_path || "-"}
                  </div>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
