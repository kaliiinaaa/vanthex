import { useState } from "react";

const SEV_COLOR = {
  high: "#fb7185",
  medium: "#f59e0b",
  low: "#22d3ee",
};

export default function Timeline({ timeline }) {
  const [selectedId, setSelectedId] = useState(null);

  return (
    <div className="timeline">
      {timeline.entries.map((entry, i) => {
        const sev = entry.severity;
        const active = selectedId === entry.event_id;
        return (
          <div
            key={entry.event_id}
            className={`tl-row ${active ? "tl-row-active" : ""}`}
            onClick={() => setSelectedId(active ? null : entry.event_id)}
            style={{
              animationDelay: `${i * 35}ms`,
              cursor: "pointer",
            }}
          >
            <span
              className="tl-dot"
              style={{ background: SEV_COLOR[sev] || "#64748b" }}
            />
            <span className="tl-time">
              {new Date(entry.timestamp).toISOString().slice(11, 19)}
            </span>
            <span className={`tl-type type-${sev}`}>{entry.event_type}</span>
            <span className="tl-user">{entry.user || "-"}</span>
            <span className="tl-target">
              {entry.remote_ip || entry.file_path || entry.process_name || "-"}
            </span>
            {entry.gap_seconds >= 3600 && (
              <span className="tl-gap">
                gap {Math.round(entry.gap_seconds / 60)}m
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
}
