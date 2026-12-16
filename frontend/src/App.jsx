import { useEffect, useState } from "react";
import { getSampleCase } from "./api";
import Timeline from "./components/Timeline";
import GraphView from "./components/GraphView";
import Detections from "./components/Detections";
import Summary from "./components/Summary";
import "./App.css";

export default function App() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getSampleCase()
      .then((d) => setData(d))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="screen">
        <div className="loading">loading investigation…</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="screen">
        <div className="error">error: {error}</div>
        <div className="hint">
          is the backend running? try: <code>vanthex serve</code>
        </div>
      </div>
    );
  }

  const confidence = data.detections.length
    ? Math.max(...data.detections.map((d) => d.confidence))
    : 0;

  return (
    <div className="screen">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">V</span>
          <span className="brand-name">vanthex</span>
          <span className="brand-tag">digital forensics</span>
        </div>
        <div className="case-meta">
          <div className="meta-item">
            <span className="meta-label">case</span>
            <span className="meta-value">sample_001</span>
          </div>
          <div className="meta-item">
            <span className="meta-label">events</span>
            <span className="meta-value">{data.event_count}</span>
          </div>
          <div className="meta-item">
            <span className="meta-label">detections</span>
            <span className="meta-value">{data.detections.length}</span>
          </div>
          <div className="meta-item">
            <span className="meta-label">confidence</span>
            <span className="meta-value accent">
              {Math.round(confidence * 100)}%
            </span>
          </div>
          <div className="status-pill">investigated</div>
        </div>
      </header>

      {/* full-width big stat bar */}
      <div className="stat-bar">
        <div className="stat-card">
          <span className="stat-value">{data.graph_summary.node_count}</span>
          <span className="stat-label">nodes</span>
        </div>
        <div className="stat-card">
          <span className="stat-value">{data.graph_summary.edge_count}</span>
          <span className="stat-label">edges</span>
        </div>
        <div className="stat-card">
          <span className="stat-value">
            {data.graph_summary.attack_path_length}
          </span>
          <span className="stat-label">hops</span>
        </div>
        <div className="stat-card">
          <span className="stat-value">{data.event_count}</span>
          <span className="stat-label">events</span>
        </div>
        <div className="stat-card">
          <span className="stat-value">{data.detections.length}</span>
          <span className="stat-label">detections</span>
        </div>
      </div>

      <main className="grid">
        <section className="panel timeline-panel">
          <div className="panel-header">
            <h2>timeline</h2>
            <span className="panel-sub">
              {data.timeline.total} events · {data.timeline.gaps.length} gaps
            </span>
          </div>
          <Timeline timeline={data.timeline} />
        </section>

        <div className="right-col">
          <section className="panel graph-panel">
            <div className="panel-header">
              <h2>relationship graph</h2>
              <span className="panel-sub">
                {data.graph_summary.node_count} nodes ·{" "}
                {data.graph_summary.edge_count} edges
              </span>
            </div>
            <GraphView graph={data.graph} />
          </section>

          <div className="bottom-row">
            <section className="panel detections-panel">
              <div className="panel-header">
                <h2>detections</h2>
                <span className="panel-sub">
                  {data.detections.length} rules fired
                </span>
              </div>
              <Detections detections={data.detections} />
            </section>

            <section className="panel summary-panel">
              <div className="panel-header">
                <h2>investigation summary</h2>
                <span className="panel-sub">attack path · hubs</span>
              </div>
              <Summary summary={data.graph_summary} />
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}
