import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";

const KIND_COLOR = {
  host: "#22d3ee",
  user: "#a78bfa",
  process: "#f59e0b",
  file: "#34d399",
  ip: "#fb7185",
};

const KIND_ORDER = {
  ip: 0,
  host: 1,
  user: 2,
  process: 3,
  file: 4,
};

export default function GraphView({ graph }) {
  const ref = useRef(null);
  const cyRef = useRef(null);
  const [selected, setSelected] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    if (!ref.current || !graph) return;
    let cy;
    try {
      const elements = [
        ...graph.nodes.map((n) => ({
          data: {
            id: n.id,
            label: n.label || n.id,
            color: KIND_COLOR[n.kind] || "#94a3b8",
            kind: n.kind,
          },
        })),
        ...graph.edges.map((e, i) => ({
          data: {
            id: `e${i}`,
            source: e.source,
            target: e.target,
          },
        })),
      ];

      cy = cytoscape({
        container: ref.current,
        elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              label: "data(label)",
              color: "#cbd5e1",
              "font-size": 8,
              "text-valign": "bottom",
              "text-margin-y": 3,
              width: 18,
              height: 18,
              "border-width": 1,
              "border-color": "#070b10",
              "transition-property": "width, height, border-width, border-color",
              "transition-duration": "0.2s",
            },
          },
          {
            selector: "node:selected",
            style: {
              "border-width": 3,
              "border-color": "#ffffff",
              width: 24,
              height: 24,
            },
          },
          {
            selector: "node.highlight",
            style: {
              "border-width": 2,
              "border-color": "#ffffff",
              width: 22,
              height: 22,
            },
          },
          {
            selector: "node.dim",
            style: { opacity: 0.25 },
          },
          {
            selector: "edge",
            style: {
              width: 1,
              "line-color": "#2a3f55",
              "target-arrow-color": "#2a3f55",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              opacity: 0.55,
            },
          },
          {
            selector: "edge.highlight",
            style: {
              "line-color": "#22d3ee",
              "target-arrow-color": "#22d3ee",
              width: 2,
              opacity: 1,
            },
          },
        ],
        layout: {
          name: "cose",
          animate: true,
          animationDuration: 450,
          padding: 20,
          idealEdgeLength: 90,
          nodeRepulsion: 9000,
          gravity: 80,
        },
      });

      // organize nodes by kind into columns
      const kindBuckets = {};
      cy.nodes().forEach((n) => {
        const k = n.data("kind") || "other";
        if (!kindBuckets[k]) kindBuckets[k] = [];
        kindBuckets[k].push(n);
      });

      const sortedKinds = Object.keys(kindBuckets).sort(
        (a, b) => (KIND_ORDER[a] ?? 99) - (KIND_ORDER[b] ?? 99)
      );

      const colWidth = 200;
      sortedKinds.forEach((k, colIndex) => {
        const nodes = kindBuckets[k];
        nodes.forEach((n, i) => {
          n.position({
            x: colIndex * colWidth,
            y: i * 70,
          });
        });
      });

      cy.fit(undefined, 30);

      cy.on("mouseover", "node", (evt) => {
        const node = evt.target;
        node.addClass("highlight");
        node.connectedEdges().addClass("highlight");
        cy.nodes().not(node.neighborhood()).not(node).addClass("dim");
      });

      cy.on("mouseout", "node", () => {
        cy.elements().removeClass("highlight dim");
      });

      cy.on("tap", "node", (evt) => {
        const node = evt.target;
        const d = node.data();
        setSelected({
          id: d.id,
          label: d.label,
          kind: d.kind,
          degree: node.degree(),
          neighbors: node
            .neighborhood("node")
            .map((n) => n.data("label") || n.data("id")),
        });
      });

      cy.on("tap", (evt) => {
        if (evt.target === cy) setSelected(null);
      });

      cyRef.current = cy;
    } catch (e) {
      setErr(e.message);
    }

    const onResize = () => cy && cy.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      if (cy) cy.destroy();
    };
  }, [graph]);

  if (err)
    return (
      <div style={{ color: "#fb7185", padding: 8 }}>graph error: {err}</div>
    );

  return (
    <div
      style={{
        position: "relative",
        width: "100%",
        height: "100%",
        minHeight: 220,
      }}
    >
      <div
        ref={ref}
        className="graph-canvas"
        style={{ width: "100%", height: "100%" }}
      />

      <div
        style={{
          position: "absolute",
          top: 8,
          right: 8,
          display: "flex",
          gap: 4,
        }}
      >
        <button
          onClick={() =>
            cyRef.current && cyRef.current.zoom(cyRef.current.zoom() * 1.2)
          }
          style={btn}
        >
          +
        </button>
        <button
          onClick={() =>
            cyRef.current && cyRef.current.zoom(cyRef.current.zoom() / 1.2)
          }
          style={btn}
        >
          −
        </button>
        <button
          onClick={() => cyRef.current && cyRef.current.fit(undefined, 30)}
          style={btn}
        >
          fit
        </button>
      </div>

      <div
        style={{
          position: "absolute",
          top: 8,
          left: 8,
          display: "flex",
          gap: 8,
          fontSize: 9,
          color: "#94a3b8",
          background: "rgba(7,11,16,0.7)",
          padding: "4px 8px",
          borderRadius: 4,
        }}
      >
        {Object.entries(KIND_COLOR).map(([kind, color]) => (
          <span
            key={kind}
            style={{ display: "flex", alignItems: "center", gap: 3 }}
          >
            <span
              style={{
                width: 6,
                height: 6,
                borderRadius: "50%",
                background: color,
              }}
            />
            {kind}
          </span>
        ))}
      </div>

      {selected && (
        <div
          style={{
            position: "absolute",
            bottom: 8,
            left: 8,
            background: "#0d131a",
            border: "1px solid #1c2a38",
            borderRadius: 6,
            padding: "8px 10px",
            fontSize: 11,
            color: "#dbe7f3",
            maxWidth: 260,
          }}
        >
          <div style={{ fontWeight: 700, marginBottom: 4 }}>
            {selected.label}
          </div>
          <div style={{ color: "#64748b", fontSize: 10 }}>
            kind: {selected.kind}
          </div>
          <div style={{ color: "#64748b", fontSize: 10 }}>
            degree: {selected.degree}
          </div>
          {selected.neighbors.length > 0 && (
            <div style={{ color: "#94a3b8", fontSize: 10, marginTop: 4 }}>
              neighbors: {selected.neighbors.slice(0, 4).join(", ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

const btn = {
  background: "#111a24",
  border: "1px solid #1c2a38",
  color: "#22d3ee",
  borderRadius: 4,
  fontSize: 11,
  padding: "3px 7px",
  cursor: "pointer",
};
