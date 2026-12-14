"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  Controls,
  ReactFlow,
  ReactFlowProvider,
  useNodesInitialized,
  useReactFlow,
  type Edge,
  type Node,
  type NodeMouseHandler,
  type EdgeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { SpanEdge, SpanNode } from "@/lib/derive";
import {
  buildStoredFlow,
  FLOW_H,
  FLOW_W,
  type StoredFlowEdge,
  type StoredFlowNode,
} from "@/lib/flowGraph";

type SpanData = StoredFlowNode & { selected: boolean };

function SpanView({ data }: { data: SpanData }) {
  return (
    <div
      className={[
        "span-node",
        `status-${data.status}`,
        data.onPath ? "on-path" : "",
        data.untrusted ? "untrusted" : "",
        data.selected ? "is-selected" : "",
      ].join(" ")}
    >
      <span className="span-kicker">{data.status}</span>
      <strong>{data.label}</strong>
      <span className="span-sub">{data.sublabel}</span>
    </div>
  );
}

const nodeTypes = { span: SpanView };

function FlowCanvas({
  spans,
  edges,
  selectedId,
  onSelect,
  revealKey,
}: {
  spans: SpanNode[];
  edges: SpanEdge[];
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  revealKey: string;
}) {
  const model = useMemo(
    () => buildStoredFlow(spans, edges, selectedId),
    [spans, edges, selectedId],
  );
  const [edgeId, setEdgeId] = useState<string | null>(null);
  const [reveal, setReveal] = useState(true);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const userMoved = useRef(false);
  const { fitView } = useReactFlow();
  const nodesReady = useNodesInitialized();
  const nodeKey = model.nodes.map((node) => node.id).join("\n");

  useEffect(() => {
    setReveal(true);
    setEdgeId(null);
    const reduce =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce) return;
    const timer = window.setTimeout(() => setReveal(false), 700);
    return () => window.clearTimeout(timer);
  }, [revealKey]);

  useEffect(() => {
    userMoved.current = false;
  }, [nodeKey]);

  useEffect(() => {
    const el = canvasRef.current;
    if (!el || !nodesReady) return;
    // Fit after measurement, and again if the frame was 0px when the graph
    // first mounted (embedded views, and a free host that paints late).
    const fit = () => {
      if (userMoved.current) return;
      if (el.clientWidth < 40 || el.clientHeight < 40) return;
      void fitView({
        padding: 0.2,
        duration: 0,
        minZoom: 0.12,
        maxZoom: 1.2,
      });
    };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(el);
    return () => observer.disconnect();
  }, [fitView, nodeKey, nodesReady]);

  const reduceMotion =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const nodes: Node<SpanData>[] = model.nodes.map((node) => ({
    id: node.id,
    type: "span",
    position: { x: node.x, y: node.y },
    width: FLOW_W,
    height: FLOW_H,
    initialWidth: FLOW_W,
    initialHeight: FLOW_H,
    data: { ...node, selected: node.id === selectedId },
    selected: node.id === selectedId,
  }));
  const flowEdges: Edge[] = model.edges.map((edge) => ({
    id: edge.id,
    source: edge.source,
    target: edge.target,
    label: edge.relationship,
    animated: !reduceMotion && edge.onPath && edge.evidence === "INFERRED",
    style: {
      stroke: edge.onPath ? "#f05252" : edge.evidence === "INFERRED" ? "#f5b942" : "#7ee7f7",
      strokeWidth: edge.id === edgeId || edge.onPath ? 2.4 : 1.4,
    },
    labelStyle: { fill: "#f4f8fc", fontSize: 11, fontWeight: 600 },
    labelBgStyle: { fill: "#1a2944", fillOpacity: 0.96 },
    labelBgPadding: [6, 3] as [number, number],
    labelBgBorderRadius: 4,
    data: edge,
  }));
  const activeEdge = model.edges.find((edge) => edge.id === edgeId) || null;

  const onNodeClick: NodeMouseHandler<Node<SpanData>> = (_, node) => {
    onSelect(node.id);
    setEdgeId(null);
  };
  const onEdgeClick: EdgeMouseHandler = (_, edge) => {
    setEdgeId(edge.id);
  };

  if (!nodes.length) {
    return <div className="empty">No stored spans for this trace.</div>;
  }

  return (
    <div className={reveal ? "flow-shell reveal" : "flow-shell"}>
      <div
        ref={canvasRef}
        className="flow-canvas"
        role="img"
        aria-label="Provenance graph of stored spans and edges"
        onPointerDown={() => {
          userMoved.current = true;
        }}
        onWheel={() => {
          userMoved.current = true;
        }}
      >
        <ReactFlow
          nodes={nodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          onNodeClick={onNodeClick}
          onEdgeClick={onEdgeClick}
          onPaneClick={() => {
            onSelect(null);
            setEdgeId(null);
          }}
          fitView
          fitViewOptions={{ padding: 0.2, duration: 0, minZoom: 0.12, maxZoom: 1.2 }}
          minZoom={0.12}
          maxZoom={1.8}
          proOptions={{ hideAttribution: true }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable
        >
          <Background color="#1a2744" gap={18} />
          <Controls showInteractive={false} />
        </ReactFlow>
        <ul className="flow-legend" aria-label="Provenance status">
          {(["KNOWN", "INFERRED", "UNKNOWN", "PARTIAL"] as const).map((status) => (
            <li key={status}>
              <i className={`swatch status-${status}`} />
              {status}
            </li>
          ))}
          <li>
            <i className="swatch path" />
            Untrusted path
          </li>
        </ul>
      </div>
      <p className="fine">
        Read left to right: content enters as a source, is transformed or passed between agents,
        and ends at a tool call. Highlighted nodes are the untrusted path to the selected call; if
        it reaches a sensitive argument of a high-risk tool, the policy blocks it or holds it for
        a person. KNOWN = declared lineage, INFERRED = reconstructed, UNKNOWN = no evidence. Only
        stored registry edges are drawn; a missing link stays blank.
      </p>
      {activeEdge ? <EdgeCard edge={activeEdge} onClose={() => setEdgeId(null)} /> : null}
    </div>
  );
}

function EdgeCard({ edge, onClose }: { edge: StoredFlowEdge; onClose: () => void }) {
  return (
    <aside className="edge-card" aria-label="Edge inspection">
      <header>
        <strong>{edge.relationship}</strong>
        <button type="button" onClick={onClose} aria-label="Close edge">
          ×
        </button>
      </header>
      <dl>
        <dt>Evidence</dt>
        <dd>{edge.evidence}</dd>
        <dt>From</dt>
        <dd className="mono">{edge.source}</dd>
        <dt>To</dt>
        <dd className="mono">{edge.target}</dd>
        <dt>Path</dt>
        <dd>{edge.onPath ? "On the untrusted path to the selection" : "Stored, not on that path"}</dd>
      </dl>
    </aside>
  );
}

export function ProvenanceFlow(props: {
  spans: SpanNode[];
  edges: SpanEdge[];
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  revealKey?: string;
}) {
  if (!props.spans.length) {
    return (
      <p className="empty" role="status">
        No provenance recorded yet. Make a tool call through the proxy (or seed the demo session)
        and the flow from untrusted source to action appears here.
      </p>
    );
  }
  return (
    <ReactFlowProvider>
      <FlowCanvas {...props} revealKey={props.revealKey || "trace"} />
    </ReactFlowProvider>
  );
}
