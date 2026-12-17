"""relationship graph engine for vanthex"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable

import networkx as nx

from .schema import EventType, ForensicEvent


def _node_id(kind: str, value: str) -> str:
    return f"{kind}:{value}"


def build_graph(events: Iterable[ForensicEvent]) -> nx.MultiDiGraph:
    """build a directed relationship graph from forensic events."""
    g = nx.MultiDiGraph()

    for ev in events:
        host_node = _node_id("host", ev.host)
        g.add_node(host_node, kind="host", label=ev.host)

        if ev.user:
            user_node = _node_id("user", ev.user)
            g.add_node(user_node, kind="user", label=ev.user)
            g.add_edge(user_node, host_node, event_type=ev.event_type.value,
                       event_id=ev.event_id, timestamp=ev.timestamp.isoformat())

        if ev.process_name:
            proc_node = _node_id("process", ev.process_name)
            g.add_node(proc_node, kind="process", label=ev.process_name)
            if ev.parent_process_id is not None:
                parent_node = _node_id("process", f"pid:{ev.parent_process_id}")
                g.add_node(parent_node, kind="process",
                           label=f"pid:{ev.parent_process_id}")
                g.add_edge(parent_node, proc_node, event_type="spawned",
                           event_id=ev.event_id,
                           timestamp=ev.timestamp.isoformat())
            g.add_edge(proc_node, host_node, event_type=ev.event_type.value,
                       event_id=ev.event_id, timestamp=ev.timestamp.isoformat())
            g.add_edge(host_node, proc_node, event_type="runs",
                       event_id=ev.event_id, timestamp=ev.timestamp.isoformat())

        if ev.file_path:
            file_node = _node_id("file", ev.file_path)
            g.add_node(file_node, kind="file", label=ev.file_path)
            if ev.process_name:
                proc_node = _node_id("process", ev.process_name)
                g.add_edge(proc_node, file_node,
                           event_type=ev.event_type.value,
                           event_id=ev.event_id,
                           timestamp=ev.timestamp.isoformat())

        if ev.remote_ip:
            ip_node = _node_id("ip", ev.remote_ip)
            g.add_node(ip_node, kind="ip", label=ev.remote_ip)
            if ev.process_name:
                proc_node = _node_id("process", ev.process_name)
                g.add_edge(proc_node, ip_node,
                           event_type=ev.event_type.value,
                           event_id=ev.event_id,
                           timestamp=ev.timestamp.isoformat())
            g.add_edge(ip_node, host_node, event_type=ev.event_type.value,
                       event_id=ev.event_id, timestamp=ev.timestamp.isoformat())

    return g


@dataclass
class GraphSummary:
    node_count: int
    edge_count: int
    hubs: list[tuple[str, float]]
    attack_path: list[str]
    attack_path_length: int


def summarize_graph(g: nx.MultiDiGraph) -> GraphSummary:
    """compute hubs (by degree centrality) and the likely attack path."""
    if g.number_of_nodes() == 0:
        return GraphSummary(0, 0, [], [], 0)

    dg = nx.DiGraph(g)
    centrality = nx.degree_centrality(dg)
    hubs = sorted(centrality.items(), key=lambda kv: kv[1], reverse=True)[:5]

    ip_nodes = [n for n, d in g.nodes(data=True) if d.get("kind") == "ip"]
    file_nodes = [n for n, d in g.nodes(data=True) if d.get("kind") == "file"]

    attack_path: list[str] = []
    if ip_nodes and file_nodes:
        start = max(ip_nodes, key=lambda n: dg.degree(n))
        end = max(file_nodes, key=lambda n: dg.degree(n))
        ug = dg.to_undirected()
        try:
            attack_path = nx.shortest_path(ug, source=start, target=end)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            attack_path = []

    return GraphSummary(
        node_count=g.number_of_nodes(),
        edge_count=g.number_of_edges(),
        hubs=hubs,
        attack_path=attack_path,
        attack_path_length=max(len(attack_path) - 1, 0),
    )


def graph_to_json(g: nx.MultiDiGraph) -> dict:
    """serialize the graph to plain JSON."""
    return {
        "nodes": [
            {"id": n, **{k: v for k, v in d.items()}}
            for n, d in g.nodes(data=True)
        ],
        "edges": [
            {"source": u, "target": v, **{k: val for k, val in d.items()}}
            for u, v, d in g.edges(data=True)
        ],
    }


def export_json(g: nx.MultiDiGraph, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(graph_to_json(g), f, indent=2)
