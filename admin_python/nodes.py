"""Exam-center node registry with blockchain-backed state transitions."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from blockchain import Blockchain
from profiles import ProfileStore


OFFLINE = "OFFLINE"
ONLINE = "ONLINE"
EXAM_RUNNING = "EXAM_RUNNING"
ALERT = "ALERT"


@dataclass
class NodeInfo:
    node_id: str
    name: str
    status: str = OFFLINE
    students: list[str] | None = None
    last_event: str = ""
    last_event_time: str = ""

    def __post_init__(self) -> None:
        if self.students is None:
            self.students = []


class NodeRegistry:
    """Thread-safe registry that maps student profiles to exam-center nodes."""

    def __init__(
        self,
        nodes_path: str | Path,
        blockchain: Blockchain,
        profiles: ProfileStore,
    ) -> None:
        self.nodes_path = Path(nodes_path)
        self.blockchain = blockchain
        self.profiles = profiles
        self._lock = threading.RLock()
        self._nodes: dict[str, NodeInfo] = {}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.nodes_path.exists():
                self.nodes_path.parent.mkdir(parents=True, exist_ok=True)
                defaults = [
                    {"node_id": "CTR-01", "name": "Exam Center 1 - Kakinada", "status": OFFLINE, "students": []},
                    {"node_id": "CTR-02", "name": "Exam Center 2 - Vijayawada", "status": OFFLINE, "students": []},
                    {"node_id": "CTR-03", "name": "Exam Center 3 - Hyderabad", "status": OFFLINE, "students": []},
                ]
                self.nodes_path.write_text(json.dumps(defaults, indent=2), encoding="utf-8")
            raw = json.loads(self.nodes_path.read_text(encoding="utf-8"))
            self._nodes = {}
            for item in raw:
                node = NodeInfo(
                    node_id=str(item["node_id"]),
                    name=str(item["name"]),
                    status=str(item.get("status", OFFLINE)),
                    students=list(item.get("students", [])),
                    last_event=str(item.get("last_event", "")),
                    last_event_time=str(item.get("last_event_time", "")),
                )
                self._nodes[node.node_id] = node

    def snapshot(self) -> list[NodeInfo]:
        with self._lock:
            return [
                NodeInfo(
                    node_id=node.node_id,
                    name=node.name,
                    status=node.status,
                    students=list(node.students or []),
                    last_event=node.last_event,
                    last_event_time=node.last_event_time,
                )
                for node in self._nodes.values()
            ]

    def nodes(self) -> set[str]:
        with self._lock:
            return set(self._nodes)

    def node_for_student(self, student_id: str) -> str | None:
        profile = self.profiles.get_profile(student_id)
        if profile is None:
            return None
        node_id = profile.center_id
        return node_id if node_id in self._nodes else None

    def register_login(self, student_id: str, node_id: str | None = None) -> str:
        profile = self.profiles.get_profile(student_id)
        target = node_id or (profile.center_id if profile else "")
        with self._lock:
            if target not in self._nodes:
                raise KeyError(f"Unknown node '{target}'.")
            node = self._nodes[target]
            if student_id not in (node.students or []):
                node.students.append(student_id)
            old_status = node.status
            if old_status == OFFLINE:
                node.status = ONLINE
            self._record(node, "NODE_ONLINE", student_id=student_id)
            if old_status == OFFLINE:
                self._record(node, "EXAM_STARTED", student_id=student_id)
            return target

    def register_logout(self, student_id: str, node_id: str | None = None) -> str:
        target = node_id or self.node_for_student(student_id)
        if target is None:
            raise KeyError(f"No node for student '{student_id}'.")
        with self._lock:
            node = self._nodes[target]
            if student_id in (node.students or []):
                node.students.remove(student_id)
            if not node.students and node.status != ALERT:
                node.status = OFFLINE
            self._record(node, "NODE_OFFLINE", student_id=student_id)
            return target

    def set_state(self, node_id: str, state: str) -> None:
        if state not in {OFFLINE, ONLINE, EXAM_RUNNING, ALERT}:
            raise ValueError(f"Invalid node state '{state}'.")
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                raise KeyError(f"Unknown node '{node_id}'.")
            node.status = state
            event_type = {
                OFFLINE: "NODE_OFFLINE",
                ONLINE: "NODE_ONLINE",
                EXAM_RUNNING: "EXAM_STARTED",
                ALERT: "PHONE_DETECTED",
            }[state]
            self._record(node, event_type)

    def clear_alert(self, node_id: str) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                raise KeyError(f"Unknown node '{node_id}'.")
            node.status = ONLINE if node.students else OFFLINE
            self._record(node, "ALERT_CLEARED")

    def counts(self) -> dict[str, int]:
        with self._lock:
            nodes = list(self._nodes.values())
            return {
                "total_nodes": len(nodes),
                "online_nodes": sum(n.status != OFFLINE for n in nodes),
                "total_students": sum(len(n.students or []) for n in nodes),
                "active_alerts": sum(n.status == ALERT for n in nodes),
            }

    def node_counts(self, node_id: str) -> dict[str, int]:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                raise KeyError(f"Unknown node '{node_id}'.")
            return {
                "students_logged_in": len(node.students or []),
                "status": 1 if node.status != OFFLINE else 0,
                "alert": 1 if node.status == ALERT else 0,
            }

    def _record(self, node: NodeInfo, event_type: str, student_id: str = "") -> None:
        from blockchain import utc_now_iso

        timestamp = utc_now_iso()
        node.last_event = event_type
        node.last_event_time = timestamp
        self.blockchain.add_event(
            event_type,
            {
                "node_id": node.node_id,
                "name": node.name,
                "status": node.status,
                "student_id": student_id,
                "students_logged_in": len(node.students or []),
            },
        )
