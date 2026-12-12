from pathlib import Path

from blockchain import Blockchain
from nodes import ALERT, EXAM_RUNNING, OFFLINE, ONLINE, NodeRegistry
from profiles import ProfileStore, StudentProfile


def test_node_registry_counts_and_transitions(tmp_path: Path):
    blockchain = Blockchain(tmp_path / "chain.json", difficulty=1)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.add_profile(StudentProfile("STU001", "Student", "CTR-01", "123456"))
    registry = NodeRegistry(tmp_path / "nodes.json", blockchain, profiles)

    registry.register_login("STU001")
    assert registry.counts() == {
        "total_nodes": 3,
        "online_nodes": 1,
        "total_students": 1,
        "active_alerts": 0,
    }
    assert registry.node_counts("CTR-01")["students_logged_in"] == 1
    registry.set_state("CTR-01", EXAM_RUNNING)
    registry.set_state("CTR-01", ALERT)
    assert registry.snapshot()[0].status == ALERT
    registry.register_logout("STU001")
    assert registry.snapshot()[0].status == ALERT
    registry.set_state("CTR-01", OFFLINE)
    assert registry.snapshot()[0].status == OFFLINE

    types = [block.event_type for block in blockchain.get_blocks()]
    assert {"NODE_ONLINE", "EXAM_STARTED", "PHONE_DETECTED", "NODE_OFFLINE"} <= set(types)
