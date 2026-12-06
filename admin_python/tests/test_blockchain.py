import json
from pathlib import Path
import pytest

from blockchain import Blockchain, ChainTamperError


def test_blockchain_creation_mining_and_verification(tmp_path: Path):
    chain_path = tmp_path / "chain.json"
    bc = Blockchain(chain_path, difficulty=3)
    assert len(bc.chain) == 1
    assert bc.chain[0].event_type == "GENESIS"
    assert bc.chain[0].hash.startswith("000")

    b1 = bc.add_event("PAPER_ENCRYPTED", {"exam_id": "EX1", "file_sha256": "abc"})
    b2 = bc.add_event("STUDENT_CONNECTED", {"student_id": "STU1"})
    assert b1.index == 1
    assert b2.index == 2
    assert b2.previous_hash == b1.hash
    assert b1.hash.startswith("000") and b2.hash.startswith("000")

    ok, results = bc.verify_chain()
    assert ok is True
    assert all(r.valid for r in results)

    # Reload from disk cleanly
    bc2 = Blockchain(chain_path, difficulty=3)
    assert len(bc2.chain) == 3


def test_blockchain_detects_tampered_data_and_refuses_startup(tmp_path: Path):
    chain_path = tmp_path / "chain.json"
    bc = Blockchain(chain_path, difficulty=3)
    bc.add_event("STUDENT_CONNECTED", {"student_id": "STU1"})
    bc.add_event("PRECHECK_PASSED", {"student_id": "STU1"})

    raw = json.loads(chain_path.read_text(encoding="utf-8"))
    raw[1]["data"]["student_id"] = "HACKER"
    chain_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    # Startup validation must raise ChainTamperError
    with pytest.raises(ChainTamperError):
        Blockchain(chain_path, difficulty=3)


def test_blockchain_detects_broken_prev_hash_and_pow(tmp_path: Path):
    chain_path = tmp_path / "chain.json"
    bc = Blockchain(chain_path, difficulty=3)
    bc.add_event("STUDENT_CONNECTED", {"student_id": "STU1"})
    bc.add_event("KEY_RELEASED", {"student_id": "STU1"})

    bc.chain[1].hash = "fff" + bc.chain[1].hash[3:]
    ok, results = bc.verify_chain()
    assert ok is False
    assert results[1].valid is False
    assert results[2].valid is False  # previous_hash linkage broken too
