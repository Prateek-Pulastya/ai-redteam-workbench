import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from airteam.core.evidence import EvidenceChain
from airteam.core.runs import RunMetadata, new_run_id
from airteam.core.storage import (
    EVIDENCE,
    FINDINGS,
    FINDINGS_DIGEST_KIND,
    MANIFEST,
    RunStore,
    StorageError,
    findings_bound,
    findings_digest,
)


def _meta() -> RunMetadata:
    return RunMetadata(
        run_id=new_run_id(),
        scanner_version="0.0.1",
        config_hash="b" * 64,
        target="playground",
        variant="fixed",
        started_at=datetime.now(UTC),
    )


def _chain() -> EvidenceChain:
    chain = EvidenceChain()
    chain.append("request", {"path": "/orders/101", "identity": "user_a"})
    chain.append("response", {"status": 200})
    return chain


def test_round_trip(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    meta, chain = _meta(), _chain()
    store.save(meta, chain, [])
    loaded_meta, records, findings = store.load(meta.run_id)
    assert loaded_meta == meta
    assert records == chain.records
    assert findings == []


def test_refuses_to_overwrite_existing_run(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    meta = _meta()
    store.save(meta, _chain(), [])
    with pytest.raises(FileExistsError):
        store.save(meta, _chain(), [])


def test_edited_evidence_fails_to_load(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    meta = _meta()
    path = store.save(meta, _chain(), [])
    evidence = path / EVIDENCE
    evidence.write_text(evidence.read_text().replace("200", "403"), encoding="utf-8")
    with pytest.raises(StorageError, match="verification"):
        store.load(meta.run_id)


def test_run_id_cannot_escape_root(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="escapes"):
        RunStore(tmp_path / "results").run_dir("../outside")


def test_findings_round_trip(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    _, _, findings = store.load(meta.run_id)
    assert [f.finding_id for f in findings] == ["F-002", "F-001"]
    assert findings[0].reproducibility.hits == 7


def test_malformed_findings_is_storage_error(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    (store.run_dir(meta.run_id) / FINDINGS).write_text('[{"finding_id": ""}]', encoding="utf-8")
    with pytest.raises(StorageError, match="malformed"):
        store.load(meta.run_id)


def _edit_findings(store: RunStore, meta: RunMetadata, edit: Callable[[list[Any]], None]) -> None:
    path = store.run_dir(meta.run_id) / FINDINGS
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d[1].update(severity="low"),  # downgrade the critical finding
        lambda d: d.pop(),  # drop a finding
        lambda d: d[0]["reproducibility"].update(hits=1),  # still a valid Finding
    ],
    ids=["severity", "removed", "reproducibility"],
)
def test_tampered_findings_fail_to_load(
    stored_run: tuple[RunStore, RunMetadata], edit: Callable[[list[Any]], None]
) -> None:
    store, meta = stored_run
    _edit_findings(store, meta, edit)
    with pytest.raises(StorageError, match="do not match the evidence digest"):
        store.load(meta.run_id)


def test_reformatted_findings_still_load(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    _edit_findings(store, meta, lambda d: None)  # whitespace and key order only
    assert len(store.load(meta.run_id)[2]) == 2


def _strip_digest(store: RunStore, meta: RunMetadata) -> None:
    """Drop the digest record and re-point the manifest head, as a pre-binding run looks."""
    path = store.run_dir(meta.run_id)
    lines = (path / EVIDENCE).read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[-1])["kind"] == FINDINGS_DIGEST_KIND
    (path / EVIDENCE).write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    manifest = json.loads((path / MANIFEST).read_text(encoding="utf-8"))
    manifest["evidence_head"] = json.loads(lines[-2])["record_hash"]
    (path / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")


def test_missing_digest_on_new_run_fails_to_load(tmp_path: Path) -> None:
    store, meta = RunStore(tmp_path), _meta()
    store.save(meta, _chain(), [])
    _strip_digest(store, meta)
    with pytest.raises(StorageError, match="no findings digest"):
        store.load(meta.run_id)


def test_legacy_run_without_digest_loads_unbound(tmp_path: Path) -> None:
    store, meta = RunStore(tmp_path), _meta().model_copy(update={"scanner_version": "0.1.0a1"})
    store.save(meta, _chain(), [])
    _strip_digest(store, meta)
    _, records, _ = store.load(meta.run_id)
    assert not findings_bound(records)


def _digest_then_request() -> EvidenceChain:
    chain = EvidenceChain()
    chain.append(FINDINGS_DIGEST_KIND, {"sha256": findings_digest([])})
    chain.append("request", {"path": "/x"})
    return chain


def test_save_refuses_chain_with_digest(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="already carries"):
        RunStore(tmp_path).save(_meta(), _digest_then_request(), [])


def test_digest_must_be_last_record(tmp_path: Path) -> None:
    store, meta = RunStore(tmp_path), _meta()
    chain = _digest_then_request()
    path = store.run_dir(meta.run_id)
    path.mkdir()
    manifest = meta.model_dump(mode="json") | {"evidence_head": chain.head}
    (path / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    (path / EVIDENCE).write_text(
        "".join(r.model_dump_json() + "\n" for r in chain.records), encoding="utf-8"
    )
    (path / FINDINGS).write_text("[]", encoding="utf-8")
    with pytest.raises(StorageError, match="not the last evidence record"):
        store.load(meta.run_id)


def test_saved_run_is_bound(stored_run: tuple[RunStore, RunMetadata]) -> None:
    store, meta = stored_run
    _, records, _ = store.load(meta.run_id)
    assert records[-1].kind == FINDINGS_DIGEST_KIND
    assert findings_bound(records)


def test_missing_run_is_storage_error(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="cannot load"):
        RunStore(tmp_path).load("run-20260101T000000Z-abcdef")
