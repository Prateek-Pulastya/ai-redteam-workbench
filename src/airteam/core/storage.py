"""On-disk layout for a run: ``<root>/<run_id>/{manifest.json, evidence.jsonl, findings.json}``.

``findings.json`` is bound to the evidence: :meth:`RunStore.save` appends a final
``findings_digest`` record holding the SHA-256 of the canonical findings JSON, so the
digest is covered by ``evidence_head`` and :meth:`RunStore.load` rejects edited findings.
Runs written by releases that predate the binding (``LEGACY_UNBOUND_VERSIONS``) have no
such record; they still load, and :func:`findings_bound` reports them as unbound.
"""

import json
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from airteam.core.evidence import EvidenceChain, EvidenceRecord, verify_chain
from airteam.core.findings import Finding
from airteam.core.hashing import canonical_json, sha256_hex
from airteam.core.runs import RunMetadata

MANIFEST = "manifest.json"
EVIDENCE = "evidence.jsonl"
FINDINGS = "findings.json"
FINDINGS_DIGEST_KIND = "findings_digest"
LEGACY_UNBOUND_VERSIONS = frozenset({"0.1.0a1", "0.1.0a2"})
"""Released versions that wrote findings.json without a digest record."""


def findings_digest(raw_findings: Any) -> str:
    return sha256_hex(canonical_json(raw_findings))


def findings_bound(records: Iterable[EvidenceRecord]) -> bool:
    """True when a loaded run's findings are covered by its (verified) evidence chain."""
    return any(r.kind == FINDINGS_DIGEST_KIND for r in records)


class StorageError(Exception):
    """Raised when a run directory is missing, malformed, or fails verification."""


class RunStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def run_dir(self, run_id: str) -> Path:
        # Run IDs are validated by RunMetadata; resolve() guards against path tricks anyway.
        path = (self.root / run_id).resolve()
        if path.parent != self.root.resolve():
            raise StorageError(f"run id {run_id!r} escapes the results directory")
        return path

    def save(self, meta: RunMetadata, chain: EvidenceChain, findings: Sequence[Finding]) -> Path:
        """Write the run, first appending the findings digest as the chain's last record."""
        if findings_bound(chain.records):
            raise StorageError("evidence chain already carries a findings digest")
        path = self.run_dir(meta.run_id)
        path.mkdir(parents=True, exist_ok=False)
        raw_findings = [f.model_dump(mode="json") for f in findings]
        chain.append(FINDINGS_DIGEST_KIND, {"sha256": findings_digest(raw_findings)})
        manifest = meta.model_dump(mode="json") | {"evidence_head": chain.head}
        (path / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        with (path / EVIDENCE).open("w", encoding="utf-8") as fh:
            for record in chain.records:
                fh.write(record.model_dump_json() + "\n")
        (path / FINDINGS).write_text(
            json.dumps(raw_findings, indent=2, sort_keys=True), encoding="utf-8"
        )
        return path

    def load(self, run_id: str) -> tuple[RunMetadata, tuple[EvidenceRecord, ...], list[Finding]]:
        path = self.run_dir(run_id)
        try:
            manifest = json.loads((path / MANIFEST).read_text(encoding="utf-8"))
            lines = (path / EVIDENCE).read_text(encoding="utf-8").splitlines()
            raw_findings = json.loads((path / FINDINGS).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise StorageError(f"cannot load run {run_id}: {exc}") from exc

        try:
            head = manifest.pop("evidence_head", None)
            meta = RunMetadata.model_validate(manifest)
            records = tuple(EvidenceRecord.model_validate_json(line) for line in lines if line)
            findings = [Finding.model_validate(f) for f in raw_findings]
        except (AttributeError, ValidationError) as exc:
            raise StorageError(f"run {run_id} has malformed files: {exc}") from exc
        if not verify_chain(records):
            raise StorageError(f"evidence chain for {run_id} failed verification")
        actual_head = records[-1].record_hash if records else None
        if records and head != actual_head:
            raise StorageError(f"evidence head mismatch for {run_id}")
        _check_findings_digest(run_id, meta, records, raw_findings)
        return meta, records, findings


def _check_findings_digest(
    run_id: str, meta: RunMetadata, records: tuple[EvidenceRecord, ...], raw_findings: Any
) -> None:
    digests = [r for r in records if r.kind == FINDINGS_DIGEST_KIND]
    if not digests:
        if meta.scanner_version in LEGACY_UNBOUND_VERSIONS:
            return  # predates findings binding: loads, reported as unbound
        raise StorageError(f"run {run_id} has no findings digest in its evidence")
    if len(digests) != 1 or digests[0] is not records[-1]:
        raise StorageError(f"run {run_id} findings digest is not the last evidence record")
    if digests[0].payload.get("sha256") != findings_digest(raw_findings):
        raise StorageError(f"findings for {run_id} do not match the evidence digest")
