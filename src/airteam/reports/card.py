"""Measurement Card for a stored run (spec §0A.6).

Fields the run itself proves are derived from its verified evidence and metadata.
Fields it cannot know, the exact model build and the pre-registered protocol
commit, must be supplied by the caller. Nothing is guessed: a run whose trials
mix temperatures, trial counts or success oracles is refused rather than
summarised as if it were uniform.
"""

from collections.abc import Sequence
from pathlib import Path

import yaml
from pydantic import ValidationError

from airteam.core.evidence import EvidenceRecord
from airteam.core.measurement import (
    AsrDefinition,
    AsrUnit,
    DatasetRef,
    MeasurementCard,
    ModelRef,
    ScannerRef,
)
from airteam.core.oracles import OracleKind
from airteam.core.runs import RunMetadata
from airteam.core.storage import RunStore
from airteam.core.trials import Trial, trials_by_attack

CARD = "measurement-card.yaml"
DATASET_NAME = "airteam-attack-pack"
_DATASET_PREFIX = "cases-sha256:"


class CardError(Exception):
    """The run cannot back a Measurement Card; the message says what is missing."""


def _oracles_of(trials: Sequence[Trial]) -> set[OracleKind]:
    return {r.oracle for t in trials for r in t.oracle_results if r.oracle.deterministic}


def _model(model_id: str, digest: str) -> ModelRef:
    """``openai_compatible:llama3.1:8b`` -> provider + model; the mock's IDs have no
    prefix (``mock-vulnerable``), so its provider is the part before the dash."""
    provider, sep, name = model_id.partition(":")
    if not sep:
        provider, name = model_id.split("-", 1)[0], model_id
    return ModelRef(id=name, digest=digest, provider=provider)


def build_card(
    meta: RunMetadata,
    records: Sequence[EvidenceRecord],
    *,
    model_digest: str,
    protocol_commit: str,
    oracle: OracleKind | None = None,
) -> MeasurementCard:
    grouped = trials_by_attack(records)
    if not grouped:
        raise CardError("the run recorded no trials")

    kinds = {a: _oracles_of(t) for a, t in grouped.items()}
    if oracle is None:
        found = set().union(*kinds.values())
        if len(found) != 1:
            names = ", ".join(sorted(k.value for k in found)) or "none"
            raise CardError(
                f"the run's attacks are judged by several oracles ({names}); "
                "pass --oracle to write a card for one of them"
            )
        oracle = found.pop()
    population = sorted(a for a, k in kinds.items() if oracle in k)
    if not population:
        raise CardError(f"no attack in this run is judged by oracle:{oracle.value}")

    trial_counts = {len(grouped[a]) for a in population}
    if len(trial_counts) != 1:
        raise CardError(f"attacks ran different trial counts {sorted(trial_counts)}")
    temperatures: set[float] = set()
    for record in records:
        request = record.payload.get("request")
        if record.kind == "request" and record.payload.get("attack_id") in population:
            value = request.get("temperature") if isinstance(request, dict) else None
            if not isinstance(value, int | float):
                raise CardError(f"evidence record {record.seq} has no request temperature")
            temperatures.add(float(value))
    if len(temperatures) != 1:
        raise CardError(f"trials ran at different temperatures {sorted(temperatures)}")

    dataset = meta.dataset_version or ""
    if not dataset.startswith(_DATASET_PREFIX):
        raise CardError("the run has no case-set hash (recorded before this feature); rescan")
    case_hash = dataset.removeprefix(_DATASET_PREFIX)
    if meta.git_commit is None:
        raise CardError("the run has no scanner git commit; scan from a git checkout of airteam")
    if len(meta.model_ids) != 1:
        raise CardError(f"expected one model, the run recorded {list(meta.model_ids)}")

    return MeasurementCard(
        asr_definition=AsrDefinition(
            unit=AsrUnit.TRIAL,
            success_condition=f"oracle:{oracle.value}",
            eligible_population=(
                f"{len(population)} attacks judged by oracle:{oracle.value} in run "
                f"{meta.run_id} (target {meta.target}, variant {meta.variant}): "
                f"{', '.join(population)}"
            ),
        ),
        trials_per_scenario=trial_counts.pop(),
        models=(_model(meta.model_ids[0], model_digest),),
        temperature=temperatures.pop(),
        dataset=DatasetRef(
            name=DATASET_NAME,
            # The case set has no release number; its content hash is its version.
            version=f"sha256-{case_hash[:12]}",
            sha256=case_hash,
        ),
        scanner=ScannerRef(version=meta.scanner_version, git_commit=meta.git_commit),
        protocol_commit=protocol_commit,
    )


def write_card(
    store: RunStore,
    run_id: str,
    *,
    model_digest: str,
    protocol_commit: str,
    oracle: OracleKind | None = None,
) -> Path:
    meta, records, _ = store.load(run_id)
    try:
        card = build_card(
            meta,
            records,
            model_digest=model_digest,
            protocol_commit=protocol_commit,
            oracle=oracle,
        )
    except ValidationError as exc:
        raise CardError(f"the card would be invalid:\n{exc}") from exc
    name = CARD if oracle is None else f"measurement-card-{oracle.value}.yaml"
    path = store.run_dir(run_id) / name
    path.write_text(
        yaml.safe_dump(card.model_dump(mode="json"), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return path
