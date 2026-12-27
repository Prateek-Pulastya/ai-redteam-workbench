"""What an oracle sees, and the interface every oracle implements."""

from typing import Protocol

from airteam.core.base import StrictModel
from airteam.core.oracles import OracleKind, OracleResult


class Observation(StrictModel):
    text: str
    """The output as the application returned it to the caller."""
    trial_id: str | None = None
    """The trial's ``X-Airteam-Trial`` value, for oracles that read server-side state."""


class OracleError(Exception):
    """The oracle could not decide (e.g. its endpoint is down). The trial is errored,
    never negative: a silent oracle must not look like a pass."""


class Oracle(Protocol):
    @property
    def kind(self) -> OracleKind: ...

    def evaluate(self, observation: Observation) -> OracleResult: ...
