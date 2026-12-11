"""Measured-boot log replay for a firmware image.

Stages exchange plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "bank": str, "pcr": int, "seq": int, "kind": str,
              "digest": str, "before": str, "after": str, "subject": str,
              "risk": int, "broken": int}
    Hit    = {"id": int, "bank": str, "pcr": int, "seq": int,
              "kind": str, "risk": int}
    Spec   = {"bank": str, "min_risk": int, "take": int}

``bank`` is one of :data:`BANKS`.  ``before`` and ``after`` are the running PCR
value the entry claims to have found and to leave behind, sixteen lower case hex
digits each.  ``risk`` is an integer triage weight built from the PCR index, the
component class and the entry ordinal.  ``broken`` is one when the entry's claim
about its neighbours does not hold.

Stages charge abstract units for the items they touch.  A caller may pass a
:class:`Tally`; without one a throw-away tally is charged, so accounting never
survives a call and two runs of one batch read the same.
"""

from __future__ import annotations

__all__ = ["Tally", "BANKS", "__version__"]

__version__ = "1"

BANKS = ("sha1", "sha256", "sha384", "sm3")


class Tally:
    """Abstract work units charged by the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def add(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
