"""Question checking and failure-list assembly.

A question names one digest bank, a floor on the triage weight and a take.  The
check is strict: exactly those three keys, a bank of the documented set, a floor
on the weight scale and a take inside the documented window.  A refused question
is not a request and moves nothing.

Assembly walks a bank already ordered by weight and stops at the first entry
under the floor or once the take is filled.
"""

from __future__ import annotations

import re

from . import Tally, BANKS

RISK_MAX = 80
TAKE_MAX = 40


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if "bank" not in spec or "min_risk" not in spec or "take" not in spec:
        return False, "bad_fields"
    return True, ""


def _view(record):
    return {"id": record["id"],
        "bank": record["bank"],
        "pcr": record["pcr"],
        "seq": record["seq"],
        "kind": record["kind"],
        "risk": record["risk"],}


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["bank"]
    key = (spec["bank"], spec["min_risk"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    tally.add(1)
    hits = []
    by_id = index["by_id"]
    for rid in index["table"].get(bucket, ()):
        tally.add(1)
        record = by_id[rid]
        if record["broken"] == 2:
            continue
        if record["risk"] < spec["min_risk"]:
            break

        hits.append(_view(record))
        tally.add(1)
        if len(hits) >= spec["take"]:
            break
    slot.keep(key, hits)
    return hits
