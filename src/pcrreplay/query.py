"""Question checking and failure-list assembly.

A question names one digest bank, a floor on the triage weight and a take.  The
check is strict: exactly those three keys, a bank of the documented set, a floor
on the weight scale and a take inside the documented window.  Booleans are not
integers here.  A refused question is not a request and moves nothing: the
caller checks before any counter or the store is touched.

Assembly walks a bank already ordered by weight and stops at the first entry
under the floor or once the take is filled.
"""

from __future__ import annotations

from . import Tally, BANKS

RISK_MIN = 0
RISK_MAX = 80
TAKE_MIN = 1
TAKE_MAX = 40


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != {"bank", "min_risk", "take"}:
        return False, "bad_fields"
    bank = spec["bank"]
    if not isinstance(bank, str) or bank not in BANKS:
        return False, "bad_bank"
    floor = spec["min_risk"]
    if not isinstance(floor, int) or isinstance(floor, bool):
        return False, "bad_floor"
    if floor < RISK_MIN or floor > RISK_MAX:
        return False, "bad_floor"
    take = spec["take"]
    if not isinstance(take, int) or isinstance(take, bool):
        return False, "bad_take"
    if take < TAKE_MIN or take > TAKE_MAX:
        return False, "bad_take"
    return True, ""


def _view(record):
    return {
        "id": record["id"],
        "bank": record["bank"],
        "pcr": record["pcr"],
        "seq": record["seq"],
        "kind": record["kind"],
        "risk": record["risk"],
    }


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["bank"]
    key = (spec["bank"], spec["min_risk"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        # A warm answer is free: the store already did the walking.
        return ready
    tally.add(1)
    hits = []
    by_id = index["by_id"]
    for rid in index["table"].get(bucket, ()):
        tally.add(1)
        record = by_id[rid]
        if record["broken"] != 1:
            continue
        if record["risk"] < spec["min_risk"]:
            break
        hits.append(_view(record))
        tally.add(1)
        if len(hits) >= spec["take"]:
            break
    slot.keep(key, hits)
    # Return a copy distinct from the resident one; callers own what they get.
    return [dict(hit) for hit in hits]
