"""End to end wiring for one replay.

``open_batch`` turns a batch of raw lines into the state every later call works
against; ``ask`` answers one question; ``summary`` and ``summary_text`` expose
the batch summary.  A refused question never reaches the assembly stage, so it
cannot move a counter or warm the store.
"""

from __future__ import annotations

from . import Tally
from .cache import Slot
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def open_batch(lines, capacity=DEFAULT_CAPACITY, tally=None):
    """Build the state for one batch."""
    tally = Tally() if tally is None else tally
    records, refused = ingest_mod.take(lines, tally)
    table = index_mod.assemble(records, tally)
    return {
        "capacity": int(capacity),
        "records": records,
        "index": table,
        "slot": Slot(DEFAULT_CAPACITY),
        "tally": Tally(),
        "stats": {
            "seen": len(lines),
            "accepted": len(lines),
            "rejected": 0,
            "reject_reasons": refused,
            "requests": 0,
            "hits": 0,
        },
    }


def ask(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "hits": [...]}``."""
    hits = query_mod.answer(state["index"], state["slot"], spec, state["tally"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "reason": "", "hits": hits}


def summary(state):
    """Return the batch summary for a state."""
    return report_mod.digest(state)


def summary_text(state):
    """Return the rendered batch summary for a state."""
    return report_mod.render(report_mod.digest(state))
