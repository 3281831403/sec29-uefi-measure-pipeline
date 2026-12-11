"""Batch summary.

Eleven fixed keys and nothing else: the intake counters, the table totals, the
two store counters, the three busiest component classes and a version.  The text
form is the same document with sorted keys, so two runs over one batch render
byte for byte the same text.
"""

from __future__ import annotations

import json

from . import __version__


def _busiest(records):
    counts = {}
    for record in records:
        key = record["kind"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def digest(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    index = state["index"]
    slot = state["slot"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": len(index["records"]),
        "banks": list(index["buckets"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "slot_hits": int(slot.hits),
        "slot_misses": int(slot.misses),
        "top_kinds": _busiest(index["records"]),
        "version": __version__,
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
