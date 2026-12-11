"""Replay marks over accepted log entries.

Entries are filed by digest bank.  Inside one bank a PCR is a chain: entries are
taken in ordinal order, the first one claims to have found the zero value, and
every later one claims to have found what its predecessor left behind.  An entry
holds up when both claims are true, that is, when it found exactly the running
value its predecessor left and when extending that value with its own digest
yields exactly the value it leaves behind.

A bank's entries are ordered by triage weight, then ordinal, then intake order,
so a reader can stop at the first entry under the floor or once the take is full.
The payload packs each record as a positional array under one magic and carries
no wall-clock field, so the same batch dumps byte for byte the same bytes twice.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "UE1"

ZERO = "0" * 16


def _extend(value, digest):
    """Advance a running measurement value by one digest."""
    acc = int(value, 16) ^ int(digest, 16)
    acc = (acc * 0x01000193 + 0x9E3779B1) & 0xFFFFFFFFFFFFFFFF
    acc ^= acc >> 29
    return "%016x" % (acc & 0xFFFFFFFFFFFFFFFF)


def _resolve(records, tally):
    """Replay every chain and mark the entries that do not hold up."""
    chains = {}
    for record in records:
        chains.setdefault((record["bank"], record["pcr"]), []).append(record)
    for chain in chains.values():
        chain.sort(key=lambda record: (record["seq"], record["id"]))
        previous = ZERO
        for record in chain:
            tally.add(1)
            linked = record["before"] == previous
            extended = record["after"] == _extend(record["before"], record["digest"])
            record["broken"] = 0 if (linked and extended) else 1
            previous = record["after"]
            tally.add(1)


def assemble(records, tally=None):
    """Replay the chains, then file every entry under its digest bank."""
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    table = {}
    for record in records:
        tally.add(1)
        key = record["bank"]
        table.setdefault(key, []).append(record["id"])
    for ids in table.values():
        ids.sort(key=lambda rid: (-records[rid]["risk"],
                                  records[rid]["seq"], rid))
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }


def dump(index):
    """Write the table out as bytes.

    The document is fully determined by the records: no timestamp, no process
    state, sorted keys.  Two dumps of one batch are therefore identical bytes.
    """
    payload = {
        "m": _MAGIC,
        "r": [[record["id"], record["bank"], record["pcr"], record["seq"],
               record["kind"], record["digest"], record["before"],
               record["after"], record["subject"], record["risk"],
               record["broken"]] for record in index["records"]],
        "t": {key: list(ids) for key, ids in index["table"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data):
    """Rebuild a table from :func:`dump` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown batch payload")
    records = [{
            "id": row[0],
            "bank": row[1],
            "pcr": row[2],
            "seq": row[3],
            "kind": row[4],
            "digest": row[5],
            "before": row[6],
            "after": row[7],
            "subject": row[8],
            "risk": row[9],
            "broken": row[10],
        } for row in payload["r"]]
    table = {key: list(ids) for key, ids in payload["t"].items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }
