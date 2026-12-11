"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated below, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The final line
is the same set of readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pcrreplay import Tally, index, pipeline  # noqa: E402

CORPUS = 420
BAD = 18
QUERIES = 34
CAPACITY = 8

LARGE_CORPUS = 4200
LARGE_BAD = 180
LARGE_QUERIES = 340

ACC_MIN = 0.95
QOPS_MAX = 540
QOPS_ONE_MAX = 164
WARM_RATIO_MAX = 0.05
BYTES_MAX = 41622
BUILD_MAX = 2552
LARGE_QOPS_MAX = 5743
LARGE_MEM_MAX = 3728640
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 2, 4, 6)

BANKS = ("sha1", "sha256", "sha384", "sm3")
BUCKETS = BANKS
KINDS = ("firmware", "shim", "bootloader", "kernel", "initrd", "policy",
         "driver", "app")
FLOORS = (0, 20, 40, 60)
TAKE_MAX = 40
PCR_MAX = 23
SEQ_MAX = 9999
ZERO = "0" * 16

KIND_RISK = {"firmware": 20, "shim": 18, "bootloader": 16, "kernel": 14,
             "initrd": 12, "policy": 10, "driver": 6, "app": 4}

_HEX = re.compile(r"^[0-9a-f]{16}$")
_SUBJECT = re.compile(r"^s\d{1,2}$")

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "banks",
    "requests",
    "hits",
    "slot_hits",
    "slot_misses",
    "top_kinds",
    "version",
}
HIT_FIELDS = {"id", "bank", "pcr", "seq", "kind", "risk"}
CODES = ("bad_shape", "bad_bank", "bad_pcr", "bad_seq", "bad_kind",
         "bad_digest", "bad_before", "bad_after", "bad_subject")


def _extend(value, digest):
    acc = int(value, 16) ^ int(digest, 16)
    acc = (acc * 0x01000193 + 0x9E3779B1) & 0xFFFFFFFFFFFFFFFF
    acc ^= acc >> 29
    return "%016x" % (acc & 0xFFFFFFFFFFFFFFFF)


def _risk(pcr, kind, seq):
    return (PCR_MAX - pcr) * 2 + KIND_RISK[kind] + (seq % 7)


def make_lines(seed, n):
    """Deterministic log: chains grow one entry at a time, a few of them break."""
    rng = random.Random(seed)
    tail = {}
    out = []
    for _ in range(n):
        bank = rng.choice(BANKS)
        pcr = rng.randrange(24)
        slot = tail.get((bank, pcr))
        if slot is None:
            seq = rng.randrange(0, 40)
            before = ZERO
        else:
            seq = slot[0] + 1 + rng.randrange(1, 3)
            before = slot[1]
        digest = "%016x" % rng.getrandbits(64)
        kind = rng.choice(KINDS)
        roll = rng.random()
        if roll < 0.10:
            after = "%016x" % rng.getrandbits(64)
        elif roll < 0.18:
            before = "%016x" % rng.getrandbits(64)
            after = _extend(before, digest)
        else:
            after = _extend(before, digest)
        subject = "s%d" % rng.randrange(60) if rng.random() < 0.5 else "-"
        kind_text = kind.upper() if rng.random() < 0.08 else kind
        out.append("|".join([bank, str(pcr), str(seq), kind_text, digest,
                             before, after, subject]))
        tail[(bank, pcr)] = (seq, after)
    return out


def bad_lines():
    """Eighteen broken lines: two by each of the nine refusal codes."""
    d = "0123456789abcdef"
    z = "0000000000000000"
    return [
        "sha256|3|12|kernel|%s|%s|%s" % (d, z, d),
        "sha256|3|12|kernel|%s|%s|%s|s1|x" % (d, z, d),
        "sha512|3|12|kernel|%s|%s|%s|s1" % (d, z, d),
        "SHA256|3|12|kernel|%s|%s|%s|s1" % (d, z, d),
        "sha256|24|12|kernel|%s|%s|%s|s1" % (d, z, d),
        "sha256|3x|12|kernel|%s|%s|%s|s1" % (d, z, d),
        "sha256|3|10000|kernel|%s|%s|%s|s1" % (d, z, d),
        "sha256|3|-4|kernel|%s|%s|%s|s1" % (d, z, d),
        "sha256|3|12|grub|%s|%s|%s|s1" % (d, z, d),
        "sha256|3|12||%s|%s|%s|s1" % (d, z, d),
        "sha256|3|12|kernel|%s|%s|%s|s1" % (d.upper(), z, d),
        "sha256|3|12|kernel|xyz|%s|%s|s1" % (z, d),
        "sha256|3|12|kernel|%s|%s|%s|s1" % (d, "0" * 14, d),
        "sha256|3|12|kernel|%s|%s|%s|s1" % (d, "zz", d),
        "sha256|3|12|kernel|%s|%s|%s|s1" % (d, z, d.upper()),
        "sha256|3|12|kernel|%s|%s|%s|s1" % (d, z, d[:9]),
        "sha256|3|12|kernel|%s|%s|%s|s12x" % (d, z, d),
        "sha256|3|12|kernel|%s|%s|%s|" % (d, z, d),
    ]


def malformed_18():
    """Eighteen broken lines with the same spread as :func:`bad_lines`."""
    return list(bad_lines())


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    noisy = (bad_lines() * ((bad + 17) // 18))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


def fold_lines(seed, n):
    """The batch with every component class shouted."""
    out = []
    for line in make_lines(seed, n):
        parts = line.split("|")
        parts[3] = parts[3].upper()
        out.append("|".join(parts))
    return out


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 8:
            continue
        bank, pcr_text, seq_text, kind, digest, before, after, subject = parts
        if bank not in BANKS:
            continue
        if not pcr_text.isdigit() or len(pcr_text) > 2 or int(pcr_text) > PCR_MAX:
            continue
        if not seq_text.isdigit() or len(seq_text) > 4 or int(seq_text) > SEQ_MAX:
            continue
        kind = kind.lower()
        if kind not in KINDS:
            continue
        if not _HEX.match(digest) or not _HEX.match(before) or not _HEX.match(after):
            continue
        if subject != "-" and not _SUBJECT.match(subject):
            continue
        records.append({
            "id": len(records),
            "bank": bank,
            "pcr": int(pcr_text),
            "seq": int(seq_text),
            "kind": kind,
            "digest": digest,
            "before": before,
            "after": after,
            "subject": subject,
            "risk": _risk(int(pcr_text), kind, int(seq_text)),
            "broken": 0,
        })
    _resolve(records)
    return records


def _resolve(records):
    chains = {}
    for record in records:
        chains.setdefault((record["bank"], record["pcr"]), []).append(record)
    for chain in chains.values():
        chain.sort(key=lambda record: (record["seq"], record["id"]))
        previous = ZERO
        for record in chain:
            linked = record["before"] == previous
            extended = record["after"] == _extend(record["before"], record["digest"])
            record["broken"] = 0 if (linked and extended) else 1
            previous = record["after"]


def _hit(record):
    return {
        "id": record["id"],
        "bank": record["bank"],
        "pcr": record["pcr"],
        "seq": record["seq"],
        "kind": record["kind"],
        "risk": record["risk"],
    }


def reference_hits(records, spec):
    got = [
        _hit(record) for record in records
        if record["bank"] == spec["bank"]
        and record["broken"] == 1
        and record["risk"] >= spec["min_risk"]
    ]
    got.sort(key=lambda hit: (-hit["risk"], hit["seq"], hit["id"]))
    return got[: spec["take"]]


def spec_at(bank, floor, take):
    return {"bank": bank, "min_risk": floor, "take": take}


def make_specs(seed, n, take=5):
    rng = random.Random(seed)
    return [spec_at(rng.choice(BANKS), rng.choice(FLOORS), take) for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"bank": BANKS[0], "min_risk": 0},
    {"bank": BANKS[0], "min_risk": 0, "take": 5, "extra": 1},
    {"bank": "", "min_risk": 0, "take": 5},
    {"bank": "sha512", "min_risk": 0, "take": 5},
    {"bank": BANKS[0], "min_risk": 0, "take": 0},
    {"bank": BANKS[0], "min_risk": 0, "take": 41},
    {"bank": BANKS[0], "min_risk": -1, "take": 5},
    {"bank": BANKS[0], "min_risk": 81, "take": 5},
    {"bank": BANKS[0], "min_risk": True, "take": 5},
    {"bank": BANKS[0], "min_risk": 0, "take": True},
    {"bank": 7, "min_risk": 0, "take": 5},
]


def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summary(state)
    out.append(("accepted records", report["accepted"], "==", ACCEPTED))
    out.append(("payload bytes", len(index.dump(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.ask(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LARGE_MEM_MAX))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", 18))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload", 1 if index.dump(one["index"]) == index.dump(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.summary_text(one) == pipeline.summary_text(two) else 0,
                "==", 1))
    out.append(("summary keys", len(pipeline.summary(one)), "==", len(EXPECTED_FIELDS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
