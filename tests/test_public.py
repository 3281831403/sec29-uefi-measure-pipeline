"""Public checks for the measured-boot replay.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; these checks pin the contract the counted
targets rest on: what a batch reports about itself, what a failure row looks
like, how the weight floor narrows a bank, and that a broken line never reaches
the table.
"""

from __future__ import annotations

import json
import random
import re

from pcrreplay import pipeline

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


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 18
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 18


def test_hit_shape_and_ranking():
    lines = make_lines(12, 420)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    want = reference_hits(reference, spec)
    assert want
    assert [hit["id"] for hit in hits] == [hit["id"] for hit in want]
    for hit in hits:
        assert set(hit) == HIT_FIELDS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["risk"], int)
        assert hit["bank"] == BUCKETS[0]
    order = [(-hit["risk"], hit["seq"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_floor_narrows_the_bucket():
    lines = make_lines(13, 160)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[1], FLOORS[2], 8)
    got = pipeline.ask(state, spec)["hits"]
    assert [hit["id"] for hit in got] == [hit["id"] for hit in reference_hits(reference, spec)]
    assert all(hit["risk"] >= FLOORS[2] for hit in got)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 18
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_kinds"], list)
    assert len(report["top_kinds"]) <= 3
    assert json.loads(pipeline.summary_text(state)) == report
