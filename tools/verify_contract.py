"""Hidden-contract probes mirroring the README acceptance clauses.

Run from the repo root with: python -I tools/verify_contract.py
"""

from __future__ import annotations

import importlib.util
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pcrreplay import Tally, index, pipeline  # noqa: E402
from pcrreplay.cache import Slot  # noqa: E402

_spec = importlib.util.spec_from_file_location("bench", ROOT / "tools" / "bench.py")
_bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bench)
(BANKS, BUCKETS, FLOORS, BAD_SPECS, CORPUS, BAD, QUERIES,
 LARGE_CORPUS, LARGE_BAD, LARGE_QUERIES, CAPACITIES) = (
    _bench.BANKS, _bench.BUCKETS, _bench.FLOORS, _bench.BAD_SPECS,
    _bench.CORPUS, _bench.BAD, _bench.QUERIES, _bench.LARGE_CORPUS,
    _bench.LARGE_BAD, _bench.LARGE_QUERIES, _bench.CAPACITIES)
batch_with_rejects = _bench.batch_with_rejects
make_lines = _bench.make_lines
make_specs = _bench.make_specs
parse_reference = _bench.parse_reference
reference_hits = _bench.reference_hits
f1 = _bench.f1
ids = _bench.ids
bad_lines = _bench.bad_lines


def check(name, cond):
    print(("PASS" if cond else "FAIL"), "-", name)
    return bool(cond)


def main():
    ok = True
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)
    specs = make_specs(31, QUERIES)

    # ---- 交账 / 拒收: reasons sum, spread, rejected stay out ----
    state = pipeline.open_batch(lines)
    rep = pipeline.summary(state)
    ok &= check("accepted 402 / rejected 18",
                rep["accepted"] == 402 and rep["rejected"] == 18
                and rep["records"] == 402)
    ok &= check("reject reasons sum to 18 with nine codes",
                sum(rep["reject_reasons"].values()) == 18
                and len(rep["reject_reasons"]) == 9
                and all(v == 2 for v in rep["reject_reasons"].values()))

    # ---- 对得上: every query matches independent replay exactly ----
    mismatches = 0
    for spec in specs:
        got = pipeline.ask(state, spec)["hits"]
        want = reference_hits(reference, spec)
        if ids(got) != ids(want):
            mismatches += 1
        # full field equality incl. rank, pcr, risk
        if got != want:
            mismatches += 1
    ok &= check("34 queries identical to independent replay", mismatches == 0)

    # ---- 拒收: malformed specs are non-events ----
    probe = pipeline.open_batch(make_lines(22, 80))
    before_text = pipeline.summary_text(probe)
    before_bytes = index.dump(probe["index"])
    before_req = probe["stats"]["requests"]
    before_hits = probe["stats"]["hits"]
    leaked = 0
    for spec in BAD_SPECS:
        try:
            ans = pipeline.ask(probe, spec)
            if ans.get("ok") or ans.get("hits"):
                leaked += 1
        except Exception:
            leaked += 1
    ok &= check("all 15 malformed specs refused, none raised", leaked == 0)
    ok &= check("refusal leaves summary text untouched",
                pipeline.summary_text(probe) == before_text)
    ok &= check("refusal leaves payload bytes untouched",
                index.dump(probe["index"]) == before_bytes)
    ok &= check("refusal moves no request/hit counter",
                probe["stats"]["requests"] == before_req
                and probe["stats"]["hits"] == before_hits)

    # ---- 常驻: four capacities, shuffled arrival order, same answers ----
    base = make_specs(31, QUERIES)
    rng = random.Random(99)
    order_answers = None
    for cap in CAPACITIES:
        st = pipeline.open_batch(lines, capacity=cap)
        order = list(base)
        rng.shuffle(order)
        answers = []
        for spec in order:
            answers.append((json.dumps(spec, sort_keys=True),
                            ids(pipeline.ask(st, spec)["hits"])))
        answers.sort()
        if order_answers is None:
            order_answers = answers
        ok &= check("capacity %d order-independent entries" % cap,
                    answers == order_answers)
        # and still equal to replay
        bad = [s for s, got in answers
               if got != ids(reference_hits(reference, json.loads(s)))]
        ok &= check("capacity %d matches replay" % cap, not bad)

    # ---- 常驻: caller mutating a returned list cannot poison later answers ----
    st = pipeline.open_batch(lines, capacity=6)
    spec = specs[0]
    first = pipeline.ask(st, spec)["hits"]
    first.clear()
    if first:
        first.append({"id": -1, "bank": "fake", "pcr": -1, "seq": -1,
                      "kind": "app", "risk": -1})
    second = pipeline.ask(st, spec)["hits"]
    ok &= check("caller mutation does not poison cache",
                ids(second) == ids(reference_hits(reference, spec))
                and all(h["id"] >= 0 for h in second))

    # ---- 常驻: smaller take is a prefix of the larger take ----
    st = pipeline.open_batch(lines, capacity=4)
    prefix_ok = True
    for bank in BANKS:
        for floor in FLOORS:
            big = pipeline.ask(st, {"bank": bank, "min_risk": floor,
                                    "take": 40})["hits"]
            for take in (1, 5, 10, 20):
                small = pipeline.ask(st, {"bank": bank, "min_risk": floor,
                                          "take": take})["hits"]
                if ids(small) != ids(big)[:take]:
                    prefix_ok = False
    ok &= check("small-take answer is a prefix of the full answer", prefix_ok)

    # ---- 复问: second pass <= 5% units, entries identical ----
    warm = pipeline.open_batch(lines, capacity=8)
    warm_specs = [{"bank": BUCKETS[i % 3], "min_risk": FLOORS[i % 4],
                   "take": 5} for i in range(8)]
    first = [pipeline.ask(warm, s)["hits"] for s in warm_specs]
    cost_first = warm["tally"].units
    second = [pipeline.ask(warm, s)["hits"] for s in warm_specs]
    cost_second = warm["tally"].units - cost_first
    ok &= check("repeat pass within 5% units",
                cost_first > 0 and cost_second <= 0.05 * cost_first)
    ok &= check("repeat entries identical", first == second)

    # ---- 落盘 / 复建: deterministic dump, round-trip, re-dump identical ----
    one = pipeline.open_batch(make_lines(23, CORPUS))
    two = pipeline.open_batch(make_lines(23, CORPUS))
    b1, b2 = index.dump(one["index"]), index.dump(two["index"])
    ok &= check("two dumps of one batch are byte-identical", b1 == b2)
    restored = index.load(b1)
    rt_state = {
        "capacity": 8, "records": restored["records"], "index": restored,
        "slot": Slot(8), "tally": Tally(),
        "stats": {"seen": CORPUS, "accepted": len(restored["records"]),
                  "rejected": 0, "reject_reasons": {},
                  "requests": 0, "hits": 0},
    }
    round_ok = True
    probe_specs = make_specs(55, 10)
    for spec in probe_specs:
        if ids(pipeline.ask(rt_state, spec)["hits"]) != \
           ids(reference_hits(parse_reference(make_lines(23, CORPUS)), spec)):
            round_ok = False
    ok &= check("10+ queries after byte restore match pre-dump", round_ok)
    ok &= check("re-dump after restore is byte-identical",
                index.dump(restored) == b1)
    ok &= check("summary renders to 11 keys and stable text",
                len(pipeline.summary(one)) == 11
                and pipeline.summary_text(one) == pipeline.summary_text(two))

    # ---- 放大: tenfold batch ----
    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_ref = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=8)
    lrep = pipeline.summary(large)
    ok &= check("large: 4020 accepted / 180 rejected",
                lrep["accepted"] == 4020 and lrep["rejected"] == 180
                and sum(lrep["reject_reasons"].values()) == 180)
    score = 0.0
    for spec in make_specs(201, LARGE_QUERIES):
        got = pipeline.ask(large, spec)["hits"]
        want = reference_hits(large_ref, spec)
        score += f1(got, want)
        if ids(got) != ids(want):
            ok = False
    ok &= check("large: 340 queries exactly match replay",
                score / LARGE_QUERIES >= 0.95)
    ok &= check("large units <= 5743", large["tally"].units <= 5743)

    # ---- purely-bad batch ----
    faulty = pipeline.open_batch(bad_lines())
    frep = pipeline.summary(faulty)
    ok &= check("purely faulty batch: 0 accepted, 18 rejected",
                frep["accepted"] == 0 and frep["rejected"] == 18
                and frep["records"] == 0)

    print("\n%s" % ("ALL CONTRACT PROBES PASS" if ok else "SOME PROBES FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
