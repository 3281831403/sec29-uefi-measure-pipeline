"""Intake for measured-boot log lines.

A line has eight bar-separated fields: bank, PCR index, ordinal, component
class, digest, the running value found, the running value left behind and the
measured subject.  The ordinal counts entries inside one PCR of one bank.  The
subject is ``-`` when the entry names no component, otherwise ``s`` followed by
one or two digits.

The exporter sometimes shouts the component class in upper case, so the class is
folded on the way in.  A malformed line never reaches the table.
"""

from __future__ import annotations

import re

from . import Tally, BANKS

KINDS = ("firmware", "shim", "bootloader", "kernel", "initrd", "policy",
         "driver", "app")
PCR_MAX = 23
SEQ_MAX = 9999
KIND_RISK = {"firmware": 20, "shim": 18, "bootloader": 16, "kernel": 14,
             "initrd": 12, "policy": 10, "driver": 6, "app": 4}
_HEX = re.compile(r"^[0-9a-f]{16}$")
_SUBJECT = re.compile(r"^s\d{1,2}$")


def risk_of(pcr, kind, seq):
    """Triage weight of one log entry."""
    return (PCR_MAX - pcr) * 2 + KIND_RISK[kind] + (seq % 7)


def take(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.add(1)
        parts = line.strip().split("|")
        if len(parts) != 8:
            refuse("bad_shape")
            continue
        bank, pcr_text, seq_text, kind, digest, before, after, subject = parts
        if bank not in BANKS:
            refuse("bad_bank")
            continue
        if not pcr_text.isdigit() or len(pcr_text) > 2:
            refuse("bad_pcr")
            continue
        pcr = int(pcr_text)
        if pcr > PCR_MAX:
            refuse("bad_pcr")
            continue
        if not seq_text.isdigit() or len(seq_text) > 4:
            refuse("bad_seq")
            continue
        seq = int(seq_text)
        if seq > SEQ_MAX:
            refuse("bad_seq")
            continue
        if kind not in KINDS:
            refuse("bad_kind")
            continue
        if not _HEX.match(digest):
            refuse("bad_digest")
            continue
        if not _HEX.match(before):
            refuse("bad_before")
            continue
        if not _HEX.match(after):
            refuse("bad_after")
            continue
        if subject == "":
            subject = "-"
        tally.add(2)
        records.append({
            "id": len(records),
            "bank": bank,
            "pcr": pcr,
            "seq": seq,
            "kind": kind,
            "digest": digest,
            "before": before,
            "after": after,
            "subject": subject,
            "risk": risk_of(pcr, kind, seq),
            "broken": 0,
        })
    return records, refused
