"""Bounded store for assembled failure lists.

The key is the whole question.  A full store retires its least recently touched
resident before admitting a new one, so a review that revisits a bank soon after
asking about it finds the answer still warm.

A stored list is never handed out by reference.  Both keeping and fetching copy
the hit dicts, which keeps a caller that edits its result from poisoning the
next answer.
"""

from __future__ import annotations


class Slot:
    """A bounded LRU store for assembled answer lists."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._order = []
        self._items = {}
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            self._order.remove(key)
            self._order.append(key)
            # Hand back copies: the caller may mutate its list freely.
            return [dict(hit) for hit in self._items[key]]
        self.misses += 1
        return None

    def keep(self, key, hits):
        if self.capacity <= 0:
            return
        if key in self._order:
            self._order.remove(key)
        else:
            while len(self._order) >= self.capacity:
                self._items.pop(self._order.pop(0), None)
        self._order.append(key)
        self._items[key] = [dict(hit) for hit in hits]

    def counters(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}

    def resident(self):
        return list(self._order)
