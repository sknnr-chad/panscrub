"""Prefix-preserving address anonymization (Crypto-PAn style).

The defining property: if two addresses share an *n*-bit prefix, their
anonymized forms also share an *n*-bit prefix. That is exactly what
"subnet-structure-preserving" means — hosts in the same /24 stay in the same
(anonymized) /24, supernet/subnet relationships are retained, and an analyst
(or an LLM) can still reason about topology — while the real addresses are gone.

The transform is keyed and deterministic: the same key reproduces the same
mapping across runs, so a saved key keeps anonymization stable over time. It is
also bit-by-bit invertible given the key, though panscrub restores from an
explicit value map rather than relying on the inverse.
"""

from __future__ import annotations

import hashlib


class PrefixPreserving:
    """Keyed prefix-preserving permutation over ``bits``-wide integers."""

    def __init__(self, key: bytes, bits: int) -> None:
        if bits % 8 != 0:
            raise ValueError("bits must be a multiple of 8")
        self.key = key
        self.bits = bits
        self._prefix_bytes = bits // 8 + 1

    def _pad_bit(self, position: int, prefix: int) -> int:
        """One pseudo-random bit derived from the key and the real prefix.

        Depends only on bits 0..position-1 of the real address, which is what
        makes the result prefix-preserving.
        """
        msg = (
            self.key
            + position.to_bytes(2, "big")
            + prefix.to_bytes(self._prefix_bytes, "big")
        )
        return hashlib.sha256(msg).digest()[0] & 1

    def anonymize(self, addr: int) -> int:
        result = 0
        prefix = 0
        for i in range(self.bits):
            real_bit = (addr >> (self.bits - 1 - i)) & 1
            anon_bit = real_bit ^ self._pad_bit(i, prefix)
            result = (result << 1) | anon_bit
            prefix = (prefix << 1) | real_bit
        return result

    def deanonymize(self, anon: int) -> int:
        """Inverse of :meth:`anonymize` (recovers the real address)."""
        real = 0
        prefix = 0
        for i in range(self.bits):
            anon_bit = (anon >> (self.bits - 1 - i)) & 1
            real_bit = anon_bit ^ self._pad_bit(i, prefix)
            real = (real << 1) | real_bit
            prefix = (prefix << 1) | real_bit
        return real
