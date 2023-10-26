# Copyright (c) Meta Platforms, Inc. and affiliates.
# SPDX-License-Identifier: LGPL-2.1-or-later

"""
Bit Operations
--------------

The ``drgn.helpers.linux.bitops`` module provides helpers for common bit
operations in the Linux kernel.
"""

import operator
from typing import Iterator, Optional

from drgn import IntegerLike, Object, TypeKind, sizeof

__all__ = (
    "for_each_clear_bit",
    "for_each_set_bit",
    "test_bit",
)


def _bitmap_size(bitmap: Object, size: Optional[IntegerLike]) -> int:
    if size is not None:
        return operator.index(size)
    type = bitmap.type_.unaliased()
    if type.kind != TypeKind.ARRAY or type.length is None:
        raise ValueError("size is required if bitmap is not a complete array")
    return 8 * sizeof(type)


def for_each_set_bit(
    bitmap: Object, size: Optional[IntegerLike] = None
) -> Iterator[int]:
    """
    Iterate over all set (one) bits in a bitmap.

    :param bitmap: ``unsigned long *`` or ``unsigned long []``
    :param size: Size of *bitmap* in bits. If *bitmap* is an array with a known
        length, this defaults to the size of the array in bits.
    """
    size = _bitmap_size(bitmap, size)
    word_bits = 8 * sizeof(bitmap.type_.unaliased().type)
    for i in range((size + word_bits - 1) // word_bits):
        word = bitmap[i].value_()
        for j in range(min(word_bits, size - word_bits * i)):
            if word & (1 << j):
                yield (word_bits * i) + j


def for_each_clear_bit(
    bitmap: Object, size: Optional[IntegerLike] = None
) -> Iterator[int]:
    """
    Iterate over all clear (zero) bits in a bitmap.

    :param bitmap: ``unsigned long *`` or ``unsigned long []``
    :param size: Size of *bitmap* in bits. If *bitmap* is an array with a known
        length, this defaults to the size of the array in bits.
    """
    size = _bitmap_size(bitmap, size)
    word_bits = 8 * sizeof(bitmap.type_.unaliased().type)
    for i in range((size + word_bits - 1) // word_bits):
        word = bitmap[i].value_()
        for j in range(min(word_bits, size - word_bits * i)):
            if not (word & (1 << j)):
                yield (word_bits * i) + j


def test_bit(nr: IntegerLike, bitmap: Object) -> bool:
    """
    Return whether a bit in a bitmap is set.

    :param nr: Bit number.
    :param bitmap: ``unsigned long *`` or ``unsigned long []``
    """
    nr = operator.index(nr)
    word_bits = 8 * sizeof(bitmap.type_.unaliased().type)
    return ((bitmap[nr // word_bits].value_() >> (nr & (word_bits - 1))) & 1) != 0
