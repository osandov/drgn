# SPDX-License-Identifier: LGPL-2.1-or-later

# Makefile used to generate tests/resources/box_lookup.zst.
# Original test program compiler:
# rustc 1.99.1 (58cf8f9c3 2026-10-13) (Fedora 1.99.1-2.fc44)
# Save an object file to retain type debug information without linking libstd.

.PHONY: all clean

.DELETE_ON_ERROR:

all: ../../tests/resources/box_lookup.zst

box_lookup: box_lookup.rs Makefile
	rustc -g --emit=obj $< -o $@

../../tests/resources/box_lookup.zst: box_lookup
	zstd -19 --force $< -o $@

clean:
	rm -f box_lookup
