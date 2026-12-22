// Copyright (c) Meta Platforms, Inc. and affiliates.
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * @file
 *
 * Memory reading interface.
 *
 * See @ref MemoryReader.
 */

#ifndef DRGN_MEMORY_READER_H
#define DRGN_MEMORY_READER_H

#include "binary_search_tree.h"
#include "drgn_internal.h"

/**
 * @ingroup Internals
 *
 * @defgroup MemoryReader Memory reader
 *
 * Memory reading interface.
 *
 * @ref drgn_memory_reader provides a common interface for registering regions
 * of memory in a program and reading from memory.
 *
 * @ref drgn_memory_reader does not have a notion of the maximum address or
 * address overflow/wrap-around. Those must be handled at a higher layer.
 *
 * @{
 */

DEFINE_BINARY_SEARCH_TREE_TYPE(drgn_memory_segment_tree,
			       struct drgn_memory_segment);

/**
 * Memory reader.
 *
 * A memory reader maps the segments of memory in an address space to callbacks
 * which can be used to read memory from those segments.
 */
struct drgn_memory_reader {
	/** Virtual memory segments. */
	struct drgn_memory_segment_tree virtual_segments;
	/** Physical memory segments. */
	struct drgn_memory_segment_tree physical_segments;
};

/**
 * Initialize a @ref drgn_memory_reader.
 *
 * The reader is initialized with no segments.
 */
void drgn_memory_reader_init(struct drgn_memory_reader *reader);

/** Deinitialize a @ref drgn_memory_reader. */
void drgn_memory_reader_deinit(struct drgn_memory_reader *reader);

/** Remove all segments from a @ref drgn_memory_reader. */
void drgn_memory_reader_clear(struct drgn_memory_reader *reader);

/** Remove all virtual memory segments from a @ref drgn_memory_reader. */
void drgn_memory_reader_clear_virtual(struct drgn_memory_reader *reader);

/** Return whether a @ref drgn_memory_reader has no segments. */
bool drgn_memory_reader_empty(struct drgn_memory_reader *reader);

/** Return whether a @ref drgn_memory_reader has no virtual memory segments. */
bool drgn_memory_reader_empty_virtual(struct drgn_memory_reader *reader);

/**
 * Get the callback that a @ref drgn_memory_reader would use to read an address.
 *
 * This can be used to determine how an address would be read before actually
 * reading it, for example to detect that a read would recurse.
 *
 * @param[in] reader Memory reader.
 * @param[in] address Address to look up.
 * @param[in] physical Whether @p address is physical.
 * @return Callback registered for the segment containing @p address, or @c NULL
 * if no segment contains it.
 */
drgn_memory_read_fn
drgn_memory_reader_segment_read_fn(struct drgn_memory_reader *reader,
				   uint64_t address, bool physical);

/**
 * Get the lowest physical address of any core file segment in a
 * @ref drgn_memory_reader.
 *
 * Only physical segments read by @ref drgn_read_memory_file() are considered.
 * These represent individual ELF core PT_LOAD ranges. Some backends (e.g.
 * libkdumpfile) instead register a physical catch-all segment spanning the
 * whole address space, whose start is not the lowest saved physical address.
 * Such segments are ignored.
 *
 * @param[in] reader Memory reader.
 * @param[out] ret Returned lowest physical address.
 * @return @c true if there is at least one physical core file segment (in which
 * case @p ret is set), @c false otherwise.
 */
bool drgn_memory_reader_min_file_segment_physical_address(
	struct drgn_memory_reader *reader, uint64_t *ret);

/**
 * Add a segment to a @ref drgn_memory_reader.
 *
 * @param[in] reader Memory reader.
 * @param[in] min_address Start address (inclusive).
 * @param[in] max_address End address (inclusive). Must be `>= min_address`.
 * @param[in] read_fn Callback to read from segment.
 * @param[in] arg Argument to pass to @p read_fn.
 * @param[in] physical Whether to add a physical memory segment.
 * @return @c NULL on success, non-@c NULL on error.
 */
struct drgn_error *
drgn_memory_reader_add_segment(struct drgn_memory_reader *reader,
			       uint64_t min_address, uint64_t max_address,
			       drgn_memory_read_fn read_fn, void *arg,
			       bool physical);

/**
 * Read from a @ref drgn_memory_reader.
 *
 * @param[in] reader Memory reader.
 * @param[out] buf Buffer to read into.
 * @param[in] address Starting address in memory to read.
 * @param[in] count Number of bytes to read. `address + count - 1` must be
 * `<= UINT64_MAX`
 * @param[in] physical Whether @c address is physical.
 * @return @c NULL on success, non-@c NULL on error.
 */
struct drgn_error *drgn_memory_reader_read(struct drgn_memory_reader *reader,
					   void *buf, uint64_t address,
					   size_t count, bool physical);

/**
 * Argument for @ref drgn_read_memory_file() and @ref drgn_read_memory_buffer().
 */
struct drgn_memory_file_segment {
	/**
	 * Size of the segment in the file. This may be less than the size of
	 * the segment in memory.
	 */
	uint64_t file_size;
	/**
	 * If @c true, reads between @ref file_size and the size of the segment
	 * in memory will be returned as zeroes. Otherwise, such reads will
	 * result in a fault.
	 */
	bool zerofill;
	union {
		/** For @ref drgn_read_memory_file(). */
		struct {
			/** Offset in the file where the segment starts. */
			uint64_t file_offset;
			/** File descriptor. */
			int fd;
			/**
			 * If @c true, EIO is treated as a fault. Otherwise, it
			 * is treated as an OS error.
			 */
			bool eio_is_fault;
		};
		/** For @ref drgn_read_memory_buffer(). */
		struct {
			/** Start of the segment in the buffer. */
			const char *buf;
			/**
			 * Number of bytes from @ref buf to the end of the
			 * buffer. This is less than @ref file_size if the core
			 * dump is truncated.
			 */
			uint64_t buf_size;
		};
	};
};

/** @ref drgn_memory_read_fn which reads from a file. */
struct drgn_error *drgn_read_memory_file(void *buf, uint64_t address,
					 size_t count, uint64_t offset,
					 void *arg, bool physical);

/** @ref drgn_memory_read_fn which reads from a file's contents in memory. */
struct drgn_error *drgn_read_memory_buffer(void *buf, uint64_t address,
					   size_t count, uint64_t offset,
					   void *arg, bool physical);

/** @} */

#endif /* DRGN_MEMORY_READER_H */
