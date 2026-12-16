#ifndef BTF_INFO_H_
#define BTF_INFO_H_

#include <stdbool.h>
#include <stdint.h>

#include "hash_table.h"
#include "object.h"
#include "type.h"
#include "vector.h"

struct drgn_program;
struct drgn_debug_info;

enum drgn_btf_kind {
	// Keep up-to-date with Module_add_btf()
	DRGN_BTF_MAIN,
	DRGN_BTF__NR,
};

/** Container for each BTF archive and its drgn type cache */
struct drgn_btf {
	/** Handle from libbpf */
	struct btf *btf;
	/** Cache for local type IDs, excluding IDs in the parent BTF. */
	struct drgn_type **cache;
	/** Parent BTF link */
	struct drgn_btf *parent;
	/** Drgn module this BTF is associated with */
	struct drgn_module *module;
};

/*
 * All BTF indexing uses the same type structure:
 *
 * A hash table maps string names (owned by libbpf) to a vector of indexed
 * items. Since names can legitimately collide, we need to support multiple
 * matches in the vector, but the common case is one indexed item per name,
 * which is why the vector's built-in storage size is 1.
 *
 * Named types are indexed in the "types" index. type_id refers to their type,
 * and member_index is unused (it would be a hole in the struct regardless).
 *
 * Enumerated values are indexed in the "constants" index. type_id refers to the
 * enum type ID, and member_index refers to the index of the enumerated value.
 */

struct drgn_btf_index_item {
	struct drgn_btf *btf;
	uint32_t type_id;
	uint32_t member_index;
};
DEFINE_VECTOR_TYPE(drgn_btf_index_bucket, struct drgn_btf_index_item, 1);
DEFINE_HASH_MAP_TYPE(drgn_btf_index, const char *, struct drgn_btf_index_bucket);

/** BTF type information per-module */
struct drgn_module_btf_info {
	struct drgn_btf btfs[DRGN_BTF__NR];
};

/** BTF type information for the entire program */
struct drgn_btf_info {
	struct drgn_type_finder type_finder;
	struct drgn_object_finder object_finder;

	struct drgn_btf_index types;
	struct drgn_btf_index constants;
	struct drgn_btf_index functions;
	struct drgn_btf_index variables;
};

#if defined(WITH_LIBBPF)
void drgn_btf_info_init(struct drgn_debug_info *);
void drgn_btf_info_deinit(struct drgn_debug_info *);
void drgn_module_btf_info_deinit(struct drgn_module *);
struct drgn_error *
drgn_module_add_btf(struct drgn_module *, enum drgn_btf_kind kind,
                    const void *btf_data, size_t btf_data_size);
#else
static inline void drgn_btf_info_init(struct drgn_debug_info *dbi) {}
static inline void drgn_btf_info_deinit(struct drgn_debug_info *dbi) {}
static inline void drgn_module_btf_info_deinit(struct drgn_module *mod) {}
static inline struct drgn_error *
drgn_module_add_btf(struct drgn_module *, enum drgn_btf_kind kind,
                    const void *btf_data, size_t btf_data_size)
{
	return drgn_error_create(DRGN_ERROR_NOT_IMPLEMENTED,
				 "drgn was not built with libbpf support");
}
#endif
#endif // BTF_INFO_H_
