// Copyright (c) 2026 Oracle and/or its affiliates.
// SPDX-License-Identifier: LGPL-2.1-or-later
#include <errno.h>
#include <gelf.h>
#include <libelf.h>
#include <linux/btf.h>
#include <bpf/btf.h>
#include <bpf/libbpf_legacy.h>
#include <stdint.h>

#include "btf_info.h"
#include "cleanup.h"
#include "debug_info.h"
#include "drgn.h"
#include "drgn_internal.h"
#include "elf_file.h"
#include "error.h"
#include "hash_table.h"
#include "lazy_object.h"
#include "log.h"
#include "program.h"
#include "symbol.h"
#include "type.h"
#include "vector.h"

DEFINE_VECTOR_FUNCTIONS(drgn_btf_index_bucket);
DEFINE_HASH_MAP_FUNCTIONS(drgn_btf_index, c_string_key_hash_pair, c_string_key_eq);

// The ENUM64 kind was introduced in Linux kernel v6.0, in commit 6089fb325cf73
// ("bpf: Add btf enum64 support"). If drgn is built against kernel headers
// prior to this, then <linux/btf.h> will not contain the definition. While
// libbpf 1.0+ will provide a definition of the type kind, it cannot provide the
// struct declaration. Duplicate it here.
struct drgn_btf_enum64 {
	struct btf_enum orig;
	uint32_t hi32;
};

const char *drgn_btf_kind_names[] = {
	[DRGN_BTF_MAIN] = "main",
};

////////////////////////////////////////////////////////////////////////////////
// Type Finding
////////////////////////////////////////////////////////////////////////////////

static bool kind_match(uint64_t drgn_flags, const struct btf_type *tp)
{
	int kind = btf_kind(tp);
	uint32_t int_info;
	switch (kind) {
	case BTF_KIND_INT:
		int_info = *(uint32_t *)(tp + 1);
		if (BTF_INT_BOOL & int_info)
			return drgn_flags & (1 << DRGN_TYPE_BOOL);
		else
			return drgn_flags & (1 << DRGN_TYPE_INT);
	case BTF_KIND_PTR:
		return drgn_flags & (1 << DRGN_TYPE_POINTER);
	case BTF_KIND_ARRAY:
		return drgn_flags & (1 << DRGN_TYPE_ARRAY);
	case BTF_KIND_STRUCT:
		return drgn_flags & (1 << DRGN_TYPE_STRUCT);
	case BTF_KIND_UNION:
		return drgn_flags & (1 << DRGN_TYPE_UNION);
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
		return drgn_flags & (1 << DRGN_TYPE_ENUM);
	case BTF_KIND_FLOAT:
		return drgn_flags & (1 << DRGN_TYPE_FLOAT);
	case BTF_KIND_TYPEDEF:
		return drgn_flags & (1 << DRGN_TYPE_TYPEDEF);
	default:
		return false;
	}
}

/**
 * Follow the linked list of BTF qualifiers, combining them into a single
 * drgn_qualifiers, ending at the first non-qualifier type entry.
 * @param idx Starting index, which may be a qualifier
 * @param[out] ret Location to store the index of the first non-qualifier
 * @returns drgn_qualifiers with all relevant bits set
 */
static enum drgn_qualifiers
drgn_btf_resolve_qualifiers(struct btf *btf, uint32_t idx, uint32_t *ret)
{
	enum drgn_qualifiers qual = 0;

	while (idx) {
		const struct btf_type *tp = btf__type_by_id(btf, idx);
		switch (btf_kind(tp)) {
		case BTF_KIND_CONST:
			qual |= DRGN_QUALIFIER_CONST;
			break;
		case BTF_KIND_RESTRICT:
			qual |= DRGN_QUALIFIER_RESTRICT;
			break;
		case BTF_KIND_VOLATILE:
			qual |= DRGN_QUALIFIER_VOLATILE;
			break;
		case BTF_KIND_TYPE_TAG:
			// Skip type tags, as they may come between
			// a pointer and its qualifiers.
			break;
		default:
			goto out;
		}
		idx = tp->type;
	}
out:
	*ret = idx;
	return qual;
}

static struct drgn_error *
drgn_btf_type_create(struct drgn_btf *db, uint32_t idx,
		     struct drgn_qualified_type *ret);
static struct drgn_error *
drgn_type_from_btf(uint64_t flags, const char *name,
		   size_t name_len, const char *filename,
		   void *arg, struct drgn_qualified_type *ret);

static struct drgn_error *
drgn_int_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
		       struct drgn_type **ret)
{
	const char *name = btf__str_by_offset(db->btf, tp->name_off);

	// btf_int_bits() is not used here:
	// -> For normal int types which aren't bitfield members, it is normally
	//    set to tp->size * 8.
	// -> For bitfield types referenced by a struct with kind_flag unset, it
	//    may be used, but drgn only cares about the bitfield size in the
	//    context of the struct.
	// btf_int_offset() is not used for much the same reason. According to
	// the documentation, non-zero offsets are not emitted by clang or
	// pahole anymore, but legacy BTF may contain them.
	uint8_t encoding = btf_int_encoding(tp);
	bool is_signed = BTF_INT_SIGNED & encoding;
	bool is_bool = BTF_INT_BOOL & encoding;
	if (is_bool)
		return drgn_bool_type_create(db->module->prog, name, tp->size,
					     DRGN_PROGRAM_ENDIAN,
					     &drgn_language_c, ret);
	else
		return drgn_int_type_create(db->module->prog, name, tp->size,
					    is_signed, DRGN_PROGRAM_ENDIAN,
					    &drgn_language_c, ret);
}

static struct drgn_error *
drgn_pointer_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			   struct drgn_type **ret)
{
	struct drgn_qualified_type pointed;
	struct drgn_error *err = NULL;

	err = drgn_btf_type_create(db, tp->type, &pointed);

	if (err)
		return err;

	int pointer_size = btf__pointer_size(db->btf);
	return drgn_pointer_type_create(db->module->prog, pointed, pointer_size,
					DRGN_PROGRAM_ENDIAN, &drgn_language_c,
					ret);
}

static struct drgn_error *
drgn_typedef_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			   struct drgn_type **ret)
{
	struct drgn_qualified_type aliased;
	struct drgn_error *err;
	const char *name = btf__str_by_offset(db->btf, tp->name_off);

	err = drgn_btf_type_create(db, tp->type, &aliased);
	if (err)
		return err;

	return drgn_typedef_type_create(db->module->prog, name, aliased,
					&drgn_language_c, ret);
}

struct drgn_btf_member_thunk_arg {
	struct btf_member *member;
	struct drgn_btf *db;
	uint32_t bit_offset;
	uint32_t bit_field_size;
};

static struct drgn_error *
drgn_btf_member_thunk_fn(struct drgn_object *res, void *arg_)
{
	struct drgn_btf_member_thunk_arg *arg = arg_;
	struct drgn_error *err;

	if (res) {
		struct drgn_qualified_type qualified_type;
		err = drgn_btf_type_create(arg->db, arg->member->type,
					   &qualified_type);
		if (err)
			return err;
		err = drgn_object_set_absent(res, qualified_type,
					     DRGN_ABSENCE_REASON_OTHER,
					     arg->bit_field_size);
		if (err)
			return err;
	}
	free(arg);
	return NULL;
}

static void legacy_bitfield_offset_size(struct drgn_btf_member_thunk_arg *arg)
{
	struct btf *btf = arg->db->btf;
	const struct btf_type *tp = btf__type_by_id(btf, arg->member->type);

	while (btf_is_mod(tp) || btf_is_typedef(tp)) {
		tp = btf__type_by_id(btf, tp->type);
	}
	if (btf_is_int(tp)) {
		arg->bit_offset += btf_int_offset(tp);
		// Drgn interprets a non-zero bit field size as a bitfield, even
		// when the bit size matches the integer type's underlying byte
		// size.
		// BTF's legacy bitfield encoding does not give us a way to tell
		// the difference between a bitfield declared with the same bit
		// size as the underlying integer type, e.g:
		//   unsigned char flags : 8;
		//   unsigned char flags;
		// The overwhelmingly common case is that integers whose
		// bitfield size matches their byte size are NOT bitfields, so
		// clear the bit_field_size in that case.
		if (btf_int_bits(tp) != tp->size * 8)
			arg->bit_field_size = btf_int_bits(tp);
	}
}

static struct drgn_error *
drgn_compound_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			    struct drgn_type **ret)
{
	struct btf_member *members = btf_members(tp);
	size_t vlen = btf_vlen(tp);
	enum drgn_type_kind kind = DRGN_TYPE_STRUCT;
	struct drgn_error *err;
	const char *tag = NULL;

	if (btf_kind(tp) == BTF_KIND_UNION)
		kind = DRGN_TYPE_UNION;

	if (tp->name_off)
		tag = btf__str_by_offset(db->btf, tp->name_off);

	_cleanup_(drgn_compound_type_builder_deinit)
		struct drgn_compound_type_builder builder;
	drgn_compound_type_builder_init(&builder, db->module->prog, kind);
	for (size_t i = 0; i < vlen; i++) {
		struct drgn_btf_member_thunk_arg *thunk_arg =
			malloc(sizeof(*thunk_arg));
		const char *name = NULL;
		if (!thunk_arg)
			return &drgn_enomem;
		thunk_arg->member = &members[i];
		thunk_arg->db = db;
		thunk_arg->bit_offset = btf_member_bit_offset(tp, i);
		thunk_arg->bit_field_size = btf_member_bitfield_size(tp, i);
		if (!btf_kflag(tp))
			legacy_bitfield_offset_size(thunk_arg);
		if (members[i].name_off)
			name = btf__str_by_offset(db->btf, members[i].name_off);

		union drgn_lazy_object member_object;
		drgn_lazy_object_init_thunk(&member_object, db->module->prog,
					    drgn_btf_member_thunk_fn, thunk_arg);

		err = drgn_compound_type_builder_add_member(&builder,
							    &member_object,
							    name,
							    thunk_arg->bit_offset);
		if (err) {
			drgn_lazy_object_deinit(&member_object);
			return err;
		}
	}
	return drgn_compound_type_create(&builder, tag, tp->size, true,
					 &drgn_language_c, ret);
}

static struct drgn_error *
drgn_array_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			 struct drgn_type **ret)
{
	struct btf_array *arr = btf_array(tp);
	struct drgn_error *err;
	struct drgn_qualified_type qt;

	err = drgn_btf_type_create(db, arr->type, &qt);
	if (err)
		return err;

	// BTF cannot distinguish an incomplete array from a zero length array,
	// but they are different. For our purposes, the main difference is that
	// a zero-length array has a size (0), whereas an incomplete array does
	// not. Since we cannot know whether the original source intended a
	// zero-length or incomplete array, use the more flexible type. This
	// means we'll never generate an incomplete array type.
	return drgn_array_type_create(db->module->prog, qt, arr->nelems,
				      &drgn_language_c, ret);
}

static struct drgn_error *
compatible_int(struct drgn_program *prog, bool signed_, uint64_t size, struct drgn_type **ret)
{
	// drgn won't allow an anonymous type, but BTF doesn't give us the
	// underlying type ID for an enum. So we need to make one up, and we
	// need to invent a name for it. Since BTF is kernel-specific, we'll use
	// the "{su}{8,16,32,64}" names. However, in reality, those are typedefs
	// in the kernel. This shouldn't really cause confusion, since you can't
	// lookup these integers by name.
	static const char *names[] = {
		"u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64",
	};
	int name_index = signed_ ? 4 : 0;
	switch (size) {
	case 1:
		name_index += 0;
		break;
	case 2:
		name_index += 1;
		break;
	case 4:
		name_index += 2;
		break;
	case 8:
		name_index += 3;
		break;
	default:
		return drgn_error_format(
			DRGN_ERROR_OTHER, "invalid BTF enum size: %" PRIu64, size);
	}
	return drgn_int_type_create(prog, names[name_index], size, signed_, DRGN_PROGRAM_ENDIAN,
				    &drgn_language_c, ret);
}

static struct drgn_error *
drgn_enum_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			struct drgn_type **ret)
{
	struct drgn_error *err;
	struct drgn_enum_type_builder builder;
	const char *name = NULL;
	size_t count = btf_vlen(tp);
	bool signed_ = BTF_INFO_KFLAG(tp->info);
	struct drgn_type *type;

	if (tp->name_off)
		name = btf__str_by_offset(db->btf, tp->name_off);

	if (!count)
		/* no enumerators, incomplete type */
		return drgn_incomplete_enum_type_create(db->module->prog, name,
							&drgn_language_c, ret);

	drgn_enum_type_builder_init(&builder, db->module->prog);
	struct btf_enum *enum32 = btf_enum(tp);
	struct drgn_btf_enum64 *enum64 = (struct drgn_btf_enum64 *)enum32;
	bool is_enum64 = btf_kind(tp) == BTF_KIND_ENUM64;
	for (size_t i = 0; i < count; i++) {
		const char *mname;
		union {uint64_t u; int64_t s; } val;
		if (is_enum64) {
			mname = btf__str_by_offset(db->btf, enum64[i].orig.name_off);
			val.u = ((uint64_t)enum64[i].hi32 << 32)
				| (uint32_t)enum64[i].orig.val;
		} else {
			mname = btf__str_by_offset(db->btf, enum32[i].name_off);
			if (signed_)
				val.s = enum32[i].val;
			else
				val.u = (uint32_t)enum32[i].val;
		}
		if (signed_)
			err = drgn_enum_type_builder_add_signed(&builder,
								mname,
								val.s);
		else
			err = drgn_enum_type_builder_add_unsigned(&builder,
								  mname,
								  val.u);
		if (err)
			goto out;
	}
	err = compatible_int(db->module->prog, signed_, tp->size, &type);
	if (err)
		goto out;

	err = drgn_enum_type_create(&builder, name, type,
				    &drgn_language_c, ret);
	if (!err)
		return NULL;
out:
	drgn_enum_type_builder_deinit(&builder);
	return err;
}

struct drgn_btf_param_thunk_arg {
	struct btf_param *param;
	struct drgn_btf *db;
};

static struct drgn_error *
drgn_btf_param_thunk_fn(struct drgn_object *res, void *arg_)
{
	struct drgn_btf_param_thunk_arg *arg = arg_;
	struct drgn_error *err;

	if (res) {
		struct drgn_qualified_type qualified_type;

		err = drgn_btf_type_create(arg->db, arg->param->type,
					   &qualified_type);
		if (err)
			return err;

		err = drgn_object_set_absent(res, qualified_type,
					     DRGN_ABSENCE_REASON_OTHER, 0);
		if (err)
			return err;
	}
	free(arg);
	return NULL;
}

static struct drgn_error *
drgn_func_proto_type_from_btf(struct drgn_btf *db, const struct btf_type *tp,
			      struct drgn_type **ret)
{
	struct drgn_error *err = NULL;
	bool is_variadic = false;
	struct drgn_qualified_type return_type;
	size_t num_params = btf_vlen(tp);
	struct btf_param *params = btf_params(tp);

	err = drgn_btf_type_create(db, tp->type, &return_type);
	if (err)
		return err;

	_cleanup_(drgn_function_type_builder_deinit)
		  struct drgn_function_type_builder builder;
	drgn_function_type_builder_init(&builder, db->module->prog);
	for (size_t i = 0; i < num_params; i++) {
		const char *name = NULL;
		union drgn_lazy_object param_object;
		struct drgn_btf_param_thunk_arg *arg;

		if (i + 1 == num_params && !params[i].name_off
		    && !params[i].type) {
			is_variadic = true;
			break;
		}
		if (params[i].name_off)
		    name = btf__str_by_offset(db->btf, params[i].name_off);

		arg = malloc(sizeof(*arg));
		if (!arg)
			return &drgn_enomem;
		arg->db = db;
		arg->param = &params[i];
		drgn_lazy_object_init_thunk(&param_object, db->module->prog,
					    drgn_btf_param_thunk_fn, arg);
		err = drgn_function_type_builder_add_parameter(&builder,
							       &param_object,
							       name);
		if (err) {
			free(arg);
			return err;
		}
	}
	return drgn_function_type_create(&builder, return_type, is_variadic,
					 &drgn_language_c, ret);
}

static struct drgn_error *
drgn_fwd_from_btf(struct drgn_btf *db, const struct btf_type *tp,
		  struct drgn_type **ret)
{
	struct drgn_program *prog = db->module->prog;
	const char *tag = btf__str_by_offset(db->btf, tp->name_off);
	_cleanup_(drgn_compound_type_builder_deinit)
		struct drgn_compound_type_builder builder;

	drgn_compound_type_builder_init(&builder, prog,
					btf_kflag(tp) ? DRGN_TYPE_UNION
					              : DRGN_TYPE_STRUCT);
	return drgn_compound_type_create(&builder, tag, 0, false,
					 &drgn_language_c, ret);
}

static struct drgn_error *
drgn_float_from_btf(struct drgn_btf *db, const struct btf_type *tp,
		    struct drgn_type **ret)
{
	struct drgn_program *prog = db->module->prog;
	const char *tag = btf__str_by_offset(db->btf, tp->name_off);
	return drgn_float_type_create(prog, tag, tp->size, DRGN_PROGRAM_ENDIAN,
				      &drgn_language_c, ret);
}

static struct drgn_error *
drgn_btf_type_create(struct drgn_btf *db, uint32_t type_id,
		     struct drgn_qualified_type *ret)
{
	struct drgn_error *err;

	// Resolve qualifiers. Since this could result in a new type_id which
	// may be part of the parent, also follow the parent chain
	enum drgn_qualifiers qual = drgn_btf_resolve_qualifiers(db->btf, type_id,
	                                                        &type_id);
	while (db->parent && type_id < btf__type_cnt(db->parent->btf))
		db = db->parent;

	// Return a cached type if possible
	uint32_t cache_index = type_id - (db->parent ? btf__type_cnt(db->parent->btf) : 0);
	if (db->cache[cache_index]) {
		ret->qualifiers = qual;
		ret->type = db->cache[cache_index];
		return NULL;
	}

	// Special case: void type
	if (type_id == 0) {
		ret->type = drgn_void_type(db->module->prog, &drgn_language_c);
		ret->qualifiers = qual;
		db->cache[cache_index] = ret->type;
		return NULL;
	}

	const struct btf_type *tp = btf__type_by_id(db->btf, type_id);
	switch (btf_kind(tp)) {
	case BTF_KIND_INT:
		err = drgn_int_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_PTR:
		err = drgn_pointer_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_TYPEDEF:
		err = drgn_typedef_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		err = drgn_compound_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_ARRAY:
		err = drgn_array_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
		err = drgn_enum_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_FUNC_PROTO:
		err = drgn_func_proto_type_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_FWD:
		err = drgn_fwd_from_btf(db, tp, &ret->type);
		break;
	case BTF_KIND_FLOAT:
		err = drgn_float_from_btf(db, tp, &ret->type);
		break;
	default:
		return &drgn_not_found;
	}
	if (!err) {
		ret->qualifiers = qual;
		db->cache[cache_index] = ret->type;
	}
	return err;
}

/**
 * The drgn type finder for BTF.
 *
 * In order to lookup a type by name, we translate the type kind into a BTF type
 * kind, search for a type entry of the same name and kind, and then use the
 * general purpose drgn_btf_type_create() function to do the heavy lifting.
 * Since BTF encodes no information about compilation units or source filenames,
 * we always ignore @a filename.
 *
 * @param flags Bits set for each type kind drgn may want
 * @param name Type name to search
 * @param name_len Length of @a name (not including nul terminator)
 * @param filename Source filename of type (ignored)
 * @param arg Pointer to struct drgn_btf_info of this program.
 * @param ret Output a qualified type
 * @returns NULL on success. On error, an appropriate struct drgn_error.
 */
static struct drgn_error *
drgn_type_from_btf(uint64_t flags, const char *name,
		   size_t name_len, const char *filename,
		   void *arg, struct drgn_qualified_type *ret)
{
	struct drgn_program *prog = arg;
	struct drgn_btf_info *bf = &prog->dbinfo.btf;

	_cleanup_free_ char *name_copy = strndup(name, name_len);
	if (!name_copy)
		return &drgn_enomem;

	struct drgn_btf_index_iterator it =
		drgn_btf_index_search(&bf->types, (const char **)&name_copy);
	if (!it.entry)
		return &drgn_not_found;

	struct drgn_btf_index_bucket *l = &it.entry->value;
	for (int i = 0; i < drgn_btf_index_bucket_size(l); i++) {
		struct drgn_btf_index_item *entry = drgn_btf_index_bucket_at(l, i);
		const struct btf_type *tp = btf__type_by_id(entry->btf->btf,
							 entry->type_id);

		if (!tp->name_off)
			continue;
		if (!kind_match(flags, tp))
			continue;

		return drgn_btf_type_create(entry->btf, entry->type_id, ret);
	}
	return &drgn_not_found;
}

////////////////////////////////////////////////////////////////////////////////
// Object Finding
////////////////////////////////////////////////////////////////////////////////

static struct drgn_error *
make_constant(struct drgn_btf_index_item *entry, struct drgn_object *ret)
{
	struct drgn_btf *db = entry->btf;
	struct drgn_qualified_type qt;
	const struct btf_type *tp = btf__type_by_id(db->btf, entry->type_id);
	union {uint64_t u; int64_t s; } val;
	bool signed_;

	signed_ = BTF_INFO_KFLAG(tp->info);
	if (btf_kind(tp) == BTF_KIND_ENUM) {
		struct btf_enum *enum32 = (struct btf_enum *)&tp[1];
		if (signed_)
			val.s = enum32[entry->member_index].val;
		else
			val.u = (uint32_t)enum32[entry->member_index].val;
	} else if (btf_kind(tp) == BTF_KIND_ENUM64) {
		struct drgn_btf_enum64 *enum64 = (struct drgn_btf_enum64 *)&tp[1];
		val.u = ((uint64_t)enum64[entry->member_index].hi32 << 32)
			| (uint32_t) enum64[entry->member_index].orig.val;
	} else {
		assert(false);
	}
	struct drgn_error *err = drgn_btf_type_create(db, entry->type_id, &qt);
	if (err)
		return err;
	if (signed_)
		return drgn_object_set_signed(ret, qt, val.s, 0);
	else
		return drgn_object_set_unsigned(ret, qt, val.u, 0);
}

static struct drgn_error *
make_object_from_symbol(const char *name, struct drgn_btf_index_item *entry,
                        struct drgn_object *ret)
{
	struct drgn_error *err;
	struct drgn_btf *db = entry->btf;
	const struct btf_type *tp = btf__type_by_id(db->btf, entry->type_id);
	_cleanup_symbol_ struct drgn_symbol *sym = NULL;

	err = drgn_program_find_symbol_by_name(db->module->prog, name, &sym);
	if (err)
		return err;

	struct drgn_qualified_type qt;
	err = drgn_btf_type_create(db, tp->type, &qt);
	if (err) {
		return err;
	}
	return drgn_object_set_reference(ret, qt, sym->address, 0, 0);
}

static struct drgn_error *drgn_btf_object_find(
	const char *name, size_t name_len, const char *filename,
	enum drgn_find_object_flags flags, void *arg, struct drgn_object *ret)
{
	struct drgn_program *prog = arg;
	struct drgn_btf_info *bi = &prog->dbinfo.btf;
	_cleanup_free_ char *name_copy = strndup(name, name_len);
	if (!name_copy)
		return &drgn_enomem;
	const char *key = name_copy;
	struct drgn_btf_index_iterator it;
	struct drgn_module *preferred_module = NULL;

	if (filename)
		preferred_module = drgn_module_find_by_name(prog, filename);

	struct hash_pair hp = drgn_btf_index_hash(&name);

	if (flags & DRGN_FIND_OBJECT_CONSTANT) {
		it = drgn_btf_index_search_hashed(&bi->constants, &key, hp);
		if (it.entry) {
			struct drgn_btf_index_bucket *bucket = &it.entry->value;
			for (size_t i = 0; i < drgn_btf_index_bucket_size(bucket); i++) {
				struct drgn_btf_index_item *entry =
					drgn_btf_index_bucket_at(bucket, i);
				if (preferred_module &&
				    entry->btf->module != preferred_module)
					continue;
				return make_constant(entry, ret);
			}
		}
	}
	if (flags & DRGN_FIND_OBJECT_VARIABLE) {
		it = drgn_btf_index_search_hashed(&bi->variables, &key, hp);
		if (it.entry) {
			struct drgn_btf_index_bucket *bucket = &it.entry->value;
			for (size_t i = 0; i < drgn_btf_index_bucket_size(bucket); i++) {
				struct drgn_btf_index_item *entry =
					drgn_btf_index_bucket_at(bucket, i);
				if (preferred_module &&
				    entry->btf->module != preferred_module)
					continue;
				return make_object_from_symbol(key, entry, ret);
			}
		}
	}
	if (flags & DRGN_FIND_OBJECT_FUNCTION) {
		it = drgn_btf_index_search_hashed(&bi->functions, &key, hp);
		if (it.entry) {
			struct drgn_btf_index_bucket *bucket = &it.entry->value;
			for (size_t i = 0; i < drgn_btf_index_bucket_size(bucket); i++) {
				struct drgn_btf_index_item *entry =
					drgn_btf_index_bucket_at(bucket, i);
				if (preferred_module &&
				    entry->btf->module != preferred_module)
					continue;
				return make_object_from_symbol(key, entry, ret);
			}
		}
	}
	return &drgn_not_found;
}

////////////////////////////////////////////////////////////////////////////////
// BTF Loading & Indexing Helpers
////////////////////////////////////////////////////////////////////////////////

// From libbpf 1.0 to 1.4, libbpf declared, but did not implement,
// btf__new_split().
// https://github.com/libbpf/libbpf/commit/5b7613e
//
// Despite it being trivial to implement directly in libbpf, it cannot be easily
// done from a libbpf client. As a result, we need a hack to create it from a
// temporary file even though we already have the bytes.
//
// Use the hack unconditionally rather than detecting the missing function, so
// that we get uniform behavior and a smaller test matrix.
static struct drgn_error *
drgn_new_split_btf(const void *btf_data, uint32_t btf_data_size,
		   struct btf *base, struct btf **ret)
{
	const char *tmpdir = getenv("TMPDIR");
	_cleanup_free_ char *template = NULL;
	if (asprintf(&template, "%s/drgn-btf-XXXXXX",
		     tmpdir && tmpdir[0] ? tmpdir : "/tmp") < 0)
		return &drgn_enomem;
	int fd = mkstemp(template);
	int error;
	if (fd < 0)
		return drgn_error_create_os("cannot create BTF temp file", errno, NULL);

	_cleanup_fclose_ FILE *f = fdopen(fd, "w");
	if (!f) {
		error = errno;
		unlink(template);
		close(fd);
		return drgn_error_create_os("fopen", error, NULL);
	}

	if (fwrite(btf_data, 1, btf_data_size, f) != btf_data_size || fflush(f) != 0) {
		error = errno;
		unlink(template);
		return drgn_error_create_os("error writing BTF tmpfile", error, NULL);
	}

	struct btf *data = btf__parse_raw_split(template, base);
	error = errno;
	unlink(template);
	if (!data)
		return drgn_error_create_os("error parsing BTF", error, NULL);
	*ret = data;
	return NULL;
}

static inline struct drgn_error *
drgn_new_btf(const void *btf_data, uint32_t btf_data_size, struct btf **ret)
{
	struct btf *btf = btf__new(btf_data, (uint32_t)btf_data_size);
	if (!btf)
		return drgn_error_create_os("error parsing BTF", errno, NULL);
	*ret = btf;
	return NULL;
}

static bool index_name(struct drgn_btf_index *table, const char *name,
                       struct drgn_btf_index_item *value)
{
	struct hash_pair hp = drgn_btf_index_hash(&name);
	struct drgn_btf_index_iterator it =
		drgn_btf_index_search_hashed(table, &name, hp);
	if (it.entry && !drgn_btf_index_bucket_append(&it.entry->value, value)) {
		return false;
	} else if (!it.entry) {
		struct drgn_btf_index_entry entry;
		entry.key = name;
		drgn_btf_index_bucket_init(&entry.value);
		if (!drgn_btf_index_bucket_append(&entry.value, value) ||
		    drgn_btf_index_insert_searched(table, &entry, hp, NULL) == -1) {
			drgn_btf_index_bucket_deinit(&entry.value);
			return false;
		}
	}
	return true;
}

static struct drgn_error *index_enum(struct drgn_btf *db, uint32_t type_id,
                                     const struct btf_type *tp)
{
	struct btf_enum *enum32 = btf_enum(tp);
	struct drgn_btf_enum64 *enum64 = (struct drgn_btf_enum64 *)enum32;
	struct drgn_btf_index *index = &db->module->prog->dbinfo.btf.constants;
	struct drgn_btf_index_item value = {
		.btf = db,
		.type_id = type_id,
	};
	bool is_enum64 = btf_kind(tp) == BTF_KIND_ENUM64;
	for (uint32_t i = 0; i < btf_vlen(tp); i++) {
		uint32_t name_off = is_enum64 ? enum64[i].orig.name_off
					    : enum32[i].name_off;
		const char *name = btf__str_by_offset(db->btf, name_off);
		value.member_index = i;
		if (!index_name(index, name, &value))
			return &drgn_enomem;
	}
	return NULL;
}

static bool should_index_type(uint8_t kind)
{
	switch (kind) {
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_FWD:
		return true;
	default:
		return false;
	}
}

static struct drgn_error *index_btf(struct drgn_btf *db)
{
	struct drgn_error *err = NULL;
	uint32_t start = db->parent ? btf__type_cnt(db->parent->btf) : 1;
	uint32_t count = btf__type_cnt(db->btf);

	for (uint32_t i = start; i < count; i++) {
		const struct btf_type *tp = btf__type_by_id(db->btf, i);
		const char *name = btf__str_by_offset(db->btf, tp->name_off);
		uint8_t kind = btf_kind(tp);

		/* Index enumerator constants - even for anonymous enums */
		if (kind == BTF_KIND_ENUM || kind == BTF_KIND_ENUM64)
			err = index_enum(db, i, tp);
		if (err)
			return err;

		if (!name || !name[0])
			continue;

		struct drgn_btf_index_item value = {
			.btf = db,
			.type_id = i,
		};
		if (should_index_type(kind)) {
			if (!index_name(&db->module->prog->dbinfo.btf.types,
			                name, &value))
				return &drgn_enomem;
		} else if (kind == BTF_KIND_FUNC) {
			if (!index_name(&db->module->prog->dbinfo.btf.functions,
			                name, &value))
				return &drgn_enomem;
		} else if (kind == BTF_KIND_VAR) {
			if (!index_name(&db->module->prog->dbinfo.btf.variables,
			                name, &value))
				return &drgn_enomem;
		}
	}
	return NULL;
}

// Remove newly indexed BTF items, in case of a failure. This deletes from the
// end of the bucket, so it only works if the BTF object is the most recent one
// added to the index.
static void clear_btf_index_on_failure(struct drgn_btf_index *table,
				       struct drgn_btf *db)
{
	struct drgn_btf_index_iterator it = drgn_btf_index_first(table);
	while (it.entry) {
		while (drgn_btf_index_bucket_size(&it.entry->value) &&
		       drgn_btf_index_bucket_last(&it.entry->value)->btf == db)
			drgn_btf_index_bucket_pop(&it.entry->value);
		if (drgn_btf_index_bucket_size(&it.entry->value) == 0) {
			drgn_btf_index_bucket_deinit(&it.entry->value);
			it = drgn_btf_index_delete_iterator(table, it);
		} else {
			it = drgn_btf_index_next(it);
		}
	}
}

////////////////////////////////////////////////////////////////////////////////
// Initialization & Deinitialization
////////////////////////////////////////////////////////////////////////////////

static void drgn_btf_deinit(struct drgn_btf *db)
{
	free(db->cache);
	btf__free(db->btf);
	memset(db, 0, sizeof(*db));
}

static struct drgn_error *
drgn_btf_init(struct drgn_module *module, enum drgn_btf_kind kind,
	      const void *data, size_t size, struct drgn_btf *parent)
{
	struct drgn_error *err = NULL;
	struct drgn_program *prog = module->prog;
	struct drgn_btf *db = &module->btf.btfs[kind];

	if (parent)
		err = drgn_new_split_btf(data, size, parent->btf, &db->btf);
	else
		err = drgn_new_btf(data, size, &db->btf);
	if (err)
		return err;

	db->module = module;
	db->parent = parent;

	uint32_t count = btf__type_cnt(db->btf);
	if (parent)
		count -= btf__type_cnt(parent->btf);
	if (count) {
		db->cache = calloc(count, sizeof(*db->cache));
		if (!db->cache) {
			err = &drgn_enomem;
			goto error;
		}
	}

	err = index_btf(db);
	if (err)
		goto error;
	drgn_log_debug(prog, "%s: loaded %s BTF", module->name,
	               drgn_btf_kind_names[kind]);
	return NULL;
error:
	clear_btf_index_on_failure(&prog->dbinfo.btf.types, db);
	clear_btf_index_on_failure(&prog->dbinfo.btf.constants, db);
	clear_btf_index_on_failure(&prog->dbinfo.btf.functions, db);
	clear_btf_index_on_failure(&prog->dbinfo.btf.variables, db);
	drgn_btf_deinit(db);
	return err;
}

void drgn_module_btf_info_deinit(struct drgn_module *module)
{
	// Later BTF kinds may depend on earlier ones. Free in reverse order,
	// avoiding underflow on i.
	for (int i = DRGN_BTF__NR; i > 0; i--)
		drgn_btf_deinit(&module->btf.btfs[i - 1]);
}

struct drgn_error *
drgn_module_add_btf(struct drgn_module *module, enum drgn_btf_kind kind,
                    const void *btf_data, size_t btf_data_size)
{
	struct drgn_error *err;
	struct drgn_program *prog = module->prog;

	if (kind < DRGN_BTF_MAIN || kind >= DRGN_BTF__NR)
		return drgn_error_format(DRGN_ERROR_INVALID_ARGUMENT,
		                         "Invalid BTF kind %d", kind);

	if (module->btf.btfs[kind].btf)
		return drgn_error_create(DRGN_ERROR_INVALID_ARGUMENT,
		                         "BTF is already loaded for this module");

	// We do not (yet) support finding BTF data in the loaded or debug
	// files of the module. For out-of-tree modules, BTF is built with CO-RE
	// and must be rebased if it was loaded from a file. BTF loaded from
	// sysfs is already rebased. For now, rely on the caller to provide us
	// data from sysfs or built-in to the kernel.
	if (!btf_data)
		return drgn_error_create(DRGN_ERROR_INVALID_ARGUMENT,
		                         "BTF data is required");
	if (btf_data_size > UINT32_MAX)
		return drgn_error_format(DRGN_ERROR_INVALID_ARGUMENT,
		                         "%s: BTF too large: %zu",
		                         module->name, btf_data_size);

	struct drgn_btf *base = NULL;
	struct drgn_module *main = prog->dbinfo.main_module;

	// Linux kernel modules reference the vmlinux BTF as their base.
	if (module != main && module->kind == DRGN_MODULE_RELOCATABLE) {
		if (!main || !main->btf.btfs[DRGN_BTF_MAIN].btf)
			return drgn_error_create(DRGN_ERROR_INVALID_ARGUMENT,
						 "BTF is not loaded for the main module");
		base = &main->btf.btfs[DRGN_BTF_MAIN];
	}

	err = drgn_btf_init(module, kind, btf_data, btf_data_size, base);
	if (err)
		return err;
	return NULL;
}

void drgn_btf_info_init(struct drgn_debug_info *dbi)
{
	drgn_btf_index_init(&dbi->btf.types);
	drgn_btf_index_init(&dbi->btf.constants);
	drgn_btf_index_init(&dbi->btf.functions);
	drgn_btf_index_init(&dbi->btf.variables);

	// Register finders with index 1 so that DWARF is used first.
	const struct drgn_type_finder_ops type_finder_ops = {
		.find = drgn_type_from_btf,
	};
	drgn_program_register_type_finder_impl(dbi->prog, &dbi->btf.type_finder,
					"btf", &type_finder_ops,
					dbi->prog, 1);
	const struct drgn_object_finder_ops object_finder_ops = {
		.find = drgn_btf_object_find,
	};
	drgn_program_register_object_finder_impl(dbi->prog, &dbi->btf.object_finder,
						 "btf", &object_finder_ops,
						 dbi->prog, 1);
}

static void deinit_index(struct drgn_btf_index *table)
{
	struct drgn_btf_index_iterator it = drgn_btf_index_first(table);
	while (it.entry) {
		drgn_btf_index_bucket_deinit(&it.entry->value);
		it = drgn_btf_index_next(it);
	}
	drgn_btf_index_deinit(table);
}

void drgn_btf_info_deinit(struct drgn_debug_info *dbi)
{
	deinit_index(&dbi->btf.variables);
	deinit_index(&dbi->btf.functions);
	deinit_index(&dbi->btf.constants);
	deinit_index(&dbi->btf.types);
}
