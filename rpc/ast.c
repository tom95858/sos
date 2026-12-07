/* -*- c-basic-offset: 8 -*- */
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdio.h>
#include <stdarg.h>
#include <limits.h>
#include <inttypes.h>
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <dlfcn.h>
#include <sos/sos.h>
#include <linux/limits.h>
#include "sos_priv.h"
#include "ods_idx_priv.h"
#include "ast.h"
#include "dsql_ast.h"

/*
 * ASan cannot run code loaded with RTLD_DEEPBIND (it refuses the
 * dlopen), so --enable-asan builds load the index plugins without it.
 */
#if defined(__SANITIZE_ADDRESS__)
#define PLUGIN_DLOPEN_FLAGS	RTLD_LAZY
#else
#define PLUGIN_DLOPEN_FLAGS	(RTLD_LAZY | RTLD_DEEPBIND)
#endif

static void *load_library(const char *library, const char *pfx, const char *sym)
{
	char *errstr;
	char libpath[PATH_MAX];
	void *p = NULL;

	sprintf(libpath, "lib%s_%s.so", pfx, library);
	void *d = dlopen(libpath, PLUGIN_DLOPEN_FLAGS);
	if (!d) {
		/* The library doesn't exist */
		printf("dlopen: %s\n", dlerror());
		goto err;
	}
	dlerror();
	void *(*get)() = dlsym(d, sym);
	errstr = dlerror();
	if (errstr || !get) {
		printf("dlsym: %s\n", errstr);
		goto err;
	}
	p = get();
 err:
	return p;
}

static void ast_term_destroy(struct ast *ast, struct ast_term *term);
struct ast_operator_s;
static int select_attr_add(struct ast *ast, const char *name,
			   struct ast_operator_s *op,
			   struct ast_term_attr *value_attr,
			   struct ast_term *expr);
static int64_t bin_cmp(void *a, const void *b, void *arg)
{
	struct ast *ast = arg;
	return sos_iter_key_cmp(ast->sos_iter, (sos_key_t)a, (sos_key_t)b);
}

static int64_t group_cmp(void *a, const void *b, void *arg)
{
	struct ast *ast = arg;
	return ast->group_cmp->compare_fn((ods_key_t)a, (ods_key_t)b);
}

static int op_comparator(const void *a_, const void *b_)
{
	const char *a = a_;
	struct ast_operator_s const *b = b_;
	return strcasecmp(a, b->key);
}

void bin_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
	       sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	uint32_t timestamp, remainder;
	if (count)
		return;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);
	switch(sos_attr_type(ae->res_attr)) {
	case SOS_TYPE_TIMESTAMP:
		timestamp = src_v->data->prim.timestamp_.fine.secs;
		remainder = timestamp % (uint32_t)ast->bin_width;
		timestamp -= remainder;
		res_v->data->prim.timestamp_.fine.secs = timestamp;
		res_v->data->prim.timestamp_.fine.usecs = 0;
		break;
	default:
		break;
	}
}

void avg_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
	       sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	if (!count)
		return;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);
	switch(sos_attr_type(ae->res_attr)) {
	case SOS_TYPE_INT16:
		res_v->data->prim.int16_ =
			((res_v->data->prim.int16_ * count) +
			 src_v->data->prim.int16_) / (count + 1);
		break;
	case SOS_TYPE_INT32:
		res_v->data->prim.int32_ =
			((res_v->data->prim.int32_ * count) +
			 src_v->data->prim.int32_) / (count + 1);
		break;
	case SOS_TYPE_INT64:
		res_v->data->prim.int64_ =
			((res_v->data->prim.int64_ * count) +
			 src_v->data->prim.int64_) / (count + 1);
		break;
	case SOS_TYPE_UINT16:
		res_v->data->prim.uint16_ =
			((res_v->data->prim.uint16_ * count) +
			 src_v->data->prim.uint16_) / (count + 1);
		break;
	case SOS_TYPE_UINT32:
		res_v->data->prim.uint32_ =
			((res_v->data->prim.uint32_ * count) +
			 src_v->data->prim.uint32_) / (count + 1);
		break;
	case SOS_TYPE_UINT64:
		res_v->data->prim.uint64_ =
			((res_v->data->prim.uint64_ * count) +
			 src_v->data->prim.uint64_) / (count + 1);
		break;
	case SOS_TYPE_FLOAT:
		res_v->data->prim.float_ =
			((res_v->data->prim.float_ * count) +
			 src_v->data->prim.float_) / (count + 1);
		break;
	case SOS_TYPE_DOUBLE:
		res_v->data->prim.double_ =
			((res_v->data->prim.double_ * count) +
			 src_v->data->prim.double_) / (count + 1);
		break;
	case SOS_TYPE_LONG_DOUBLE:
		res_v->data->prim.long_double_ =
			((res_v->data->prim.long_double_ * count) +
			 src_v->data->prim.long_double_) / (count + 1);
		break;
	case SOS_TYPE_TIMESTAMP:
	case SOS_TYPE_JOIN:
	case SOS_TYPE_OBJ:
	case SOS_TYPE_STRUCT:
	case SOS_TYPE_CHAR_ARRAY:
	case SOS_TYPE_BYTE_ARRAY:
	case SOS_TYPE_INT16_ARRAY:
	case SOS_TYPE_INT32_ARRAY:
	case SOS_TYPE_INT64_ARRAY:
	case SOS_TYPE_UINT16_ARRAY:
	case SOS_TYPE_UINT32_ARRAY:
	case SOS_TYPE_UINT64_ARRAY:
	case SOS_TYPE_FLOAT_ARRAY:
	case SOS_TYPE_DOUBLE_ARRAY:
	case SOS_TYPE_LONG_DOUBLE_ARRAY:
	case SOS_TYPE_OBJ_ARRAY:
		break;
	}
}

void sum_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
	       sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	if (!count)
		return;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);
	switch(sos_attr_type(ae->res_attr)) {
	case SOS_TYPE_INT16:
		res_v->data->prim.int16_ +=
			src_v->data->prim.int16_;
		break;
	case SOS_TYPE_INT32:
		res_v->data->prim.int32_ +=
			src_v->data->prim.int32_;
		break;
	case SOS_TYPE_INT64:
		res_v->data->prim.int64_ +=
			src_v->data->prim.int64_;
		break;
	case SOS_TYPE_UINT16:
		res_v->data->prim.uint16_ +=
			src_v->data->prim.uint16_;
		break;
	case SOS_TYPE_UINT32:
		res_v->data->prim.uint32_ +=
			src_v->data->prim.uint32_;
		break;
	case SOS_TYPE_UINT64:
		res_v->data->prim.uint64_ +=
			src_v->data->prim.uint64_;
		break;
	case SOS_TYPE_FLOAT:
		res_v->data->prim.float_ +=
			src_v->data->prim.float_;
		break;
	case SOS_TYPE_DOUBLE:
		res_v->data->prim.double_ +=
			src_v->data->prim.double_;
		break;
	case SOS_TYPE_LONG_DOUBLE:
		res_v->data->prim.long_double_ +=
			src_v->data->prim.long_double_;
		break;
	case SOS_TYPE_TIMESTAMP:
	case SOS_TYPE_JOIN:
	case SOS_TYPE_OBJ:
	case SOS_TYPE_STRUCT:
	case SOS_TYPE_CHAR_ARRAY:
	case SOS_TYPE_BYTE_ARRAY:
	case SOS_TYPE_INT16_ARRAY:
	case SOS_TYPE_INT32_ARRAY:
	case SOS_TYPE_INT64_ARRAY:
	case SOS_TYPE_UINT16_ARRAY:
	case SOS_TYPE_UINT32_ARRAY:
	case SOS_TYPE_UINT64_ARRAY:
	case SOS_TYPE_FLOAT_ARRAY:
	case SOS_TYPE_DOUBLE_ARRAY:
	case SOS_TYPE_LONG_DOUBLE_ARRAY:
	case SOS_TYPE_OBJ_ARRAY:
		break;
	}
}

void first_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
		 sos_obj_t res_obj, sos_obj_t src_obj)
{
	/* Do nothing. The first object is already there */
}

void last_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
		 sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);

	/*
	 * Replace the current bin value with the latest value. Copy
	 * only the attribute's size: the union is larger than most
	 * types and the attribute may be at the end of the object.
	 */
	memcpy(&res_v->data->prim, &src_v->data->prim,
	       sos_attr_size(ae->res_attr));
	sos_value_put(src_v);
	sos_value_put(res_v);
}

void min_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
	       sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	if (!count)
		return;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);
	switch(sos_attr_type(ae->res_attr)) {
	case SOS_TYPE_INT16:
		if (res_v->data->prim.int16_ > src_v->data->prim.int16_)
			res_v->data->prim.int16_ = src_v->data->prim.int16_;
		break;
	case SOS_TYPE_INT32:
		if (res_v->data->prim.int32_ > src_v->data->prim.int32_)
			res_v->data->prim.int32_ = src_v->data->prim.int32_;
		break;
	case SOS_TYPE_INT64:
		if (res_v->data->prim.int64_ > src_v->data->prim.int64_)
			res_v->data->prim.int64_ = src_v->data->prim.int64_;
		break;
	case SOS_TYPE_UINT16:
		if (res_v->data->prim.uint16_ > src_v->data->prim.uint16_)
			res_v->data->prim.uint16_ = src_v->data->prim.uint16_;
		break;
	case SOS_TYPE_UINT32:
		if (res_v->data->prim.uint32_ > src_v->data->prim.uint32_)
			res_v->data->prim.uint32_ = src_v->data->prim.uint32_;
		break;
	case SOS_TYPE_UINT64:
		if (res_v->data->prim.uint32_ > src_v->data->prim.uint32_)
			res_v->data->prim.uint32_ = src_v->data->prim.uint32_;
		break;
	case SOS_TYPE_FLOAT:
		if (res_v->data->prim.float_ > src_v->data->prim.float_)
			res_v->data->prim.float_ = src_v->data->prim.float_;
		break;
	case SOS_TYPE_DOUBLE:
		if (res_v->data->prim.double_ > src_v->data->prim.double_)
			res_v->data->prim.double_ = src_v->data->prim.double_;
		break;
	case SOS_TYPE_LONG_DOUBLE:
		if (res_v->data->prim.long_double_
		    > src_v->data->prim.long_double_)
			res_v->data->prim.long_double_ =
				src_v->data->prim.long_double_;
		break;
	case SOS_TYPE_TIMESTAMP:
		if (res_v->data->prim.timestamp_.fine.secs <
		    src_v->data->prim.timestamp_.fine.secs)
			break;
		if ((res_v->data->prim.timestamp_.fine.secs ==
		     src_v->data->prim.timestamp_.fine.secs)
		    && (res_v->data->prim.timestamp_.fine.secs <
			src_v->data->prim.timestamp_.fine.secs))
			break;
		res_v->data->prim.timestamp_.fine =
			src_v->data->prim.timestamp_.fine;
		break;
	case SOS_TYPE_JOIN:
	case SOS_TYPE_OBJ:
	case SOS_TYPE_STRUCT:
	case SOS_TYPE_CHAR_ARRAY:
	case SOS_TYPE_BYTE_ARRAY:
	case SOS_TYPE_INT16_ARRAY:
	case SOS_TYPE_INT32_ARRAY:
	case SOS_TYPE_INT64_ARRAY:
	case SOS_TYPE_UINT16_ARRAY:
	case SOS_TYPE_UINT32_ARRAY:
	case SOS_TYPE_UINT64_ARRAY:
	case SOS_TYPE_FLOAT_ARRAY:
	case SOS_TYPE_DOUBLE_ARRAY:
	case SOS_TYPE_LONG_DOUBLE_ARRAY:
	case SOS_TYPE_OBJ_ARRAY:
		break;
	}
}

void max_op(struct ast *ast, struct ast_attr_entry_s *ae, size_t count,
	       sos_obj_t res_obj, sos_obj_t src_obj)
{
	struct sos_value_s res_v_, src_v_;
	sos_value_t res_v, src_v;
	if (!count)
		return;
	res_v = sos_value_init(&res_v_, res_obj, ae->res_attr);
	src_v = sos_value_init(&src_v_, src_obj, ae->src_attr);
	switch(sos_attr_type(ae->res_attr)) {
	case SOS_TYPE_INT16:
		if (res_v->data->prim.int16_ < src_v->data->prim.int16_)
			res_v->data->prim.int16_ = src_v->data->prim.int16_;
		break;
	case SOS_TYPE_INT32:
		if (res_v->data->prim.int32_ < src_v->data->prim.int32_)
			res_v->data->prim.int32_ = src_v->data->prim.int32_;
		break;
	case SOS_TYPE_INT64:
		if (res_v->data->prim.int64_ < src_v->data->prim.int64_)
			res_v->data->prim.int64_ = src_v->data->prim.int64_;
		break;
	case SOS_TYPE_UINT16:
		if (res_v->data->prim.uint16_ < src_v->data->prim.uint16_)
			res_v->data->prim.uint16_ = src_v->data->prim.uint16_;
		break;
	case SOS_TYPE_UINT32:
		if (res_v->data->prim.uint32_ < src_v->data->prim.uint32_)
			res_v->data->prim.uint32_ = src_v->data->prim.uint32_;
		break;
	case SOS_TYPE_UINT64:
		if (res_v->data->prim.uint32_ < src_v->data->prim.uint32_)
			res_v->data->prim.uint32_ = src_v->data->prim.uint32_;
		break;
	case SOS_TYPE_FLOAT:
		if (res_v->data->prim.float_ < src_v->data->prim.float_)
			res_v->data->prim.float_ = src_v->data->prim.float_;
		break;
	case SOS_TYPE_DOUBLE:
		if (res_v->data->prim.double_ < src_v->data->prim.double_)
			res_v->data->prim.double_ = src_v->data->prim.double_;
		break;
	case SOS_TYPE_LONG_DOUBLE:
		if (res_v->data->prim.long_double_
		    < src_v->data->prim.long_double_)
			res_v->data->prim.long_double_ =
				src_v->data->prim.long_double_;
		break;
	case SOS_TYPE_TIMESTAMP:
		if (res_v->data->prim.timestamp_.fine.secs >
		    src_v->data->prim.timestamp_.fine.secs)
			break;
		if ((res_v->data->prim.timestamp_.fine.secs ==
		     src_v->data->prim.timestamp_.fine.secs)
		    && (res_v->data->prim.timestamp_.fine.secs >
			src_v->data->prim.timestamp_.fine.secs))
			break;
		res_v->data->prim.timestamp_.fine =
			src_v->data->prim.timestamp_.fine;
		break;
	case SOS_TYPE_JOIN:
	case SOS_TYPE_OBJ:
	case SOS_TYPE_STRUCT:
	case SOS_TYPE_CHAR_ARRAY:
	case SOS_TYPE_BYTE_ARRAY:
	case SOS_TYPE_INT16_ARRAY:
	case SOS_TYPE_INT32_ARRAY:
	case SOS_TYPE_INT64_ARRAY:
	case SOS_TYPE_UINT16_ARRAY:
	case SOS_TYPE_UINT32_ARRAY:
	case SOS_TYPE_UINT64_ARRAY:
	case SOS_TYPE_FLOAT_ARRAY:
	case SOS_TYPE_DOUBLE_ARRAY:
	case SOS_TYPE_LONG_DOUBLE_ARRAY:
	case SOS_TYPE_OBJ_ARRAY:
		break;
	}
}

static struct ast_operator_s operators[] = {
	{ "avg", avg_op },
	{ "bin", bin_op },
	{ "first", first_op },
	{ "last", last_op },
	{ "max", max_op },
	{ "min", min_op },
	{ "sum", sum_op },
};

struct bin_tree_entry {
	sos_key_t bin_k;	/* key for the bin */
	sos_obj_t res_obj;	/* result object in this bin */
	uint32_t count;		/* Number of objects in this bin */
	struct ods_rbn rbn;
};

int ast_resample_obj_add(struct ast *ast, sos_obj_t obj)
{
	SOS_KEY(res_key);
	sos_key_t iter_key = sos_iter_key(ast->sos_iter); /* This is the source object key */
	sos_attr_t iter_attr = ast->iter_attr_e->src_attr;
	uint32_t timestamp, remainder;
	size_t count;
	sos_value_t join_attrs;
	struct ods_rbn *rbn;
	int rc, id, i;
	rc = sos_key_copy(res_key, iter_key);
	if (!rc)
		goto out;
	sos_comp_key_spec_t res_spec = sos_comp_key_get(res_key, &count);

	/* Create a bin-key from the object */
	switch (sos_attr_type(ast->iter_attr_e->src_attr)) {
	case SOS_TYPE_JOIN:
		for (i = 0; i < count; i++) {
			if (res_spec[i].type != SOS_TYPE_TIMESTAMP)
				continue;
			timestamp = res_spec[i].data->prim.timestamp_.fine.secs;
			remainder = timestamp % (uint32_t)ast->bin_width;
			timestamp -= remainder;
			res_spec[i].data->prim.timestamp_.fine.secs = timestamp;
			res_spec[i].data->prim.timestamp_.fine.usecs = 0;
		}
		rc = sos_comp_key_set(res_key, count, res_spec);
		sos_comp_key_free(res_spec, count);
		break;
	case SOS_TYPE_TIMESTAMP:
		break;
	default:
		assert(0 == "Invalid resample bin key type");
	}
	/* Find the bin for this object */
	rbn = ods_rbt_find(&ast->bin_tree, res_key);
	if (rbn) {
		struct bin_tree_entry *be =
			container_of(rbn, struct bin_tree_entry, rbn);
		assert(be->res_obj);
		sos_key_put(res_key);
		/* Apply resample op to the values in the object */
		ast_attr_entry_t attr_e;
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			if (attr_e->op)
				attr_e->op->op(ast, attr_e, be->count, be->res_obj, obj);
		}
		be->count += 1;
		sos_obj_put(obj);
	} else {
		struct bin_tree_entry *be = calloc(1, sizeof(*be));
		be->bin_k = sos_key_new(sos_key_size(res_key));
		sos_key_copy(be->bin_k, res_key);
		sos_key_put(res_key);
		ods_rbn_init(&be->rbn, be->bin_k);
		sos_obj_t result_obj = sos_obj_malloc(ast->result_schema);
		ast_attr_entry_t attr_e;
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			/* Expression entries have no source attribute */
			if (attr_e->src_attr)
				sos_obj_attr_copy(result_obj, attr_e->res_attr,
						  obj, attr_e->src_attr);
		}
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			if (attr_e->op)
				attr_e->op->op(ast, attr_e, 0, result_obj, obj);
		}
		be->res_obj = result_obj;
		be->count = 1;
		ods_rbt_ins(&ast->bin_tree, &be->rbn);
	}
out:
	return rc;
}

sos_obj_t ast_resample_obj_next(struct ast *ast)
{
	sos_obj_t obj;
	if (ods_rbt_empty(&ast->bin_tree))
		return NULL;
	struct ods_rbn *rbn = ods_rbt_min(&ast->bin_tree);
	struct bin_tree_entry *be = container_of(rbn, struct bin_tree_entry, rbn);
	ods_rbt_del(&ast->bin_tree, rbn);
	sos_key_put(be->bin_k);
	obj = be->res_obj;
	free(be);
	return obj;
}

int ast_group_obj_add(struct ast *ast, sos_obj_t obj)
{
	struct ast_attr_entry_s *ae;
	sos_comp_key_spec_t spec;
	int i;
	struct sos_value_s src_v_;
	sos_value_t src_v;
	SOS_KEY(res_key);
	/*
	 * Create a key from the attribute values in the group_list
	 */
	i = 0;
	TAILQ_FOREACH(ae, &ast->group_list, link) {
		src_v = sos_value_init(&src_v_, obj, ae->src_attr);
		ast->group_comp_key_spec[i++].data = src_v->data;
	}
	int rc = sos_comp_key_set(res_key, i, ast->group_comp_key_spec);

	/* Find the bin for this object */
	struct ods_rbn *rbn = ods_rbt_find(&ast->group_tree, res_key);
	if (rbn) {
		struct bin_tree_entry *be =
			container_of(rbn, struct bin_tree_entry, rbn);
		assert(be->res_obj);
		/* Apply resample op to the values in the object */
		ast_attr_entry_t attr_e;
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			if (attr_e->op)
				attr_e->op->op(ast, attr_e, be->count, be->res_obj, obj);
		}
		be->count += 1;
		sos_obj_put(obj);
	} else {
		struct bin_tree_entry *be = calloc(1, sizeof(*be));
		be->bin_k = sos_key_new(sos_key_size(res_key));
		sos_key_copy(be->bin_k, res_key);
		// sos_key_put(res_key);
		ods_rbn_init(&be->rbn, be->bin_k);
		sos_obj_t result_obj = sos_obj_malloc(ast->result_schema);
		ast_attr_entry_t attr_e;
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			/* Expression entries have no source attribute */
			if (attr_e->src_attr)
				sos_obj_attr_copy(result_obj, attr_e->res_attr,
						  obj, attr_e->src_attr);
		}
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			if (attr_e->op)
				attr_e->op->op(ast, attr_e, 0, result_obj, obj);
		}
		be->res_obj = result_obj;
		be->count = 1;
		ods_rbt_ins(&ast->group_tree, &be->rbn);
	}
	return rc;
}

sos_obj_t ast_group_obj_next(struct ast *ast)
{
	sos_obj_t obj;
	if (ods_rbt_empty(&ast->group_tree))
		return NULL;
	struct ods_rbn *rbn = ods_rbt_min(&ast->group_tree);
	struct bin_tree_entry *be = container_of(rbn, struct bin_tree_entry, rbn);
	ods_rbt_del(&ast->group_tree, rbn);
	sos_key_put(be->bin_k);
	obj = be->res_obj;
	free(be);
	return obj;
}

static void ast_enomem(struct ast *ast, int pos)
{
	ast->result = ASTP_ENOMEM;
	ast->pos = pos;
	snprintf(ast->error_msg, sizeof(ast->error_msg), "Insufficient memory");
}

/*
 * Update the attribute's value min and max. If the value_term is not a
 * CONST, ignore the update
 */
static int update_attr_limits(struct ast *ast, struct ast_term *attr_term,
			      struct ast_term *value_term, enum ast_token_e op)
{
	struct ast_attr_limits *limits;
	const char *attr_name;
	sos_type_t attr_type;
	sos_type_t value_type;
	struct ods_rbn *rbn;

	/* Ignore values that are not constants */
	if (value_term->kind != ASTV_CONST)
		return 0;

	attr_name = sos_attr_name(attr_term->attr->attr);
	attr_type = sos_attr_type(attr_term->attr->attr);
	value_type = sos_value_type(value_term->value);

	/* Ensure that the attribute type is compatible with the constant value */
	switch (attr_type) {
	case SOS_TYPE_INT16:
	case SOS_TYPE_UINT16:
	case SOS_TYPE_INT32:
	case SOS_TYPE_UINT32:
	case SOS_TYPE_INT64:
	case SOS_TYPE_UINT64:
		if (value_type < SOS_TYPE_INT16 || value_type > SOS_TYPE_UINT64)
			goto type_err;
		break;
	case SOS_TYPE_FLOAT:
	case SOS_TYPE_DOUBLE:
		switch (value_type) {
		case SOS_TYPE_FLOAT:
		case SOS_TYPE_DOUBLE:
		case SOS_TYPE_INT64:
		case SOS_TYPE_UINT64:
		case SOS_TYPE_INT32:
		case SOS_TYPE_UINT32:
			break;
		default:
			goto type_err;
		}
		break;
	case SOS_TYPE_TIMESTAMP:
		switch (value_type) {
		case SOS_TYPE_DOUBLE:
		case SOS_TYPE_FLOAT:
		case SOS_TYPE_UINT64:
		case SOS_TYPE_INT64:
		case SOS_TYPE_UINT32:
		case SOS_TYPE_INT32:
		case SOS_TYPE_TIMESTAMP:
		case SOS_TYPE_STRING:
			break;
		default:
			goto type_err;
		}
		break;
	case SOS_TYPE_LONG_DOUBLE:
	default:
		if (attr_type != sos_value_type(value_term->value))
			goto type_err;
	}

	rbn = ods_rbt_find(&ast->attr_tree, attr_name);
	if (!rbn) {
		/* Allocate a new attribute */
		limits = calloc(1, sizeof(*limits));
		limits->name = strdup(attr_name);
		limits->attr = attr_term->attr->attr;
		if (attr_type != SOS_TYPE_BYTE_ARRAY &&
		    /* TODO: Array support? */
		    attr_type != SOS_TYPE_STRING) {
			limits->min_v = NULL;
			limits->max_v = NULL;
		} else {
			/* Variable length strings don't have a bounded min/max */
			limits->min_v = value_term->value;
			limits->max_v = value_term->value;
		}
		limits->join_idx = -1;
		limits->join_attr = NULL;
		ods_rbn_init(&limits->rbn, (void *)limits->name);
		ods_rbt_ins(&ast->attr_tree, &limits->rbn);
	} else {
		limits = container_of(rbn, struct ast_attr_limits, rbn);
	}
	attr_term->attr->limits = limits;
	/* Cast the value_term based on the type of the attribute */
	switch (sos_attr_type(attr_term->attr->attr)) {
	case SOS_TYPE_INT16:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.int32_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_INT16;
			value_term->value->data->prim.int16_ =
				(int16_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_UINT16:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.int32_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_UINT16;
			value_term->value->data->prim.uint16_ =
				(uint16_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_INT32:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_UINT16:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.uint16_;
			break;
		case SOS_TYPE_INT16:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.int16_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.int32_ =
				(int32_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_UINT32:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_INT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.int32_;
			break;
		case SOS_TYPE_UINT16:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.uint16_;
			break;
		case SOS_TYPE_INT16:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.int16_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_UINT32;
			value_term->value->data->prim.uint32_ =
				(uint32_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_INT64:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int32_ =
				(int64_t)value_term->value->data->prim.int32_;
			break;
		case SOS_TYPE_UINT16:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.uint16_;
			break;
		case SOS_TYPE_INT16:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.int16_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_INT64;
			value_term->value->data->prim.int64_ =
				(int64_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_UINT64:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint32_ =
				(uint64_t)value_term->value->data->prim.int32_;
			break;
		case SOS_TYPE_UINT16:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.uint16_;
			break;
		case SOS_TYPE_INT16:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.int16_;
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_UINT64;
			value_term->value->data->prim.uint64_ =
				(uint64_t)value_term->value->data->prim.double_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_DOUBLE:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_DOUBLE;
			value_term->value->data->prim.double_ =
				(double)value_term->value->data->prim.float_;
			break;
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_DOUBLE;
			value_term->value->data->prim.double_ =
				(double)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_DOUBLE;
			value_term->value->data->prim.double_ =
				(double)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_DOUBLE;
			value_term->value->data->prim.double_ =
				(double)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_DOUBLE;
			value_term->value->data->prim.double_ =
				(double)value_term->value->data->prim.int32_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_FLOAT:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_FLOAT;
			value_term->value->data->prim.float_ =
				(float)value_term->value->data->prim.double_;
			break;
		case SOS_TYPE_UINT64:
			value_term->value->type = SOS_TYPE_FLOAT;
			value_term->value->data->prim.float_ =
				(float)value_term->value->data->prim.uint64_;
			break;
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_FLOAT;
			value_term->value->data->prim.float_ =
				(float)value_term->value->data->prim.int64_;
			break;
		case SOS_TYPE_UINT32:
			value_term->value->type = SOS_TYPE_FLOAT;
			value_term->value->data->prim.float_ =
				(float)value_term->value->data->prim.uint32_;
			break;
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_FLOAT;
			value_term->value->data->prim.float_ =
				(float)value_term->value->data->prim.int32_;
			break;
		default:
			break;
		}
		break;
	case SOS_TYPE_TIMESTAMP:
		switch (sos_value_type(value_term->value)) {
		case SOS_TYPE_STRING:
			/* Expecting secs,usecs */
			{
				/*
				 * The string is not NUL terminated, and the
				 * timestamp is stored over it, so parse a copy.
				 */
				char buf[64], *save, *s, *u;
				size_t len = value_term->value->data->array.count;
				if (len >= sizeof(buf))
					goto type_err;
				memcpy(buf, value_term->value->data->array.data.char_, len);
				buf[len] = '\0';
				s = strtok_r(buf, ":.", &save);
				u = strtok_r(NULL, ":.", &save);
				if (!s || !u)
					goto type_err;
				value_term->value->type = SOS_TYPE_TIMESTAMP;
				value_term->value->data->prim.timestamp_.tv.tv_sec = atoi(s);
				value_term->value->data->prim.timestamp_.tv.tv_usec = atoi(u);
			}
			break;
		case SOS_TYPE_UINT64:
		case SOS_TYPE_INT64:
			value_term->value->type = SOS_TYPE_TIMESTAMP;
			value_term->value->data->prim.timestamp_.tv.tv_sec =
				value_term->value->data->prim.uint64_;
			value_term->value->data->prim.timestamp_.tv.tv_usec = 0;
			break;
		case SOS_TYPE_UINT32:
		case SOS_TYPE_INT32:
			value_term->value->type = SOS_TYPE_TIMESTAMP;
			value_term->value->data->prim.timestamp_.tv.tv_sec =
				value_term->value->data->prim.uint32_;
			value_term->value->data->prim.timestamp_.tv.tv_usec = 0;
			break;
		case SOS_TYPE_DOUBLE:
			value_term->value->type = SOS_TYPE_TIMESTAMP;
			value_term->value->data->prim.timestamp_.tv.tv_sec =
				(uint32_t)floor(value_term->value->data->prim.double_);
			value_term->value->data->prim.timestamp_.tv.tv_usec =
				(uint32_t)(value_term->value->data->prim.double_ -
					   floor(value_term->value->data->prim.double_)
					   * 1.e6);
			break;
		case SOS_TYPE_FLOAT:
			value_term->value->type = SOS_TYPE_TIMESTAMP;
			value_term->value->data->prim.timestamp_.tv.tv_sec =
				(uint32_t)floor(value_term->value->data->prim.float_);
			value_term->value->data->prim.timestamp_.tv.tv_usec =
				(uint32_t)(value_term->value->data->prim.float_ -
					   floor(value_term->value->data->prim.float_)
					   * 1.e6);
			break;
		default:
			break;
		}
		break;
	default:
		/*
		 * Coerce the type of the value to the attribute
		 * type. This is necessary because all integer values
		 * in the SQL are signed while the attributes may be
		 * unsigned.
		 */
		value_term->value->type = sos_attr_type(attr_term->attr->attr);
		break;
	}

	assert(limits);
	switch (op) {
	case ASTT_LT:
	case ASTT_LE:
		if (NULL == limits->max_v || sos_value_cmp(value_term->value, limits->max_v) > 0)
			limits->max_v = value_term->value;
		break;
	case ASTT_EQ:
		if (NULL == limits->min_v || sos_value_cmp(value_term->value, limits->min_v) < 0)
			limits->min_v = value_term->value;
		if (NULL == limits->max_v || sos_value_cmp(value_term->value, limits->max_v) > 0)
			limits->max_v = value_term->value;
		break;
	case ASTT_GE:
	case ASTT_GT:
		if (NULL == limits->min_v || sos_value_cmp(value_term->value, limits->min_v) < 0)
			limits->min_v = value_term->value;
		break;
	case ASTT_NE:
	default:
		break;
	}
	return 0;
 type_err:
	snprintf(ast->error_msg, sizeof(ast->error_msg),
		 "The attribute %s with type %s does not match the constant of type %s",
		 attr_name, sos_value_type_name(attr_type),
		 sos_value_type_name(sos_value_type(value_term->value)));
	ast->result = ASTP_BAD_CONST_TYPE;
	return ast->result;
}

static struct ast_attr_entry_s
*attr_alloc(sos_attr_t sos_attr, struct ast_schema_entry_s *schema_e)
{
	struct ast_attr_entry_s *ae = calloc(1, sizeof(*ae));
	assert(ae);
	ae->src_attr = sos_attr;
	ae->min_join_idx = UINT32_MAX;
	ae->name = strdup(sos_attr_name(sos_attr));
	ae->schema = schema_e;
	return ae;
}

static int __resolve_sos_entities(struct ast *ast)
{
	struct ast_attr_entry_s *attr_e;
	struct ast_schema_entry_s *schema_e;
	sos_array_t join_list;
	ast_attr_entry_t join_attr_e;
	enum ast_parse_e err;
	struct ast_term *term;

	/* Resolve all the schema in the 'from' clause. */
	TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
		schema_e->schema = sos_schema_by_name(ast->sos, schema_e->name);
		if (!schema_e->schema) {
			ast->result = ASTP_BAD_SCHEMA_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The schema '%s' was not found in the container",
				 schema_e->name);
			return ASTP_BAD_SCHEMA_NAME;
		}
		int attr_id, attr_count = sos_schema_attr_count(schema_e->schema);
		for (attr_id = 0; attr_id < attr_count; attr_id++) {
			sos_attr_t sos_attr = sos_schema_attr_by_id(schema_e->schema, attr_id);
			if (SOS_TYPE_JOIN != sos_attr_type(sos_attr))
				continue;
			struct ast_attr_entry_s *ae = attr_alloc(sos_attr, schema_e);
			LIST_INSERT_HEAD(&schema_e->join_list, ae, join_link);
		}
	}

	/*
	 * Resolve all of the attributes in the 'select' clause.
	 * If '*' is present, use the schema directly from the list,
	 * otherwise, create a query-specific schema for the result.
	 */
	attr_e = TAILQ_FIRST(&ast->select_list);
	if (0 == strcmp(attr_e->name, "*")) {
		/* Replace the '*' with all the attributes from the schema */
		TAILQ_REMOVE(&ast->select_list, attr_e, link);
		free((void *)attr_e->name);
		free(attr_e);
		TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
			sos_attr_t attr;
			for (attr = sos_schema_attr_first(schema_e->schema);
			     attr; attr = sos_schema_attr_next(attr)) {
				if (sos_attr_type(attr) == SOS_TYPE_JOIN)
					continue;
				struct ast_term_attr *value_attr =
					calloc(1, sizeof(*value_attr));
				if (!value_attr) {
					ast_enomem(ast, 0);
					return ast->result;
				}
				if (select_attr_add(ast, sos_attr_name(attr), NULL,
						    value_attr, NULL)) {
					free(value_attr);
					return ast->result;
				}
			}
		}
	}
	/*
	 * Create a query specific result schema and attr_id map between
	 * the source and destination schema. This schema will include all
	 * of the attributes in the select clause plus the attribute elected
	 * for the iterator + all of the attributes in the join if that
	 * attribute is SOS_TYPE_JOIN.
	 */
	char res_schema_name[255];
	snprintf(res_schema_name, sizeof(res_schema_name), "query.%ld", ast->query_id);
	sos_schema_t res_schema = sos_schema_new(res_schema_name);

	TAILQ_FOREACH(attr_e, &ast->select_list, link) {
		char res_name[256];
		sos_type_t type;
		int rc;

		if (attr_e->expr) {
			strcpy(res_name, attr_e->name);
			type = ast_expr_type(attr_e->expr);
			goto add_res_attr;
		}

		/* Resolve the schema for this attribute */
		TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
			attr_e->src_attr = sos_schema_attr_by_name(schema_e->schema, attr_e->name);
			assert(attr_e->value_attr);
			attr_e->value_attr->attr = attr_e->src_attr;
			if (attr_e->src_attr) {
				attr_e->schema = schema_e;
				break;
			}
		}

		if (!attr_e->src_attr) {
			/* The attribute specified was not found in any schema */
			ast->result = ASTP_BAD_ATTR_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute was not found in any schema in the 'from' clause.",
				 attr_e->name);
			return ast->result;
		}
		if (attr_e->res_name) {
			snprintf(res_name, sizeof(res_name), "%s", attr_e->res_name);
		} else if (attr_e->op) {
			snprintf(res_name, sizeof(res_name), "%s_%s",
				 attr_e->op->key, attr_e->name);
		} else {
			snprintf(res_name, sizeof(res_name), "%s", attr_e->name);
		}
		if (sos_attr_type(attr_e->src_attr) == SOS_TYPE_JOIN) {
			ast->result = ASTP_BAD_ATTR_TYPE;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The JOIN attribute, '%s', is not allowed "
				 "in the select list.", attr_e->name);
			return ast->result;
		}
		type = sos_attr_type(attr_e->src_attr);
	add_res_attr:
		if (attr_e->expr)
			rc = sos_schema_attr_add(res_schema, res_name, SOS_TYPE_DOUBLE);
		else
			rc = sos_schema_attr_add(res_schema, res_name, type);

		if (rc && rc != EEXIST) {
			ast->result = ASTP_BAD_ATTR_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "Error %d encounted adding the attribute '%s' to the select list.",
				 rc, attr_e->name);
			return ast->result;
		}
		attr_e->res_attr = sos_schema_attr_by_name(res_schema, res_name);
	}
	ast->result_schema = res_schema;

	/*
	 * Resolve all of the attributes in the 'where' clause
	 */
	TAILQ_FOREACH(attr_e, &ast->where_list, link) {
		TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
			attr_e->src_attr = sos_schema_attr_by_name(schema_e->schema, attr_e->name);
			assert(attr_e->value_attr);
			attr_e->value_attr->attr = attr_e->src_attr;
			if (attr_e->src_attr) {
				attr_e->schema = schema_e;
				break;
			}
		}
		if (!attr_e->src_attr) {
			ast->result = ASTP_BAD_ATTR_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute was not found in any schema in the 'from' clause.",
				 attr_e->name);
			return ast->result;
		}
		if (SOS_TYPE_JOIN == sos_attr_type(attr_e->src_attr)) {
			ast->result = ASTP_BAD_ATTR_TYPE;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute is SOS_TYPE_JOIN and "
				 "cannot appear in the 'where' clause.",
				 attr_e->name);
			return ast->result;
		}
	}

	/*
	 * Resolve all of the attributes in the 'order_by' clause
	 */
	TAILQ_FOREACH(attr_e, &ast->index_list, link) {
		TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
			attr_e->src_attr =
				sos_schema_attr_by_name(schema_e->schema,
							attr_e->name);
			assert(attr_e->value_attr);
			attr_e->value_attr->attr = attr_e->src_attr;
			if (attr_e->src_attr) {
				attr_e->schema = schema_e;
				break;
			}
		}
		if (!attr_e->src_attr) {
			ast->result = ASTP_BAD_ATTR_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute was not found in any schema in the 'from' clause.",
				 attr_e->name);
			return ast->result;
		}
		/* Ensure the attribute is indexed */
		if (!sos_attr_index(attr_e->src_attr)) {
			ast->result = ASTP_ATTR_NOT_INDEXED;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute specified in the order_by clause is not indexed.",
				 attr_e->name);
			return ast->result;
		}
	}

	/*
	 * Resolve all of the attributes in the 'group_by' clause
	 */
	int group_count = 0;
	TAILQ_FOREACH(attr_e, &ast->group_list, link) {
		TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
			attr_e->src_attr =
				sos_schema_attr_by_name(schema_e->schema,
							attr_e->name);
			if (attr_e->src_attr) {
				attr_e->schema = schema_e;
				break;
			}
		}
		if (!attr_e->src_attr) {
			ast->result = ASTP_BAD_ATTR_NAME;
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "The '%s' attribute was not found in any "
				 "schema in the 'from' clause.",
				 attr_e->name);
			return ast->result;
		}
		group_count += 1;
	}
	/* Build the group composite key spec */
	ast->group_comp_key_spec = calloc(group_count, sizeof(struct sos_comp_key_spec));
	assert(ast->group_comp_key_spec);
	int group = 0;
	TAILQ_FOREACH(attr_e, &ast->group_list, link) {
		ast->group_comp_key_spec[group++].type = sos_attr_type(attr_e->src_attr);
	}

	struct ast_term_binop *binop;
	LIST_FOREACH(binop, &ast->binop_list, entry) {
		/* Update the attribute min/max values in the attr tree */
		if (binop->lhs->kind == ASTV_ATTR) {
			if (update_attr_limits(ast, binop->lhs, binop->rhs, binop->op))
				return ast->result;
		} else if (binop->rhs->kind == ASTV_ATTR) {
			if (update_attr_limits(ast, binop->rhs, binop->lhs, binop->op))
				return ast->result;
		}
	}
	/*
	 * Run through the attributes in the 'where' clause; compute the
	 * number of times attributes in the where clause appear in the join and
	 * the attribute that is closest to the front of the join.
	 */
	TAILQ_FOREACH(attr_e, &ast->where_list, link) {
		attr_e->min_join_idx = UINT32_MAX;
		LIST_FOREACH(join_attr_e, &attr_e->schema->join_list, join_link) {
			join_list = sos_attr_join_list(join_attr_e->src_attr);
			int join_idx, join_count = join_list->count;
			for (join_idx = 0; join_idx < join_count; join_idx++) {
				if (join_list->data.uint32_[join_idx]
				    == sos_attr_id(attr_e->src_attr)) {
					join_attr_e->rank += join_count - join_idx;
					/* If this join is preferred
					 * over ones previously found,
					 * replace it */
					if (join_idx < attr_e->min_join_idx) {
						attr_e->join_attr = attr_e->src_attr;
						attr_e->join_attr_idx = join_idx;
						attr_e->min_join_idx = join_idx;
					}
					break;
				}
			}
		}
	}

	struct ast_attr_entry_s *best_attr_e = TAILQ_FIRST(&ast->index_list);
	if (best_attr_e)
		goto create_iterator;

	/*
	 * Find the join index with the highest rank and use it to
	 * create the iterator
	 */
	TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
		struct ast_attr_entry_s *join_e;
		LIST_FOREACH(join_e, &schema_e->join_list, join_link) {
			if (!best_attr_e) {
				best_attr_e = join_e;
				continue;
			}
			if (join_e->rank > best_attr_e->rank)
				best_attr_e = join_e;
		}
	}
	if (best_attr_e)
		goto create_iterator;

	if (!TAILQ_EMPTY(&ast->where_list))
		goto process_where_list;

	TAILQ_FOREACH(schema_e, &ast->schema_list, link) {
		sos_attr_t a;

		/* Search for something named 'timestamp' */
		for (a = sos_schema_attr_first(schema_e->schema); a;
		     a = sos_schema_attr_next(a)) {
			if (!sos_attr_is_indexed(a))
				continue;
			if (0 == strcmp(sos_attr_name(a), "timestamp")) {
				best_attr_e = attr_alloc(a, schema_e);
				goto create_iterator;
			}
		}
		/* Search for something having the type TIMESTAMP */
		for (a = sos_schema_attr_first(schema_e->schema); a;
		     a = sos_schema_attr_next(a)) {
			if (!sos_attr_is_indexed(a))
				continue;
			if (sos_attr_type(a) == SOS_TYPE_TIMESTAMP) {
				best_attr_e = attr_alloc(a, schema_e);
				goto create_iterator;
			}
		}
		/* Pick the 1st indexed attribute in the schema */
		for (a = sos_schema_attr_first(schema_e->schema); a;
		     a = sos_schema_attr_next(a)) {
			if (!sos_attr_is_indexed(a))
				continue;
			best_attr_e = attr_alloc(a, schema_e);
			goto create_iterator;
		}
	}

	/* There are no indexed attributees in the schema, it cannot
	 * be queried */
	return ASTP_BAD_SCHEMA_NAME;

 process_where_list:
	/* Use the attribute attribute index that appears the
	 * most in the where clause */
	TAILQ_FOREACH(attr_e, &ast->where_list, link) {
		if (!sos_attr_is_indexed(attr_e->src_attr))
			continue;
		TAILQ_FOREACH(best_attr_e, &ast->where_list, link) {
			if (!sos_attr_is_indexed(attr_e->src_attr))
				continue;
			if (0 == strcmp(best_attr_e->name, attr_e->name))
				attr_e->rank += 1;
		}
	}
	best_attr_e = NULL;
	TAILQ_FOREACH(attr_e, &ast->where_list, link) {
		if (!sos_attr_is_indexed(attr_e->src_attr))
			continue;
		if (best_attr_e == NULL) {
			best_attr_e = attr_e;
			continue;
		}
		if (attr_e->rank > best_attr_e->rank)
			best_attr_e = attr_e;
	}

 create_iterator:
	if (!best_attr_e) {
		/* If there are no indices, or they can't be opened due to
		 * permissions errors, the best_attr_e will be NULL. This will
		 * result in a segfault. Check it here and return an error
		 * indicating that no suitable index could be found.
		 */
		return ENOENT;
	}
	/* Create the SOS iterator using the best attribute */
	ast->iter_attr_e = best_attr_e;
	ast->sos_iter = sos_attr_iter_new(best_attr_e->src_attr);
	if (!ast->sos_iter)
		return errno;
	ast->sos_iter_schema = sos_schema_by_name(ast->sos, best_attr_e->schema->name);
	if (SOS_TYPE_JOIN == sos_attr_type(best_attr_e->src_attr)) {
		/* Ensure all attributes in the join and the join attr are in
		 * the result schema */
		sos_array_t ja = sos_attr_join_list(best_attr_e->src_attr);
		char **join_list = calloc(ja->count, sizeof(char *));
		assert(join_list);
		int i, rc;
		ast->key_count = ja->count;
		for (i = 0; i < ja->count; i++) {
			sos_attr_t jaa = sos_schema_attr_by_id(ast->sos_iter_schema, ja->data.uint32_[i]);
			sos_attr_t resa = sos_schema_attr_by_name(res_schema, sos_attr_name(jaa));
			ast->succ_key[i] = AST_KEY_MORE;
			join_list[i] = (char *)sos_attr_name(jaa);
			TAILQ_FOREACH(attr_e, &ast->where_list, link) {
				if (0 == strcmp(attr_e->name, join_list[i])) {
					attr_e->join_attr_idx = i;
					/* Update the attribute limits */
					struct ast_attr_limits *limits;
					struct ods_rbn *rbn = ods_rbt_find(&ast->attr_tree, attr_e->name);
					assert(rbn);
					limits = container_of(rbn, struct ast_attr_limits, rbn);
					limits->join_idx = i;
					limits->join_attr = jaa;
					ast->key_limits[i] = limits;
				}
			}
			if (!resa) {
				attr_e = calloc(1, sizeof(*attr_e));
				attr_e->name = strdup(sos_attr_name(jaa));
				attr_e->src_attr = jaa;
				int rc = sos_schema_attr_add(res_schema, sos_attr_name(jaa), sos_attr_type(jaa),
								sos_attr_size(jaa), NULL);
				attr_e->res_attr = sos_schema_attr_by_name(res_schema, sos_attr_name(jaa));
				TAILQ_INSERT_TAIL(&ast->select_list, attr_e, link);
				assert(0 == rc);
			}
		}
		rc = sos_schema_attr_add(res_schema,
					sos_attr_name(best_attr_e->src_attr),
					SOS_TYPE_JOIN,
					ja->count, join_list
					);
		attr_e = calloc(1, sizeof(*attr_e));
		attr_e->name = strdup(sos_attr_name(best_attr_e->src_attr));
		attr_e->src_attr = best_attr_e->src_attr;
		attr_e->res_attr = sos_schema_attr_by_name(res_schema, sos_attr_name(best_attr_e->src_attr));
		TAILQ_INSERT_TAIL(&ast->select_list, attr_e, link);
		assert(0 == rc);
		free(join_list);
	} else {
		ast->key_count = 1;
		ast->succ_key[0] = AST_KEY_MORE;
		ast->key_limits[0] = NULL;
		TAILQ_FOREACH(attr_e, &ast->where_list, link) {
			if (0 == strcmp(attr_e->name,best_attr_e->name)) {
				/* Update the attribute limits */
				struct ast_attr_limits *limits;
				struct ods_rbn *rbn = ods_rbt_find(&ast->attr_tree, attr_e->name);
				assert(rbn);
				limits = container_of(rbn, struct ast_attr_limits, rbn);
				ast->key_limits[0] = limits;
			}
		}
		/* Ensure that best_attr is in the result schema */
		sos_attr_t res_a = sos_schema_attr_by_name(res_schema, best_attr_e->name);
		if (!res_a) {
			sos_schema_attr_add(res_schema,
					sos_attr_name(best_attr_e->src_attr),
					sos_attr_type(best_attr_e->src_attr),
					sos_attr_size(best_attr_e->src_attr),
					NULL
					);
			attr_e = calloc(1, sizeof(*attr_e));
			attr_e->name = strdup(sos_attr_name(best_attr_e->src_attr));
			attr_e->src_attr = best_attr_e->src_attr;
			attr_e->res_attr = sos_schema_attr_by_name(res_schema, sos_attr_name(best_attr_e->src_attr));
			TAILQ_INSERT_TAIL(&ast->select_list, attr_e, link);
		}
	}
	ast->sos_iter_schema = sos_schema_by_name(ast->sos, best_attr_e->schema->name);
	return 0;
}

/*
 * Translate a parsed DSOS/QL query (struct dsql_query, see dsql_ast.h)
 * into the ast_term trees and attribute lists used to plan and
 * evaluate the query. Syntax is checked by dsql_parse(); the code
 * below checks what the evaluator supports and resolves nothing
 * against the container, that is done by __resolve_sos_entities().
 */
struct ast_xlate {
	struct ast *ast;
	const char *text;	/* query text, for error positions */
};

/* Convert a 1-based line/column to an offset in the query text */
static int loc_offset(const char *text, int line, int column)
{
	int off = 0;

	if (!text)
		/* A query received in its parsed form has no text */
		return column > 1 ? column - 1 : 0;

	while (line > 1 && text[off] != '\0') {
		if (text[off] == '\n')
			line--;
		off++;
	}
	if (column > 1)
		off += column - 1;
	return off;
}

static void ast_error(struct ast_xlate *x, enum ast_parse_e err,
		      const struct dsql_loc *loc, const char *fmt, ...)
	__attribute__ ((format (printf, 4, 5)));
static void ast_error(struct ast_xlate *x, enum ast_parse_e err,
		      const struct dsql_loc *loc, const char *fmt, ...)
{
	struct ast *ast = x->ast;
	va_list ap;
	int len;

	if (ast->result)
		return;		/* keep the first error */
	ast->result = err;
	va_start(ap, fmt);
	len = vsnprintf(ast->error_msg, sizeof(ast->error_msg), fmt, ap);
	va_end(ap);
	if (loc) {
		ast->pos = loc_offset(x->text, loc->first_line,
				      loc->first_column);
		if (len >= 0 && len < sizeof(ast->error_msg))
			snprintf(&ast->error_msg[len],
				 sizeof(ast->error_msg) - len,
				 " at line %d, column %d.",
				 loc->first_line, loc->first_column);
	} else {
		ast->pos = 0;
	}
}

static struct ast_term *term_alloc(struct ast_xlate *x,
				   enum ast_value_kind_e kind,
				   const struct dsql_loc *loc)
{
	struct ast_term *term = calloc(1, sizeof(*term));
	if (!term) {
		ast_enomem(x->ast, 0);
		return NULL;
	}
	term->kind = kind;
	switch (kind) {
	case ASTV_ATTR:
		term->attr = calloc(1, sizeof(*term->attr));
		if (!term->attr)
			goto enomem;
		break;
	case ASTV_BINOP:
	case ASTV_EXPR:
		term->binop = calloc(1, sizeof(*term->binop));
		if (!term->binop)
			goto enomem;
		break;
	case ASTV_CONST:
		break;
	}
	return term;
 enomem:
	free(term);
	ast_enomem(x->ast, 0);
	return NULL;
}

static struct ast_term *const_term(struct ast_xlate *x,
				   const struct dsql_node *n, int in_select)
{
	struct ast_term *term = term_alloc(x, ASTV_CONST, &n->loc);
	if (!term)
		return NULL;
	switch (n->kind) {
	case DSQL_N_INT:
		/*
		 * Arithmetic in the select list is done in double,
		 * comparisons in the where clause keep the integer and
		 * update_attr_limits() casts it to the attribute type.
		 */
		if (in_select)
			term->value = sos_value_init_const(&term->value_,
							   SOS_TYPE_DOUBLE,
							   (double)n->ival);
		else
			term->value = sos_value_init_const(&term->value_,
							   SOS_TYPE_INT64,
							   n->ival);
		break;
	case DSQL_N_FLOAT:
		term->value = sos_value_init_const(&term->value_,
						   SOS_TYPE_DOUBLE, n->fval);
		break;
	case DSQL_N_STRING:
		term->value = sos_value_init_const(&term->value_,
						   SOS_TYPE_CHAR_ARRAY,
						   n->str, (int)strlen(n->str));
		break;
	default:
		assert(0 == "not a constant");
	}
	return term;
}

/*
 * Add an attribute referenced in the where clause to the where_list
 */
static int where_attr_add(struct ast *ast, const char *name,
			  struct ast_term_attr *value_attr)
{
	ast_attr_entry_t ae = calloc(1, sizeof *ae);
	if (!ae)
		goto enomem;
	ae->name = strdup(name);
	if (!ae->name)
		goto enomem;
	ae->value_attr = value_attr;
	ae->rank = 0;
	ae->join_attr_idx = -1;
	value_attr->entry = ae;
	TAILQ_INSERT_TAIL(&ast->where_list, ae, link);
	return 0;
 enomem:
	free(ae);
	ast_enomem(ast, 0);
	return ast->result;
}

/*
 * Add an entry to the select_list. If expr is NULL, the entry copies
 * (or, with 'op', aggregates) the source attribute 'name'. Otherwise
 * the entry is a result column named 'name' whose value is 'expr'.
 */
static int select_attr_add(struct ast *ast, const char *name,
			   struct ast_operator_s *op,
			   struct ast_term_attr *value_attr,
			   struct ast_term *expr)
{
	ast_attr_entry_t ae = calloc(1, sizeof *ae);
	if (!ae)
		goto enomem;
	ae->name = strdup(name);
	if (!ae->name)
		goto enomem;
	ae->op = op;
	ae->value_attr = value_attr;
	ae->expr = expr;
	ae->rank = 0;
	ae->join_attr_idx = -1;
	value_attr->entry = ae;
	TAILQ_INSERT_TAIL(&ast->select_list, ae, link);
	return 0;
 enomem:
	free(ae);
	ast_enomem(ast, 0);
	return ast->result;
}

static struct ast_operator_s *op_find(const char *name)
{
	return bsearch(name, operators,
		       sizeof(operators) / sizeof(operators[0]),
		       sizeof(struct ast_operator_s), op_comparator);
}

static enum ast_token_e xlate_op(enum dsql_op op)
{
	switch (op) {
	case DSQL_OP_ADD:	return ASTT_ADD;
	case DSQL_OP_SUB:	return ASTT_SUB;
	case DSQL_OP_MUL:	return ASTT_ASTERISK;
	case DSQL_OP_DIV:	return ASTT_DIV;
	case DSQL_OP_LT:	return ASTT_LT;
	case DSQL_OP_LE:	return ASTT_LE;
	case DSQL_OP_EQ:	return ASTT_EQ;
	case DSQL_OP_GE:	return ASTT_GE;
	case DSQL_OP_GT:	return ASTT_GT;
	case DSQL_OP_NE:	return ASTT_NE;
	case DSQL_OP_AND:	return ASTT_AND;
	case DSQL_OP_OR:	return ASTT_OR;
	case DSQL_OP_NOT:	return ASTT_NOT;
	case DSQL_OP_NEG:	break;
	}
	return ASTT_ERR;
}

/* The comparison that holds when the operands are swapped */
static enum ast_token_e mirror_op(enum ast_token_e op)
{
	switch (op) {
	case ASTT_LT:	return ASTT_GT;
	case ASTT_LE:	return ASTT_GE;
	case ASTT_GE:	return ASTT_LE;
	case ASTT_GT:	return ASTT_LT;
	default:	return op;
	}
}

/*
 * A value in the select list: attributes, aggregates such as
 * avg(x), numeric constants and arithmetic on them. Every attribute
 * reached adds an entry to the select_list so that it is resolved.
 */
static struct ast_term *select_value(struct ast_xlate *x,
				     const struct dsql_node *n)
{
	struct ast_operator_s *op = NULL;
	struct ast_term *term, *lhs, *rhs;
	const char *name;

	switch (n->kind) {
	case DSQL_N_INT:
	case DSQL_N_FLOAT:
		return const_term(x, n, 1);
	case DSQL_N_STRING:
		ast_error(x, ASTP_BAD_CONST_TYPE, &n->loc,
			  "The string '%s' is not allowed in the select list",
			  n->str);
		return NULL;
	case DSQL_N_NAME:
		name = n->str;
		goto attr;
	case DSQL_N_CALL:
		op = op_find(n->call.name);
		if (!op) {
			ast_error(x, ASTP_BAD_OP_NAME, &n->loc,
				  "Unknown function '%s'", n->call.name);
			return NULL;
		}
		if (n->call.argc != 1 || n->call.args->kind != DSQL_N_NAME) {
			ast_error(x, ASTP_SYNTAX, &n->loc,
				  "The function '%s' takes one attribute name",
				  n->call.name);
			return NULL;
		}
		name = n->call.args->str;
		goto attr;
	case DSQL_N_UNOP:
		if (n->unop.op != DSQL_OP_NEG)
			break;
		/* -x is computed as 0 - x */
		term = term_alloc(x, ASTV_EXPR, &n->loc);
		if (!term)
			return NULL;
		lhs = term_alloc(x, ASTV_CONST, &n->loc);
		rhs = select_value(x, n->unop.operand);
		if (!lhs || !rhs) {
			free(lhs);
			ast_term_destroy(x->ast, rhs);
			ast_term_destroy(x->ast, term);
			return NULL;
		}
		lhs->value = sos_value_init_const(&lhs->value_,
						  SOS_TYPE_DOUBLE, 0.0);
		term->expr->lhs = lhs;
		term->expr->op = ASTT_SUB;
		term->expr->rhs = rhs;
		return term;
	case DSQL_N_BINOP:
		switch (n->binop.op) {
		case DSQL_OP_ADD:
		case DSQL_OP_SUB:
		case DSQL_OP_MUL:
		case DSQL_OP_DIV:
			break;
		default:
			goto bad;
		}
		term = term_alloc(x, ASTV_EXPR, &n->loc);
		if (!term)
			return NULL;
		term->expr->op = xlate_op(n->binop.op);
		term->expr->lhs = select_value(x, n->binop.lhs);
		if (term->expr->lhs)
			term->expr->rhs = select_value(x, n->binop.rhs);
		if (!term->expr->rhs) {
			ast_term_destroy(x->ast, term);
			return NULL;
		}
		return term;
	default:
		break;
	}
 bad:
	ast_error(x, ASTP_SYNTAX, &n->loc,
		  "Unsupported expression in the select list");
	return NULL;
 attr:
	term = term_alloc(x, ASTV_ATTR, &n->loc);
	if (!term)
		return NULL;
	if (select_attr_add(x->ast, name, op, term->attr, NULL)) {
		free(term->attr);
		free(term);
		return NULL;
	}
	return term;
}

/*
 * Append s to the column name in buf, replacing the characters that
 * are not allowed in an attribute name the same way the hand-written
 * parser did.
 */
static void name_cat(char *buf, size_t size, const char *s)
{
	size_t len = strlen(buf);

	for (; *s && len + 4 < size; s++) {
		const char *r = NULL;
		switch (*s) {
		case '(': case ')': case '$': case '#': case '.': case '%':
			r = "_";
			break;
		case '/':
			r = "DIV";
			break;
		case '*':
			r = "MUL";
			break;
		case '+':
			r = "ADD";
			break;
		case '-':
			r = "SUB";
			break;
		default:
			if (isspace(*s))
				r = "_";
			break;
		}
		if (r) {
			strcpy(&buf[len], r);
			len += strlen(r);
		} else {
			buf[len++] = *s;
			buf[len] = '\0';
		}
	}
}

/*
 * The default column name of a select list expression, e.g. 'x',
 * 'avg_x_' for avg(x) and '_x_ADD_y_' for (x + y), the names the
 * hand-written parser derived from the text of the expression.
 */
static void expr_name(char *buf, size_t size, const struct dsql_node *n)
{
	const struct dsql_node *a;
	char num[64];

	switch (n->kind) {
	case DSQL_N_INT:
		snprintf(num, sizeof(num), "%" PRId64, n->ival);
		name_cat(buf, size, num);
		break;
	case DSQL_N_FLOAT:
		snprintf(num, sizeof(num), "%g", n->fval);
		name_cat(buf, size, num);
		break;
	case DSQL_N_STRING:
	case DSQL_N_NAME:
		name_cat(buf, size, n->str);
		break;
	case DSQL_N_STAR:
		name_cat(buf, size, "*");
		break;
	case DSQL_N_CALL:
		name_cat(buf, size, n->call.name);
		name_cat(buf, size, "(");
		for (a = n->call.args; a; a = a->next) {
			expr_name(buf, size, a);
			if (a->next)
				name_cat(buf, size, ",");
		}
		name_cat(buf, size, ")");
		break;
	case DSQL_N_UNOP:
		/* Only negation reaches here, the rest are boolean */
		name_cat(buf, size, "-");
		expr_name(buf, size, n->unop.operand);
		break;
	case DSQL_N_BINOP:
		name_cat(buf, size, "(");
		expr_name(buf, size, n->binop.lhs);
		name_cat(buf, size, " ");
		name_cat(buf, size, dsql_op_str(n->binop.op));
		name_cat(buf, size, " ");
		expr_name(buf, size, n->binop.rhs);
		name_cat(buf, size, ")");
		break;
	}
}

static int xlate_select(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;
	const struct dsql_select_item *si;
	struct ast_term_attr *value_attr;
	struct ast_term *expr;
	char name[256];

	for (si = q->select; si; si = si->next) {
		value_attr = calloc(1, sizeof(*value_attr));
		if (!value_attr) {
			ast_enomem(ast, 0);
			return ast->result;
		}
		if (si->expr->kind == DSQL_N_STAR) {
			/* Expanded by __resolve_sos_entities() */
			if (select_attr_add(ast, "*", NULL, value_attr, NULL))
				goto err;
			continue;
		}
		expr = select_value(x, si->expr);
		if (!expr)
			goto err;
		if (expr->kind == ASTV_ATTR) {
			/*
			 * An attribute or an aggregate such as avg(x):
			 * the entry select_value() added is the result
			 * column, named by the alias if there is one.
			 */
			ast_attr_entry_t ae = expr->attr->entry;
			free(value_attr);
			free(expr);	/* ae->value_attr is still in use */
			if (si->alias) {
				ae->res_name = strdup(si->alias);
				if (!ae->res_name) {
					ast_enomem(ast, 0);
					return ast->result;
				}
			}
			continue;
		}
		if (si->alias) {
			snprintf(name, sizeof(name), "%s", si->alias);
		} else {
			name[0] = '\0';
			expr_name(name, sizeof(name), si->expr);
		}
		if (select_attr_add(ast, name, NULL, value_attr, expr)) {
			ast_term_destroy(ast, expr);
			goto err;
		}
	}
	return 0;
 err:
	free(value_attr);
	return ast->result;
}

/* An operand of a comparison in the where clause */
static struct ast_term *where_value(struct ast_xlate *x,
				    const struct dsql_node *n)
{
	struct ast_term *term;

	switch (n->kind) {
	case DSQL_N_INT:
	case DSQL_N_FLOAT:
	case DSQL_N_STRING:
		return const_term(x, n, 0);
	case DSQL_N_NAME:
		term = term_alloc(x, ASTV_ATTR, &n->loc);
		if (!term)
			return NULL;
		if (where_attr_add(x->ast, n->str, term->attr)) {
			free(term->attr);
			free(term);
			return NULL;
		}
		return term;
	default:
		ast_error(x, ASTP_SYNTAX, &n->loc,
			  "A comparison in the where clause must be between "
			  "an attribute and a constant or another attribute");
		return NULL;
	}
}

static struct ast_term *where_cond(struct ast_xlate *x,
				   const struct dsql_node *n)
{
	struct ast *ast = x->ast;
	struct ast_term *term, *lhs = NULL, *rhs = NULL;
	enum ast_token_e op;

	if (n->kind == DSQL_N_UNOP && n->unop.op == DSQL_OP_NOT) {
		/*
		 * The evaluator's NOT is binary, 'lhs and not rhs', so
		 * 'not x' is 'true and not x'
		 */
		lhs = term_alloc(x, ASTV_CONST, &n->loc);
		if (!lhs)
			return NULL;
		lhs->value = sos_value_init_const(&lhs->value_,
						  SOS_TYPE_INT32, 1);
		rhs = where_cond(x, n->unop.operand);
		op = ASTT_NOT;
	} else if (n->kind == DSQL_N_BINOP
		   && (n->binop.op == DSQL_OP_AND
		       || n->binop.op == DSQL_OP_OR)) {
		lhs = where_cond(x, n->binop.lhs);
		if (lhs)
			rhs = where_cond(x, n->binop.rhs);
		op = xlate_op(n->binop.op);
	} else if (n->kind == DSQL_N_BINOP
		   && n->binop.op >= DSQL_OP_LT
		   && n->binop.op <= DSQL_OP_NE) {
		lhs = where_value(x, n->binop.lhs);
		if (lhs)
			rhs = where_value(x, n->binop.rhs);
		op = xlate_op(n->binop.op);
		if (lhs && lhs->kind == ASTV_CONST
		    && lhs->value->type == SOS_TYPE_CHAR_ARRAY
		    && rhs && rhs->kind == ASTV_CONST) {
			ast_error(x, ASTP_SYNTAX, &n->binop.lhs->loc,
				  "Attribute names (\"%s\") should not be "
				  "quoted strings.", n->binop.lhs->str);
			goto err;
		}
		/* Keep the attribute on the left, e.g. 5 < x is x > 5 */
		if (lhs && rhs && lhs->kind == ASTV_CONST
		    && rhs->kind == ASTV_ATTR) {
			term = lhs;
			lhs = rhs;
			rhs = term;
			op = mirror_op(op);
		}
	} else {
		ast_error(x, ASTP_SYNTAX, &n->loc,
			  "Expected a comparison in the where clause");
		return NULL;
	}
	if (!lhs || !rhs)
		goto err;
	term = term_alloc(x, ASTV_BINOP, &n->loc);
	if (!term)
		goto err;
	term->binop->lhs = lhs;
	term->binop->op = op;
	term->binop->rhs = rhs;
	LIST_INSERT_HEAD(&ast->binop_list, term->binop, entry);
	return term;
 err:
	ast_term_destroy(ast, lhs);
	ast_term_destroy(ast, rhs);
	return NULL;
}

static int xlate_from(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;
	const struct dsql_ident *id;

	for (id = q->from; id; id = id->next) {
		struct ast_schema_entry_s *se = calloc(1, sizeof *se);
		if (!se || !(se->name = strdup(id->name))) {
			free(se);
			ast_enomem(ast, 0);
			return ast->result;
		}
		LIST_INIT(&se->join_list);
		TAILQ_INSERT_TAIL(&ast->schema_list, se, link);
	}
	return 0;
}

static int xlate_group_by(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;
	const struct dsql_ident *id;

	for (id = q->group_by; id; id = id->next) {
		struct ast_attr_entry_s *ae = calloc(1, sizeof *ae);
		if (!ae || !(ae->name = strdup(id->name))) {
			free(ae);
			ast_enomem(ast, 0);
			return ast->result;
		}
		TAILQ_INSERT_TAIL(&ast->group_list, ae, link);
	}
	ods_rbt_init(&ast->group_tree, group_cmp, ast);
	ast->group_cmp = (struct ods_idx_comparator *)
		load_library("COMPOUND", "key", "get");
	if (!ast->group_cmp) {
		ast_error(x, ASTP_ERROR, NULL,
			  "The COMPOUND key library could not be loaded");
		return ast->result;
	}
	return 0;
}

static int xlate_order_by(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;
	struct ast_term_attr *value_attr;
	ast_attr_entry_t ae;

	value_attr = calloc(1, sizeof(*value_attr));
	ae = calloc(1, sizeof *ae);
	if (!value_attr || !ae || !(ae->name = strdup(q->order_by->name))) {
		free(value_attr);
		free(ae);
		ast_enomem(ast, 0);
		return ast->result;
	}
	ae->value_attr = value_attr;
	ae->rank = 0;
	ae->join_attr_idx = -1;
	value_attr->entry = ae;
	TAILQ_INSERT_TAIL(&ast->index_list, ae, link);
	return 0;
}

static int ast_xlate_query(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;

	if (xlate_from(x, q))
		return ast->result;
	if (xlate_select(x, q))
		return ast->result;
	if (q->where) {
		ast->where = where_cond(x, q->where);
		if (!ast->where)
			return ast->result;
	}
	if (q->group_by && xlate_group_by(x, q))
		return ast->result;
	if (q->order_by && xlate_order_by(x, q))
		return ast->result;
	if (q->has_limit) {
		if (q->limit > INT_MAX) {
			ast_error(x, ASTP_ERROR, NULL,
				  "The limit result count must be <= %d",
				  INT_MAX);
			return ast->result;
		}
		ast->result_limit = (int)q->limit;
	}
	if (q->has_resample) {
		ast->bin_width = q->resample;
		ods_rbt_init(&ast->bin_tree, bin_cmp, ast);
	}
	return 0;
}

static int __ast_parse_query(struct ast_xlate *x, const struct dsql_query *q)
{
	struct ast *ast = x->ast;
	int rc;

	if (ast_xlate_query(x, q))
		return ast->result;

	/* The parse was valid, resolve any SOS attributes */
	rc = __resolve_sos_entities(ast);
	if (rc && !ast->result) {
		ast->result = rc;
		if (!ast->error_msg[0])
			snprintf(ast->error_msg, sizeof(ast->error_msg),
				 "No usable index was found for the query");
	}
	return ast->result;
}

/*
 * select <select-clause> from <from-clause> where <where-clause> order_by <order-by-clause>
 *
 * The <select-clause> is a comma-separated list of attributes from the schema in the <from-clause>
 * The <from-clause> specifies the schema from which attributes are gathered.
 * The <where-clause> specifies the conditions under which the object data is returned in the result.
 * The <order-by> specifies the name of the attribute (must be indexed) used to order data
 *
 * The text is parsed by dsql_parse() (dsql_parse.y) and the resulting
 * struct dsql_query is translated into this AST.
 */
int ast_parse(struct ast *ast, char *expr)
{
	struct ast_xlate x = { .ast = ast, .text = expr };
	struct dsql_query *q;
	struct dsql_error err;
	int rc;

	ast->pos = 0;
	ast->error_msg[0] = '\0';
	ast->result = 0;

	q = dsql_parse(expr, &err);
	if (!q) {
		if (errno == ENOMEM) {
			ast_enomem(ast, 0);
		} else {
			ast_error(&x, ASTP_SYNTAX, &err.loc, "%s", err.msg);
		}
		return ast->result;
	}
	rc = __ast_parse_query(&x, q);
	dsql_query_free(q);
	return rc;
}

/*
 * Translate a query already parsed by dsql_parse(), e.g. one received
 * over RPC and rebuilt with dsql_query_decode(), and resolve it
 * against the container. The query is not modified or freed.
 */
int ast_parse_query(struct ast *ast, const struct dsql_query *q)
{
	struct ast_xlate x = { .ast = ast, .text = NULL };

	ast->pos = 0;
	ast->error_msg[0] = '\0';
	ast->result = 0;
	return __ast_parse_query(&x, q);
}

/*
 * Determine if given the iterator key and the assumption that the
 * keys are in ascending order, if it is possible that there is
 * another match in the index.
 */

static sos_value_t ast_term_visit(struct ast *ast, struct ast_term *term, sos_obj_t obj)
{
	sos_value_t lhs, rhs;
	int true_n_false;
	if (term->kind != ASTV_BINOP) {
		if (term->kind == ASTV_ATTR) {
			term->value =
				sos_value_init(&term->value_,
					       obj, term->attr->attr);
		}
		return term->value;
	}

	lhs = ast_term_visit(ast, term->binop->lhs, obj);
	switch (term->binop->op) {
	case ASTT_OR:
		if (sos_value_true(lhs)) {
			if (lhs->obj)
				sos_value_put(lhs);
			return sos_value_init_const(&term->value_, SOS_TYPE_INT32, (1 == 1));
		}
		rhs = ast_term_visit(ast, term->binop->rhs, obj);
		true_n_false = sos_value_true(rhs);
		if (rhs->obj)
			sos_value_put(rhs);
		return sos_value_init_const(&term->value_, SOS_TYPE_INT32, true_n_false);
	case ASTT_AND:
		if (!sos_value_true(lhs)) {
			if (lhs->obj)
				sos_value_put(lhs);
			return sos_value_init_const(&term->value_, SOS_TYPE_INT32, 0);
		}
		rhs = ast_term_visit(ast, term->binop->rhs, obj);
		true_n_false = sos_value_true(rhs);
		if (rhs->obj)
			sos_value_put(rhs);
		return sos_value_init_const(&term->value_, SOS_TYPE_INT32, true_n_false);
	case ASTT_NOT:
		if (!sos_value_true(lhs)) {
			if (lhs->obj)
				sos_value_put(lhs);
			return sos_value_init_const(&term->value_, SOS_TYPE_INT32, 0);
		}
		rhs = ast_term_visit(ast, term->binop->rhs, obj);
		true_n_false = sos_value_true(rhs);
		if (rhs->obj)
			sos_value_put(rhs);
		return sos_value_init_const(&term->value_, SOS_TYPE_INT32, !true_n_false);
	default:
		rhs = ast_term_visit(ast, term->binop->rhs, obj);
		break;
	}

	/* If the lhs and rhs are 'strings', normalize the '\0' */
	if (SOS_TYPE_STRING == lhs->type) {
		if (lhs->obj) {
			char *s = sos_array_data(lhs, char_);
			size_t slen = sos_array_count(lhs);
			if (slen && s[slen-1] != '\0' && NULL == rhs->obj) {
				size_t tlen = sos_array_count(rhs);
				char *t = sos_array_data(rhs, char_);
				if (tlen && t[tlen-1] == '\0')
					rhs->data->array.count -= 1;
			}
		}
	}
	int rc = sos_value_cmp(lhs, rhs);
	if (lhs->obj)
		sos_value_put(lhs);
	if (rhs->obj)
		sos_value_put(rhs);
	switch (term->binop->op) {
	case ASTT_LT:
		rc = (rc < 0);
		break;
	case ASTT_LE:
		rc = (rc <= 0);
		break;
	case ASTT_EQ:
		rc = (rc == 0);
		break;
	case ASTT_GE:
		rc = (rc >= 0);
		break;
	case ASTT_GT:
		rc = (rc > 0);
		break;
	case ASTT_NE:
		rc = (rc != 0);
		break;
	case ASTT_AND:
		rc = (sos_value_true(lhs) && sos_value_true(rhs));
		break;
	case ASTT_OR:
		rc = (sos_value_true(lhs) || sos_value_true(rhs));
		break;
	case ASTT_NOT:
		rc = (sos_value_true(rhs) && !sos_value_true(rhs));
		break;
	default:
		assert(0 == "Invalid comparator");
	}
	term->value = sos_value_init_const(
					   &term->value_,
					   SOS_TYPE_INT32,
					   rc);
	return term->value;
}

/*
 * Run through the attributes check if the where condition could
 * possibly match
 */
static int limit_check(struct ast *ast, sos_obj_t obj)
{
	int idx;
	struct ast_attr_limits *limits;
	struct sos_value_s v_;
	sos_value_t v;
	sos_attr_t attr;

	for (idx = 0; idx < ast->key_count; idx++) {
		limits = ast->key_limits[idx];
		if (!limits)
			continue;
		if (limits->max_v) {
			v = sos_value_init(&v_, obj, limits->attr);
			assert(v);
			int rc = sos_value_cmp(v, limits->max_v);
			if (rc >= 0) {
				if (rc == 0) {
					ast->succ_key[idx] = AST_KEY_MAX;
				} else if (idx == 0) {
					ast->succ_key[idx] = AST_KEY_NONE;
				} else if (ast->succ_key[idx-1] != AST_KEY_MORE) {
					ast->succ_key[idx] = AST_KEY_NONE;
				}
			}
			sos_value_put(v);
		} else {
			ast->succ_key[idx] = AST_KEY_MORE;
		}
	}
	for (idx = 0; idx < ast->key_count; idx++) {
		if (ast->succ_key[idx] == AST_KEY_NONE)
			return 1;
	}
	return 0;
}

/*
 * All components of the key except the last one should be
 * between min and max
 */
enum ast_eval_e ast_eval_limits(struct ast *ast, sos_obj_t obj)
{
	int idx, rc;
	struct ast_attr_limits *limits;
	struct sos_value_s v_;
	sos_value_t v;
	sos_attr_t attr;

	for (idx = 0; idx < ast->key_count; idx++) {
		limits = ast->key_limits[idx];
		if (!limits) {
			/* All but the last key must have limits or we can't
			 * check the object */
			if (idx < ast->key_count - 1)
				return AST_EVAL_MATCH;
			else
				continue;
		}
		assert(limits->join_idx == idx);
		v = sos_value_init(&v_, obj, limits->attr);
		assert(v);

		if (limits->min_v) {
			rc = sos_value_cmp(v, limits->min_v);
			if (rc < 0 && idx < ast->key_count - 1)
				return AST_EVAL_NOMATCH;
		}
		if (limits->max_v) {
			rc = sos_value_cmp(v, limits->max_v);
			if (rc > 0)
				return AST_EVAL_NOMATCH;
		}
	}
	return AST_EVAL_MATCH;
}

double to_double(sos_value_t v)
{
	switch (v->type) {
	case SOS_TYPE_INT16:
		return (double)v->data->prim.int16_;
	case SOS_TYPE_INT32:
		return (double)v->data->prim.int32_;
	case SOS_TYPE_INT64:
		return (double)v->data->prim.int64_;
	case SOS_TYPE_UINT16:
		return (double)v->data->prim.uint16_;
	case SOS_TYPE_UINT32:
		return (double)v->data->prim.uint32_;
	case SOS_TYPE_UINT64:
		return (double)v->data->prim.uint64_;
	case SOS_TYPE_FLOAT:
		return (double)v->data->prim.float_;
	case SOS_TYPE_DOUBLE:
		return (double)v->data->prim.double_;
	case SOS_TYPE_LONG_DOUBLE:
		return v->data->prim.long_double_;
	default:
		assert(0 == "Cannot cast to double");
	}
}


void add_op(struct ast *ast,
	    sos_type_t type, sos_value_t lhs, sos_value_t rhs,
	    sos_value_t res)
{
	double l, r;
	l = to_double(lhs);
	r = to_double(rhs);
	res->type = SOS_TYPE_DOUBLE;
	res->data->prim.double_ = l + r;
	return;
}

void sub_op(struct ast *ast,
	    sos_type_t type, sos_value_t lhs, sos_value_t rhs,
	    sos_value_t res)
{
	double l, r;
	l = to_double(lhs);
	r = to_double(rhs);
	res->type = SOS_TYPE_DOUBLE;
	res->data->prim.double_ = l - r;
	return;
}

void mul_op(struct ast *ast,
	    sos_type_t type, sos_value_t lhs, sos_value_t rhs,
	    sos_value_t res)
{
	double l, r;
	l = to_double(lhs);
	r = to_double(rhs);
	res->type = SOS_TYPE_DOUBLE;
	res->data->prim.double_ = l * r;
	return;
}

void div_op(struct ast *ast,
	    sos_type_t type, sos_value_t lhs, sos_value_t rhs,
	    sos_value_t res)
{
	double l, r;
	l = to_double(lhs);
	r = to_double(rhs);
	res->type = SOS_TYPE_DOUBLE;
	res->data->prim.double_ = l / r;
	return;
}

sos_type_t ast_expr_type(struct ast_term *expr)
{
	switch (expr->kind) {
	case ASTV_ATTR:
		return sos_attr_type(expr->attr->attr);
	case ASTV_EXPR:
	case ASTV_BINOP:
		return ast_expr_type(expr->expr->lhs);
	case ASTV_CONST:
		/* Constants in the select list are doubles */
		return SOS_TYPE_DOUBLE;
	}
	assert(0 == "Invalid expression op");
}

static void cast_attr_value(sos_value_t cast, sos_value_t value, sos_attr_t attr)
{
	switch (sos_attr_type(attr)) {
	case SOS_TYPE_INT16:
		cast->data->prim.double_ = (double)value->data->prim.int16_;
		break;
	case SOS_TYPE_UINT16:
		cast->data->prim.double_ = (double)value->data->prim.uint16_;
		break;
	case SOS_TYPE_INT32:
		cast->data->prim.double_ = (double)value->data->prim.int32_;
		break;
	case SOS_TYPE_UINT32:
		cast->data->prim.double_ = (double)value->data->prim.uint32_;
		break;
	case SOS_TYPE_INT64:
		cast->data->prim.double_ = (double)value->data->prim.int64_;
		break;
	case SOS_TYPE_UINT64:
		cast->data->prim.double_ = (double)value->data->prim.uint64_;
		break;
	case SOS_TYPE_FLOAT:
		cast->data->prim.double_ = (double)value->data->prim.float_;
		break;
	case SOS_TYPE_DOUBLE:
		cast->data->prim.double_ = (double)value->data->prim.double_;
		break;
	case SOS_TYPE_TIMESTAMP:
		cast->data->prim.double_ = (double)value->data->prim.uint64_;
		break;
	case SOS_TYPE_LONG_DOUBLE:
	default:
		assert(0);
	}
}

sos_value_t ast_expr_eval(struct ast *ast, struct ast_term *term,
			  sos_value_t result, sos_type_t *type,
			  sos_obj_t obj)
{
	SOS_VALUE(lhs);
	SOS_VALUE(rhs);
	SOS_VALUE(lhs_result);
	SOS_VALUE(rhs_result);
	SOS_VALUE(cast);

	sos_value_init(lhs_result, NULL, result->attr);
	sos_value_init(rhs_result, NULL, result->attr);

	switch (term->kind) {
	case ASTV_ATTR:
		sos_value_init(result, obj, term->attr->attr);
		*type = result->type;
		return result;
	case ASTV_EXPR:
	case ASTV_BINOP:
		lhs = ast_expr_eval(ast, term->expr->lhs, lhs_result, type, obj);
		rhs = ast_expr_eval(ast, term->expr->rhs, rhs_result, type, obj);
		switch (term->expr->op) {
		case ASTT_ADD:
			add_op(ast, *type, lhs, rhs, result);
			break;
		case ASTT_SUB:
			sub_op(ast, *type, lhs, rhs, result);
			break;
		case ASTT_ASTERISK:
			mul_op(ast, *type, lhs, rhs, result);
			break;
		case ASTT_DIV:
			div_op(ast, *type, lhs, rhs, result);
			break;
		default:
			assert(0 == "invalid expression");
		}
		/* We cast the type to a double */
		*type = SOS_TYPE_DOUBLE;
		return result;
	case ASTV_CONST:
		*type = SOS_TYPE_DOUBLE;
		return term->value;
	}
	assert(0 == "Invalid operation type");
}

enum ast_eval_e ast_eval(struct ast *ast, sos_obj_t obj)
{
	if (limit_check(ast, obj))
	    return AST_EVAL_EMPTY;

	if (ast->where) {
		if (sos_value_true(ast_term_visit(ast, ast->where, obj))) {
			ast->result_count += 1;
			return AST_EVAL_MATCH;
		}
		return AST_EVAL_NOMATCH;
	}
	ast->result_count += 1;
	return AST_EVAL_MATCH;
}

struct ast_term *ast_find_term(struct ast_term *term, const char *attr_name)
{
	char attr_name_[1024];
	struct ast_term *lhs, *rhs;
	int join_idx, join_count;
	sos_array_t join_list;
	if (!term)
		return NULL;

	/* strip adornment characters from attr_name, '[...]' */
	char *a = (char *)attr_name;
	char *a_ = attr_name_;
	while (*a != '{' && *a != '\0') {
		*a_ = *a;
		a++;
		a_++;
	}
	*a_ = '\0';

	switch (term->kind) {
	case ASTV_CONST:
		return NULL;
	case ASTV_ATTR:
		if (0 == strcmp(attr_name_, sos_attr_name(term->attr->attr)))
			return term;
		return NULL;
	case ASTV_BINOP:
		lhs = ast_find_term(term->binop->lhs, attr_name_);
		rhs = ast_find_term(term->binop->rhs, attr_name_);
		if (lhs || rhs)
			return term;
		break;
	default:
		assert(0 == "Invalid term in expression");
	}
	return NULL;
}

static int64_t attr_cmp(void *a, const void *b, void *arg)
{
	return strcmp((char *)a,(char *)b);
}

struct ast *ast_create(sos_t sos, uint64_t query_id)
{
	struct ast *ast = calloc(1, sizeof *ast);
	if (!ast)
		return NULL;
	ast->sos = sos;
	ast->query_id = query_id;
	TAILQ_INIT(&ast->schema_list);
	TAILQ_INIT(&ast->select_list);
	TAILQ_INIT(&ast->where_list);
	TAILQ_INIT(&ast->index_list);
	TAILQ_INIT(&ast->group_list);
	LIST_INIT(&ast->binop_list);
	ods_rbt_init(&ast->attr_tree, attr_cmp, NULL);
	return ast;
}

static void ast_term_destroy(struct ast *ast, struct ast_term *term)
{
	sos_value_t lhs, rhs;

	if (!term)
		return;

	switch (term->kind) {
	case ASTV_ATTR:
		free(term->attr);
		free(term);
		break;
	case ASTV_CONST:
		sos_value_put(term->value);
		free(term);
		break;
	case ASTV_BINOP:
		ast_term_destroy(ast, term->binop->lhs);
		ast_term_destroy(ast, term->binop->rhs);
		sos_value_put(term->value);
		free(term->binop);
		free(term);
		break;
	case ASTV_EXPR:
		ast_term_destroy(ast, term->expr->lhs);
		ast_term_destroy(ast, term->expr->rhs);
		sos_value_put(term->value);
		free(term->expr);
		free(term);
		break;
	}
}

void ast_destroy(struct ast *ast)
{
	while (!ods_rbt_empty(&ast->attr_tree)) {
		struct ods_rbn *rbn = ods_rbt_min(&ast->attr_tree);
		ods_rbt_del(&ast->attr_tree, rbn);
		struct ast_attr_limits *limits = container_of(rbn, struct ast_attr_limits, rbn);
		free((char *)limits->name);
		free(limits);
	}
	if (ast->sos_iter)
		sos_iter_free(ast->sos_iter);
	free(ast->iter_attr_name);
	sos_schema_free(ast->result_schema);
	ast_term_destroy(ast, ast->where);

	while (!TAILQ_EMPTY(&ast->schema_list)) {
		struct ast_schema_entry_s *se = TAILQ_FIRST(&ast->schema_list);
		TAILQ_REMOVE(&ast->schema_list, se, link);
		while (!LIST_EMPTY(&se->join_list)) {
			struct ast_attr_entry_s *ae = LIST_FIRST(&se->join_list);
			LIST_REMOVE(ae, join_link);
			free((void *)ae->name);
			free(ae);
		}
		free((char *)se->name);
		free(se);
	}
	while (!TAILQ_EMPTY(&ast->select_list)) {
		struct ast_attr_entry_s *ae = TAILQ_FIRST(&ast->select_list);
		TAILQ_REMOVE(&ast->select_list, ae, link);
		free((void *)ae->name);
		free((void *)ae->res_name);
		free(ae);
	}
	while (!TAILQ_EMPTY(&ast->where_list)) {
		struct ast_attr_entry_s *ae = TAILQ_FIRST(&ast->where_list);
		TAILQ_REMOVE(&ast->where_list, ae, link);
		free((void *)ae->name);
		free(ae);
	}
	while (!TAILQ_EMPTY(&ast->index_list)) {
		struct ast_attr_entry_s *ae = TAILQ_FIRST(&ast->index_list);
		TAILQ_REMOVE(&ast->index_list, ae, link);
		free((void *)ae->name);
		free(ae);
	}
	free(ast);
}

typedef int (*ast_binop_find_fn_t)(struct ast_term *binop, const void *arg);

static struct ast_term *
__ast_binop_find_term(struct ast_term *term,
		      ast_binop_find_fn_t cmp_fn, const void *cmp_arg, enum ast_token_e *op)
{
	struct ast_term *lhs, *rhs;

	if (term->kind != ASTV_BINOP)
		return NULL;

	int rc = cmp_fn(term, cmp_arg);
	if (rc)
		*op = term->binop->op;
	if (rc > 0)
		return term->binop->rhs;
	else if (rc < 0)
		return term->binop->lhs;

	lhs = __ast_binop_find_term(term->binop->lhs, cmp_fn, cmp_arg, op);
	if (lhs)
		return lhs;

	rhs = __ast_binop_find_term(term->binop->rhs, cmp_fn, cmp_arg, op);
	if (rhs)
		return rhs;

	return NULL;
}

struct ast_term *ast_binop_find(struct ast *ast, ast_binop_find_fn_t cmp_fn, const void *cmp_arg, enum ast_token_e *op)
{
	struct ast_term *term = ast->where;
	if (!term || term->kind != ASTV_BINOP)
		return NULL;

	return __ast_binop_find_term(term, cmp_fn, cmp_arg, op);
}

/**
 * @brief Compare rhs and lhs based on attribute name
 *
 * Return the constant value for the specified attribute name
 *
 * >0 rhs
 * <0 lhs
 * 0 No match
 */
static int __attr_ge(struct ast_term *term, const void *name)
{
	struct ast_term *lhs;
	struct ast_term *rhs;
	enum ast_token_e op;
	assert(term->kind == ASTV_BINOP);

	lhs = term->binop->lhs;
	rhs = term->binop->rhs;
	op = term->binop->op;

	if (lhs->kind == ASTV_ATTR) {
		/* Check if it matches our name */
		const char *aname =
			sos_attr_name(lhs->attr->attr);
		if (0 == strcmp(aname, name)) {
			/* The rhs must be a constant */
			if  (rhs->kind != ASTV_CONST)
				return 0;
			if (op != ASTT_EQ
			    && op != ASTT_GE
			    && op != ASTT_GT)
				return 0;
			return 1;/* rhs is const value for attr */
		}
		return 0;
	}

	if (rhs->kind == ASTV_ATTR) {
		/* Check if it matches our name */
		const char *aname =
			sos_attr_name(rhs->attr->attr);
		if (0 == strcmp(aname, name)) {
			/* The lhs must be a constant */
			if  (lhs->kind != ASTV_CONST)
				return 0;
			if (op != ASTT_EQ
			    && op != ASTT_LE
			    && op != ASTT_LT)
				return 0;
			return -1; /* lhs is constant value for attr */
		}
		return 0;
	}

	return 0;
}

/**
 * @brief  Find the value for attribute \c name in the were cause
 *
 * Find the value for attribute \c name that appears in the where
 * clause that is compared to a constant value and for which the
 * comparason is '>', '>=', or '=='. Note the following equivalencies:
 *
 * const <= attr <==> attr >= const
 * const == attr <==> attr == const
 * const < attr  <==> attr > const
 *
 */
struct ast_term *ast_attr_value_ge(struct ast *ast, const char *name, enum ast_token_e *op)
{
	return ast_binop_find(ast, __attr_ge, name, op);
}

sos_key_t __sos_key_from_const(sos_key_t key, sos_attr_t attr, struct ast_attr_limits *limits)
{
	sos_value_data_t data = limits->min_v->data;
	switch (sos_attr_type(attr)) {
	case SOS_TYPE_INT16:
		return sos_key_for_attr(key, attr, data->prim.int16_);
	case SOS_TYPE_INT32:
		return sos_key_for_attr(key, attr, data->prim.int32_);
	case SOS_TYPE_INT64:
		return sos_key_for_attr(key, attr, data->prim.int64_);
	case SOS_TYPE_UINT16:
		return sos_key_for_attr(key, attr, data->prim.uint16_);
	case SOS_TYPE_UINT32:
		return sos_key_for_attr(key, attr, data->prim.uint32_);
	case SOS_TYPE_UINT64:
		return sos_key_for_attr(key, attr, data->prim.uint64_);
	case SOS_TYPE_FLOAT:
		return sos_key_for_attr(key, attr, data->prim.float_);
	case SOS_TYPE_DOUBLE:
		return sos_key_for_attr(key, attr, data->prim.double_);
	case SOS_TYPE_LONG_DOUBLE:
		return sos_key_for_attr(key, attr, data->prim.long_double_);
	case SOS_TYPE_TIMESTAMP:
		return sos_key_for_attr(key, attr, data->prim.timestamp_);
	case SOS_TYPE_BYTE_ARRAY:
	case SOS_TYPE_STRING:
		return sos_key_for_attr(key, attr, data->array.data.char_, data->array.count);
	case SOS_TYPE_OBJ:
	case SOS_TYPE_STRUCT:
	case SOS_TYPE_JOIN:
	case SOS_TYPE_INT16_ARRAY:
	case SOS_TYPE_INT32_ARRAY:
	case SOS_TYPE_INT64_ARRAY:
	case SOS_TYPE_UINT16_ARRAY:
	case SOS_TYPE_UINT32_ARRAY:
	case SOS_TYPE_UINT64_ARRAY:
	case SOS_TYPE_FLOAT_ARRAY:
	case SOS_TYPE_DOUBLE_ARRAY:
	case SOS_TYPE_LONG_DOUBLE_ARRAY:
	case SOS_TYPE_OBJ_ARRAY:
		break;
	}
	return NULL;
}

/**
 * Build up a key that the caller can use to search for an index entry
 * that is the 1st possible match given the where clause.
 *
 * The key assumes that the iterator will be traversed from glb to
 * max-match.
 *
 * returns ESRCH if the key has been prepared for sos_iter_find_glb(),
 * otherwise, the caller should assume that the key is of no use
 * and should call sos_iter_begin()
 */
int ast_start_key(struct ast *ast, sos_key_t key)
{
	ast_attr_entry_t attr;
	sos_attr_t iter_attr = sos_iter_attr(ast->sos_iter);
	int rc = 0;
	int search = 0;
	int join_idx;
	ods_comp_key_t comp_key;
	ods_key_comp_t key_comp;
	sos_array_t attr_ids;
	struct ods_rbn *rbn;
	struct ast_attr_limits *limits;

	if (sos_attr_type(iter_attr) != SOS_TYPE_JOIN) {
		rbn = ods_rbt_find(&ast->attr_tree, sos_attr_name(iter_attr));
		if (!rbn)
			return 0;
		limits = container_of(rbn, struct ast_attr_limits, rbn);
		if (!limits->min_v)
			/* Only an upper bound (e.g. 'ts < 30'): start at the beginning */
			return 0;
		key = __sos_key_from_const(key, iter_attr, limits);
		return ESRCH;
	}
	/*
	 * Build up a component key with values from the where clause
	 */
	attr_ids = sos_attr_join_list(iter_attr);
	comp_key = (ods_comp_key_t)ods_key_value(key);
	key_comp = comp_key->value;
	comp_key->len = 0;

	for (join_idx = 0; join_idx < attr_ids->count; join_idx++) {
		int join_attr_id = attr_ids->data.uint32_[join_idx];
		size_t comp_len;
		enum ast_token_e op;
		sos_attr_t attr =
			sos_schema_attr_by_id(sos_attr_schema(iter_attr),
					      join_attr_id);
		rbn = ods_rbt_find(&ast->attr_tree, sos_attr_name(attr));
		if (rbn) {
			limits = container_of(rbn, struct ast_attr_limits, rbn);
			if (limits->min_v)
				key_comp = __sos_set_key_comp(key_comp, limits->min_v, &comp_len);
			else
				key_comp = __sos_set_key_comp(key_comp, sos_attr_min(attr), &comp_len);
		} else {
			key_comp = __sos_set_key_comp_to_min(key_comp, attr, &comp_len);
		}
		search = ESRCH;
		comp_key->len += comp_len;
	}
	return search;
}
