/* -*- c-basic-offset: 8 -*- */
/*
 * Helpers shared by the D/SOS API test programs. Each program takes
 * the session file and container name as its first two arguments,
 * prints what it checked, and exits non-zero on any failure, which
 * test/test_dsos_api.py turns into a pytest result.
 *
 * The test data is the "rec" schema: ts (uint64, indexed), comp
 * (uint32) and val (uint64). dsos_test_ingest writes ts = base..base+n-1.
 */
#ifndef _DTEST_H_
#define _DTEST_H_
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sos/sos.h>
#include "dsos.h"

#define DTEST_FAIL(...) do {					\
	fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
	fprintf(stderr, __VA_ARGS__);				\
	fprintf(stderr, "\n");					\
	exit(1);						\
} while (0)

static inline dsos_container_t dtest_open(const char *sess_path,
					  const char *cont_name, int create)
{
	dsos_session_t sess = dsos_session_open(sess_path);
	dsos_container_t cont;
	if (!sess)
		DTEST_FAIL("dsos_session_open(%s): errno %d", sess_path, errno);
	cont = dsos_container_open(sess, cont_name,
				   SOS_PERM_RW | (create ? SOS_PERM_CREAT : 0), 0660);
	if (!cont)
		DTEST_FAIL("dsos_container_open(%s): errno %d", cont_name, errno);
	return cont;
}

static struct sos_schema_template dtest_rec_template = {
	.name = "rec",
	.uuid = "6f8e0a54-2b4f-4c1e-9d0a-1a2b3c4d5e6f",
	.attrs = {
		{ .name = "ts", .type = SOS_TYPE_UINT64, .indexed = 1 },
		{ .name = "comp", .type = SOS_TYPE_UINT32 },
		{ .name = "val", .type = SOS_TYPE_UINT64 },
		{ .name = NULL }
	}
};

/* Return the "rec" schema, creating it in the container if needed */
static inline dsos_schema_t dtest_rec_schema(dsos_container_t cont)
{
	dsos_schema_t dschema = dsos_schema_by_name(cont, "rec");
	sos_schema_t schema;
	dsos_res_t res;
	if (dschema)
		return dschema;
	schema = sos_schema_from_template(&dtest_rec_template);
	if (!schema)
		DTEST_FAIL("sos_schema_from_template: errno %d", errno);
	dschema = dsos_schema_create(cont, schema, &res);
	if (!dschema)
		DTEST_FAIL("dsos_schema_create: error %d", res.any_err);
	return dschema;
}

static inline double dtest_now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static inline uint64_t dtest_u64(sos_obj_t obj, sos_attr_t attr)
{
	return sos_obj_attr_data(obj, attr, NULL)->prim.uint64_;
}
#endif
