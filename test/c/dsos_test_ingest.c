/* -*- c-basic-offset: 8 -*- */
/*
 * dsos_test_ingest SESSION CONTAINER COUNT [BASE]
 *
 * Create the container and "rec" schema if needed and insert COUNT
 * objects with ts = BASE..BASE+COUNT-1 in one transaction. Exercises
 * chunked, windowed object creates (DSOS_OBJ_CHUNK, DSOS_OBJ_WINDOW).
 */
#include "dtest.h"

int main(int argc, char **argv)
{
	dsos_container_t cont;
	dsos_schema_t schema;
	sos_attr_t ts, comp, val;
	long i, n, base;
	double t0, t1;
	int rc;

	if (argc < 4)
		DTEST_FAIL("usage: %s SESSION CONTAINER COUNT [BASE]", argv[0]);
	n = atol(argv[3]);
	base = argc > 4 ? atol(argv[4]) : 0;
	cont = dtest_open(argv[1], argv[2], 1);
	schema = dtest_rec_schema(cont);
	ts = dsos_schema_attr_by_name(schema, "ts");
	comp = dsos_schema_attr_by_name(schema, "comp");
	val = dsos_schema_attr_by_name(schema, "val");
	if (!ts || !comp || !val)
		DTEST_FAIL("rec schema is missing an attribute");

	t0 = dtest_now();
	if (dsos_transaction_begin(cont, NULL))
		DTEST_FAIL("dsos_transaction_begin");
	for (i = 0; i < n; i++) {
		sos_obj_t obj = dsos_obj_new(schema);
		if (!obj)
			DTEST_FAIL("dsos_obj_new: errno %d", errno);
		sos_obj_attr_data(obj, ts, NULL)->prim.uint64_ = base + i;
		sos_obj_attr_data(obj, comp, NULL)->prim.uint32_ = i % 7;
		sos_obj_attr_data(obj, val, NULL)->prim.uint64_ = i;
		rc = dsos_obj_create(cont, NULL, schema, obj);
		sos_obj_put(obj);
		if (rc)
			DTEST_FAIL("dsos_obj_create: %d", rc);
	}
	rc = dsos_transaction_end(cont);
	t1 = dtest_now();
	if (rc)
		DTEST_FAIL("dsos_transaction_end: %d", rc);
	printf("ingest: %ld objects in %.3fs\n", n, t1 - t0);
	return 0;
}
