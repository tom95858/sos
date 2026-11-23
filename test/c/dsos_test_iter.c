/* -*- c-basic-offset: 8 -*- */
/*
 * dsos_test_iter SESSION CONTAINER TOTAL
 *
 * Expects the container to hold ts = 0..TOTAL-1 (dsos_test_ingest).
 * Walks the ts index forward from begin, checks find_ge and find_le
 * in the middle, and checks that end returns the largest key.
 */
#include "dtest.h"

int main(int argc, char **argv)
{
	dsos_container_t cont;
	dsos_schema_t schema;
	dsos_iter_t iter;
	sos_attr_t ts_attr;
	sos_obj_t obj;
	long total, n = 0, bad = 0;
	uint64_t prev = 0, sum = 0, mid, ts;
	SOS_KEY(key);

	if (argc < 4)
		DTEST_FAIL("usage: %s SESSION CONTAINER TOTAL", argv[0]);
	total = atol(argv[3]);
	cont = dtest_open(argv[1], argv[2], 0);
	schema = dsos_schema_by_name(cont, "rec");
	if (!schema)
		DTEST_FAIL("no rec schema");
	ts_attr = dsos_schema_attr_by_name(schema, "ts");
	iter = dsos_iter_create(cont, schema, "ts");
	if (!iter)
		DTEST_FAIL("dsos_iter_create: errno %d", errno);

	for (obj = dsos_iter_begin(iter); obj; obj = dsos_iter_next(iter)) {
		ts = dtest_u64(obj, ts_attr);
		if (n && ts < prev)
			bad++;
		prev = ts;
		sum += ts;
		n++;
		sos_obj_put(obj);
	}
	if (n != total || bad || sum != (uint64_t)total * (total - 1) / 2)
		DTEST_FAIL("begin/next: %ld objects (want %ld), %ld out of order, sum %lu",
			   n, total, bad, sum);
	printf("iter: begin/next returned %ld objects in order\n", n);

	mid = total / 2;
	sos_key_set(key, &mid, sizeof(mid));
	n = 0;
	for (obj = dsos_iter_find_ge(iter, key); obj; obj = dsos_iter_next(iter)) {
		ts = dtest_u64(obj, ts_attr);
		if (!n && ts != mid)
			DTEST_FAIL("find_ge(%lu) started at %lu", mid, ts);
		n++;
		sos_obj_put(obj);
	}
	if (n != total - (long)mid)
		DTEST_FAIL("find_ge(%lu): %ld objects (want %ld)", mid, n, total - (long)mid);
	printf("iter: find_ge(%lu) returned %ld objects\n", mid, n);

	obj = dsos_iter_find_le(iter, key);
	if (!obj || dtest_u64(obj, ts_attr) != mid)
		DTEST_FAIL("find_le(%lu) did not return %lu", mid, mid);
	sos_obj_put(obj);

	obj = dsos_iter_end(iter);
	if (!obj || dtest_u64(obj, ts_attr) != (uint64_t)total - 1)
		DTEST_FAIL("end did not return ts %ld", total - 1);
	sos_obj_put(obj);
	printf("iter: find_le and end passed\n");
	dsos_iter_delete(iter);
	return 0;
}
