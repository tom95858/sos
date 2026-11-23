/* -*- c-basic-offset: 8 -*- */
/*
 * dsos_test_query SESSION CONTAINER TOTAL [ROUNDS]
 *
 * Expects the container to hold ts = 0..TOTAL-1 (dsos_test_ingest).
 * - A full select returns TOTAL objects in ts order with the right sum.
 * - ROUNDS times: select, abandon part way (leaving prefetched and
 *   read-ahead batches outstanding), re-select with a where clause
 *   and drain it, re-select with an upper bound only, then destroy
 *   the query mid-stream.
 */
#include "dtest.h"

static long drain(dsos_query_t q, long max, uint64_t *sum, long *bad)
{
	sos_attr_t key = dsos_query_index_attr(q);
	uint64_t prev = 0;
	long n = 0;
	sos_obj_t obj;
	while ((max < 0 || n < max) && (obj = dsos_query_next(q))) {
		uint64_t ts = dtest_u64(obj, key);
		if (n && ts < prev)
			(*bad)++;
		prev = ts;
		if (sum)
			*sum += ts;
		n++;
		sos_obj_put(obj);
	}
	return n;
}

static void select_or_fail(dsos_query_t q, const char *clause)
{
	int rc = dsos_query_select(q, clause);
	if (rc)
		DTEST_FAIL("select '%s': %d", clause, rc);
}

int main(int argc, char **argv)
{
	dsos_container_t cont;
	long total, rounds, i, n, bad = 0;
	uint64_t sum = 0, expect_sum;
	char clause[256];
	double t0;

	if (argc < 4)
		DTEST_FAIL("usage: %s SESSION CONTAINER TOTAL [ROUNDS]", argv[0]);
	total = atol(argv[3]);
	rounds = argc > 4 ? atol(argv[4]) : 5;
	cont = dtest_open(argv[1], argv[2], 0);

	t0 = dtest_now();
	dsos_query_t q = dsos_query_create(cont);
	if (!q)
		DTEST_FAIL("dsos_query_create: errno %d", errno);
	select_or_fail(q, "select ts,comp,val from rec order_by ts");
	n = drain(q, -1, &sum, &bad);
	expect_sum = (uint64_t)total * (total - 1) / 2;
	if (n != total || sum != expect_sum || bad)
		DTEST_FAIL("full select: %ld objects (want %ld), sum %lu (want %lu), "
			   "%ld out of order", n, total, sum, expect_sum, bad);
	dsos_query_destroy(q);
	printf("query: full select of %ld objects in %.3fs\n", n, dtest_now() - t0);

	long mid = total * 6 / 10;
	for (i = 0; i < rounds; i++) {
		long abandon = total / 20 + i * 7;
		if (abandon > total)
			abandon = total;
		q = dsos_query_create(cont);
		if (!q)
			DTEST_FAIL("dsos_query_create: errno %d", errno);
		select_or_fail(q, "select ts,val from rec order_by ts");
		n = drain(q, abandon, NULL, &bad);
		if (n != abandon)
			DTEST_FAIL("round %ld: abandoned select returned %ld (want %ld)",
				   i, n, abandon);
		snprintf(clause, sizeof(clause),
			 "select ts,val from rec order_by ts where ts >= %ld", mid);
		select_or_fail(q, clause);
		n = drain(q, -1, NULL, &bad);
		if (n != total - mid)
			DTEST_FAIL("round %ld: 'ts >= %ld' returned %ld (want %ld)",
				   i, mid, n, total - mid);
		select_or_fail(q, "select ts,val from rec order_by ts where ts < 30");
		n = drain(q, -1, NULL, &bad);
		if (n != (total < 30 ? total : 30))
			DTEST_FAIL("round %ld: 'ts < 30' returned %ld", i, n);
		select_or_fail(q, "select ts,val from rec order_by ts");
		(void)drain(q, total / 2, NULL, &bad);
		dsos_query_destroy(q);	/* with batches still outstanding */
	}
	if (bad)
		DTEST_FAIL("%ld objects out of order", bad);
	printf("query: %ld re-select/abandon/destroy rounds passed\n", rounds);
	return 0;
}
