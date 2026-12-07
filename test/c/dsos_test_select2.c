/* -*- c-basic-offset: 8 -*- */
/*
 * dsos_test_select2 SESSION CONTAINER
 *
 * dsos_query_select2() sends the query parsed by the client
 * (QUERY_SELECT2). For each clause, it must give the same result as
 * dsos_query_select(), which sends the text: the same error, or the
 * same result columns, index attribute and objects. A syntax error
 * is reported by the client without a server round trip.
 *
 * Creates the "rec" schema if needed and works with or without data.
 */
#include "dtest.h"

static const char *clauses[] = {
	"select * from rec",
	"select ts, comp, val from rec order_by ts",
	"select ts, val from rec where ts >= 10 and ts < 20",
	"select ts from rec where ts > -5 or not (ts < 3)",
	"select ts as \"t\", (val * 2) from rec where 30 > ts",
	"select ts from rec where ts = 4 limit 2",
	"select max(val), min(val) from rec order_by ts resample 10",
	"select bogus from rec",
	"select ts from nosuch",
	"select ts from rec where val > 'abc'",
	"select foo(ts) from rec",
	NULL
};

struct result {
	int rc;
	char cols[1024];
	char key[64];
	long count;
	uint64_t sum;
};

static void run(dsos_container_t cont, const char *clause, int v2,
		struct result *r)
{
	dsos_query_t q = dsos_query_create(cont);
	sos_schema_t schema;
	sos_attr_t a;
	sos_obj_t obj;

	if (!q)
		DTEST_FAIL("dsos_query_create: errno %d", errno);
	memset(r, 0, sizeof(*r));
	r->rc = v2 ? dsos_query_select2(q, clause) : dsos_query_select(q, clause);
	if (r->rc)
		goto out;
	schema = dsos_query_schema(q);
	for (a = sos_schema_attr_first(schema); a; a = sos_schema_attr_next(a)) {
		size_t len = strlen(r->cols);
		snprintf(&r->cols[len], sizeof(r->cols) - len, "%s:%s ",
			 sos_attr_name(a), sos_value_type_name(sos_attr_type(a)));
	}
	snprintf(r->key, sizeof(r->key), "%s",
		 sos_attr_name(dsos_query_index_attr(q)));
	while ((obj = dsos_query_next(q))) {
		r->count++;
		a = sos_schema_attr_by_name(schema, "ts");
		if (a && sos_attr_type(a) == SOS_TYPE_UINT64)
			r->sum += dtest_u64(obj, a);
		sos_obj_put(obj);
	}
 out:
	dsos_query_destroy(q);
}

int main(int argc, char **argv)
{
	struct result r1, r2;
	dsos_container_t cont;
	dsos_query_t q;
	int i, rc;

	if (argc < 3)
		DTEST_FAIL("usage: %s SESSION CONTAINER", argv[0]);
	cont = dtest_open(argv[1], argv[2], 1);
	dtest_rec_schema(cont);

	for (i = 0; clauses[i]; i++) {
		run(cont, clauses[i], 0, &r1);
		run(cont, clauses[i], 1, &r2);
		if (r1.rc != r2.rc || strcmp(r1.cols, r2.cols)
		    || strcmp(r1.key, r2.key) || r1.count != r2.count
		    || r1.sum != r2.sum)
			DTEST_FAIL("'%s': select gave rc %d [%s] key %s %ld objs, "
				   "select2 gave rc %d [%s] key %s %ld objs",
				   clauses[i], r1.rc, r1.cols, r1.key, r1.count,
				   r2.rc, r2.cols, r2.key, r2.count);
		printf("select2: '%s': rc %d, %s%ld objects\n", clauses[i],
		       r2.rc, r2.cols, r2.count);
	}

	/* A syntax error is caught by the client */
	q = dsos_query_create(cont);
	if (!q)
		DTEST_FAIL("dsos_query_create: errno %d", errno);
	rc = dsos_query_select2(q, "select ts from rec where");
	if (rc != DSOS_ERR_QUERY_BAD_SELECT)
		DTEST_FAIL("syntax error: rc %d, want %d", rc,
			   DSOS_ERR_QUERY_BAD_SELECT);
	if (!strstr(dsos_last_errmsg(), "line 1"))
		DTEST_FAIL("syntax error message '%s' has no location",
			   dsos_last_errmsg());
	printf("select2: syntax error: %s\n", dsos_last_errmsg());
	/* The query is still usable */
	rc = dsos_query_select2(q, "select ts from rec");
	if (rc)
		DTEST_FAIL("select2 after a syntax error: rc %d", rc);
	dsos_query_destroy(q);
	return 0;
}
