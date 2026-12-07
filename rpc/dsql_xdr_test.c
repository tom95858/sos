/* -*- c-basic-offset: 8 -*- */
/*
 * Round-trip DSOS/QL queries through their XDR wire form.
 *
 * Usage: dsql_xdr_test < QUERIES
 *
 * Each query on standard input that parses is converted to a
 * dsos_ql_query, serialized with xdr_dsos_ql_query(), deserialized,
 * and converted back to a dsql_query. The result must print the same
 * as the original and must re-serialize to the same bytes, which also
 * checks the source locations. Queries that do not parse are skipped.
 * Then a set of invalid wire queries is checked to be rejected by
 * dsql_query_decode().
 *
 * The exit status is 0 if every check passed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "dsql_xdr.h"

static int failures;

static char *query_str(const struct dsql_query *q)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp = open_memstream(&buf, &len);
	if (!fp)
		abort();
	dsql_query_print(fp, q);
	fclose(fp);
	return buf;
}

/* Serialize xq, returning the length in bytes, or 0 on failure */
static u_int serialize(dsos_ql_query *xq, char *buf, u_int size)
{
	XDR xdr;
	u_int len = 0;
	xdrmem_create(&xdr, buf, size, XDR_ENCODE);
	if (xdr_dsos_ql_query(&xdr, xq))
		len = xdr_getpos(&xdr);
	xdr_destroy(&xdr);
	return len;
}

static void fail(const char *text, const char *why)
{
	printf("FAIL %s: %s\n", text, why);
	failures++;
}

static void round_trip(const char *text)
{
	static char buf1[1 << 16], buf2[1 << 16];
	struct dsql_query *q, *q2;
	dsos_ql_query xq, xq2, xq3;
	struct dsql_error err;
	char *s1, *s2;
	u_int len1, len2;
	XDR xdr;

	q = dsql_parse(text, &err);
	if (!q)
		return;		/* error cases are covered by dsql_parse_test */

	if (dsql_query_encode(q, &xq)) {
		fail(text, "dsql_query_encode");
		goto out_q;
	}
	len1 = serialize(&xq, buf1, sizeof(buf1));
	dsql_query_xdr_free(&xq);
	if (!len1) {
		fail(text, "XDR encode");
		goto out_q;
	}

	memset(&xq2, 0, sizeof(xq2));
	xdrmem_create(&xdr, buf1, len1, XDR_DECODE);
	if (!xdr_dsos_ql_query(&xdr, &xq2)) {
		xdr_destroy(&xdr);
		fail(text, "XDR decode");
		goto out_q;
	}
	xdr_destroy(&xdr);

	q2 = dsql_query_decode(&xq2, &err);
	dsql_query_xdr_free(&xq2);
	if (!q2) {
		fail(text, err.msg);
		goto out_q;
	}

	s1 = query_str(q);
	s2 = query_str(q2);
	if (strcmp(s1, s2))
		fail(text, s2);

	if (dsql_query_encode(q2, &xq3)) {
		fail(text, "dsql_query_encode of the decoded query");
	} else {
		len2 = serialize(&xq3, buf2, sizeof(buf2));
		dsql_query_xdr_free(&xq3);
		if (len1 != len2 || memcmp(buf1, buf2, len1))
			fail(text, "re-encoded bytes differ");
	}
	printf("ok %s\n", text);
	free(s1);
	free(s2);
	dsql_query_free(q2);
 out_q:
	dsql_query_free(q);
}

static void expect_reject(const char *what, dsos_ql_query *xq)
{
	struct dsql_error err;
	struct dsql_query *q = dsql_query_decode(xq, &err);
	if (q) {
		fail(what, "invalid query was accepted");
		dsql_query_free(q);
		return;
	}
	if (errno != EINVAL) {
		fail(what, "errno is not EINVAL");
		return;
	}
	printf("ok reject %s: %s\n", what, err.msg);
}

static void invalid_queries(void)
{
	dsos_ql_query xq;
	struct dsql_query *q;
	dsos_ql_node *n, *deep;
	int i;

	q = dsql_parse("select a from s where a > 1", NULL);
	if (!q || dsql_query_encode(q, &xq)) {
		fail("invalid", "setup");
		return;
	}
	dsql_query_free(q);

	/* Missing operand */
	n = xq.where->value.dsos_ql_value_u.binop.rhs;
	xq.where->value.dsos_ql_value_u.binop.rhs = NULL;
	expect_reject("missing operand", &xq);
	xq.where->value.dsos_ql_value_u.binop.rhs = n;

	/* Unknown node kind */
	n->value.kind = 99;
	expect_reject("bad node kind", &xq);
	n->value.kind = DSOS_QL_N_INT;

	/* Unary operator in a binary node */
	xq.where->value.dsos_ql_value_u.binop.op = DSOS_QL_OP_NOT;
	expect_reject("bad binary operator", &xq);
	xq.where->value.dsos_ql_value_u.binop.op = DSOS_QL_OP_GT;

	/* Limit <= 0 */
	xq.has_limit = 1;
	xq.limit = 0;
	expect_reject("zero limit", &xq);
	xq.has_limit = 0;

	/* Empty from list */
	i = xq.from.from_len;
	xq.from.from_len = 0;
	expect_reject("empty from list", &xq);
	xq.from.from_len = i;

	/* Too deep: not not not ... (a > 1) */
	deep = xq.where;
	for (i = 0; i <= DSQL_XDR_MAX_DEPTH; i++) {
		n = calloc(1, sizeof(*n));
		n->value.kind = DSOS_QL_N_UNOP;
		n->value.dsos_ql_value_u.unop.op = DSOS_QL_OP_NOT;
		n->value.dsos_ql_value_u.unop.operand = deep;
		deep = n;
	}
	xq.where = deep;
	expect_reject("nesting too deep", &xq);

	/* The query is still well formed for xdr_free() */
	dsql_query_xdr_free(&xq);
}

int main(int argc, char *argv[])
{
	char *line = NULL;
	size_t len = 0;
	ssize_t n;

	while ((n = getline(&line, &len, stdin)) >= 0) {
		if (n && line[n - 1] == '\n')
			line[--n] = '\0';
		if (n == 0 || line[0] == '#')
			continue;
		round_trip(line);
	}
	free(line);
	invalid_queries();
	printf("%d failure(s)\n", failures);
	return failures != 0;
}
