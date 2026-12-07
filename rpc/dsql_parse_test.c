/* -*- c-basic-offset: 8 -*- */
/*
 * Parse DSOS/QL queries and print the resulting AST.
 *
 * Usage: dsql_parse_test [QUERY ...]
 *
 * Each QUERY argument is parsed. With no arguments, each line of
 * standard input is parsed; empty lines and lines beginning with '#'
 * are skipped. For each query, the AST is printed as an S-expression,
 * or "error LINE:COL: MESSAGE" if the query is invalid.
 *
 * The exit status is 0 if every query parsed, 1 otherwise.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dsql_ast.h"

static int parse_one(const char *text)
{
	struct dsql_error err;
	struct dsql_query *q = dsql_parse(text, &err);
	if (!q) {
		printf("error %d:%d: %s\n", err.loc.first_line,
		       err.loc.first_column, err.msg);
		return 1;
	}
	dsql_query_print(stdout, q);
	dsql_query_free(q);
	return 0;
}

int main(int argc, char *argv[])
{
	char *line = NULL;
	size_t len = 0;
	ssize_t n;
	int i, rc = 0;

	if (argc > 1) {
		for (i = 1; i < argc; i++)
			rc |= parse_one(argv[i]);
		return rc;
	}
	while ((n = getline(&line, &len, stdin)) >= 0) {
		if (n && line[n - 1] == '\n')
			line[--n] = '\0';
		if (n == 0 || line[0] == '#')
			continue;
		printf("%s\n", line);
		rc |= parse_one(line);
	}
	free(line);
	return rc;
}
