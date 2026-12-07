/*
 * ast_query_test: build a small container, then run each DSOS/QL query
 * read from stdin through ast_parse() and the evaluator the way dsosd
 * does, printing the result columns and rows. Used by ast_query_test.sh.
 *
 * usage: ast_query_test CONTAINER [build] < queries
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sos/sos.h>
#include "ast.h"

static void build(sos_t sos)
{
	sos_schema_t s = sos_schema_new("s");
	char *join[] = { "comp", "ts" };
	sos_schema_attr_add(s, "ts", SOS_TYPE_TIMESTAMP);
	sos_schema_attr_add(s, "comp", SOS_TYPE_UINT32);
	sos_schema_attr_add(s, "i32", SOS_TYPE_INT32);
	sos_schema_attr_add(s, "u64", SOS_TYPE_UINT64);
	sos_schema_attr_add(s, "dbl", SOS_TYPE_DOUBLE);
	sos_schema_attr_add(s, "f", SOS_TYPE_FLOAT);
	sos_schema_attr_add(s, "name", SOS_TYPE_STRING);
	sos_schema_attr_add(s, "comp_ts", SOS_TYPE_JOIN, 2, join);
	sos_schema_index_add(s, "ts");
	sos_schema_index_add(s, "i32");
	sos_schema_index_add(s, "dbl");
	sos_schema_index_add(s, "name");
	sos_schema_index_add(s, "comp_ts");
	if (sos_schema_add(sos, s)) { perror("schema_add"); exit(1); }

	sos_schema_t n = sos_schema_new("noidx");
	sos_schema_attr_add(n, "a", SOS_TYPE_INT32);
	sos_schema_add(sos, n);

	s = sos_schema_by_name(sos, "s");
	for (int i = 0; i < 60; i++) {
		char buf[64];
		sos_obj_t o = sos_obj_new(s);
		if (!o) { perror("obj_new"); exit(1); }
		snprintf(buf, sizeof buf, "%d.%06d", 1000 + i, (i * 7) % 1000000);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "ts"), buf, NULL);
		snprintf(buf, sizeof buf, "%d", i % 5);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "comp"), buf, NULL);
		snprintf(buf, sizeof buf, "%d", i - 30);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "i32"), buf, NULL);
		snprintf(buf, sizeof buf, "%d", i * 1000);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "u64"), buf, NULL);
		snprintf(buf, sizeof buf, "%g", i * 0.5);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "dbl"), buf, NULL);
		snprintf(buf, sizeof buf, "%g", i * 0.25);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "f"), buf, NULL);
		snprintf(buf, sizeof buf, "n%03d", i);
		sos_obj_attr_from_str(o, sos_schema_attr_by_name(s, "name"), buf, NULL);
		sos_obj_index(o);
		sos_obj_put(o);
	}
}

static void print_obj(sos_schema_t rs, sos_obj_t o)
{
	sos_attr_t a;
	char buf[256];
	printf("  ");
	for (a = sos_schema_attr_first(rs); a; a = sos_schema_attr_next(a)) {
		if (sos_attr_type(a) == SOS_TYPE_JOIN)
			continue;
		printf("%s ", sos_obj_attr_to_str(o, a, buf, sizeof buf));
	}
	printf("\n");
}

static void run(sos_t sos, const char *q, int id)
{
	struct ast *ast = ast_create(sos, id);
	char *text = strdup(q);
	SOS_KEY(key);
	int rc, rows = 0;
	sos_attr_t a;

	printf("Q: %s\n", q);
	rc = ast_parse(ast, text);
	if (rc) {
		printf("  ERR %d: %s\n", rc, ast->error_msg);
		goto out;
	}
	printf("  iter=%s cols=", sos_attr_name(ast->iter_attr_e->src_attr));
	for (a = sos_schema_attr_first(ast->result_schema); a; a = sos_schema_attr_next(a))
		printf("%s:%s ", sos_attr_name(a), sos_value_type_name(sos_attr_type(a)));
	printf("\n");
	rc = ast_start_key(ast, key);
	if (rc == ESRCH)
		rc = sos_iter_sup(ast->sos_iter, key);
	else
		rc = sos_iter_begin(ast->sos_iter);
	while (!rc && rows < 100) {
		sos_obj_t obj = sos_iter_obj(ast->sos_iter);
		enum ast_eval_e e = ast_eval(ast, obj);
		if (e == AST_EVAL_EMPTY) { sos_obj_put(obj); break; }
		if (e == AST_EVAL_MATCH) {
			if (ast->bin_width) {
				ast_resample_obj_add(ast, obj);
			} else if (!TAILQ_EMPTY(&ast->group_list)) {
				ast_group_obj_add(ast, obj);
			} else {
				ast_attr_entry_t ae;
				sos_obj_t r = sos_obj_malloc(ast->result_schema);
				TAILQ_FOREACH(ae, &ast->select_list, link) {
					if (ae->expr) {
						SOS_VALUE(v);
						sos_type_t t = -1;
						sos_value_init(v, r, ae->res_attr);
						ast_expr_eval(ast, ae->expr, v, &t, obj);
						if (v->obj != r)
							sos_obj_put(r);
						sos_value_put(v);
					} else {
						sos_obj_attr_copy(r, ae->res_attr, obj, ae->src_attr);
					}
				}
				print_obj(ast->result_schema, r);
				sos_obj_put(r);
				rows++;
			}
		}
		if (!(e == AST_EVAL_MATCH && (ast->bin_width || !TAILQ_EMPTY(&ast->group_list))))
			sos_obj_put(obj);	/* the bin/group code keeps or puts it */
		if (ast->result_limit && ast->result_count >= ast->result_limit)
			break;
		rc = sos_iter_next(ast->sos_iter);
	}
	if (ast->bin_width) {
		sos_obj_t r;
		while ((r = ast_resample_obj_next(ast))) { print_obj(ast->result_schema, r); sos_obj_put(r); rows++; }
	} else if (!TAILQ_EMPTY(&ast->group_list)) {
		sos_obj_t r;
		while ((r = ast_group_obj_next(ast))) { print_obj(ast->result_schema, r); sos_obj_put(r); rows++; }
	}
	printf("  rows=%d\n", rows);
 out:
	free(text);
}

int main(int argc, char **argv)
{
	char line[1024];
	int id = 1;
	setvbuf(stdout, NULL, _IONBF, 0);
	sos_t sos = sos_container_open(argv[1], SOS_PERM_RW|SOS_PERM_CREAT, 0755);
	if (!sos) { perror("open"); return 1; }
	if (argc > 2)
		build(sos);
	while (fgets(line, sizeof line, stdin)) {
		line[strcspn(line, "\n")] = 0;
		if (!line[0] || line[0] == '#')
			continue;
		run(sos, line, id++);
		fflush(stdout);
	}
	return 0;
}
