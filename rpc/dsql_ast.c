/* -*- c-basic-offset: 8 -*- */
/*
 * DSOS/QL abstract syntax tree construction, destruction and printing.
 */
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "dsql_ast.h"

static struct dsql_node *node_alloc(enum dsql_node_kind kind)
{
	struct dsql_node *n = calloc(1, sizeof(*n));
	if (n)
		n->kind = kind;
	return n;
}

struct dsql_node *dsql_node_int(int64_t v)
{
	struct dsql_node *n = node_alloc(DSQL_N_INT);
	if (n)
		n->ival = v;
	return n;
}

struct dsql_node *dsql_node_float(double v)
{
	struct dsql_node *n = node_alloc(DSQL_N_FLOAT);
	if (n)
		n->fval = v;
	return n;
}

/* Takes ownership of 's' */
struct dsql_node *dsql_node_string(char *s)
{
	struct dsql_node *n = node_alloc(DSQL_N_STRING);
	if (n)
		n->str = s;
	return n;
}

/* Takes ownership of 's' */
struct dsql_node *dsql_node_name(char *s)
{
	struct dsql_node *n = node_alloc(DSQL_N_NAME);
	if (n)
		n->str = s;
	return n;
}

struct dsql_node *dsql_node_star(void)
{
	return node_alloc(DSQL_N_STAR);
}

/* Takes ownership of 'name' and the 'args' list */
struct dsql_node *dsql_node_call(char *name, struct dsql_node *args)
{
	struct dsql_node *a;
	struct dsql_node *n = node_alloc(DSQL_N_CALL);
	if (!n)
		return NULL;
	n->call.name = name;
	n->call.args = args;
	for (a = args; a; a = a->next)
		n->call.argc++;
	return n;
}

struct dsql_node *dsql_node_unop(enum dsql_op op, struct dsql_node *operand)
{
	struct dsql_node *n = node_alloc(DSQL_N_UNOP);
	if (!n)
		return NULL;
	n->unop.op = op;
	n->unop.operand = operand;
	return n;
}

struct dsql_node *dsql_node_binop(enum dsql_op op, struct dsql_node *lhs,
				  struct dsql_node *rhs)
{
	struct dsql_node *n = node_alloc(DSQL_N_BINOP);
	if (!n)
		return NULL;
	n->binop.op = op;
	n->binop.lhs = lhs;
	n->binop.rhs = rhs;
	return n;
}

/* Frees the node, its children and its 'next' siblings */
void dsql_node_free(struct dsql_node *node)
{
	struct dsql_node *next;
	for (; node; node = next) {
		next = node->next;
		switch (node->kind) {
		case DSQL_N_STRING:
		case DSQL_N_NAME:
			free(node->str);
			break;
		case DSQL_N_CALL:
			free(node->call.name);
			dsql_node_free(node->call.args);
			break;
		case DSQL_N_UNOP:
			dsql_node_free(node->unop.operand);
			break;
		case DSQL_N_BINOP:
			dsql_node_free(node->binop.lhs);
			dsql_node_free(node->binop.rhs);
			break;
		default:
			break;
		}
		free(node);
	}
}

void dsql_select_free(struct dsql_select_item *item)
{
	struct dsql_select_item *next;
	for (; item; item = next) {
		next = item->next;
		dsql_node_free(item->expr);
		free(item->alias);
		free(item);
	}
}

void dsql_ident_free(struct dsql_ident *id)
{
	struct dsql_ident *next;
	for (; id; id = next) {
		next = id->next;
		free(id->name);
		free(id);
	}
}

void dsql_query_free(struct dsql_query *q)
{
	if (!q)
		return;
	dsql_select_free(q->select);
	dsql_ident_free(q->from);
	dsql_node_free(q->where);
	dsql_ident_free(q->group_by);
	dsql_ident_free(q->order_by);
	free(q);
}

int dsql_node_is_bool(const struct dsql_node *n)
{
	switch (n->kind) {
	case DSQL_N_UNOP:
		return n->unop.op == DSQL_OP_NOT;
	case DSQL_N_BINOP:
		return n->binop.op >= DSQL_OP_LT;
	default:
		return 0;
	}
}

const char *dsql_op_str(enum dsql_op op)
{
	switch (op) {
	case DSQL_OP_ADD: return "+";
	case DSQL_OP_SUB: return "-";
	case DSQL_OP_MUL: return "*";
	case DSQL_OP_DIV: return "/";
	case DSQL_OP_NEG: return "neg";
	case DSQL_OP_LT: return "<";
	case DSQL_OP_LE: return "<=";
	case DSQL_OP_EQ: return "==";
	case DSQL_OP_GE: return ">=";
	case DSQL_OP_GT: return ">";
	case DSQL_OP_NE: return "!=";
	case DSQL_OP_AND: return "and";
	case DSQL_OP_OR: return "or";
	case DSQL_OP_NOT: return "not";
	}
	return "?";
}

void dsql_node_print(FILE *fp, const struct dsql_node *n)
{
	const struct dsql_node *a;
	switch (n->kind) {
	case DSQL_N_INT:
		fprintf(fp, "%" PRId64, n->ival);
		break;
	case DSQL_N_FLOAT:
		fprintf(fp, "%.17g", n->fval);
		break;
	case DSQL_N_STRING:
		fprintf(fp, "'%s'", n->str);
		break;
	case DSQL_N_NAME:
		fprintf(fp, "%s", n->str);
		break;
	case DSQL_N_STAR:
		fprintf(fp, "*");
		break;
	case DSQL_N_CALL:
		fprintf(fp, "(call %s", n->call.name);
		for (a = n->call.args; a; a = a->next) {
			fprintf(fp, " ");
			dsql_node_print(fp, a);
		}
		fprintf(fp, ")");
		break;
	case DSQL_N_UNOP:
		fprintf(fp, "(%s ", dsql_op_str(n->unop.op));
		dsql_node_print(fp, n->unop.operand);
		fprintf(fp, ")");
		break;
	case DSQL_N_BINOP:
		fprintf(fp, "(%s ", dsql_op_str(n->binop.op));
		dsql_node_print(fp, n->binop.lhs);
		fprintf(fp, " ");
		dsql_node_print(fp, n->binop.rhs);
		fprintf(fp, ")");
		break;
	}
}

static void ident_print(FILE *fp, const char *tag, const struct dsql_ident *id)
{
	fprintf(fp, " (%s", tag);
	for (; id; id = id->next)
		fprintf(fp, " %s", id->name);
	fprintf(fp, ")");
}

void dsql_query_print(FILE *fp, const struct dsql_query *q)
{
	const struct dsql_select_item *si;

	fprintf(fp, "(query (select");
	for (si = q->select; si; si = si->next) {
		fprintf(fp, " ");
		if (si->alias)
			fprintf(fp, "(as ");
		dsql_node_print(fp, si->expr);
		if (si->alias)
			fprintf(fp, " '%s')", si->alias);
	}
	fprintf(fp, ")");
	ident_print(fp, "from", q->from);
	if (q->where) {
		fprintf(fp, " (where ");
		dsql_node_print(fp, q->where);
		fprintf(fp, ")");
	}
	if (q->group_by)
		ident_print(fp, "group_by", q->group_by);
	if (q->order_by)
		ident_print(fp, "order_by", q->order_by);
	if (q->has_resample)
		fprintf(fp, " (resample %.17g)", q->resample);
	if (q->has_limit)
		fprintf(fp, " (limit %" PRId64 ")", q->limit);
	fprintf(fp, ")\n");
}
