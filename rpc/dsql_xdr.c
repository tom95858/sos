/* -*- c-basic-offset: 8 -*- */
/*
 * Conversion between the DSOS/QL AST and its XDR wire form.
 * See dsql_xdr.h.
 */
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>
#include "dsql_xdr.h"

/* The wire codes are the AST enum values */
#define SAME(_a_, _b_) _Static_assert((int)(_a_) == (int)(_b_), #_a_ " != " #_b_)
SAME(DSOS_QL_N_INT, DSQL_N_INT);
SAME(DSOS_QL_N_FLOAT, DSQL_N_FLOAT);
SAME(DSOS_QL_N_STRING, DSQL_N_STRING);
SAME(DSOS_QL_N_NAME, DSQL_N_NAME);
SAME(DSOS_QL_N_STAR, DSQL_N_STAR);
SAME(DSOS_QL_N_CALL, DSQL_N_CALL);
SAME(DSOS_QL_N_UNOP, DSQL_N_UNOP);
SAME(DSOS_QL_N_BINOP, DSQL_N_BINOP);
SAME(DSOS_QL_OP_ADD, DSQL_OP_ADD);
SAME(DSOS_QL_OP_SUB, DSQL_OP_SUB);
SAME(DSOS_QL_OP_MUL, DSQL_OP_MUL);
SAME(DSOS_QL_OP_DIV, DSQL_OP_DIV);
SAME(DSOS_QL_OP_NEG, DSQL_OP_NEG);
SAME(DSOS_QL_OP_LT, DSQL_OP_LT);
SAME(DSOS_QL_OP_LE, DSQL_OP_LE);
SAME(DSOS_QL_OP_EQ, DSQL_OP_EQ);
SAME(DSOS_QL_OP_GE, DSQL_OP_GE);
SAME(DSOS_QL_OP_GT, DSQL_OP_GT);
SAME(DSOS_QL_OP_NE, DSQL_OP_NE);
SAME(DSOS_QL_OP_AND, DSQL_OP_AND);
SAME(DSOS_QL_OP_OR, DSQL_OP_OR);
SAME(DSOS_QL_OP_NOT, DSQL_OP_NOT);

static void loc_encode(const struct dsql_loc *l, dsos_ql_loc *x)
{
	x->first_line = l->first_line;
	x->first_column = l->first_column;
	x->last_line = l->last_line;
	x->last_column = l->last_column;
}

static void loc_decode(const dsos_ql_loc *x, struct dsql_loc *l)
{
	l->first_line = x->first_line;
	l->first_column = x->first_column;
	l->last_line = x->last_line;
	l->last_column = x->last_column;
}

/*
 * Encoding. Every XDR structure is zero-filled before it is set, so a
 * partially encoded query can always be released with xdr_free().
 */
static int node_encode(const struct dsql_node *n, dsos_ql_node *x);

static int child_encode(const struct dsql_node *n, struct dsos_ql_node **px)
{
	*px = calloc(1, sizeof(**px));
	if (!*px)
		return ENOMEM;
	return node_encode(n, *px);
}

static int node_encode(const struct dsql_node *n, dsos_ql_node *x)
{
	dsos_ql_value *v = &x->value;
	const struct dsql_node *a;
	struct dsos_ql_node **pa;
	int rc;

	loc_encode(&n->loc, &x->loc);
	v->kind = (dsos_ql_node_kind)n->kind;
	switch (n->kind) {
	case DSQL_N_INT:
		v->dsos_ql_value_u.ival = n->ival;
		break;
	case DSQL_N_FLOAT:
		v->dsos_ql_value_u.fval = n->fval;
		break;
	case DSQL_N_STRING:
	case DSQL_N_NAME:
		v->dsos_ql_value_u.str = strdup(n->str);
		if (!v->dsos_ql_value_u.str)
			return ENOMEM;
		break;
	case DSQL_N_STAR:
		break;
	case DSQL_N_CALL:
		v->dsos_ql_value_u.call.name = strdup(n->call.name);
		if (!v->dsos_ql_value_u.call.name)
			return ENOMEM;
		pa = &v->dsos_ql_value_u.call.args;
		for (a = n->call.args; a; a = a->next) {
			rc = child_encode(a, pa);
			if (rc)
				return rc;
			pa = &(*pa)->next;
		}
		break;
	case DSQL_N_UNOP:
		v->dsos_ql_value_u.unop.op = (dsos_ql_op)n->unop.op;
		return child_encode(n->unop.operand,
				    &v->dsos_ql_value_u.unop.operand);
	case DSQL_N_BINOP:
		v->dsos_ql_value_u.binop.op = (dsos_ql_op)n->binop.op;
		rc = child_encode(n->binop.lhs, &v->dsos_ql_value_u.binop.lhs);
		if (rc)
			return rc;
		return child_encode(n->binop.rhs, &v->dsos_ql_value_u.binop.rhs);
	}
	return 0;
}

static int idents_encode(const struct dsql_ident *id,
			 u_int *plen, dsos_ql_ident **pval)
{
	const struct dsql_ident *i;
	u_int count = 0;

	for (i = id; i; i = i->next)
		count++;
	if (!count)
		return 0;
	*pval = calloc(count, sizeof(**pval));
	if (!*pval)
		return ENOMEM;
	*plen = count;
	for (count = 0, i = id; i; i = i->next, count++) {
		(*pval)[count].name = strdup(i->name);
		if (!(*pval)[count].name)
			return ENOMEM;
		loc_encode(&i->loc, &(*pval)[count].loc);
	}
	return 0;
}

int dsql_query_encode(const struct dsql_query *q, dsos_ql_query *xq)
{
	const struct dsql_select_item *si;
	dsos_ql_select_item *xs;
	u_int count;
	int rc = ENOMEM;

	memset(xq, 0, sizeof(*xq));

	for (count = 0, si = q->select; si; si = si->next)
		count++;
	xq->select.select_val = calloc(count ? count : 1, sizeof(*xs));
	if (!xq->select.select_val)
		goto err;
	xq->select.select_len = count;
	for (xs = xq->select.select_val, si = q->select; si; si = si->next, xs++) {
		rc = node_encode(si->expr, &xs->expr);
		if (rc)
			goto err;
		if (si->alias) {
			rc = ENOMEM;
			xs->alias = calloc(1, sizeof(*xs->alias));
			if (!xs->alias)
				goto err;
			*xs->alias = strdup(si->alias);
			if (!*xs->alias)
				goto err;
		}
	}
	rc = idents_encode(q->from, &xq->from.from_len, &xq->from.from_val);
	if (rc)
		goto err;
	if (q->where) {
		rc = child_encode(q->where, &xq->where);
		if (rc)
			goto err;
	}
	rc = idents_encode(q->group_by, &xq->group_by.group_by_len,
			   &xq->group_by.group_by_val);
	if (rc)
		goto err;
	rc = idents_encode(q->order_by, &xq->order_by.order_by_len,
			   &xq->order_by.order_by_val);
	if (rc)
		goto err;
	xq->has_limit = q->has_limit;
	xq->limit = q->limit;
	xq->has_resample = q->has_resample;
	xq->resample = q->resample;
	return 0;
 err:
	dsql_query_xdr_free(xq);
	return ENOMEM;
}

void dsql_query_xdr_free(dsos_ql_query *xq)
{
	xdr_free((xdrproc_t)xdr_dsos_ql_query, (char *)xq);
	memset(xq, 0, sizeof(*xq));
}

/*
 * Decoding
 */
struct decode_ctx {
	struct dsql_error *err;
	int error;		/* EINVAL or ENOMEM once an error is recorded */
};

static void decode_error(struct decode_ctx *c, int error,
			 const dsos_ql_loc *loc, const char *fmt, ...)
{
	va_list ap;
	if (c->error)
		return;
	c->error = error;
	if (!c->err)
		return;
	memset(c->err, 0, sizeof(*c->err));
	if (loc)
		loc_decode(loc, &c->err->loc);
	va_start(ap, fmt);
	vsnprintf(c->err->msg, sizeof(c->err->msg), fmt, ap);
	va_end(ap);
}

static char *str_decode(struct decode_ctx *c, const dsos_ql_loc *loc,
			const char *s, const char *what)
{
	char *d;
	if (!s) {
		decode_error(c, EINVAL, loc, "missing %s", what);
		return NULL;
	}
	d = strdup(s);
	if (!d)
		decode_error(c, ENOMEM, loc, "insufficient memory");
	return d;
}

static struct dsql_node *node_decode(struct decode_ctx *c,
				     const dsos_ql_node *x, int depth);

static struct dsql_node *operand_decode(struct decode_ctx *c,
					const dsos_ql_node *parent,
					const dsos_ql_node *x, int depth)
{
	if (!x) {
		decode_error(c, EINVAL, &parent->loc, "missing operand");
		return NULL;
	}
	if (x->next) {
		decode_error(c, EINVAL, &x->loc,
			     "unexpected sibling of an operand");
		return NULL;
	}
	return node_decode(c, x, depth);
}

static struct dsql_node *node_decode(struct decode_ctx *c,
				     const dsos_ql_node *x, int depth)
{
	const dsos_ql_value *v = &x->value;
	const dsos_ql_node *xa;
	struct dsql_node *n = NULL, *args = NULL, **pa, *lhs, *rhs;
	char *s;
	int op;

	if (depth > DSQL_XDR_MAX_DEPTH) {
		decode_error(c, EINVAL, &x->loc,
			     "expression nested more than %d levels deep",
			     DSQL_XDR_MAX_DEPTH);
		return NULL;
	}
	switch (v->kind) {
	case DSOS_QL_N_INT:
		n = dsql_node_int(v->dsos_ql_value_u.ival);
		break;
	case DSOS_QL_N_FLOAT:
		n = dsql_node_float(v->dsos_ql_value_u.fval);
		break;
	case DSOS_QL_N_STRING:
	case DSOS_QL_N_NAME:
		s = str_decode(c, &x->loc, v->dsos_ql_value_u.str, "string");
		if (!s)
			return NULL;
		if (v->kind == DSOS_QL_N_STRING)
			n = dsql_node_string(s);
		else
			n = dsql_node_name(s);
		if (!n)
			free(s);
		break;
	case DSOS_QL_N_STAR:
		n = dsql_node_star();
		break;
	case DSOS_QL_N_CALL:
		pa = &args;
		for (xa = v->dsos_ql_value_u.call.args; xa; xa = xa->next) {
			*pa = node_decode(c, xa, depth + 1);
			if (!*pa) {
				dsql_node_free(args);
				return NULL;
			}
			pa = &(*pa)->next;
		}
		s = str_decode(c, &x->loc, v->dsos_ql_value_u.call.name,
			       "function name");
		if (!s) {
			dsql_node_free(args);
			return NULL;
		}
		n = dsql_node_call(s, args);
		if (!n) {
			free(s);
			dsql_node_free(args);
		}
		break;
	case DSOS_QL_N_UNOP:
		op = v->dsos_ql_value_u.unop.op;
		if (op != DSOS_QL_OP_NEG && op != DSOS_QL_OP_NOT) {
			decode_error(c, EINVAL, &x->loc,
				     "invalid unary operator %d", op);
			return NULL;
		}
		lhs = operand_decode(c, x, v->dsos_ql_value_u.unop.operand,
				     depth + 1);
		if (!lhs)
			return NULL;
		n = dsql_node_unop((enum dsql_op)op, lhs);
		if (!n)
			dsql_node_free(lhs);
		break;
	case DSOS_QL_N_BINOP:
		op = v->dsos_ql_value_u.binop.op;
		if (op < DSOS_QL_OP_ADD || op > DSOS_QL_OP_OR
		    || op == DSOS_QL_OP_NEG) {
			decode_error(c, EINVAL, &x->loc,
				     "invalid binary operator %d", op);
			return NULL;
		}
		lhs = operand_decode(c, x, v->dsos_ql_value_u.binop.lhs,
				     depth + 1);
		if (!lhs)
			return NULL;
		rhs = operand_decode(c, x, v->dsos_ql_value_u.binop.rhs,
				     depth + 1);
		if (!rhs) {
			dsql_node_free(lhs);
			return NULL;
		}
		n = dsql_node_binop((enum dsql_op)op, lhs, rhs);
		if (!n) {
			dsql_node_free(lhs);
			dsql_node_free(rhs);
		}
		break;
	default:
		decode_error(c, EINVAL, &x->loc, "invalid node kind %d",
			     (int)v->kind);
		return NULL;
	}
	if (!n) {
		decode_error(c, ENOMEM, &x->loc, "insufficient memory");
		return NULL;
	}
	loc_decode(&x->loc, &n->loc);
	return n;
}

static struct dsql_node *expr_decode(struct decode_ctx *c,
				     const dsos_ql_node *x)
{
	if (x->next) {
		decode_error(c, EINVAL, &x->loc,
			     "unexpected sibling of an expression");
		return NULL;
	}
	return node_decode(c, x, 0);
}

static struct dsql_ident *idents_decode(struct decode_ctx *c, u_int len,
					const dsos_ql_ident *val)
{
	struct dsql_ident *head = NULL, **pi = &head;
	u_int i;

	for (i = 0; i < len; i++) {
		*pi = calloc(1, sizeof(**pi));
		if (!*pi) {
			decode_error(c, ENOMEM, &val[i].loc,
				     "insufficient memory");
			goto err;
		}
		(*pi)->name = str_decode(c, &val[i].loc, val[i].name, "name");
		if (!(*pi)->name)
			goto err;
		loc_decode(&val[i].loc, &(*pi)->loc);
		pi = &(*pi)->next;
	}
	return head;
 err:
	dsql_ident_free(head);
	return NULL;
}

struct dsql_query *dsql_query_decode(const dsos_ql_query *xq,
				     struct dsql_error *err)
{
	struct decode_ctx c = { .err = err };
	struct dsql_select_item **ps;
	struct dsql_query *q;
	u_int i;

	if (err)
		memset(err, 0, sizeof(*err));
	q = calloc(1, sizeof(*q));
	if (!q) {
		decode_error(&c, ENOMEM, NULL, "insufficient memory");
		goto err;
	}
	if (!xq->select.select_len) {
		decode_error(&c, EINVAL, NULL, "the select list is empty");
		goto err;
	}
	if (!xq->from.from_len) {
		decode_error(&c, EINVAL, NULL, "the from list is empty");
		goto err;
	}
	ps = &q->select;
	for (i = 0; i < xq->select.select_len; i++) {
		const dsos_ql_select_item *xs = &xq->select.select_val[i];
		*ps = calloc(1, sizeof(**ps));
		if (!*ps) {
			decode_error(&c, ENOMEM, NULL, "insufficient memory");
			goto err;
		}
		(*ps)->expr = expr_decode(&c, &xs->expr);
		if (!(*ps)->expr)
			goto err;
		if (xs->alias) {
			(*ps)->alias = str_decode(&c, &xs->expr.loc,
						  *xs->alias, "alias");
			if (!(*ps)->alias)
				goto err;
		}
		ps = &(*ps)->next;
	}
	q->from = idents_decode(&c, xq->from.from_len, xq->from.from_val);
	if (!q->from)
		goto err;
	if (xq->where) {
		q->where = expr_decode(&c, xq->where);
		if (!q->where)
			goto err;
	}
	if (xq->group_by.group_by_len) {
		q->group_by = idents_decode(&c, xq->group_by.group_by_len,
					    xq->group_by.group_by_val);
		if (!q->group_by)
			goto err;
	}
	if (xq->order_by.order_by_len) {
		q->order_by = idents_decode(&c, xq->order_by.order_by_len,
					    xq->order_by.order_by_val);
		if (!q->order_by)
			goto err;
	}
	if (xq->has_limit) {
		if (xq->limit <= 0) {
			decode_error(&c, EINVAL, NULL,
				     "the limit result count must be > 0");
			goto err;
		}
		q->has_limit = 1;
		q->limit = xq->limit;
	}
	if (xq->has_resample) {
		if (!(xq->resample > 0.0)) {
			decode_error(&c, EINVAL, NULL,
				     "the resample bin width must be > 0");
			goto err;
		}
		if (q->group_by) {
			decode_error(&c, EINVAL, NULL,
				     "the 'resample' clause cannot be used "
				     "with the 'group_by' clause");
			goto err;
		}
		q->has_resample = 1;
		q->resample = xq->resample;
	}
	return q;
 err:
	dsql_query_free(q);
	errno = c.error ? c.error : EINVAL;
	return NULL;
}
