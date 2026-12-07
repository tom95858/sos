/* -*- c-basic-offset: 8 -*- */
/*
 * DSOS/QL abstract syntax tree
 *
 * This is the output of the Bison/Flex based DSOS/QL parser
 * (dsql_parse.y, dsql_lex.l). The tree is purely syntactic: names
 * are not resolved against a SOS container, and function names are
 * not checked against the set of aggregate operators. That work is
 * left to the consumer of the tree (e.g. ast.c).
 *
 * Grammar summary:
 *
 *   query     : SELECT select_list FROM from_list clause* [';']
 *   clause    : WHERE expr
 *             | GROUP_BY name_list
 *             | ORDER_BY name
 *             | LIMIT integer
 *             | RESAMPLE number
 *
 * Each clause may appear at most once, in any order, which matches
 * the behaviour of the hand-written parser in ast.c. 'resample' and
 * 'group_by' are mutually exclusive.
 */
#ifndef _DSQL_AST_H_
#define _DSQL_AST_H_

#include <stdio.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Source location, 1-based line and column numbers */
struct dsql_loc {
	int first_line;
	int first_column;
	int last_line;
	int last_column;
};

enum dsql_node_kind {
	DSQL_N_INT,		/* integer literal */
	DSQL_N_FLOAT,		/* floating point literal */
	DSQL_N_STRING,		/* quoted string literal */
	DSQL_N_NAME,		/* attribute reference */
	DSQL_N_STAR,		/* '*' in the select list */
	DSQL_N_CALL,		/* name '(' args ')' e.g. avg(x) */
	DSQL_N_UNOP,		/* unary operator */
	DSQL_N_BINOP,		/* binary operator */
};

enum dsql_op {
	/* arithmetic */
	DSQL_OP_ADD,
	DSQL_OP_SUB,
	DSQL_OP_MUL,
	DSQL_OP_DIV,
	DSQL_OP_NEG,
	/* comparison */
	DSQL_OP_LT,
	DSQL_OP_LE,
	DSQL_OP_EQ,
	DSQL_OP_GE,
	DSQL_OP_GT,
	DSQL_OP_NE,
	/* logical */
	DSQL_OP_AND,
	DSQL_OP_OR,
	DSQL_OP_NOT,
};

struct dsql_node {
	enum dsql_node_kind kind;
	struct dsql_loc loc;
	union {
		int64_t ival;			/* DSQL_N_INT */
		double fval;			/* DSQL_N_FLOAT */
		char *str;			/* DSQL_N_STRING, DSQL_N_NAME */
		struct {
			char *name;
			struct dsql_node *args;	/* linked by 'next' */
			int argc;
		} call;				/* DSQL_N_CALL */
		struct {
			enum dsql_op op;
			struct dsql_node *operand;
		} unop;				/* DSQL_N_UNOP */
		struct {
			enum dsql_op op;
			struct dsql_node *lhs;
			struct dsql_node *rhs;
		} binop;			/* DSQL_N_BINOP */
	};
	struct dsql_node *next;	/* sibling in an argument list */
};

/* An entry in the select list */
struct dsql_select_item {
	struct dsql_node *expr;	/* DSQL_N_STAR for '*' */
	char *alias;		/* from 'AS alias', or NULL */
	struct dsql_select_item *next;
};

/* A name in a 'from', 'group_by' or 'order_by' clause */
struct dsql_ident {
	char *name;
	struct dsql_loc loc;
	struct dsql_ident *next;
};

struct dsql_query {
	struct dsql_select_item *select;	/* never NULL */
	struct dsql_ident *from;		/* never NULL */
	struct dsql_node *where;		/* NULL if absent */
	struct dsql_ident *group_by;		/* NULL if absent */
	struct dsql_ident *order_by;		/* NULL if absent */
	int has_limit;
	int64_t limit;				/* > 0 when has_limit */
	int has_resample;
	double resample;			/* > 0.0 when has_resample */
};

struct dsql_error {
	struct dsql_loc loc;
	char msg[256];
};

/**
 * \brief Parse a DSOS/QL query
 *
 * \param text  The query text
 * \param err   If not NULL, receives the location and description of
 *              a syntax or semantic error
 * \retval query A query that must be freed with dsql_query_free()
 * \retval NULL  The query could not be parsed, see \c err. errno is
 *               set to EINVAL on a syntax error or ENOMEM.
 */
struct dsql_query *dsql_parse(const char *text, struct dsql_error *err);
void dsql_query_free(struct dsql_query *query);

/* Print the query as an S-expression, used by the tests */
void dsql_query_print(FILE *fp, const struct dsql_query *query);
void dsql_node_print(FILE *fp, const struct dsql_node *node);
const char *dsql_op_str(enum dsql_op op);

/* Returns !0 if the expression produces a boolean value */
int dsql_node_is_bool(const struct dsql_node *node);

/* Tree construction, used by the parser */
struct dsql_node *dsql_node_int(int64_t v);
struct dsql_node *dsql_node_float(double v);
struct dsql_node *dsql_node_string(char *s);
struct dsql_node *dsql_node_name(char *s);
struct dsql_node *dsql_node_star(void);
struct dsql_node *dsql_node_call(char *name, struct dsql_node *args);
struct dsql_node *dsql_node_unop(enum dsql_op op, struct dsql_node *operand);
struct dsql_node *dsql_node_binop(enum dsql_op op, struct dsql_node *lhs,
				  struct dsql_node *rhs);
void dsql_node_free(struct dsql_node *node);
void dsql_select_free(struct dsql_select_item *item);
void dsql_ident_free(struct dsql_ident *id);

#ifdef __cplusplus
}
#endif
#endif
