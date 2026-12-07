/* -*- c-basic-offset: 8 -*- */
/*
 * Bison grammar for DSOS/QL, the SQL dialect understood by dsosd
 * and dsosql.
 *
 *   select COLS from SCHEMA [where COND] [group_by GROUP]
 *          [order_by INDEX] [resample WIDTH] [limit INT] [';']
 *
 * The clauses that follow 'from' may appear in any order, each at
 * most once, which is what the hand-written parser in ast.c accepts.
 * See dsql_ast.h for the tree that is produced.
 *
 * The parser is pure and the scanner is reentrant, so any number of
 * queries may be parsed concurrently, e.g. by dsosd service threads.
 *
 * Operator precedence, lowest to highest:
 *   or
 *   and
 *   not
 *   ==  =  !=  <>  <  <=  >  >=     (non-associative)
 *   +  -
 *   *  /
 *   unary -  unary +
 */
%code top {
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
}

%code requires {
#include "dsql_ast.h"

#ifndef YY_TYPEDEF_YY_SCANNER_T
#define YY_TYPEDEF_YY_SCANNER_T
typedef void *yyscan_t;
#endif

/* Use the AST location type for Bison locations */
#define DSQLYY_LTYPE struct dsql_loc
#define DSQLYY_LTYPE_IS_DECLARED 1
#define DSQLYY_LTYPE_IS_TRIVIAL 1

/* State shared by the parser and the scanner */
struct dsql_pstate {
	struct dsql_query *query;
	struct dsql_error *err;
	int error;		/* !0 once an error has been recorded */
	int nomem;		/* !0 if the error was a memory allocation failure */
};
}

%code provides {
int dsqlyy_lex(DSQLYY_STYPE *lvalp, DSQLYY_LTYPE *llocp, yyscan_t scanner);
void dsql_error_set(struct dsql_pstate *ps, const struct dsql_loc *loc,
		    const char *fmt, ...)
	__attribute__ ((format (printf, 3, 4)));
}

%code {
static void dsqlyy_error(DSQLYY_LTYPE *loc, yyscan_t scanner,
			 struct dsql_pstate *ps, const char *msg);
static struct dsql_node *set_loc(struct dsql_pstate *ps,
				 struct dsql_node *n,
				 const struct dsql_loc *loc);
static struct dsql_node *mk_logical(struct dsql_pstate *ps,
				    const struct dsql_loc *loc,
				    enum dsql_op op, struct dsql_node *lhs,
				    struct dsql_node *rhs);
static struct dsql_node *mk_value_op(struct dsql_pstate *ps,
				     const struct dsql_loc *loc,
				     enum dsql_op op, struct dsql_node *lhs,
				     struct dsql_node *rhs);
static struct dsql_node *mk_negate(struct dsql_pstate *ps,
				   const struct dsql_loc *loc,
				   struct dsql_node *operand);
static struct dsql_ident *mk_ident(struct dsql_pstate *ps,
				   const struct dsql_loc *loc, char *name);
static struct dsql_select_item *mk_select_item(struct dsql_pstate *ps,
					       const struct dsql_loc *loc,
					       struct dsql_node *expr,
					       char *alias);
static int dup_clause(struct dsql_pstate *ps, const struct dsql_loc *loc,
		      int present, const char *name);
}

%define api.pure full
%define api.prefix {dsqlyy_}
%define parse.error verbose
%locations
%param {yyscan_t scanner}
%parse-param {struct dsql_pstate *ps}

/* Any shift/reduce or reduce/reduce conflict is a build error */
%expect 0

%initial-action {
	@$.first_line = @$.last_line = 1;
	@$.first_column = @$.last_column = 0;
}

%union {
	int64_t ival;
	double fval;
	char *str;
	struct dsql_node *node;
	struct dsql_select_item *sel;
	struct dsql_ident *ident;
}

%token END 0		"end of query"
%token LEX_ERROR	"invalid token"
%token <str> NAME	"name"
%token <str> STRING	"string"
%token <ival> INTEGER	"integer"
%token <fval> FLOAT	"number"
%token SELECT		"select"
%token FROM		"from"
%token WHERE		"where"
%token GROUP_BY		"group_by"
%token ORDER_BY		"order_by"
%token LIMIT		"limit"
%token RESAMPLE		"resample"
%token AS		"as"
%token AND		"and"
%token OR		"or"
%token NOT		"not"
%token EQ		"=="
%token NE		"!="
%token LT		"<"
%token LE		"<="
%token GT		">"
%token GE		">="

%type <node> expr arg_list
%type <sel> select_list select_item
%type <ident> from_list from_name name_list
%type <str> opt_alias
%type <fval> number

%destructor { free($$); } <str>
%destructor { dsql_node_free($$); } <node>
%destructor { dsql_select_free($$); } <sel>
%destructor { dsql_ident_free($$); } <ident>

%left OR
%left AND
%precedence NOT
%nonassoc EQ NE LT LE GT GE
%left '+' '-'
%left '*' '/'
%precedence UMINUS

%%

query
	: SELECT select_list FROM from_list clauses opt_semi
	{
		ps->query->select = $2;
		ps->query->from = $4;
	}
	;

opt_semi
	: %empty
	| ';'
	;

/*
 * Select list
 */
select_list
	: select_item
	| select_list ',' select_item
	{
		struct dsql_select_item *s = $1;
		while (s->next)
			s = s->next;
		s->next = $3;
		$$ = $1;
	}
	;

select_item
	: '*'
	{
		$$ = mk_select_item(ps, &@$,
				    set_loc(ps, dsql_node_star(), &@1), NULL);
		if (!$$)
			YYERROR;
	}
	| expr opt_alias
	{
		if (dsql_node_is_bool($1)) {
			dsql_error_set(ps, &@1, "a comparison or boolean "
				       "expression is not allowed in the "
				       "select list");
			dsql_node_free($1);
			free($2);
			YYERROR;
		}
		$$ = mk_select_item(ps, &@$, $1, $2);
		if (!$$)
			YYERROR;
	}
	;

opt_alias
	: %empty	{ $$ = NULL; }
	| AS STRING	{ $$ = $2; }
	| AS NAME	{ $$ = $2; }
	;

/*
 * From list. Quoted strings permit schema names that contain
 * characters such as '-' and '@'.
 */
from_list
	: from_name
	| from_list ',' from_name
	{
		struct dsql_ident *i = $1;
		while (i->next)
			i = i->next;
		i->next = $3;
		$$ = $1;
	}
	;

from_name
	: NAME		{ $$ = mk_ident(ps, &@1, $1); if (!$$) YYERROR; }
	| STRING	{ $$ = mk_ident(ps, &@1, $1); if (!$$) YYERROR; }
	;

name_list
	: NAME
	{
		$$ = mk_ident(ps, &@1, $1);
		if (!$$)
			YYERROR;
	}
	| name_list ',' NAME
	{
		struct dsql_ident *i = $1;
		struct dsql_ident *n = mk_ident(ps, &@3, $3);
		if (!n) {
			dsql_ident_free($1);
			YYERROR;
		}
		while (i->next)
			i = i->next;
		i->next = n;
		$$ = $1;
	}
	;

/*
 * Optional clauses
 */
clauses
	: %empty
	| clauses clause
	;

clause
	: WHERE expr
	{
		if (dup_clause(ps, &@1, ps->query->where != NULL, "where")) {
			dsql_node_free($2);
			YYERROR;
		}
		if (!dsql_node_is_bool($2)) {
			dsql_error_set(ps, &@2, "the where clause must be a "
				       "comparison or boolean expression");
			dsql_node_free($2);
			YYERROR;
		}
		ps->query->where = $2;
	}
	| GROUP_BY name_list
	{
		if (dup_clause(ps, &@1, ps->query->group_by != NULL,
			       "group_by")) {
			dsql_ident_free($2);
			YYERROR;
		}
		if (ps->query->has_resample) {
			dsql_error_set(ps, &@1, "the 'resample' clause cannot "
				       "be used with the 'group_by' clause");
			dsql_ident_free($2);
			YYERROR;
		}
		ps->query->group_by = $2;
	}
	| ORDER_BY NAME
	{
		struct dsql_ident *i;
		if (dup_clause(ps, &@1, ps->query->order_by != NULL,
			       "order_by")) {
			free($2);
			YYERROR;
		}
		i = mk_ident(ps, &@2, $2);
		if (!i)
			YYERROR;
		ps->query->order_by = i;
	}
	| LIMIT INTEGER
	{
		if (dup_clause(ps, &@1, ps->query->has_limit, "limit"))
			YYERROR;
		if ($2 <= 0) {
			dsql_error_set(ps, &@2, "the limit result count must "
				       "be > 0");
			YYERROR;
		}
		ps->query->has_limit = 1;
		ps->query->limit = $2;
	}
	| RESAMPLE number
	{
		if (dup_clause(ps, &@1, ps->query->has_resample, "resample"))
			YYERROR;
		if (ps->query->group_by) {
			dsql_error_set(ps, &@1, "the 'resample' clause cannot "
				       "be used with the 'group_by' clause");
			YYERROR;
		}
		if (!($2 > 0.0)) {
			dsql_error_set(ps, &@2, "the resample bin width must "
				       "be > 0");
			YYERROR;
		}
		ps->query->has_resample = 1;
		ps->query->resample = $2;
	}
	;

number
	: INTEGER	{ $$ = (double)$1; }
	| FLOAT		{ $$ = $1; }
	;

/*
 * Expressions
 *
 * A single expression grammar is used for value and boolean
 * expressions so that '(' is not ambiguous. The actions check that
 * the operands of 'and', 'or' and 'not' are boolean and that the
 * operands of arithmetic and comparison operators are values.
 */
expr
	: expr OR expr
	{ $$ = mk_logical(ps, &@$, DSQL_OP_OR, $1, $3); if (!$$) YYERROR; }
	| expr AND expr
	{ $$ = mk_logical(ps, &@$, DSQL_OP_AND, $1, $3); if (!$$) YYERROR; }
	| NOT expr
	{ $$ = mk_logical(ps, &@$, DSQL_OP_NOT, $2, NULL); if (!$$) YYERROR; }
	| expr EQ expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_EQ, $1, $3); if (!$$) YYERROR; }
	| expr NE expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_NE, $1, $3); if (!$$) YYERROR; }
	| expr LT expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_LT, $1, $3); if (!$$) YYERROR; }
	| expr LE expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_LE, $1, $3); if (!$$) YYERROR; }
	| expr GT expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_GT, $1, $3); if (!$$) YYERROR; }
	| expr GE expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_GE, $1, $3); if (!$$) YYERROR; }
	| expr '+' expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_ADD, $1, $3); if (!$$) YYERROR; }
	| expr '-' expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_SUB, $1, $3); if (!$$) YYERROR; }
	| expr '*' expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_MUL, $1, $3); if (!$$) YYERROR; }
	| expr '/' expr
	{ $$ = mk_value_op(ps, &@$, DSQL_OP_DIV, $1, $3); if (!$$) YYERROR; }
	| '-' expr %prec UMINUS
	{ $$ = mk_negate(ps, &@$, $2); if (!$$) YYERROR; }
	| '+' expr %prec UMINUS
	{
		if (dsql_node_is_bool($2)) {
			dsql_error_set(ps, &@2, "unary '+' requires a "
				       "value operand");
			dsql_node_free($2);
			YYERROR;
		}
		$$ = $2;
	}
	| '(' expr ')'
	{ $$ = $2; }
	| INTEGER
	{ $$ = set_loc(ps, dsql_node_int($1), &@1); if (!$$) YYERROR; }
	| FLOAT
	{ $$ = set_loc(ps, dsql_node_float($1), &@1); if (!$$) YYERROR; }
	| STRING
	{
		$$ = set_loc(ps, dsql_node_string($1), &@1);
		if (!$$) {
			free($1);
			YYERROR;
		}
	}
	| NAME
	{
		$$ = set_loc(ps, dsql_node_name($1), &@1);
		if (!$$) {
			free($1);
			YYERROR;
		}
	}
	| NAME '(' ')'
	{
		$$ = set_loc(ps, dsql_node_call($1, NULL), &@$);
		if (!$$) {
			free($1);
			YYERROR;
		}
	}
	| NAME '(' arg_list ')'
	{
		$$ = set_loc(ps, dsql_node_call($1, $3), &@$);
		if (!$$) {
			free($1);
			dsql_node_free($3);
			YYERROR;
		}
	}
	;

arg_list
	: expr
	| arg_list ',' expr
	{
		struct dsql_node *a = $1;
		while (a->next)
			a = a->next;
		a->next = $3;
		$$ = $1;
	}
	;

%%

void dsql_error_set(struct dsql_pstate *ps, const struct dsql_loc *loc,
		    const char *fmt, ...)
{
	va_list ap;
	if (ps->error)
		return;		/* Keep the first error */
	ps->error = 1;
	if (!ps->err)
		return;
	ps->err->loc = *loc;
	va_start(ap, fmt);
	vsnprintf(ps->err->msg, sizeof(ps->err->msg), fmt, ap);
	va_end(ap);
}

static void dsqlyy_error(DSQLYY_LTYPE *loc, yyscan_t scanner,
			 struct dsql_pstate *ps, const char *msg)
{
	dsql_error_set(ps, loc, "%s", msg);
}

static void nomem(struct dsql_pstate *ps, const struct dsql_loc *loc)
{
	dsql_error_set(ps, loc, "insufficient memory");
	ps->nomem = 1;
}

static struct dsql_node *set_loc(struct dsql_pstate *ps,
				 struct dsql_node *n,
				 const struct dsql_loc *loc)
{
	if (!n) {
		nomem(ps, loc);
		return NULL;
	}
	n->loc = *loc;
	return n;
}

static struct dsql_node *mk_logical(struct dsql_pstate *ps,
				    const struct dsql_loc *loc,
				    enum dsql_op op, struct dsql_node *lhs,
				    struct dsql_node *rhs)
{
	struct dsql_node *bad = NULL;
	struct dsql_node *n;

	if (!dsql_node_is_bool(lhs))
		bad = lhs;
	else if (rhs && !dsql_node_is_bool(rhs))
		bad = rhs;
	if (bad) {
		dsql_error_set(ps, &bad->loc, "the operands of '%s' must be "
			       "comparison or boolean expressions",
			       dsql_op_str(op));
		goto err;
	}
	if (rhs)
		n = dsql_node_binop(op, lhs, rhs);
	else
		n = dsql_node_unop(op, lhs);
	if (!set_loc(ps, n, loc))
		goto err;
	return n;
 err:
	dsql_node_free(lhs);
	dsql_node_free(rhs);
	return NULL;
}

static struct dsql_node *mk_value_op(struct dsql_pstate *ps,
				     const struct dsql_loc *loc,
				     enum dsql_op op, struct dsql_node *lhs,
				     struct dsql_node *rhs)
{
	struct dsql_node *bad = NULL;
	struct dsql_node *n;

	if (dsql_node_is_bool(lhs))
		bad = lhs;
	else if (dsql_node_is_bool(rhs))
		bad = rhs;
	if (bad) {
		dsql_error_set(ps, &bad->loc, "the operands of '%s' must be "
			       "values, not comparison or boolean expressions",
			       dsql_op_str(op));
		goto err;
	}
	n = dsql_node_binop(op, lhs, rhs);
	if (!set_loc(ps, n, loc))
		goto err;
	return n;
 err:
	dsql_node_free(lhs);
	dsql_node_free(rhs);
	return NULL;
}

/* Negative numeric literals are folded into the constant */
static struct dsql_node *mk_negate(struct dsql_pstate *ps,
				   const struct dsql_loc *loc,
				   struct dsql_node *operand)
{
	struct dsql_node *n;

	switch (operand->kind) {
	case DSQL_N_INT:
		operand->ival = -operand->ival;
		operand->loc = *loc;
		return operand;
	case DSQL_N_FLOAT:
		operand->fval = -operand->fval;
		operand->loc = *loc;
		return operand;
	default:
		break;
	}
	if (dsql_node_is_bool(operand)) {
		dsql_error_set(ps, &operand->loc, "unary '-' requires a "
			       "value operand");
		dsql_node_free(operand);
		return NULL;
	}
	n = set_loc(ps, dsql_node_unop(DSQL_OP_NEG, operand), loc);
	if (!n)
		dsql_node_free(operand);
	return n;
}

static struct dsql_ident *mk_ident(struct dsql_pstate *ps,
				   const struct dsql_loc *loc, char *name)
{
	struct dsql_ident *i = calloc(1, sizeof(*i));
	if (!i) {
		nomem(ps, loc);
		free(name);
		return NULL;
	}
	i->name = name;
	i->loc = *loc;
	return i;
}

static struct dsql_select_item *mk_select_item(struct dsql_pstate *ps,
					       const struct dsql_loc *loc,
					       struct dsql_node *expr,
					       char *alias)
{
	struct dsql_select_item *s;
	if (!expr) {
		free(alias);
		return NULL;
	}
	s = calloc(1, sizeof(*s));
	if (!s) {
		nomem(ps, loc);
		dsql_node_free(expr);
		free(alias);
		return NULL;
	}
	s->expr = expr;
	s->alias = alias;
	return s;
}

static int dup_clause(struct dsql_pstate *ps, const struct dsql_loc *loc,
		      int present, const char *name)
{
	if (!present)
		return 0;
	dsql_error_set(ps, loc, "the '%s' clause may only appear once", name);
	return 1;
}

/* The scanner interface, generated by flex in dsql_lex.h */
int dsqlyy_lex_init_extra(struct dsql_pstate *ps, yyscan_t *scanner);
int dsqlyy_lex_destroy(yyscan_t scanner);
void *dsqlyy__scan_string(const char *str, yyscan_t scanner);

struct dsql_query *dsql_parse(const char *text, struct dsql_error *err)
{
	struct dsql_pstate ps;
	yyscan_t scanner;
	int rc;

	memset(&ps, 0, sizeof(ps));
	ps.err = err;
	if (err)
		memset(err, 0, sizeof(*err));

	ps.query = calloc(1, sizeof(*ps.query));
	if (!ps.query)
		goto enomem;
	if (dsqlyy_lex_init_extra(&ps, &scanner))
		goto enomem;
	if (!dsqlyy__scan_string(text, scanner)) {
		dsqlyy_lex_destroy(scanner);
		goto enomem;
	}
	rc = dsqlyy_parse(scanner, &ps);
	dsqlyy_lex_destroy(scanner);
	if (rc == 2)
		ps.nomem = 1;
	if (rc || ps.error) {
		dsql_query_free(ps.query);
		errno = ps.nomem ? ENOMEM : EINVAL;
		return NULL;
	}
	return ps.query;

 enomem:
	free(ps.query);
	if (err)
		snprintf(err->msg, sizeof(err->msg), "insufficient memory");
	errno = ENOMEM;
	return NULL;
}
