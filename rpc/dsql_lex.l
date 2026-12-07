/* -*- c-basic-offset: 8 -*- */
/*
 * Flex scanner for DSOS/QL. See dsql_parse.y for the grammar.
 *
 * Lexical conventions, compatible with ast_lex() in ast.c:
 *  - Keywords are case-insensitive. 'order_by' and 'group_by' may
 *    also be written 'order by' and 'group by'.
 *  - Names start with a letter or '_' and may contain letters,
 *    digits and the characters '_', '$', '#' and '.'.
 *  - N"..." and N'...' are explicitly quoted names, used for
 *    attribute names that contain other characters, e.g. '(' or '-'.
 *  - "..." and '...' are string constants.
 *  - Text between '{' and '}' is ignored.
 *  - '=' is a synonym for '==', and '<>' for '!='.
 */
%{
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include "dsql_ast.h"
#include "dsql_parse.h"

#define YYSTYPE DSQLYY_STYPE
#define YYLTYPE DSQLYY_LTYPE

/* Advance the location over the text just matched */
static void loc_step(YYLTYPE *loc, const char *text, int len)
{
	int i;
	loc->first_line = loc->last_line;
	loc->first_column = loc->last_column + 1;
	for (i = 0; i < len; i++) {
		if (text[i] == '\n') {
			loc->last_line++;
			loc->last_column = 0;
		} else {
			loc->last_column++;
		}
	}
}
#define YY_USER_ACTION loc_step(yylloc, yytext, yyleng);

static const struct keyword {
	const char *name;
	int token;
} keywords[] = {
	{ "and",	AND },
	{ "as",		AS },
	{ "from",	FROM },
	{ "group_by",	GROUP_BY },
	{ "limit",	LIMIT },
	{ "not",	NOT },
	{ "or",		OR },
	{ "order_by",	ORDER_BY },
	{ "resample",	RESAMPLE },
	{ "select",	SELECT },
	{ "where",	WHERE },
};

static int keyword_cmp(const void *a, const void *b)
{
	return strcasecmp(a, ((const struct keyword *)b)->name);
}

/* Return a copy of 'len' bytes of 's' as a token value */
#define STRVAL(_s_, _len_)						\
	do {								\
		yylval->str = strndup((_s_), (_len_));			\
		if (!yylval->str) {					\
			dsql_error_set(yyextra, yylloc,			\
				       "insufficient memory");		\
			yyextra->nomem = 1;				\
			return LEX_ERROR;				\
		}							\
	} while (0)
%}

%option reentrant bison-bridge bison-locations
%option noyywrap nounput noinput never-interactive nodefault warn
%option prefix="dsqlyy_"
%option extra-type="struct dsql_pstate *"

DIGIT		[0-9]
EXP		[eE][-+]?{DIGIT}+
WS		[ \t\r\n]
NAME		[A-Za-z_][A-Za-z0-9_$#.]*

%%

{WS}+		/* skip white space */
"{"[^}]*"}"	/* skip decoration */
"{"		{
			dsql_error_set(yyextra, yylloc,
				       "unterminated '{' decoration");
			return LEX_ERROR;
		}

[Oo][Rr][Dd][Ee][Rr]{WS}+[Bb][Yy]	return ORDER_BY;
[Gg][Rr][Oo][Uu][Pp]{WS}+[Bb][Yy]	return GROUP_BY;

0[xX][0-9a-fA-F]+ |
{DIGIT}+	{
			char *end;
			errno = 0;
			yylval->ival = strtoll(yytext, &end, 0);
			if (errno == ERANGE) {
				dsql_error_set(yyextra, yylloc,
					       "integer constant '%s' is out "
					       "of range", yytext);
				return LEX_ERROR;
			}
			return INTEGER;
		}

{DIGIT}+"."{DIGIT}*{EXP}? |
"."{DIGIT}+{EXP}? |
{DIGIT}+{EXP}	{
			errno = 0;
			yylval->fval = strtod(yytext, NULL);
			if (errno == ERANGE && yylval->fval != 0.0) {
				dsql_error_set(yyextra, yylloc,
					       "numeric constant '%s' is out "
					       "of range", yytext);
				return LEX_ERROR;
			}
			return FLOAT;
		}

N\"[^"]*\" |
N\'[^']*\'	{ STRVAL(yytext + 2, yyleng - 3); return NAME; }

\"[^"]*\" |
\'[^']*\'	{ STRVAL(yytext + 1, yyleng - 2); return STRING; }

\"|\'		{
			dsql_error_set(yyextra, yylloc,
				       "unterminated quoted string");
			return LEX_ERROR;
		}

{NAME}		{
			const struct keyword *kw =
				bsearch(yytext, keywords,
					sizeof(keywords) / sizeof(keywords[0]),
					sizeof(keywords[0]), keyword_cmp);
			if (kw)
				return kw->token;
			STRVAL(yytext, yyleng);
			return NAME;
		}

"=="|"="	return EQ;
"!="|"<>"	return NE;
"<="		return LE;
">="		return GE;
"<"		return LT;
">"		return GT;

[-+*/(),;]	return yytext[0];

.		{
			dsql_error_set(yyextra, yylloc,
				       "unexpected character '%c'", yytext[0]);
			return LEX_ERROR;
		}

<<EOF>>		{
			/* Report errors at end of input after the last token */
			yylloc->first_line = yylloc->last_line;
			yylloc->first_column = yylloc->last_column + 1;
			yylloc->last_column = yylloc->first_column;
			return END;
		}

%%
