/* -*- c-basic-offset: 8 -*- */
/*
 * Conversion between the DSOS/QL AST (dsql_ast.h) and its XDR wire
 * form, dsos_ql_query, defined in sosapi.x.
 *
 * Sender:
 *	dsos_ql_query xq;
 *	if (dsql_query_encode(query, &xq) == 0) {
 *		... pass &xq to an RPC or xdr_dsos_ql_query() ...
 *		dsql_query_xdr_free(&xq);
 *	}
 *
 * Receiver, with xq decoded by xdr_dsos_ql_query():
 *	struct dsql_query *query = dsql_query_decode(&xq, &err);
 *
 * dsql_query_decode() treats its input as untrusted: it rejects
 * unknown node kinds and operators, missing operands, trees nested
 * more deeply than DSQL_XDR_MAX_DEPTH, and queries that the parser
 * itself would not produce (empty select or from lists, a limit or
 * resample width <= 0, or resample together with group_by).
 */
#ifndef _DSQL_XDR_H_
#define _DSQL_XDR_H_

#include "sosapi.h"
#include "dsql_ast.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DSQL_XDR_MAX_DEPTH 1024

/**
 * \brief Convert a query AST to its XDR form
 *
 * \param query The parsed query
 * \param xq    Receives the XDR form. Free it with dsql_query_xdr_free().
 * \retval 0      Success
 * \retval ENOMEM Insufficient memory, \c xq holds nothing to free
 */
int dsql_query_encode(const struct dsql_query *query, dsos_ql_query *xq);

/**
 * \brief Free the memory held by an XDR query
 *
 * Use for a query built by dsql_query_encode() or decoded by
 * xdr_dsos_ql_query(). The dsos_ql_query itself is not freed.
 */
void dsql_query_xdr_free(dsos_ql_query *xq);

/**
 * \brief Build a query AST from its XDR form
 *
 * \param xq  The XDR query
 * \param err If not NULL, receives a description of an invalid query.
 *            The location is that of the offending node, if any.
 * \retval query A query that must be freed with dsql_query_free()
 * \retval NULL  errno is EINVAL if \c xq is invalid, or ENOMEM
 */
struct dsql_query *dsql_query_decode(const dsos_ql_query *xq,
				     struct dsql_error *err);

#ifdef __cplusplus
}
#endif
#endif
