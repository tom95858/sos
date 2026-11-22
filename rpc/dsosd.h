/* -*- c-basic-offset: 8 -*- */
#ifndef _DSOSD_H_
#define _DSOSD_H_

/*
 * dsosd connection management (dsosd_main.c)
 *
 * dsosd services each TCP connection on its own thread. Requests on
 * one connection are handled in order; requests on different
 * connections run in parallel.
 */
struct dsosd_conn;

/*
 * Return the connection being serviced by the calling thread, or
 * NULL if the request did not arrive on a dsosd TCP connection
 * (e.g. UDP).
 */
struct dsosd_conn *dsosd_conn_current(void);

/*
 * Register a function to be called on the connection's thread when
 * the connection closes. Returns 0 or ENOMEM.
 */
typedef void (*dsosd_conn_close_fn)(void *arg);
int dsosd_conn_on_close(struct dsosd_conn *conn, dsosd_conn_close_fn fn, void *arg);

#endif
