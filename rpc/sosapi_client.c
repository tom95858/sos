#define _GNU_SOURCE
#include <sys/queue.h>
#include <sos/sos.h>
#include <errno.h>
#include <assert.h>
#include <time.h>
#include <semaphore.h>
#include <stdarg.h>
#include <netdb.h>
#include <netinet/in.h>
#include <rpc/rpc.h>
#include "sosapi.h"
#include "sosapi_common.h"
#include "dsos.h"
#include "dsql_ast.h"
#include "dsql_xdr.h"

static const char *__rpc_err_str[] = {
	[RPC_SUCCESS] = "RPC_SUCCESS",
	[RPC_CANTENCODEARGS] = "RPC_CANTENCODEARGS",
	[RPC_CANTDECODERES] = "RPC_CANTDECODERES",
	[RPC_CANTSEND] = "RPC_CANTSEND",
	[RPC_CANTRECV] = "RPC_CANTRECV",
	[RPC_TIMEDOUT] = "RPC_TIMEDOUT",
	[RPC_INTR] = "RPC_INTR",
	[RPC_UDERROR] = "RPC_UDERROR",
	[RPC_VERSMISMATCH] = "RPC_VERSMISMATCH",
	[RPC_AUTHERROR] = "RPC_AUTHERROR",
	[RPC_PROGUNAVAIL] = "RPC_PROGUNAVAIL",
	[RPC_PROGVERSMISMATCH] = "RPC_PROGVERSMISMATCH",
	[RPC_PROCUNAVAIL] = "RPC_PROCUNAVAIL",
	[RPC_CANTDECODEARGS] = "RPC_CANTDECODEARGS",
	[RPC_SYSTEMERROR] = "RPC_SYSTEMERROR",
	[RPC_UNKNOWNHOST] = "RPC_UNKNOWNHOST",
	[RPC_UNKNOWNPROTO] = "RPC_UNKNOWNPROTO",
	[RPC_UNKNOWNADDR] = "RPC_UNKNOWNADDR",
	[RPC_NOBROADCAST] = "RPC_NOBROADCAST",
	[RPC_RPCBFAILURE] = "RPC_RPCBFAILURE",
	[RPC_PROGNOTREGISTERED] = "RPC_PROGNOTREGISTERED",
	[RPC_N2AXLATEFAILURE] = "RPC_N2AXLATEFAILURE",
	[RPC_TLIERROR] = "RPC_TLIERROR",
	[RPC_FAILED] = "RPC_FAILED",
	[RPC_INPROGRESS] = "RPC_INPROGRESS",
	[RPC_STALERACHANDLE] = "RPC_STALERACHANDLE",
	[RPC_CANTCONNECT] = "RPC_CANTCONNECT",
	[RPC_XPRTFAILED] = "RPC_XPRTFAILED",
	[RPC_CANTCREATESTREAM] = "RPC_CANTCREATESTREAM"
};

static inline const char *rpc_err_str(enum clnt_stat stat) {
	return __rpc_err_str[stat];
}

typedef struct dsos_completion_s {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	int count;		/* when this goes to zero, the condition variable is signaled */
} *dsos_completion_t;

struct dsos_client_s;
typedef struct dsos_client_s *dsos_client_t;
typedef struct dsos_client_request_s {
	LIST_ENTRY(dsos_client_request_s) w_link;	/* submit_wait list link */
	TAILQ_ENTRY(dsos_client_request_s) r_link;	/* request_q link */
	TAILQ_ENTRY(dsos_client_request_s) x_link;	/* x_queue link */
	int x_window;		/* counted in client->x_inflight */
	dsos_client_t client;
	enum clnt_stat rpc_err;
	dsos_completion_t completion;			/* shared between multiple requests */
	int detached;		/* nobody waits; the request thread frees it */
	int conn;		/* connection index to use, -1 for any */

	enum dsos_client_request_type_e {
		REQ_CONTAINER_OPEN = 1,
		REQ_SCHEMA_CREATE,
		REQ_SCHEMA_QUERY,
		REQ_SCHEMA_BY_NAME,
		REQ_SCHEMA_BY_UUID,
		REQ_PART_QUERY,
		REQ_PART_CREATE,
		REQ_PART_BY_NAME,
		REQ_PART_BY_UUID,
		REQ_PART_STATE_SET,
		REQ_PART_CHOWN,
		REQ_PART_CHMOD,
		REQ_TRANSACTION_BEGIN,
		REQ_TRANSACTION_END,
		REQ_OBJ_CREATE,
		REQ_OBJ_UPDATE,
		REQ_OBJ_DELETE,
		REQ_QUERY_CREATE,
		REQ_QUERY_SELECT,
		REQ_QUERY_SELECT2,
		REQ_QUERY_NEXT,
		REQ_QUERY_DESTROY,
		REQ_ITER_OBJ
	} kind;

	union {
		struct open_rqst_s {
			dsos_container_t cont;
			char *name;
			sos_perm_t perm;
			int mode;
			dsos_open_res res;
		} open;

		struct schema_create_req_s {
			dsos_container_t cont;
			dsos_schema_create_res res;
		} schema_create;

		struct schema_query_req_s {
			dsos_container_t cont;
			dsos_schema_query_res res;
			dsos_name_array_t *names;
		} schema_query;

		struct schema_by_name_rqst_s {
			dsos_container_t cont;
			char *name;
			dsos_schema_t schema;
			dsos_schema_res res;
		} schema_by_name;

		struct schema_by_uuid_rqst_s {
			dsos_container_t cont;
			uuid_t uuid;
			dsos_schema_t schema;
			dsos_schema_res res;
		} schema_by_uuid;

		struct part_create_req_s {
			dsos_container_t cont;
			dsos_part_spec spec;
			dsos_part_t part;
			dsos_part_res res;
		} part_create;

		struct part_query_req_s {
			dsos_container_t cont;
			dsos_part_query_res res;
			dsos_name_array_t *names;
		} part_query;

		struct part_by_name_rqst_s {
			dsos_container_t cont;
			char *name;
			dsos_part_t part;
			dsos_part_res res;
		} part_by_name;

		struct part_by_uuid_rqst_s {
			dsos_container_t cont;
			uuid_t uuid;
			dsos_part_t part;
			dsos_part_res res;
		} part_by_uuid;

		struct part_state_set_rqst_s {
			dsos_container_t cont;
			dsos_part_t part;
			sos_part_state_t state;
			int res;
		} part_state_set;

		struct part_chown_rqst_s {
			dsos_container_t cont;
			uid_t uid;
			gid_t gid;
			dsos_part_t part;
			int res;
		} part_chown;

		struct part_chmod_rqst_s {
			dsos_container_t cont;
			int mode;
			dsos_part_t part;
			int res;
		} part_chmod;

		struct transaction_begin_rqst_s {
			dsos_container_t cont;
			dsos_timespec timeout;
			dsos_transaction_res res;
		} transaction_begin;

		struct transaction_end_rqst_s {
			dsos_container_t cont;
			dsos_transaction_res res;
		} transaction_end;

		struct obj_create_rqst_s {
			dsos_container_id cont_id;
			dsos_obj_entry *obj_entry;
			u_int count;		/* objects on obj_entry */
			size_t bytes;		/* their total size */
			dsos_obj_create_res res;
			dsos_obj_create2_res res2;	/* OBJ_CREATE2 (v2) */
		} obj_create;

		struct obj_update_rqst_s {
			dsos_obj_entry *obj_entry;
			int res;
		} obj_update;

		struct obj_delete_rqst_s {
			dsos_obj_entry *obj_entry;
			int res;
		} obj_delete;

		struct query_create_rqst_s {
			dsos_query_t query;
			dsos_query_options opts;
			dsos_query_create_res res;
		} query_create;

		struct query_select_rqst_s {
			dsos_query_t query;
			dsos_query sql_str;
			dsos_ql_query *ql;	/* REQ_QUERY_SELECT2 only */
			dsos_query_select_res res;
		} query_select;

		struct query_next_rqst_s {
			dsos_query_t query;
			dsos_query_options opts;
			int v2;			/* res2 holds the result */
			dsos_query_next_res res;
			dsos_query_next2_res res2;
		} query_next;

		struct query_destroy_rqst_s {
			dsos_query_t query;
			dsos_query_destroy_res res;
		} query_destroy;

		struct iter_obj_rqst_s {
			struct dsos_iter_s *iter;
			int action;		/* enum iter_action */
			dsos_bytes bytes;	/* key for the find actions */
			dsos_obj_array_res res;
		} iter_obj;
	};
} *dsos_client_request_t;

/*
 * A connection to a server. Each connection has a thread that sends
 * one request at a time; requests either go to the client's shared
 * queue (any connection) or to a connection's own queue when they
 * must stay ordered with other requests (see request_conn()).
 */
struct dsos_conn_s {
	struct dsos_client_s *client;
	int idx;
	CLIENT *clnt;
	rpcvers_t vers;			/* negotiated protocol version */
	pthread_mutex_t *lock;		/* serializes use of clnt */
	pthread_mutex_t own_lock;
	pthread_t thread;
	TAILQ_HEAD(conn_request_q, dsos_client_request_s) pin_q;
};

struct dsos_client_s {
	CLIENT *client;			/* == conns[0].clnt, for direct calls */
	char *host;
	pthread_mutex_t rpc_lock;	/* == *conns[0].lock */
	int client_id;
	int shutdown;
	int conn_count;
	struct dsos_conn_s *conns;
	int queue_depth;
	double obj_count;
	double request_count;
	/* Transaction timestamps */
	struct timespec x_start;
	struct timespec x_end;
	/* General request queue, and the lock for every conn's pin_q */
	TAILQ_HEAD(client_request_s, dsos_client_request_s) request_q;
	pthread_mutex_t request_q_lock;
	pthread_cond_t request_cond;
	/* Requests queued here between x_start and x_end */
	pthread_mutex_t x_queue_lock;
	pthread_cond_t x_queue_cond;	/* signalled as x_inflight drops */
	TAILQ_HEAD(client_x_queue_q, dsos_client_request_s) x_queue;
	int x_inflight;		/* chunks sent before transaction end */
	int x_err;		/* first error from a detached request */
};

struct dsos_session_s {
	int client_count;	/* Number of clients */
	int next_client;	/* The next client to use */
	int conn_count;		/* Connections per client */
	int next_conn;		/* For assigning queries/iterators to a connection */
	const char **hosts;	/* One for each client */
	struct dsos_client_s *clients;
	enum dsos_session_state_e {
		CONNECTED,
		DISCONNECTED,
		ERROR
	} state;
	pthread_mutex_t lock;	/* Mutex across entire session */
	pthread_cond_t  cond;	/* For busy/idle condition */
};

struct dsos_container_s {
	char *path;
	dsos_session_t sess;	/* The session */
	int error;		/* Last error number */
	char err_msg[256];	/* Last error message from an RPC reply */
	int handle_count;	/* Number of servers */
	int handles[];		/* Array of container handles from each server */
};

struct dsos_schema_s {
	dsos_container_t cont;	/* The container */
	sos_schema_t schema;	/* The SOS schema */
	int handles[];		/* Array of schema handles from each server */
};

struct dsos_part_spec_ref_s {
	dsos_part_spec spec;
	struct dsos_part_spec_ref_s *next;
};

struct dsos_part_s {
	dsos_container_t cont;	/* The container */
	dsos_part_spec *spec;	/* The partition data */
	int handles[];		/* Array of partition handles from each server */
};

struct dsos_req_s;

/*
 * Per-server state for a query or iterator that is streaming objects
 * from every server.
 *
 * count	objects from this server buffered on the client
 * eof		the server has no more objects
 * last_batch	objects in the last batch the server returned
 * inflight	an outstanding refill request, or NULL
 *
 * When count drops to the low-water mark (half of last_batch) the
 * next batch is requested without waiting for it (prefetch). A
 * merge may only take the minimum object while every server that
 * isn't at eof has at least one object buffered, so when count
 * reaches zero the consumer waits for the outstanding refill.
 */
/* A batch of objects received from one server, consumed in order */
struct dsos_batch_s {
	TAILQ_ENTRY(dsos_batch_s) link;
	u_int count;			/* entries in the batch */
	u_int next;			/* next entry to emit */
	dsos_obj_entry *entries;	/* owned, taken from the XDR result */
};
TAILQ_HEAD(dsos_batch_q, dsos_batch_s);

struct dsos_fetch_s {
	int count;
	int eof;
	int last_batch;
	struct dsos_req_s *inflight;
	struct dsos_batch_q batches;	/* received, not yet emitted */
};

/*
 * k-way merge of the per-server batch queues
 *
 * Every server returns its objects in key order, so the merge keeps
 * a binary heap of the servers that have objects buffered, keyed by
 * each server's next entry. Emitting an object pops the top server,
 * builds the sos_obj_t for just that entry and re-sifts: O(log N) per
 * object for N servers, with no per-object tree node and no object
 * built until it is returned. When the key is a fixed-size,
 * non-join attribute, entries are compared on their raw bytes;
 * otherwise each comparison builds the objects (as slow as the old
 * RB tree, but correct). A batch that arrives out of order (for
 * example from a group-by query) is sorted when it arrives.
 */
struct dsos_merge_s {
	int n;				/* servers */
	int desc;			/* emit largest first */
	int zero_ref;			/* query results: no object reference */
	sos_schema_t schema;
	sos_attr_t key_attr;
	long key_off;			/* key offset in the object data, -1 if none */
	struct dsos_fetch_s *fetch;	/* n entries */
	int *heap;			/* server ids */
	int heap_len;
	int started;			/* heap built since the last reset */
};

/* This structure maintains a reference to an object in a tree sorted
 * by the object iterator/query key. This tree is used to maintain a
 * cache of sorted objects so that queries and iterators can return
 * multiple objects at a time.
 */
typedef struct dsos_tree_ref_s {
	struct sos_value_s key_value;	/* Iterator key value */
	sos_obj_t obj;			/* SOS object */
	struct ods_rbn rbn;		/* obj_tree node */
} *dsos_tree_ref_t;

struct dsos_iter_s {
	enum iter_action {
		DSOS_ITER_BEGIN,
		DSOS_ITER_END,
		DSOS_ITER_NEXT,
		DSOS_ITER_PREV,
		DSOS_ITER_FIND,
		DSOS_ITER_LUB,
		DSOS_ITER_GLB
	} action;
	dsos_container_t cont;		/* The container */
	int conn;			/* Connection index used for this iterator */
	dsos_schema_t schema;		/* The schema for objects on this iterator */
	sos_attr_t key_attr;		/* The attribute that is the key */
	dsos_iter_id *handles;		/* Server specific handle */
	struct dsos_fetch_s *fetch;	/* == merge.fetch */
	struct dsos_merge_s merge;
};

struct dsos_query_s {
	enum query_state {
		DSOS_QUERY_INIT,	/* Created, no select */
		DSOS_QUERY_SELECT,	/* Select completed, ready to deliver data */
		DSOS_QUERY_NEXT,	/* query_next has been called */
		DSOS_QUERY_EMPTY	/* No more data */
	} state;
	dsos_container_t cont;		/* The container */
	int conn;			/* Connection index used for this query */
	dsos_query_id *handles;		/* Server specific handle */
	struct dsos_fetch_s *fetch;	/* == merge.fetch */
	sos_schema_t schema;		/* The schema for objects on this iterator */
	sos_attr_t key_attr;		/* The attribute that is the key */
	u_int batch;			/* Objects per QUERY_NEXT2 (0 = server default) */
	struct dsos_merge_s merge;
	char err_msg[256];

};

typedef enum dsos_index_find_action {
	DSOS_INDEX_FIND = 1,
	DSOS_INDEX_FIND_LE,
	DSOS_INDEX_FIND_GE,
} dsos_index_find_action_t;

struct dsos_session_s g_session;
static int g_last_err;
static char g_last_errmsg[1024];

const char *dsos_last_errmsg(void) {
	return g_last_errmsg;
}

const int dsos_last_err(void) {
	return g_last_err;
}

const char *dsos_query_errmsg(dsos_query_t query)
{
	return query->err_msg;
}

static inline void dsos_res_init(dsos_session_t sess, dsos_res_t *res) {
	int i;
	res->count = sess->client_count;
	for (i = 0; i < res->count; i++)
		res->res[i] = 0;
	res->any_err = 0;
}

LIST_HEAD(dsos_wait_list_s, dsos_client_request_s);

typedef int (*dsos_request_completion_fn_t)
(dsos_client_t client, dsos_client_request_t request, dsos_res_t *res);

static void format_request_va(dsos_client_request_t request, va_list ap)
{
	switch (request->kind) {
	case REQ_CONTAINER_OPEN:
		memset(&request->open.res, 0, sizeof(request->open.res));
		request->open.cont = va_arg(ap, dsos_container_t);
		request->open.name = va_arg(ap, char *);
		request->open.perm = va_arg(ap, sos_perm_t);
		request->open.mode = va_arg(ap, int);
		break;
	case REQ_SCHEMA_CREATE:
		memset(&request->schema_create, 0, sizeof(request->schema_create));
		request->schema_create.cont = va_arg(ap, dsos_container_t);
		break;
	case REQ_SCHEMA_QUERY:
		memset(&request->schema_query, 0, sizeof(request->schema_query));
		request->schema_query.cont = va_arg(ap, dsos_container_t);
		request->schema_query.names = va_arg(ap, dsos_name_array_t *);
		break;
	case REQ_SCHEMA_BY_NAME:
		memset(&request->schema_by_name, 0, sizeof(request->schema_by_name));
		request->schema_by_name.cont = va_arg(ap, dsos_container_t);
		request->schema_by_name.name = va_arg(ap, char *);
		request->schema_by_name.schema = va_arg(ap, dsos_schema_t);
		break;
	case REQ_SCHEMA_BY_UUID:
		memset(&request->part_by_uuid, 0, sizeof(request->part_by_uuid));
		request->part_by_uuid.cont = va_arg(ap, dsos_container_t);
		uuid_copy(request->part_by_uuid.uuid, va_arg(ap, unsigned char *));
		request->schema_by_uuid.schema = va_arg(ap, dsos_schema_t);
		break;
	case REQ_PART_CREATE:
		memset(&request->part_create, 0, sizeof(request->part_create));
		request->part_create.cont = va_arg(ap, dsos_container_t);
		request->part_create.part = va_arg(ap, dsos_part_t);
		request->part_create.spec.name = va_arg(ap, char *);
		request->part_create.spec.path = va_arg(ap, char *);
		request->part_create.spec.desc = va_arg(ap, char *);
		request->part_create.spec.user_id = va_arg(ap, uid_t);
		request->part_create.spec.group_id = va_arg(ap, gid_t);
		request->part_create.spec.perm = va_arg(ap, long);
		break;
	case REQ_PART_QUERY:
		memset(&request->part_query, 0, sizeof(request->part_query));
		request->part_query.cont = va_arg(ap, dsos_container_t);
		request->part_query.names = va_arg(ap, dsos_name_array_t *);
		break;
	case REQ_PART_BY_NAME:
		memset(&request->part_by_name, 0, sizeof(request->part_by_name));
		request->part_by_name.cont = va_arg(ap, dsos_container_t);
		request->part_by_name.name = va_arg(ap, char *);
		request->part_by_name.part = va_arg(ap, dsos_part_t);
		break;
	case REQ_PART_BY_UUID:
		memset(&request->part_by_uuid, 0, sizeof(request->part_by_uuid));
		request->part_by_uuid.cont = va_arg(ap, dsos_container_t);
		uuid_copy(request->part_by_uuid.uuid, va_arg(ap, unsigned char *));
		request->part_by_uuid.part = va_arg(ap, dsos_part_t);
		break;
	case REQ_PART_STATE_SET:
		memset(&request->part_state_set, 0, sizeof(request->part_state_set));
		request->part_state_set.cont = va_arg(ap, dsos_container_t);
		request->part_state_set.part = va_arg(ap, dsos_part_t);
		request->part_state_set.state = va_arg(ap, sos_part_state_t);
		break;
	case REQ_PART_CHOWN:
		memset(&request->part_chown, 0, sizeof(request->part_chown));
		request->part_chown.cont = va_arg(ap, dsos_container_t);
		request->part_chown.part = va_arg(ap, dsos_part_t);
		request->part_chown.uid = va_arg(ap, uid_t);
		request->part_chown.gid = va_arg(ap, gid_t);
		break;
	case REQ_PART_CHMOD:
		memset(&request->part_chmod, 0, sizeof(request->part_chmod));
		request->part_chmod.cont = va_arg(ap, dsos_container_t);
		request->part_chmod.part = va_arg(ap, dsos_part_t);
		request->part_chmod.mode = va_arg(ap, int);
		break;
	case REQ_QUERY_CREATE:
		memset(&request->query_create.res, 0, sizeof(request->query_create.res));
		memset(&request->query_create.opts, 0, sizeof(request->query_create.opts));
		request->query_create.query = va_arg(ap, dsos_query_t);
		break;
	case REQ_QUERY_SELECT:
		memset(&request->query_select.res, 0, sizeof(request->query_select.res));
		request->query_select.query = va_arg(ap, dsos_query_t);
		request->query_select.sql_str = va_arg(ap, char *);
		request->query_select.ql = NULL;
		break;
	case REQ_QUERY_SELECT2:
		memset(&request->query_select.res, 0, sizeof(request->query_select.res));
		request->query_select.query = va_arg(ap, dsos_query_t);
		request->query_select.sql_str = va_arg(ap, char *);
		request->query_select.ql = va_arg(ap, dsos_ql_query *);
		break;
	case REQ_QUERY_NEXT:
		memset(&request->query_next.res, 0, sizeof(request->query_next.res));
		request->query_next.query = va_arg(ap, dsos_query_t);
		break;
	case REQ_QUERY_DESTROY:
		memset(&request->query_destroy.res, 0, sizeof(request->query_destroy.res));
		request->query_destroy.query = va_arg(ap, dsos_query_t);
		break;
	case REQ_TRANSACTION_BEGIN:
		memset(&request->transaction_begin.res, 0, sizeof(request->transaction_begin.res));
		request->transaction_begin.cont = va_arg(ap, dsos_container_t);
		request->transaction_begin.timeout = va_arg(ap, dsos_timespec);
		break;
	case REQ_TRANSACTION_END:
		memset(&request->transaction_end.res, 0,
		       sizeof(request->transaction_begin.res));
		request->transaction_end.cont = va_arg(ap, dsos_container_t);
		break;
	case REQ_ITER_OBJ:
		memset(&request->iter_obj, 0, sizeof(request->iter_obj));
		request->iter_obj.iter = va_arg(ap, struct dsos_iter_s *);
		request->iter_obj.action = va_arg(ap, int);
		{
			sos_key_t key = va_arg(ap, sos_key_t);
			if (key) {
				request->iter_obj.bytes.dsos_bytes_len = sos_key_len(key);
				request->iter_obj.bytes.dsos_bytes_val = malloc(sos_key_len(key));
				memcpy(request->iter_obj.bytes.dsos_bytes_val,
				       sos_key_value(key), sos_key_len(key));
			}
		}
		break;
	case REQ_OBJ_CREATE:
	case REQ_OBJ_UPDATE:
	case REQ_OBJ_DELETE:
		assert(0 == "unsupported");
	}
	return;
}

/*
 * Choose the connection for a request. Requests whose order matters
 * relative to each other are pinned to one connection, whose thread
 * sends them in FIFO order:
 * - container open, transactions and object create/update/delete
 *   use connection 0 (a transaction end must not overtake the object
 *   requests queued before it);
 * - every request for a query or iterator uses that query's or
 *   iterator's connection (QUERY_NEXT/ITER_NEXT advance server state).
 * Everything else may use any connection.
 */
static int request_conn(dsos_client_request_t request)
{
	int conn;
	switch (request->kind) {
	case REQ_CONTAINER_OPEN:
	case REQ_TRANSACTION_BEGIN:
	case REQ_TRANSACTION_END:
	case REQ_OBJ_CREATE:
	case REQ_OBJ_UPDATE:
	case REQ_OBJ_DELETE:
		conn = 0;
		break;
	case REQ_QUERY_CREATE:
		conn = request->query_create.query->conn;
		break;
	case REQ_QUERY_SELECT:
	case REQ_QUERY_SELECT2:
		conn = request->query_select.query->conn;
		break;
	case REQ_QUERY_NEXT:
		conn = request->query_next.query->conn;
		break;
	case REQ_QUERY_DESTROY:
		conn = request->query_destroy.query->conn;
		break;
	case REQ_ITER_OBJ:
		conn = request->iter_obj.iter->conn;
		break;
	default:
		return -1;
	}
	return conn % request->client->conn_count;
}

/* Queue a request for its client's connection threads */
static void queue_request(dsos_client_request_t request)
{
	dsos_client_t client = request->client;
	request->conn = request_conn(request);
	pthread_mutex_lock(&client->request_q_lock);
	if (request->conn >= 0)
		TAILQ_INSERT_TAIL(&client->conns[request->conn].pin_q, request, r_link);
	else
		TAILQ_INSERT_TAIL(&client->request_q, request, r_link);
	/* Any thread may take an unpinned request, only one a pinned one */
	pthread_cond_broadcast(&client->request_cond);
	pthread_mutex_unlock(&client->request_q_lock);
}

/*
 * An outstanding request to one or more servers, returned by
 * submit() and consumed by req_wait().
 */
typedef struct dsos_req_s {
	dsos_session_t sess;
	dsos_request_completion_fn_t complete_fn;
	struct dsos_completion_s completion;	/* shared by all requests */
	struct dsos_wait_list_s wait_list;
} *dsos_req_t;

static dsos_req_t submit_va(dsos_session_t sess, uint64_t client_mask,
			    dsos_request_completion_fn_t complete_fn,
			    enum dsos_client_request_type_e kind, va_list ap_in)
{
	int client_id;
	va_list ap;
	dsos_client_request_t request;
	dsos_req_t req = calloc(1, sizeof(*req));
	if (!req)
		return NULL;
	req->sess = sess;
	req->complete_fn = complete_fn;
	pthread_mutex_init(&req->completion.lock, NULL);
	pthread_cond_init(&req->completion.cond, NULL);
	LIST_INIT(&req->wait_list);

	for (client_id = 0; client_id < sess->client_count; client_id++) {
		if (0 == ((1L << client_id) & client_mask))
			continue;
		dsos_client_t client = &sess->clients[client_id];

		request = calloc(1, sizeof *request);
		if (!request)
			goto err_0;

		request->completion = &req->completion;
		request->client = client;
		request->kind = kind;

		va_copy(ap, ap_in);
		format_request_va(request, ap);
		va_end(ap);

		LIST_INSERT_HEAD(&req->wait_list, request, w_link);
		req->completion.count += 1;
	}

	/*
	 * The count is final before any request is queued, so a
	 * request thread can't drive it to zero early.
	 */
	LIST_FOREACH(request, &req->wait_list, w_link)
		queue_request(request);
	return req;
 err_0:
	while (!LIST_EMPTY(&req->wait_list)) {
		request = LIST_FIRST(&req->wait_list);
		LIST_REMOVE(request, w_link);
		free(request);
	}
	free(req);
	return NULL;
}

/**
 * @brief Submit a request to DSOS servers without waiting
 *
 * @param sess The session handle
 * @param client_mask A bitmask of servers to which requests will be submitted,
 *             -1 means all servers in the session
 * @param complete_fn Called for each server's response by req_wait()
 * @param kind The type of the request
 * @param ... Request dependent parameters
 * @return The request handle, or NULL with errno set
 */
static dsos_req_t submit(dsos_session_t sess, uint64_t client_mask,
			 dsos_request_completion_fn_t complete_fn,
			 enum dsos_client_request_type_e kind, ...)
{
	dsos_req_t req;
	va_list ap;
	va_start(ap, kind);
	req = submit_va(sess, client_mask, complete_fn, kind, ap);
	va_end(ap);
	if (!req)
		errno = ENOMEM;
	return req;
}

/**
 * @brief Wait for a submitted request, run its completion function
 * for each server on the calling thread, and free it.
 */
static int req_wait(dsos_req_t req, dsos_res_t *pres)
{
	dsos_client_request_t request;

	pthread_mutex_lock(&req->completion.lock);
	while (req->completion.count)
		pthread_cond_wait(&req->completion.cond, &req->completion.lock);
	pthread_mutex_unlock(&req->completion.lock);

	dsos_res_init(req->sess, pres);
	while (!LIST_EMPTY(&req->wait_list)) {
		request = LIST_FIRST(&req->wait_list);
		LIST_REMOVE(request, w_link);
		req->complete_fn(request->client, request, pres);
		free(request);
	}
	pthread_mutex_destroy(&req->completion.lock);
	pthread_cond_destroy(&req->completion.cond);
	free(req);
	return pres->any_err;
}

/**
 * @brief Submit a request to DSOS servers and wait for the result
 *
 * @param sess The session handle
 * @param client_mask A bitmask of servers to which requests will be submitted,
 *             -1 means all servers in the session
 * @param complete_fn The function to call when all servers have responded
 * @param pres A pointer to the dsos_res_t result structure
 * @param kind The type of the request
 * @param ... Request dependent parameters
 * @return 0 Success
 * @return ENOMEM There was insufficient memory to submit the request
 */
int submit_wait(dsos_session_t sess, uint64_t client_mask,
		dsos_request_completion_fn_t complete_fn, dsos_res_t *pres,
		enum dsos_client_request_type_e kind, ...)
{
	dsos_req_t req;
	va_list ap;
	va_start(ap, kind);
	req = submit_va(sess, client_mask, complete_fn, kind, ap);
	va_end(ap);
	if (!req) {
		dsos_res_init(sess, pres);
		return ENOMEM;
	}
	return req_wait(req, pres);
}

static void cache_sos_object(struct ods_rbt *tree, sos_obj_t obj, sos_attr_t key_attr)
{
	dsos_tree_ref_t tree_ref = malloc(sizeof *tree_ref);
	assert(tree_ref);

	tree_ref->obj = obj;
	sos_value_init(&tree_ref->key_value, obj, key_attr);
	ods_rbn_init(&tree_ref->rbn, &tree_ref->key_value);
	ods_rbt_ins(tree, &tree_ref->rbn);
}

/*
 * Streaming refill helpers shared by queries and iterators. See
 * struct dsos_fetch_s.
 */
static int dsos_prefetch_enabled(void)
{
	static int enabled = -1;
	if (enabled < 0) {
		const char *s = getenv("DSOS_PREFETCH");
		enabled = (s && 0 == strcmp(s, "0")) ? 0 : 1;
	}
	return enabled;
}

/* Buffered object count at or below which the next batch is requested */
static int fetch_low_water(struct dsos_fetch_s *f)
{
	if (!dsos_prefetch_enabled())
		return 0;
	return f->last_batch > 2 ? f->last_batch / 2 : 1;
}

/* Wait for this server's outstanding refill, if any */
static void fetch_wait(struct dsos_fetch_s *f)
{
	dsos_res_t res;
	dsos_req_t req = f->inflight;
	if (!req)
		return;
	f->inflight = NULL;
	(void)req_wait(req, &res);
}

static sos_obj_t sos_obj_from_entry(int client_id, sos_schema_t schema, dsos_obj_entry *obj_e);

static void free_batch(struct dsos_batch_s *b)
{
	u_int i;
	for (i = 0; i < b->count; i++)
		free(b->entries[i].value.dsos_obj_value_val);
	free(b->entries);
	free(b);
}

static int merge_init(struct dsos_merge_s *m, int n)
{
	int i;
	memset(m, 0, sizeof(*m));
	m->n = n;
	m->key_off = -1;
	m->fetch = calloc(n, sizeof(*m->fetch));
	m->heap = calloc(n, sizeof(*m->heap));
	if (!m->fetch || !m->heap) {
		free(m->fetch);
		free(m->heap);
		return ENOMEM;
	}
	for (i = 0; i < n; i++)
		TAILQ_INIT(&m->fetch[i].batches);
	return 0;
}

/* Set the schema and key of the objects being merged */
static void merge_set_key(struct dsos_merge_s *m, sos_schema_t schema,
			  sos_attr_t key_attr, int zero_ref)
{
	sos_obj_t tmp;
	m->schema = schema;
	m->key_attr = key_attr;
	m->zero_ref = zero_ref;
	m->key_off = -1;
	if (!schema || !key_attr || sos_attr_is_array(key_attr)
	    || sos_attr_type(key_attr) == SOS_TYPE_JOIN)
		return;
	/* The key's offset in the data the server sends (sos_obj_ptr) */
	tmp = sos_obj_malloc(schema);
	if (!tmp)
		return;
	m->key_off = (char *)sos_obj_attr_data(tmp, key_attr, NULL)
		- (char *)sos_obj_ptr(tmp);
	sos_obj_put(tmp);
}

/* Wait for every outstanding refill and drop everything buffered */
static void merge_reset(struct dsos_merge_s *m)
{
	struct dsos_batch_s *b;
	int i;
	for (i = 0; i < m->n; i++)
		fetch_wait(&m->fetch[i]);
	for (i = 0; i < m->n; i++) {
		while ((b = TAILQ_FIRST(&m->fetch[i].batches))) {
			TAILQ_REMOVE(&m->fetch[i].batches, b, link);
			free_batch(b);
		}
		memset(&m->fetch[i], 0, sizeof(m->fetch[i]));
		TAILQ_INIT(&m->fetch[i].batches);
	}
	m->heap_len = 0;
	m->started = 0;
}

static void merge_free(struct dsos_merge_s *m)
{
	if (!m->fetch)
		return;
	merge_reset(m);
	free(m->fetch);
	free(m->heap);
	m->fetch = NULL;
	m->heap = NULL;
}

/* Compare two entries by key, in emit order (negative: a first) */
static int merge_entry_cmp(struct dsos_merge_s *m, dsos_obj_entry *a, dsos_obj_entry *b)
{
	int rc;
	if (m->key_off >= 0
	    && a->value.dsos_obj_value_len >= m->key_off + sos_attr_size(m->key_attr)
	    && b->value.dsos_obj_value_len >= m->key_off + sos_attr_size(m->key_attr)) {
		struct sos_value_s va, vb;
		memset(&va, 0, sizeof(va));
		memset(&vb, 0, sizeof(vb));
		va.type = vb.type = sos_attr_type(m->key_attr);
		va.attr = vb.attr = m->key_attr;
		va.data = (sos_value_data_t)(a->value.dsos_obj_value_val + m->key_off);
		vb.data = (sos_value_data_t)(b->value.dsos_obj_value_val + m->key_off);
		rc = sos_value_cmp(&va, &vb);
	} else {
		struct sos_value_s va_, vb_;
		sos_obj_t oa = sos_obj_new_from_data(m->schema, a->value.dsos_obj_value_val,
						     a->value.dsos_obj_value_len);
		sos_obj_t ob = sos_obj_new_from_data(m->schema, b->value.dsos_obj_value_val,
						     b->value.dsos_obj_value_len);
		sos_value_t va = sos_value_init(&va_, oa, m->key_attr);
		sos_value_t vb = sos_value_init(&vb_, ob, m->key_attr);
		rc = (va && vb) ? sos_value_cmp(va, vb) : 0;
		sos_value_put(va);
		sos_value_put(vb);
		sos_obj_put(oa);
		sos_obj_put(ob);
	}
	return m->desc ? -rc : rc;
}

static __thread struct dsos_merge_s *sort_merge;
static int merge_qsort_cmp(const void *a, const void *b)
{
	return merge_entry_cmp(sort_merge, (dsos_obj_entry *)a, (dsos_obj_entry *)b);
}

/*
 * Queue a batch received from server cid. Takes ownership of
 * entries. Called from completion functions, on the consumer thread.
 */
static void merge_add(struct dsos_merge_s *m, int cid,
		      dsos_obj_entry *entries, u_int count)
{
	struct dsos_batch_s *b;
	u_int i;

	if (!count) {
		free(entries);
		return;
	}
	for (i = 1; i < count; i++)
		if (merge_entry_cmp(m, &entries[i - 1], &entries[i]) > 0)
			break;
	if (i < count) {
		sort_merge = m;
		qsort(entries, count, sizeof(*entries), merge_qsort_cmp);
	}
	b = malloc(sizeof(*b));
	if (!b) {
		for (i = 0; i < count; i++)
			free(entries[i].value.dsos_obj_value_val);
		free(entries);
		m->fetch[cid].eof = 1;
		return;
	}
	b->count = count;
	b->next = 0;
	b->entries = entries;
	TAILQ_INSERT_TAIL(&m->fetch[cid].batches, b, link);
	m->fetch[cid].count += count;
}

static dsos_obj_entry *merge_head(struct dsos_merge_s *m, int cid)
{
	struct dsos_batch_s *b = TAILQ_FIRST(&m->fetch[cid].batches);
	return &b->entries[b->next];
}

static int merge_heap_cmp(struct dsos_merge_s *m, int i, int j)
{
	return merge_entry_cmp(m, merge_head(m, m->heap[i]), merge_head(m, m->heap[j]));
}

static void merge_swap(struct dsos_merge_s *m, int i, int j)
{
	int t = m->heap[i];
	m->heap[i] = m->heap[j];
	m->heap[j] = t;
}

static void merge_sift_down(struct dsos_merge_s *m, int i)
{
	for (;;) {
		int l = 2 * i + 1, r = l + 1, top = i;
		if (l < m->heap_len && merge_heap_cmp(m, l, top) < 0)
			top = l;
		if (r < m->heap_len && merge_heap_cmp(m, r, top) < 0)
			top = r;
		if (top == i)
			return;
		merge_swap(m, i, top);
		i = top;
	}
}

static void merge_push(struct dsos_merge_s *m, int cid)
{
	int i = m->heap_len++;
	m->heap[i] = cid;
	while (i > 0 && merge_heap_cmp(m, i, (i - 1) / 2) < 0) {
		merge_swap(m, i, (i - 1) / 2);
		i = (i - 1) / 2;
	}
}

/*
 * Return the next object in key order, or NULL when every server is
 * done. refill(ctx, cid) is called after an object from cid has been
 * consumed; it returns with cid either holding at least one object or
 * at eof, which is what makes taking the heap top safe.
 */
static sos_obj_t merge_next(struct dsos_merge_s *m,
			    void (*refill)(void *, int), void *ctx)
{
	struct dsos_batch_s *b;
	dsos_obj_entry *e;
	sos_obj_t obj;
	int cid;

	if (!m->started) {
		m->heap_len = 0;
		for (cid = 0; cid < m->n; cid++)
			if (m->fetch[cid].count)
				merge_push(m, cid);
		m->started = 1;
	}
	if (!m->heap_len)
		return NULL;
	cid = m->heap[0];
	b = TAILQ_FIRST(&m->fetch[cid].batches);
	e = &b->entries[b->next];
	obj = sos_obj_from_entry(cid, m->schema, e);
	if (m->zero_ref)
		sos_obj_ref_ptr(obj)->dsos_ref.obj_ref = 0;
	if (++b->next == b->count) {
		TAILQ_REMOVE(&m->fetch[cid].batches, b, link);
		free_batch(b);
	}
	m->fetch[cid].count -= 1;
	refill(ctx, cid);
	if (!m->fetch[cid].count)
		m->heap[0] = m->heap[--m->heap_len];
	merge_sift_down(m, 0);
	return obj;
}

static sos_obj_t sos_obj_from_entry(int client_id, sos_schema_t schema, dsos_obj_entry *obj_e)
{
	sos_obj_ref_t *ref;
	sos_obj_t obj;

	obj = sos_obj_new_from_data(schema,
				    obj_e->value.dsos_obj_value_val,
				    obj_e->value.dsos_obj_value_len);
	assert(obj);
	ref = sos_obj_ref_ptr(obj);
	assert(ref);
	ref->dsos_ref.client_id = client_id;
	ref->dsos_ref.cont_id = obj_e->cont_id;
	ref->dsos_ref.part_id = obj_e->part_id;
	ref->dsos_ref.schema_id = obj_e->schema_id;
	ref->dsos_ref.obj_ref = obj_e->obj_ref;

	return obj;
}

/* Send an iterator positioning/advance request on conn */
static enum clnt_stat send_iter_obj(struct dsos_conn_s *conn, dsos_client_request_t rqst)
{
	struct iter_obj_rqst_s *r = &rqst->iter_obj;
	int client_id = conn->client->client_id;
	dsos_container_id cont_id = r->iter->cont->handles[client_id];
	dsos_iter_id iter_id = r->iter->handles[client_id];
	enum clnt_stat rpc_err;

	memset(&r->res, 0, sizeof(r->res));
	pthread_mutex_lock(conn->lock);
	switch (r->action) {
	case DSOS_ITER_BEGIN:
		rpc_err = iter_begin_1(cont_id, iter_id, &r->res, conn->clnt);
		break;
	case DSOS_ITER_NEXT:
		rpc_err = iter_next_1(cont_id, iter_id, &r->res, conn->clnt);
		break;
	case DSOS_ITER_PREV:
		rpc_err = iter_prev_1(cont_id, iter_id, &r->res, conn->clnt);
		break;
	case DSOS_ITER_END:
		rpc_err = iter_end_1(cont_id, iter_id, &r->res, conn->clnt);
		break;
	case DSOS_ITER_FIND:
		rpc_err = iter_find_1(cont_id, iter_id, r->bytes, &r->res, conn->clnt);
		break;
	case DSOS_ITER_GLB:
		rpc_err = iter_find_glb_1(cont_id, iter_id, r->bytes, &r->res, conn->clnt);
		break;
	case DSOS_ITER_LUB:
		rpc_err = iter_find_lub_1(cont_id, iter_id, r->bytes, &r->res, conn->clnt);
		break;
	default:
		assert(NULL == "invalid iterator action");
		rpc_err = RPC_FAILED;
	}
	pthread_mutex_unlock(conn->lock);
	return rpc_err;
}

/*
 * Send an object create list as an OBJ_CREATE2 array. The array
 * entries are shallow copies of the list entries.
 */
static enum clnt_stat send_obj_create2(struct dsos_conn_s *conn,
				       dsos_client_request_t rqst)
{
	struct obj_create_rqst_s *r = &rqst->obj_create;
	dsos_obj_entry *obj_e;
	dsos_obj_vec vec;
	enum clnt_stat rpc_err;
	u_int i = 0;

	vec.dsos_obj_vec_len = 0;
	for (obj_e = r->obj_entry; obj_e; obj_e = obj_e->next)
		vec.dsos_obj_vec_len++;
	vec.dsos_obj_vec_val = calloc(vec.dsos_obj_vec_len ? vec.dsos_obj_vec_len : 1,
				      sizeof(*vec.dsos_obj_vec_val));
	if (!vec.dsos_obj_vec_val)
		return RPC_SYSTEMERROR;
	for (obj_e = r->obj_entry; obj_e; obj_e = obj_e->next) {
		vec.dsos_obj_vec_val[i] = *obj_e;
		vec.dsos_obj_vec_val[i].next = NULL;
		i++;
	}
	pthread_mutex_lock(conn->lock);
	rpc_err = obj_create2_2(r->cont_id, vec, &r->res2, conn->clnt);
	pthread_mutex_unlock(conn->lock);
	free(vec.dsos_obj_vec_val);
	return rpc_err;
}

static int send_request(struct dsos_conn_s *conn, dsos_client_request_t rqst)
{
	dsos_client_t client = conn->client;
	const char *op_name;
	const char *err_msg;
	switch (rqst->kind) {
	case REQ_OBJ_CREATE:
		memset(&rqst->obj_create.res, 0, sizeof(rqst->obj_create.res));
		memset(&rqst->obj_create.res2, 0, sizeof(rqst->obj_create.res2));
		if (conn->vers >= SOSVERS2) {
			rqst->rpc_err = send_obj_create2(conn, rqst);
			op_name = "obj_create2_2";
			if (rqst->rpc_err != RPC_SUCCESS)
				goto rpc_err;
			if (rqst->obj_create.res2.error) {
				g_last_err = rqst->obj_create.res2.error;
				err_msg = rqst->obj_create.res2.error_msg;
				goto op_err;
			}
			break;
		}
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			obj_create_1(
				rqst->obj_create.obj_entry,
				&rqst->obj_create.res,
				conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "obj_create_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->obj_create.res.error) {
			g_last_err = rqst->obj_create.res.error;
			err_msg = rqst->obj_create.res.dsos_obj_create_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_TRANSACTION_BEGIN:
		memset(&rqst->transaction_begin.res, 0, sizeof(rqst->transaction_begin.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			transaction_begin_1(
				rqst->transaction_begin.cont->handles[client->client_id],
				rqst->transaction_begin.timeout,
				&rqst->transaction_begin.res,
				conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "transaction_begin_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->transaction_begin.res.error) {
			g_last_err = rqst->transaction_begin.res.error;
			err_msg = rqst->transaction_begin.res.dsos_transaction_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_TRANSACTION_END:
		memset(&rqst->transaction_end.res, 0, sizeof(rqst->transaction_end.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			transaction_end_1(
				rqst->transaction_end.cont->handles[client->client_id],
				&rqst->transaction_end.res,
				conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "transaction_end_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->transaction_end.res.error) {
			g_last_err = rqst->transaction_end.res.error;
			err_msg = rqst->transaction_end.res.dsos_transaction_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_SCHEMA_BY_NAME:
		memset(&rqst->schema_by_name.res, 0, sizeof(rqst->schema_by_name.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			schema_find_by_name_1(rqst->schema_by_name.cont->handles[client->client_id],
					      rqst->schema_by_name.name,
					      &rqst->schema_by_name.res,
					      conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "schema_find_by_name_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->schema_by_name.res.error) {
			g_last_err = rqst->schema_by_name.res.error;
			err_msg =  rqst->schema_by_name.res.dsos_schema_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_SCHEMA_QUERY:
		memset(&rqst->schema_query.res, 0, sizeof(rqst->schema_query.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			schema_query_1(rqst->schema_query.cont->handles[client->client_id],
				       &rqst->schema_query.res,
				       conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "schema_query_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->schema_query.res.error) {
			g_last_err = rqst->schema_query.res.error;
			err_msg =  rqst->schema_query.res.dsos_schema_query_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_SCHEMA_BY_UUID:
		memset(&rqst->schema_by_uuid.res, 0, sizeof(rqst->schema_by_uuid.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			schema_find_by_uuid_1(rqst->schema_by_uuid.schema->cont->handles[client->client_id],
					      (char *)rqst->schema_by_uuid.uuid,
					      &rqst->schema_by_uuid.res,
					      conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "schema_find_by_uuid_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->schema_by_uuid.res.error) {
			g_last_err = rqst->schema_by_uuid.res.error;
			err_msg =  rqst->schema_by_uuid.res.dsos_schema_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_PART_CREATE:
		memset(&rqst->part_create.res, 0, sizeof(rqst->part_create.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			part_create_1(rqst->part_create.cont->handles[client->client_id],
					rqst->part_create.spec,
					&rqst->part_create.res,
					conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "part_create_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->part_create.res.error) {
			g_last_err = rqst->part_create.res.error;
			err_msg =  rqst->part_create.res.dsos_part_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_PART_BY_NAME:
		memset(&rqst->part_by_name.res, 0, sizeof(rqst->part_by_name.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			part_find_by_name_1(rqst->part_by_name.cont->handles[client->client_id],
					      rqst->part_by_name.name,
					      &rqst->part_by_name.res,
					      conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "part_find_by_name_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->part_by_name.res.error) {
			g_last_err = rqst->part_by_name.res.error;
			err_msg =  rqst->part_by_name.res.dsos_part_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_PART_QUERY:
		memset(&rqst->part_query.res, 0, sizeof(rqst->part_query.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			part_query_1(rqst->part_query.cont->handles[client->client_id],
				       &rqst->part_query.res,
				       conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "part_query_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->part_query.res.error) {
			g_last_err = rqst->part_query.res.error;
			err_msg =  rqst->part_query.res.dsos_part_query_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_PART_BY_UUID:
		memset(&rqst->part_by_uuid.res, 0, sizeof(rqst->part_by_uuid.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			part_find_by_uuid_1(rqst->part_by_uuid.part->cont->handles[client->client_id],
					      (char *)rqst->part_by_uuid.uuid,
					      &rqst->part_by_uuid.res,
					      conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "part_find_by_uuid_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->part_by_uuid.res.error) {
			g_last_err = rqst->part_by_uuid.res.error;
			err_msg =  rqst->part_by_uuid.res.dsos_part_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_QUERY_SELECT2:
		memset(&rqst->query_select.res, 0, sizeof(rqst->query_select.res));
		if (conn->vers >= SOSVERS2) {
			pthread_mutex_lock(conn->lock);
			rqst->rpc_err =
				query_select2_2(rqst->query_select.query->cont->handles[client->client_id],
						rqst->query_select.query->handles[client->client_id],
						*rqst->query_select.ql,
						&rqst->query_select.res,
						conn->clnt);
			pthread_mutex_unlock(conn->lock);
			op_name = "query_select2_2";
			/*
			 * A server without QUERY_SELECT2 is sent the
			 * text, which it parses itself
			 */
			if (rqst->rpc_err != RPC_PROCUNAVAIL) {
				if (rqst->rpc_err != RPC_SUCCESS)
					goto rpc_err;
				if (rqst->query_select.res.error) {
					g_last_err = rqst->query_select.res.error;
					err_msg = rqst->query_select.res.dsos_query_select_res_u.error_msg;
					goto op_err;
				}
				break;
			}
			memset(&rqst->query_select.res, 0, sizeof(rqst->query_select.res));
		}
		/* fall through */
	case REQ_QUERY_SELECT:
		memset(&rqst->query_select.res, 0, sizeof(rqst->query_select.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			query_select_1(rqst->query_select.query->cont->handles[client->client_id],
				       rqst->query_select.query->handles[client->client_id],
				       rqst->query_select.sql_str,
				       &rqst->query_select.res,
				       conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "query_select_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->query_select.res.error) {
			g_last_err = rqst->query_select.res.error;
			err_msg =  rqst->query_select.res.dsos_query_select_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_QUERY_NEXT:
		memset(&rqst->query_next.res, 0, sizeof(rqst->query_next.res));
		memset(&rqst->query_next.res2, 0, sizeof(rqst->query_next.res2));
		if (conn->vers >= SOSVERS2) {
			rqst->query_next.v2 = 1;
			pthread_mutex_lock(conn->lock);
			rqst->rpc_err = query_next2_2(rqst->query_next.query->cont->handles[client->client_id],
						      rqst->query_next.query->handles[client->client_id],
						      rqst->query_next.query->batch,
						      &rqst->query_next.res2,
						      conn->clnt);
			pthread_mutex_unlock(conn->lock);
			op_name = "query_next2_2";
		} else {
			pthread_mutex_lock(conn->lock);
			rqst->rpc_err = query_next_1(rqst->query_next.query->cont->handles[client->client_id],
						     rqst->query_next.query->handles[client->client_id],
						     &rqst->query_next.res,
						     conn->clnt);
			pthread_mutex_unlock(conn->lock);
			op_name = "query_next_1";
		}
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		/* An empty query is the normal end, not an error to report */
		break;
	case REQ_CONTAINER_OPEN:
		memset(&rqst->open.res, 0, sizeof(rqst->open.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err = open_1(rqst->open.name, rqst->open.perm, rqst->open.mode,
				       &rqst->open.res, conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "open_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->open.res.error) {
			g_last_err = rqst->open.res.error;
			err_msg = rqst->open.res.dsos_open_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_QUERY_CREATE:
		memset(&rqst->query_create.res, 0, sizeof(rqst->query_create.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			query_create_1(rqst->query_create.query->cont->handles[client->client_id],
				       rqst->query_create.opts,
				       &rqst->query_create.res,
				       conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "query_create_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->query_create.res.error) {
			g_last_err = rqst->query_create.res.error;
			err_msg = rqst->query_create.res.dsos_query_create_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_QUERY_DESTROY:
		memset(&rqst->query_destroy.res, 0, sizeof(rqst->query_destroy.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			query_destroy_1(rqst->query_destroy.query->cont->handles[client->client_id],
				       rqst->query_destroy.query->handles[client->client_id],
				       &rqst->query_destroy.res,
				       conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "query_destroy_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->query_destroy.res.error) {
			g_last_err = rqst->query_destroy.res.error;
			err_msg = rqst->query_destroy.res.dsos_query_destroy_res_u.error_msg;
			goto op_err;
		}
		break;
	case REQ_OBJ_UPDATE:
		memset(&rqst->obj_update.res, 0, sizeof(rqst->obj_update.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			obj_update_1(
				rqst->obj_update.obj_entry,
				&rqst->obj_update.res,
				conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "obj_update_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->obj_update.res) {
			g_last_err = rqst->obj_update.res;
			err_msg = "obj_update_1() error";
			/* TODO? Change obj_update to contain proper
			 *       error message? */
			goto op_err;
		}
		break;
	case REQ_OBJ_DELETE:
		memset(&rqst->obj_delete.res, 0, sizeof(rqst->obj_delete.res));
		pthread_mutex_lock(conn->lock);
		rqst->rpc_err =
			obj_delete_1(
				rqst->obj_delete.obj_entry,
				&rqst->obj_delete.res,
				conn->clnt);
		pthread_mutex_unlock(conn->lock);
		op_name = "obj_delete_1";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		if (rqst->obj_delete.res) {
			g_last_err = rqst->obj_delete.res;
			err_msg = "obj_delete_1() error";
			goto op_err;
		}
		break;
	case REQ_ITER_OBJ:
		rqst->rpc_err = send_iter_obj(conn, rqst);
		op_name = "iter_obj";
		if (rqst->rpc_err != RPC_SUCCESS)
			goto rpc_err;
		break;
	default:
		assert(0 == "Invalid request");
	}
	return 0;
 rpc_err:
	snprintf(g_last_errmsg, sizeof(g_last_errmsg),
		 "%s: failed on client %s[%d] with "
		 "RPC error %d\n", op_name,
		 client->host, client->client_id, rqst->rpc_err);
	g_last_err = RPC_ERROR(rqst->rpc_err);
	return RPC_ERROR(rqst->rpc_err);
 op_err:
	snprintf(g_last_errmsg, sizeof(g_last_errmsg), "%s: %s", op_name, err_msg);
	return g_last_err;
}

static void free_obj_list(dsos_obj_entry *obj_e)
{
	dsos_obj_entry *next;
	while (obj_e) {
		next = obj_e->next;
		free(obj_e->value.dsos_obj_value_val);
		free(obj_e);
		obj_e = next;
	}
}

/*
 * Free a request that nobody is waiting for (object create, update
 * and delete requests queued during a transaction).
 */
static void free_detached_request(dsos_client_request_t rqst)
{
	switch (rqst->kind) {
	case REQ_OBJ_CREATE:
		free_obj_list(rqst->obj_create.obj_entry);
		xdr_free((xdrproc_t)xdr_dsos_obj_create_res, (char *)&rqst->obj_create.res);
		xdr_free((xdrproc_t)xdr_dsos_obj_create2_res, (char *)&rqst->obj_create.res2);
		break;
	case REQ_OBJ_UPDATE:
		free_obj_list(rqst->obj_update.obj_entry);
		break;
	case REQ_OBJ_DELETE:
		free_obj_list(rqst->obj_delete.obj_entry);
		break;
	default:
		break;
	}
	pthread_mutex_destroy(&rqst->completion->lock);
	pthread_cond_destroy(&rqst->completion->cond);
	free(rqst->completion);
	free(rqst);
}

static void complete_request(dsos_client_request_t rqst)
{
	dsos_completion_t completion = rqst->completion;
	if (rqst->detached) {
		if (rqst->x_window) {
			dsos_client_t client = rqst->client;
			pthread_mutex_lock(&client->x_queue_lock);
			client->x_inflight -= 1;
			pthread_cond_broadcast(&client->x_queue_cond);
			pthread_mutex_unlock(&client->x_queue_lock);
		}
		free_detached_request(rqst);
		return;
	}
	/*
	 * Decrement and signal while holding the lock; otherwise the
	 * waiter can test the count, we decrement and broadcast, and
	 * then the waiter sleeps forever.
	 */
	pthread_mutex_lock(&completion->lock);
	if (0 == --completion->count)
		pthread_cond_broadcast(&completion->cond);
	pthread_mutex_unlock(&completion->lock);
}

/*
 * Connection thread: send requests pinned to this connection first,
 * then requests any connection may send.
 */
static void *request_proc_fn(void *arg)
{
	struct dsos_conn_s *conn = arg;
	dsos_client_t client = conn->client;
	dsos_client_request_t rqst;
	int rc;

	pthread_mutex_lock(&client->request_q_lock);
	while (!client->shutdown) {
		rqst = TAILQ_FIRST(&conn->pin_q);
		if (rqst) {
			TAILQ_REMOVE(&conn->pin_q, rqst, r_link);
		} else {
			rqst = TAILQ_FIRST(&client->request_q);
			if (!rqst) {
				pthread_cond_wait(&client->request_cond,
						  &client->request_q_lock);
				continue;
			}
			TAILQ_REMOVE(&client->request_q, rqst, r_link);
		}
		pthread_mutex_unlock(&client->request_q_lock);
		rc = send_request(conn, rqst);
		if (IS_RPC_ERROR(rc))
			printf("Error %d sending RPC. Msg is '%s'\n", rc, dsos_last_errmsg());
		/* Nobody waits for a detached request: dsos_transaction_end reports it */
		if (rc && rqst->detached)
			__sync_bool_compare_and_swap(&client->x_err, 0, rc);
		complete_request(rqst);
		pthread_mutex_lock(&client->request_q_lock);
	}
	pthread_mutex_unlock(&client->request_q_lock);
	return NULL;
}

/*
 * Create a TCP client handle for a session host entry. An entry of
 * the form "host:port" connects directly to that port (bypassing the
 * portmapper), which allows more than one dsosd per host (see
 * DSOSD_PORT in dsosd_main.c).
 */
static CLIENT *dsos_clnt_create(const char *host, rpcvers_t vers)
{
	char name[256];
	char *colon;
	struct addrinfo hints, *ai;
	struct sockaddr_in sin;
	int sock = RPC_ANYSOCK;
	CLIENT *clnt;

	colon = strrchr(host, ':');
	if (!colon)
		return clnt_create(host, SOSDB, vers, "tcp");

	snprintf(name, sizeof(name), "%.*s", (int)(colon - host), host);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(name, NULL, &hints, &ai))
		return NULL;
	memcpy(&sin, ai->ai_addr, sizeof(sin));
	freeaddrinfo(ai);
	sin.sin_port = htons(atoi(colon + 1));
	clnt = clnttcp_create(&sin, SOSDB, vers, &sock, 0, 0);
	return clnt;
}

void dsos_session_close(dsos_session_t sess)
{
	dsos_client_t client;
	int client_id, i;

	for (client_id = 0; client_id < sess->client_count; client_id ++) {
		client = &sess->clients[client_id];
		pthread_mutex_lock(&client->request_q_lock);
		client->shutdown = 1;
		pthread_cond_broadcast(&client->request_cond);
		pthread_mutex_unlock(&client->request_q_lock);
	}
	for (client_id = 0; client_id < sess->client_count; client_id ++) {
		client = &sess->clients[client_id];
		for (i = 0; i < client->conn_count; i++) {
			struct dsos_conn_s *conn = &client->conns[i];
			void *dontcare;
			pthread_join(conn->thread, &dontcare);
			auth_destroy(conn->clnt->cl_auth);
			clnt_destroy(conn->clnt);
		}
	}
}

/*
 * Create a connection to the host with our auth and timeout
 * settings, using the newest protocol version the server supports.
 * DSOS_PROTOCOL_VERSION=1 forces version 1.
 */
static CLIENT *dsos_conn_create(const char *host, rpcvers_t *pvers)
{
	struct timeval timeout = {
		600, 0
	};
	struct timeval ping_timeout = {
		30, 0
	};
	const char *force = getenv("DSOS_PROTOCOL_VERSION");
	rpcvers_t vers = SOSVERS2;
	enum clnt_stat stat;
	CLIENT *clnt;

	if (force && atoi(force) == SOSVERS)
		vers = SOSVERS;
	for (;;) {
		clnt = dsos_clnt_create(host, vers);
		if (clnt && vers == SOSVERS)
			break;
		if (clnt) {
			/*
			 * A direct host:port connection isn't checked
			 * against the portmapper; ping to find out if
			 * the server speaks this version.
			 */
			stat = clnt_call(clnt, NULLPROC,
					 (xdrproc_t)xdr_void, NULL,
					 (xdrproc_t)xdr_void, NULL, ping_timeout);
			if (stat == RPC_SUCCESS)
				break;
			clnt_destroy(clnt);
			if (stat != RPC_PROGVERSMISMATCH)
				return NULL;
		}
		if (vers == SOSVERS)
			return NULL;
		/* Old server: fall back to version 1 */
		vers = SOSVERS;
	}
	*pvers = vers;
	clnt->cl_auth = authsys_create_default();
#ifdef __not_yet__
	char servername[MAXNETNAMELEN];
	host2netname(servername, host, NULL);
	clnt->cl_auth = authdes_seccreate(servername, 60, host, NULL);
#endif
	clnt_control(clnt, CLSET_TIMEOUT, (char *)&timeout);
	return clnt;
}

/*
 * Connections per server. Requests that must stay ordered share a
 * connection (see request_conn()), so more connections let
 * independent queries, iterators and session operations proceed in
 * parallel. Override with DSOS_CONN_PER_SERVER.
 */
#define DSOS_CONN_PER_SERVER_DEFAULT 2
static int dsos_conn_per_server(void)
{
	const char *s = getenv("DSOS_CONN_PER_SERVER");
	int n = s ? atoi(s) : DSOS_CONN_PER_SERVER_DEFAULT;
	if (n < 1)
		n = 1;
	if (n > 16)
		n = 16;
	return n;
}

dsos_session_t dsos_session_open(const char *config_file)
{
	dsos_session_t session;
	char hostname[256];
	char *s;
	int i;
	int rc;
	int host_count;
	FILE* f = fopen(config_file, "r");
	if (!f)
		return NULL;
	host_count = 0;
	while (NULL != (s = fgets(hostname, sizeof(hostname), f))) {
		if (hostname[0] == '#')
			/* Comment line */
			continue;
		if (hostname[0] == '\0')
			/* Empty line */
			continue;
		if (hostname[0] == '\n')
			/* Empty line */
			continue;
		host_count += 1;
	}
	session = calloc(1, sizeof(*session));
	if (!session)
		return NULL;
	session->client_count = host_count;
	session->hosts = calloc(host_count, sizeof(void *));
	session->clients = calloc(host_count, sizeof(struct dsos_client_s));

	i = 0;
	fseek(f, 0L, SEEK_SET);
	while (NULL != (s = fgets(hostname, sizeof(hostname), f))) {
		if (hostname[0] == '#')
			/* Comment line */
			continue;
		if (hostname[0] == '\0')
			/* Empty line */
			continue;
		if (hostname[0] == '\n')
			/* Empty line */
			continue;
		/* Strip the newline if present */
		char *s = strstr(hostname, "\n");
		if (s)
			*s = '\0';
		session->hosts[i] = strdup(hostname);
		i += 1;
	}

	session->conn_count = dsos_conn_per_server();
	for (i = 0; i < host_count; i++) {
		int c;
		dsos_client_t client = &session->clients[i];
		client->conns = calloc(session->conn_count, sizeof(*client->conns));
		if (!client->conns) {
			errno = ENOMEM;
			return NULL;
		}
		pthread_mutex_init(&client->rpc_lock, NULL);
		client->client_id = i;
		client->host = strdup(session->hosts[i]);
		client->shutdown = 0;
		client->request_count = 0;
		client->queue_depth = 0;
		client->obj_count = 0;
		TAILQ_INIT(&client->request_q);
		pthread_mutex_init(&client->request_q_lock, NULL);
		pthread_cond_init(&client->request_cond, NULL);
		TAILQ_INIT(&client->x_queue);
		pthread_mutex_init(&client->x_queue_lock, NULL);
		pthread_cond_init(&client->x_queue_cond, NULL);
		for (c = 0; c < session->conn_count; c++) {
			struct dsos_conn_s *conn = &client->conns[c];
			conn->client = client;
			conn->idx = c;
			TAILQ_INIT(&conn->pin_q);
			conn->clnt = dsos_conn_create(session->hosts[i], &conn->vers);
			if (conn->clnt == NULL) {
				fprintf(stderr, "Error creating client %d connection %d\n", i, c);
				errno = ENOTCONN;
				return NULL;
			}
			if (c == 0) {
				/* Direct callers use client->client under rpc_lock */
				conn->lock = &client->rpc_lock;
				client->client = conn->clnt;
			} else {
				pthread_mutex_init(&conn->own_lock, NULL);
				conn->lock = &conn->own_lock;
			}
		}
		client->conn_count = session->conn_count;
		for (c = 0; c < session->conn_count; c++) {
			struct dsos_conn_s *conn = &client->conns[c];
			rc = pthread_create(&conn->thread, NULL, request_proc_fn, conn);
			if (rc)
				return NULL;
			char thread_name[16];
			snprintf(thread_name, sizeof(thread_name), "client:%d.%d",
				 (uint8_t)i, (uint8_t)c);
			pthread_setname_np(conn->thread, thread_name);
		}
	}

	session->next_client = 0;
	return session;
}

void dsos_container_close(dsos_container_t cont)
{
	;
}
void dsos_container_commit(dsos_container_t cont)
{
	;
}

int dsos_container_error(dsos_container_t cont, char** err_msg)
{
	if (err_msg)
		*err_msg = cont->err_msg;
	return cont->error;
}

static int
open_complete_fn(dsos_client_t client,
		   dsos_client_request_t request,
		   dsos_res_t *res)
{
	enum dsos_error derr;
	struct dsos_open_res *ores = &request->open.res;
	dsos_container_t cont = request->open.cont;

	if (request->rpc_err) {
		res->any_err = RPC_ERROR(request->rpc_err);
		res->res[request->client->client_id] = res->any_err;
	} else if (request->open.res.error) {
		res->any_err = request->open.res.error;
		res->res[request->client->client_id] = res->any_err;
	} else {
		cont->handles[client->client_id] = request->open.res.dsos_open_res_u.cont;
	}
	return 0;
}

dsos_container_t
dsos_container_open(
		dsos_session_t sess,
		const char *path,
		sos_perm_t perm,
		int mode)
{
	dsos_container_t cont = calloc(1, sizeof *cont + sess->client_count * sizeof(int *));
	if (!cont)
		return NULL;
	pthread_mutex_init(&sess->lock, NULL);
	pthread_cond_init(&sess->cond, NULL);
	cont->sess = sess;
	cont->handle_count = sess->client_count;
	cont->path = strdup(path);
	if (!cont->path)
		goto err_0;

	dsos_res_t res;
	int rc = submit_wait(sess, -1, open_complete_fn, &res,
			     REQ_CONTAINER_OPEN, cont, path, perm, mode);
	if (rc) {
		errno = rc;
		return NULL;
	}
	return cont;
 err_0:
	return NULL;
}

const char *dsos_container_path(dsos_container_t cont)
{
	return cont->path;
}

static inline dsos_schema_t dsos_schema_alloc(dsos_container_t cont)
{
	dsos_schema_t s;
	size_t size = sizeof(*s) + (cont->handle_count * sizeof(s->handles[0]));
	s = calloc(1, size);
	if (s)
		s->cont = cont;
	return s;
}

void dsos_schema_free(dsos_schema_t schema)
{
	if (!schema)
		return;
	if (schema->schema)
		sos_schema_free(schema->schema);
	free(schema);
}

dsos_schema_t dsos_schema_create(dsos_container_t cont, sos_schema_t schema, dsos_res_t *res)
{
	int i;
	enum clnt_stat rpc_err;
	dsos_schema_t dschema = dsos_schema_alloc(cont);
	dsos_res_init(cont->sess, res);
	dsos_schema_spec *spec = dsos_spec_from_schema(schema);
	if (!spec) {
		res->any_err = errno;
		goto err_0;
	}
	dsos_schema_res schema_res = {};
	for (i = 0; i < cont->handle_count; i++) {
		dsos_client_t client = &cont->sess->clients[i];
		memset(&schema_res, 0, sizeof(schema_res));
		pthread_mutex_lock(&client->rpc_lock);
		rpc_err = schema_create_1(cont->handles[i], *spec, &schema_res, client->client);
		pthread_mutex_unlock(&client->rpc_lock);
		if (rpc_err != RPC_SUCCESS) {
			res->any_err = DSOS_ERR_CLIENT;
			break;
		}
		if (schema_res.error) {
			res->any_err = schema_res.error;
			cont->error = schema_res.error;
			strcpy(cont->err_msg, schema_res.dsos_schema_res_u.error_msg);
			xdr_free((xdrproc_t)xdr_dsos_schema_res, (char *)&schema_res);
			break;
		}
		if (i == 0) {
			dschema->schema = dsos_schema_from_spec(schema_res.dsos_schema_res_u.spec);
			assert(dschema->schema);
		}
		dschema->handles[i] = schema_res.dsos_schema_res_u.spec->id;
		xdr_free((xdrproc_t)xdr_dsos_schema_res, (char *)&schema_res);
	}
	if (res->any_err)
		goto err_1;
	dsos_spec_free(spec);
	return dschema;
 err_1:
	dsos_spec_free(spec);
 err_0:
	dsos_schema_free(dschema);
	return NULL;
}

static int
schema_by_name_complete_fn(dsos_client_t client,
			   dsos_client_request_t request,
			   dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_schema_res *sres = &request->schema_by_name.res;
	struct schema_by_name_rqst_s *rqst = &request->schema_by_name;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = sres->error;
		request->schema_by_name.schema->handles[client->client_id] =
				sres->dsos_schema_res_u.spec->id;
		if (derr == 0 && rqst->schema->schema == NULL) {
			/*
			* We only need to instantiate one local
			* instance of the schema
			*/
			rqst->schema->schema =
				dsos_schema_from_spec(sres->dsos_schema_res_u.spec);
			if (!rqst->schema->schema)
				derr = errno;
		} else if (derr == 0) {
#if 0
			/*
			* Make certain this schema's UUID matches the one
			* we instantiated for the first schema. Otherwise,
			* we have different schema with the same name.
			*/
			uuid_t uuid;
			sos_schema_uuid(rqst->schema->schema, uuid);
			if (uuid_compare(sres->dsos_schema_res_u.spec->uuid,
					uuid)) {
				/* We received a remote schema with a mismatched UUID */
				derr = EEXIST;
				g_last_err = derr;
				snprintf(g_last_errmsg, sizeof(g_last_errmsg),
					"%s: schema UUID mismatch on client %d\n",
					__func__, client->client_id);
			}
#endif
		}
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_schema_res,
		 (char *)&request->schema_by_name.res);
	return 0;
}

dsos_schema_t
dsos_schema_by_name(dsos_container_t cont, const char *name)
{
	dsos_res_t res;
	int rc;
	dsos_schema_t schema = dsos_schema_alloc(cont);
	if (!schema)
		return NULL;
	dsos_res_init(cont->sess, &res);
	rc = submit_wait(cont->sess, -1, schema_by_name_complete_fn, &res,
			 REQ_SCHEMA_BY_NAME, cont, name, schema);
	if (rc)
		goto err_0;
	return schema;
err_0:
	errno = res.any_err;
	dsos_schema_free(schema);
	return NULL;
}

sos_schema_t dsos_schema_local(dsos_schema_t schema)
{
	return schema->schema;
}

static int
schema_by_uuid_complete_fn(dsos_client_t client,
			   dsos_client_request_t request,
			   dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_schema_res *sres =
		&request->schema_by_name.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = sres->error;
		if (derr == 0 && request->schema_by_uuid.schema->schema == NULL) {
			/*
			 * We only need to instantiate one local
			 * instance of the schema
			 */
			request->schema_by_uuid.schema->schema =
				dsos_schema_from_spec(sres->dsos_schema_res_u.spec);
			if (!request->schema_by_uuid.schema->schema)
				derr = errno;
		}
		request->schema_by_uuid.schema->handles[client->client_id] =
			sres->dsos_schema_res_u.spec->id;
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_schema_res, (char *)&request->schema_by_name.res);
	return 0;
}

dsos_schema_t
dsos_schema_by_uuid(dsos_container_t cont, const uuid_t uuid)
{
	dsos_res_t res;
	int rc;
	dsos_schema_t schema = dsos_schema_alloc(cont);
	if (!schema)
		return NULL;
	dsos_res_init(cont->sess, &res);
	rc = submit_wait(cont->sess, -1, schema_by_uuid_complete_fn, &res,
			 REQ_SCHEMA_BY_UUID, cont, uuid, schema);
	if (rc)
		goto err_0;
	return schema;
err_0:
	free(schema);
	return NULL;
}

sos_schema_t dsos_schema_schema(dsos_schema_t schema)
{
	return schema->schema;
}

sos_attr_t dsos_schema_attr_by_id(dsos_schema_t schema, int attr_id)
{
	if (schema->schema)
		return sos_schema_attr_by_id(schema->schema, attr_id);
	return NULL;
}
sos_attr_t dsos_schema_attr_by_name(dsos_schema_t schema, const char *name)
{
	if (schema->schema)
		return sos_schema_attr_by_name(schema->schema, name);
	return NULL;
}

void dsos_name_array_free(dsos_name_array_t names)
{
	int i;
	if (!names)
		return;
	for (i = 0; i < names->count; i++)
		free(names->names[i]);
	free(names->names);
	free(names);
}

static int
schema_query_complete_fn(dsos_client_t client,
			 dsos_client_request_t request,
			 dsos_res_t *res)
{
	int i;
	dsos_name_array_t names = NULL;
	enum dsos_error derr = 0;
	struct dsos_schema_query_res *qres =
			&request->schema_query.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = qres->error;
	}
	if (!derr) {
		derr = ENOMEM;
		names = calloc(1, sizeof(*names));
		if (!names)
			goto out;
		names->count = qres->dsos_schema_query_res_u.names.names_len;
		names->names = calloc(names->count, sizeof(char *));
		if (!names->names)
			goto out;
		for (i = 0; i < names->count; i++) {
			names->names[i] =
				strdup(qres->dsos_schema_query_res_u.names.names_val[i]);
			if (!names->names[i])
				goto out;
		}
		*request->schema_query.names = names;
		derr = 0;
	}
out:
	if (derr) {
		if (names) {
			for (i = 0; i < names->count; i++)
				free(names->names[i]);
			free(names->names);
			free(names);
		}
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_schema_query_res, (char *)&request->schema_query.res);
	return 0;
}

dsos_name_array_t dsos_schema_query(dsos_container_t cont)
{
	dsos_res_t res;
	dsos_name_array_t names = NULL;

	dsos_res_init(cont->sess, &res);
	int rc =
		submit_wait(cont->sess, 1, schema_query_complete_fn, &res,
			    REQ_SCHEMA_QUERY, cont, &names);
	if (rc)
		goto err_0;
	return names;
err_0:
	return NULL;
}

int dsos_schema_attr_count(dsos_schema_t schema)
{
	if (!schema->schema)
		return 0;
	return sos_schema_attr_count(schema->schema);
}

void dsos_schema_print(dsos_schema_t schema, FILE *fp)
{
	sos_schema_print(schema->schema, fp);
}

static inline dsos_part_t dsos_part_alloc(dsos_container_t cont)
{
	dsos_part_t p;
	size_t size = sizeof(*p) + (cont->handle_count * sizeof(p->handles[0]));
	p = calloc(1, size);
	if (p)
		p->cont = cont;
	return p;
}

static int
part_create_complete_fn(dsos_client_t client,
			dsos_client_request_t request,
			dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_part_res *pres = &request->part_create.res;
	dsos_part_t part = request->part_create.part;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = pres->error;
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	if (!derr) {
		if (!part->spec) {
			part->spec =
				dsos_part_spec_dup(&pres->dsos_part_res_u.spec);
			if (!part->spec) {
				res->res[client->client_id] = ENOMEM;
				if (!res->any_err)
					res->any_err = ENOMEM;
				goto out;
			}
		}
		part->handles[client->client_id] =
			pres->dsos_part_res_u.spec.id;
	}
out:
	if (!request->rpc_err)
		xdr_free((xdrproc_t)xdr_dsos_part_res, (char *)pres);
	return 0;
}

void dsos_part_free(dsos_part_t part)
{
	free(part->spec->path);
	free(part->spec->name);
	free(part->spec->desc);
	free(part->spec);
	free(part);
}

dsos_part_t dsos_part_create(dsos_container_t cont,
				const char *name,
				const char *path,
				const char *desc,
				uid_t uid, gid_t gid, int perm)
{
	dsos_res_t res;
	int rc;
	dsos_part_t part = dsos_part_alloc(cont);
	if (!part)
		return NULL;
	dsos_res_init(cont->sess, &res);
	rc = submit_wait(cont->sess, -1, part_create_complete_fn, &res,
			 REQ_PART_CREATE, cont, part, name, path, desc, uid, gid, perm);
	if (rc)
		goto err_0;
	return part;
err_0:
	free(part);
	return NULL;
}

static int
part_by_name_complete_fn(dsos_client_t client,
			dsos_client_request_t request,
			dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_part_res *sres =
		&request->part_by_name.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = sres->error;
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	if (!derr) {
		if (!request->part_by_name.part->spec)
			request->part_by_name.part->spec =
				dsos_part_spec_dup(&request->part_by_name.res.dsos_part_res_u.spec);
		request->part_by_name.part->handles[client->client_id] =
			request->part_by_name.res.dsos_part_res_u.spec.id;
	}
	xdr_free((xdrproc_t)xdr_dsos_part_res, (char *)&request->part_by_name.res);
	return 0;
}

dsos_part_t
dsos_part_by_name(dsos_container_t cont, const char *name)
{
	dsos_res_t res;
	int rc;
	dsos_part_t part = dsos_part_alloc(cont);
	if (!part)
		return NULL;
	dsos_res_init(cont->sess, &res);
	rc = submit_wait(cont->sess, -1, part_by_name_complete_fn, &res,
			 REQ_PART_BY_NAME, cont, name, part);
	if (rc)
		goto err_0;
	return part;
err_0:
	free(part);
	return NULL;
}

static int
part_by_uuid_complete_fn(dsos_client_t client,
			dsos_client_request_t request,
			dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_schema_res *sres =
		&request->schema_by_name.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = sres->error;
		if (derr == 0 && request->schema_by_uuid.schema->schema == NULL) {
			/*
			 * We only need to instantiate one local
			 * instance of the schema.
			 */
			request->schema_by_uuid.schema->schema =
				dsos_schema_from_spec(sres->dsos_schema_res_u.spec);
			if (!request->schema_by_uuid.schema->schema)
				derr = errno;
		}

		request->schema_by_uuid.schema->handles[client->client_id] =
			sres->dsos_schema_res_u.spec->id;
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_schema_res, (char *)&request->schema_by_name.res);
	return 0;
}

dsos_part_t
dsos_part_by_uuid(dsos_container_t cont, const uuid_t uuid)
{
	dsos_res_t res;
	int rc;
	dsos_part_t part = dsos_part_alloc(cont);
	if (!part)
		return NULL;
	dsos_res_init(cont->sess, &res);
	rc = submit_wait(cont->sess, -1, part_by_uuid_complete_fn, &res,
			 REQ_PART_BY_UUID, uuid, part);
	if (rc)
		goto err_0;
	return part;
err_0:
	free(part);
	return NULL;
}

static int
part_query_complete_fn(dsos_client_t client,
			dsos_client_request_t request,
			dsos_res_t *res)
{
	int i;
	dsos_name_array_t names = NULL;
	enum dsos_error derr = 0;
	struct dsos_part_query_res *qres =
			&request->part_query.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = qres->error;
	}
	if (!derr) {
		derr = ENOMEM;
		names = calloc(1, sizeof(*names));
		if (!names)
			goto out;
		names->names = calloc(1, sizeof(char *));
		if (!names->names)
			goto out;
		names->count = qres->dsos_part_query_res_u.names.names_len;
		for (i = 0; i < names->count; i++) {
			names->names[i] =
				strdup(qres->dsos_part_query_res_u.names.names_val[i]);
			if (!names->names[i])
				goto out;
		}
		*request->schema_query.names = names;
		derr = 0;
	}
out:
	if (derr) {
		if (names) {
			for (i = 0; i < names->count; i++)
				free(names->names[i]);
			free(names->names);
			free(names);
		}
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_part_query_res, (char *)&request->part_query.res);
	return 0;
}

dsos_name_array_t dsos_part_query(dsos_container_t cont)
{
	dsos_res_t res;
	dsos_name_array_t names = NULL;

	dsos_res_init(cont->sess, &res);
	int rc =
		submit_wait(cont->sess, 1, part_query_complete_fn, &res,
			    REQ_PART_QUERY, cont, &names);
	if (rc)
		goto err_0;
	return names;
err_0:
	return NULL;
}

/* dsos_part_state_set */
static int
part_state_set_complete_fn(dsos_client_t client,
			dsos_client_request_t request,
			dsos_res_t *res)
{
	int derr = 0;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = request->part_state_set.res;
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_int, (char *)&request->part_state_set.res);
	return 0;
}

int dsos_part_state_set(dsos_part_t part, sos_part_state_t state)
{
	dsos_res_t res;
	int rc;
	dsos_res_init(part->cont->sess, &res);
	rc = submit_wait(part->cont->sess, -1, part_state_set_complete_fn, &res,
			 REQ_PART_STATE_SET, part, state);
	if (rc)
		return rc;
	return res.any_err;
}

static int
part_chown_complete_fn(dsos_client_t client,
		       dsos_client_request_t request,
		       dsos_res_t *res)
{
	int derr = 0;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = request->part_chown.res;
	}
	if (!res->any_err)
		res->any_err = derr;

	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_int, (char *)&request->part_chown.res);
	return 0;
}

int dsos_part_chown(dsos_part_t part, uid_t uid, gid_t gid)
{
	dsos_res_t res;
	int rc;
	dsos_res_init(part->cont->sess, &res);
	rc = submit_wait(part->cont->sess, -1, part_chown_complete_fn, &res,
			 REQ_PART_CHOWN, part, uid, gid);
	if (rc)
		return rc;
	return res.any_err;
}

static int
part_chmod_complete_fn(dsos_client_t client,
		       dsos_client_request_t request,
		       dsos_res_t *res)
{
	int derr = 0;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = request->part_chmod.res;
	}
	if (!res->any_err)
		res->any_err = derr;

	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_int, (char *)&request->part_chmod.res);
	return 0;
}

int dsos_part_chmod(dsos_part_t part, int mode)
{
	dsos_res_t res;
	int rc;
	dsos_res_init(part->cont->sess, &res);
	rc = submit_wait(part->cont->sess, -1, part_chmod_complete_fn, &res,
			 REQ_PART_CHMOD, part, mode);
	if (rc)
		return rc;
	return res.any_err;
}

const char *dsos_part_name(dsos_part_t part)
{
	return part->spec->name;
}

const char *dsos_part_desc(dsos_part_t part)
{
	return part->spec->desc;
}

const char *dsos_part_path(dsos_part_t part)
{
	return part->spec->path;
}

void dsos_part_uuid(dsos_part_t part, uuid_t uuid)
{
	uuid_copy(uuid, part->spec->uuid);
}

uid_t dsos_part_uid(dsos_part_t part)
{
	return part->spec->user_id;
}

gid_t dsos_part_gid(dsos_part_t part)
{
	return part->spec->group_id;
}

int dsos_part_perm(dsos_part_t part)
{
	return part->spec->perm;
}

sos_part_state_t dsos_part_state(dsos_part_t part)
{
	return part->spec->state;
}

/*
 * Returns TRUE if the timespec is not zero
 */
static int x_active(struct timespec *ts)
{
	return ts->tv_sec || ts->tv_nsec;
}

static void x_clear(struct timespec *ts)
{
	ts->tv_sec = ts->tv_nsec = 0;
}

/**
 * @brief Begin an object storage transaction
 *
 * A transaction is a read-write boundary for data in the container.
 * When a trnasaction is open, another client attempting to begin
 * a transaction will block and wait. This allows for reader/writer
 * and writer/writer clients on the same machine to maintain a
 * consistent view of the data in the container.
 *
 * In all cases, DSOS maintains data consistency between storage
 * servers.
 *
 * The \c timeout parameter is used to limit time that a client wishes
 * to wait for another client's transaction to end. The caller must check
 * the return code to ensure that a transaction was successffully begun.
 *
 * @param cont The container handle
 * @param timeout Pointer to a timespec structure specifying how long to
 *                wait. If this value is NULL, the function will wait
 *                indefinitely.
 * @return ETIMEDOUT if the timeout expires before the transaction could be opened
 * @return 0 The transaction is open
 */
int dsos_transaction_begin(dsos_container_t cont, struct timespec *timeout)
{
	int client_id;
	int rc = 0;
	dsos_session_t sess = cont->sess;
	struct timespec now;
	struct timespec until;

	(void)clock_gettime(CLOCK_REALTIME, &now);
	if (timeout) {
		until.tv_nsec = now.tv_nsec + timeout->tv_nsec;
		until.tv_sec = now.tv_sec + timeout->tv_sec + until.tv_nsec/1000000000;
		until.tv_nsec %= 1000000000;
	}

	pthread_mutex_lock(&sess->lock);
again:
	/* Check if any client is in a transaction */
	for (client_id = 0; client_id < sess->client_count; client_id++) {
		if (x_active(&sess->clients[client_id].x_start)) {
			if (!timeout) {
				/* block & wait */
				pthread_cond_wait(&sess->cond, &sess->lock);
				goto again;
			}
			/* block & wait with a timeout */
			rc = pthread_cond_timedwait(&sess->cond, &sess->lock,
						    &until);
			if (0 == rc)
				goto again;
			goto out;
		}
	}
	/* Start the transaction on each client */
	for (client_id = 0; client_id < sess->client_count; client_id++) {
		sess->clients[client_id].x_start = now;
	}
out:
	pthread_mutex_unlock(&sess->lock);
	return rc;
}

static int
transaction_begin_complete_fn(dsos_client_t client,
		   dsos_client_request_t request,
		   dsos_res_t *res)
{
	enum dsos_error derr;
	struct dsos_transaction_res *tres =
		&request->transaction_begin.res;

	if (request->rpc_err) {
		res->any_err = RPC_ERROR(request->rpc_err);
		res->res[request->client->client_id] = res->any_err;
	} else if (request->transaction_begin.res.error) {
		res->any_err = request->transaction_begin.res.error;
		res->res[request->client->client_id] = res->any_err;
	}
	return 0;
}

static int
transaction_end_complete_fn(dsos_client_t client,
		   dsos_client_request_t request,
		   dsos_res_t *res)
{
	enum dsos_error derr;
	struct dsos_transaction_res *tres =
		&request->transaction_end.res;

	if (request->rpc_err) {
		res->any_err = RPC_ERROR(request->rpc_err);
		res->res[request->client->client_id] = res->any_err;
	} else if (request->transaction_end.res.error) {
		res->any_err = request->transaction_end.res.error;
		res->res[request->client->client_id] = res->any_err;
	}
	return 0;
}

/**
 * @brief dsos_transaction_end
 *
 * Submits all queued requests and returns when all requests have completed.
 *
 * @param cont
 * @return int
 */
int dsos_transaction_end(dsos_container_t cont)
{
	dsos_res_t res;
	dsos_session_t sess = cont->sess;
	dsos_client_t client;
	dsos_client_request_t rqst;
	int client_id;
	int rc;
	struct timespec x_end;

	pthread_mutex_lock(&sess->lock);

	/* Tell the server that we're starting a transaction */
	dsos_res_init(sess, &res);
	dsos_timespec x_timeout = { 0, 0 };
	rc = submit_wait(cont->sess, -1, transaction_begin_complete_fn, &res,
			REQ_TRANSACTION_BEGIN, cont, x_timeout);
	if (rc)
		goto out;
	/* Move all the queued requests to the request queue */
	for (client_id = 0; client_id < sess->client_count; client_id++) {
		client = &sess->clients[client_id];
		pthread_mutex_lock(&client->x_queue_lock);
		while (!TAILQ_EMPTY(&client->x_queue)) {
			rqst = TAILQ_FIRST(&client->x_queue);
			TAILQ_REMOVE(&client->x_queue, rqst, x_link);
			rqst->client = client;
			queue_request(rqst);
		}
		pthread_mutex_unlock(&client->x_queue_lock);
	}
	/*
	 * Tell the client threads to flush their request queues and wait
	 * for the result
	 */
	dsos_res_init(sess, &res);
	rc = submit_wait(cont->sess, -1,
			transaction_end_complete_fn, &res,
			    REQ_TRANSACTION_END, cont);
	(void)clock_gettime(CLOCK_REALTIME, &x_end);
	for (client_id = 0; client_id < sess->client_count; client_id++) {
		client = &sess->clients[client_id];
		/*
		 * TRANSACTION_END went out on connection 0 behind every
		 * chunk sent early, so they have all been answered.
		 */
		int err = __sync_lock_test_and_set(&client->x_err, 0);
		if (err && !rc)
			rc = err;
		client->x_end = x_end;
		x_clear(&client->x_start);
	}
	pthread_cond_signal(&sess->cond);
out:
	pthread_mutex_unlock(&sess->lock);
	return rc;
}

/*
 * Pipelined inserts
 *
 * Object creates are queued per server between transaction begin and
 * end. Once a server's create request holds DSOS_OBJ_CHUNK objects
 * (default 4096) or DSOS_OBJ_CHUNK_BYTES, that server's queue is sent
 * straight away instead of at transaction end, so the server ingests
 * while the caller keeps producing. At most DSOS_OBJ_WINDOW chunks
 * (default 4) per server are outstanding; dsos_obj_create() blocks
 * when the window is full, which bounds client memory.
 * dsos_transaction_end() sends the remainder and reports the first
 * error from any chunk. The server commits each object as it arrives
 * whether or not a transaction is open, so sending early changes
 * nothing a reader can see.
 */
#define DSOS_OBJ_CHUNK_BYTES	(4 * 1024 * 1024)

static u_int env_count(const char *name, u_int def)
{
	const char *s = getenv(name);
	long v;
	if (!s)
		return def;
	v = strtol(s, NULL, 0);
	return v > 0 ? (u_int)v : def;
}

static u_int dsos_obj_chunk_count(void)
{
	static u_int count;
	if (!count)
		count = env_count("DSOS_OBJ_CHUNK", 4096);
	return count;
}

static int dsos_obj_window(void)
{
	static u_int window;
	if (!window)
		window = env_count("DSOS_OBJ_WINDOW", 4);
	return (int)window;
}

/*
 * Send everything on the client's x_queue, in order, counting each
 * request against the window. Called and returns with x_queue_lock
 * held; waits (dropping the lock) while the window is full.
 */
static void x_queue_flush(dsos_client_t client)
{
	dsos_client_request_t rqst;

	while (client->x_inflight >= dsos_obj_window())
		pthread_cond_wait(&client->x_queue_cond, &client->x_queue_lock);
	while (!TAILQ_EMPTY(&client->x_queue)) {
		rqst = TAILQ_FIRST(&client->x_queue);
		TAILQ_REMOVE(&client->x_queue, rqst, x_link);
		rqst->client = client;
		rqst->x_window = 1;
		client->x_inflight += 1;
		queue_request(rqst);
	}
}

sos_obj_t dsos_obj_new(dsos_schema_t schema)
{
	return sos_obj_malloc(schema->schema);
}

extern sos_obj_t dsos_obj_new_size(dsos_schema_t schema, size_t reserve)
{
	return sos_obj_malloc_size(schema->schema, reserve);
}

/**
 * @brief Create a DSOS object
 *
 * This creates an instance of the local sos_obj_t on the
 * cluster. The caller must have previously started a
 * transaction to call this function.
 *
 * When the caller calls dsos_transaction_end() all outstanding
 * object creates will be flushed to the storage servers.
 *
 * @param cont	  The container handle
 * @param part	  The partition handle. If NULL, the object will be created
 *		  in the primary partition
 * @param schema  The object schema
 * @param obj	  The local SOS object
 * @return ENOMEM	There was insufficent local memory to create the object
 * @return 0		The object is queued for creation
 */
int dsos_obj_create(dsos_container_t cont, dsos_part_t part,
		    dsos_schema_t schema, sos_obj_t obj)
{
	dsos_obj_entry *obj_e;
	dsos_client_t client;
	int client_id;
	int rc = 0;
	dsos_container_id cont_id;
	dsos_part_id part_id;

	client_id = __sync_fetch_and_add(&cont->sess->next_client, 1) % cont->sess->client_count;
	client = &cont->sess->clients[client_id];
	cont_id = cont->handles[client_id];
	if (part) {
		part_id = part->handles[client_id];
	} else {
		part_id = -1;
	}
	obj_e = malloc(sizeof *obj_e);
	if (!obj_e)
		goto enomem;

	obj_e->cont_id = cont_id;
	obj_e->part_id = part_id;
	obj_e->schema_id = schema->handles[client_id];
	size_t obj_sz = sos_obj_size(obj);
	obj_e->value.dsos_obj_value_len = obj_sz;
	obj_e->value.dsos_obj_value_val = malloc(obj_sz);
	memcpy(obj_e->value.dsos_obj_value_val, sos_obj_ptr(obj), obj_sz);
	obj_e->next = NULL;

	pthread_mutex_lock(&client->x_queue_lock);
	dsos_client_request_t rqst = TAILQ_LAST(&client->x_queue, client_x_queue_q);
	/*
	 * If there is already an obj create request on the queue, add
	 * this object to the object list for that request
	 */
	client->obj_count += 1.0;
	if (rqst && rqst->kind == REQ_OBJ_CREATE && rqst->obj_create.cont_id == cont_id) {
		obj_e->next = rqst->obj_create.obj_entry;
		rqst->obj_create.obj_entry = obj_e;
		rqst->obj_create.count += 1;
		rqst->obj_create.bytes += obj_sz;
	} else {
		dsos_completion_t completion = malloc(sizeof *completion);
		if (!completion)
			goto enomem;
		completion->count = 0;
		pthread_mutex_init(&completion->lock, NULL);
		pthread_cond_init(&completion->cond, NULL);

		rqst = calloc(1, sizeof *rqst);
		if (!rqst) {
			free(completion);
			goto enomem;
		}
		rqst->completion = completion;
		rqst->obj_create.cont_id = cont->handles[client_id];
		rqst->kind = REQ_OBJ_CREATE;
		rqst->obj_create.obj_entry = obj_e;
		rqst->obj_create.count = 1;
		rqst->obj_create.bytes = obj_sz;
		rqst->detached = 1;
		TAILQ_INSERT_TAIL(&client->x_queue, rqst, x_link);
		client->request_count += 1.0;
	}
	if (rqst->obj_create.count >= dsos_obj_chunk_count()
	    || rqst->obj_create.bytes >= DSOS_OBJ_CHUNK_BYTES)
		x_queue_flush(client);
	pthread_mutex_unlock(&client->x_queue_lock);
enomem:
	return rc;
}

/**
 * @brief Update a DSOS object
 *
 * This updates an instance of the local sos_obj_t on the
 * cluster. The caller must have previously started a
 * transaction to call this function.
 *
 * When the caller calls dsos_transaction_end() all outstanding
 * object updates will be flushed to the storage servers.
 *
 * @param cont	  The container handle
 * @param obj	  The local SOS object
 * @return ENOMEM	There was insufficent local memory to create the object
 * @return 0		The object is queued for creation
 */
int dsos_obj_update(dsos_container_t cont, sos_obj_t obj)
{
	dsos_obj_entry *obj_e;
	dsos_client_t client;
	int client_id;
	int rc = 0;
	sos_obj_ref_t ref;
	dsos_client_request_t rqst;
	/*
	 * sos_obj_t from a DSOS server is a memory based object that
	 * uses the sos_obj_ref_t structure and ods_obj_ref_t to keep
	 * information about the origin of the remote object so that
	 * this information can be mirrored back to the server so that
	 * the server can update it.
	 *
	 * The information in particular is the following:
	 * - client_id : The client handle for the remote container. This
	 *               identifies which dsosd server provided the object.
	 * - cont_id   : The remote container's container handle
	 * - schema_id : The remote container schema_id for this object
	 * - part_id   : Identifies the partition in the remote container
	 * - obj_ref   : The ODS object reference in the remote partition
	 */
	ref = sos_obj_ref(obj);
	client_id = ref.dsos_ref.client_id;
	client = &cont->sess->clients[client_id];
	obj_e = malloc(sizeof *obj_e);
	if (!obj_e)
		goto enomem;

	obj_e->cont_id = ref.dsos_ref.cont_id;
	obj_e->part_id = ref.dsos_ref.part_id;
	obj_e->schema_id = ref.dsos_ref.schema_id;
	obj_e->obj_ref = ref.dsos_ref.obj_ref;

	size_t obj_sz = sos_obj_size(obj);
	obj_e->value.dsos_obj_value_len = obj_sz;
	obj_e->value.dsos_obj_value_val = malloc(obj_sz);
	memcpy(obj_e->value.dsos_obj_value_val, sos_obj_ptr(obj), obj_sz);
	obj_e->next = NULL;

	pthread_mutex_lock(&client->x_queue_lock);

	dsos_completion_t completion = malloc(sizeof *completion);
	if (!completion)
		goto enomem;
	completion->count = 0;
	pthread_mutex_init(&completion->lock, NULL);
	pthread_cond_init(&completion->cond, NULL);

	rqst = calloc(1, sizeof *rqst);
	if (!rqst) {
		free(completion);
		goto enomem;
	}
	rqst->completion = completion;
	rqst->kind = REQ_OBJ_UPDATE;
	rqst->obj_update.obj_entry = obj_e;
	rqst->detached = 1;
	TAILQ_INSERT_TAIL(&client->x_queue, rqst, x_link);
	client->request_count += 1.0;
	pthread_mutex_unlock(&client->x_queue_lock);
enomem:
	return rc;
}

/**
 * @brief Delete a DSOS object
 *
 * The caller must have previously started a
 * transaction to call this function.
 *
 * When the caller calls dsos_transaction_end() all outstanding
 * object deletes will be flushed to the storage servers.
 *
 * @param cont	  The container handle
 * @param obj	  The local SOS object
 * @return ENOMEM	There was insufficent local memory to create the object
 * @return 0		The object is queued for creation
 */
int dsos_obj_delete(dsos_container_t cont, sos_obj_t obj)
{
	dsos_obj_entry *obj_e;
	dsos_client_t client;
	int client_id;
	int rc = 0;
	sos_obj_ref_t ref;
	dsos_client_request_t rqst;
	/*
	 * sos_obj_t from a DSOS server is a memory based object that
	 * uses the sos_obj_ref_t structure and ods_obj_ref_t to keep
	 * information about the origin of the remote object so that
	 * this information can be mirrored back to the server so that
	 * the server can delete it.
	 *
	 * The information in particular is the following:
	 * - client_id : The client handle for the remote container. This
	 *               identifies which dsosd server provided the object.
	 * - cont_id   : The remote container's container handle
	 * - schema_id : The remote container schema_id for this object
	 * - part_id   : Identifies the partition in the remote container
	 * - obj_ref   : The ODS object reference in the remote partition
	 */
	ref = sos_obj_ref(obj);
	client_id = ref.dsos_ref.client_id;
	client = &cont->sess->clients[client_id];
	obj_e = malloc(sizeof *obj_e);
	if (!obj_e)
		goto enomem;

	obj_e->cont_id = ref.dsos_ref.cont_id;
	obj_e->part_id = ref.dsos_ref.part_id;
	obj_e->schema_id = ref.dsos_ref.schema_id;
	obj_e->obj_ref = ref.dsos_ref.obj_ref;

	/*
	 * No need to actually copy the values but it could be informative
	 * for debugging.
	 */

	size_t obj_sz = sos_obj_size(obj);
	obj_e->value.dsos_obj_value_len = obj_sz;
	obj_e->value.dsos_obj_value_val = malloc(obj_sz);
	memcpy(obj_e->value.dsos_obj_value_val, sos_obj_ptr(obj), obj_sz);
	obj_e->next = NULL;

	pthread_mutex_lock(&client->x_queue_lock);

	dsos_completion_t completion = malloc(sizeof *completion);
	if (!completion)
		goto enomem;
	completion->count = 0;
	pthread_mutex_init(&completion->lock, NULL);
	pthread_cond_init(&completion->cond, NULL);

	rqst = calloc(1, sizeof *rqst);
	if (!rqst) {
		free(completion);
		goto enomem;
	}
	rqst->completion = completion;
	rqst->kind = REQ_OBJ_DELETE;
	rqst->obj_delete.obj_entry = obj_e;
	rqst->detached = 1;
	TAILQ_INSERT_TAIL(&client->x_queue, rqst, x_link);
	client->request_count += 1.0;
	pthread_mutex_unlock(&client->x_queue_lock);
enomem:
	return rc;
}

static int64_t key_comparator(void *a, const void *b, void *arg)
{
	return sos_value_cmp((sos_value_t)a, (sos_value_t)b);
}

static void reset_iter_obj_tree(dsos_iter_t iter);

void dsos_iter_delete(dsos_iter_t iter)
{
	int i;
	dsos_client_t client;
	enum clnt_stat rpc_err;
	int res;
	if (!iter)
		return;
	reset_iter_obj_tree(iter);	/* waits for any prefetch */
	for (i = 0; i < iter->cont->handle_count; i++) {
		client = &iter->cont->sess->clients[i];
		pthread_mutex_lock(&client->rpc_lock);
		rpc_err = iter_delete_1(iter->cont->handles[i], iter->handles[i],
					&res, client->client);
		if (rpc_err) {
			fprintf(stderr,
				"iter_delete_1 failed on client %d with RPC error %s\n",
				i, rpc_err_str(rpc_err));
		} else if (res) {
			fprintf(stderr,
				"iter_delete_1 failed on client %d with error %d\n",
				i, res);
		}
		pthread_mutex_unlock(&client->rpc_lock);
	}
	merge_free(&iter->merge);
	free(iter->handles);
	free(iter);
}

dsos_iter_t dsos_iter_create(dsos_container_t cont, dsos_schema_t schema,
			     const char *attr_name)
{
	enum clnt_stat rpc_err;
	int i, res;
	sos_attr_t key_attr;
	dsos_iter_res iter_res;
	dsos_iter_t iter;

	key_attr = sos_schema_attr_by_name(schema->schema, attr_name);
	if (!key_attr) {
		errno = ENOENT;
		return NULL;
	}
	if (0 == sos_attr_is_indexed(key_attr)) {
		errno = EINVAL;
		return NULL;
	}
	iter = calloc(1, sizeof *iter);
	if (!iter)
		return NULL;
	iter->key_attr = key_attr;
	iter->cont = cont;
	iter->conn = __sync_fetch_and_add(&cont->sess->next_conn, 1);
	iter->schema = schema;
	iter->handles = calloc(cont->handle_count, sizeof(dsos_iter_id));
	if (!iter->handles) {
		errno = ENOMEM;
		goto err_0;
	}
	if (merge_init(&iter->merge, cont->handle_count)) {
		errno = ENOMEM;
		goto err_1;
	}
	iter->fetch = iter->merge.fetch;
	merge_set_key(&iter->merge, schema->schema, key_attr, 0);
	for (i = 0; i < cont->handle_count; i++) {
		dsos_client_t client = &cont->sess->clients[i];
		memset(&iter_res, 0, sizeof(iter_res));
		pthread_mutex_lock(&client->rpc_lock);
		rpc_err = iter_create_1(cont->handles[i], schema->handles[i],
				(char *)attr_name, &iter_res, client->client);
		pthread_mutex_unlock(&client->rpc_lock);
		if (rpc_err != RPC_SUCCESS) {
			fprintf(stderr, "iter_create_1 failed on client %d with RPC error %s\n",
				i, rpc_err_str(rpc_err));
			errno = ENETDOWN;
			goto err_2;
		}
		if (iter_res.error) {
			fprintf(stderr, "iter_create_1 failed on client %d with error %d\n",
				i, iter_res.error);
			errno = iter_res.error;
			goto err_2;
		}
		iter->handles[i] = iter_res.dsos_iter_res_u.iter_id;
	}
	return iter;
err_2:
	for (; i > 0; i--) {
		dsos_client_t client = &cont->sess->clients[i];
		pthread_mutex_lock(&client->rpc_lock);
		rpc_err = iter_delete_1(cont->handles[i-1], iter->handles[i-1],
					&res, client->client);
		pthread_mutex_unlock(&client->rpc_lock);
	}
	merge_free(&iter->merge);
err_1:
	free(iter->handles);
err_0:
	free(iter);
	return NULL;
}

sos_key_t dsos_iter_key(dsos_iter_t iter, sos_obj_t obj)
{
	sos_key_t key;
	sos_value_t v;
	struct sos_value_s v_;
	if (!obj)
		return NULL;
	v = sos_value_init(&v_, obj, iter->key_attr);
	if (!v)
		return NULL;
	key = sos_value_as_key(v);
	sos_value_put(v);
	return key;
}

sos_attr_t dsos_iter_attr(dsos_iter_t iter)
{
	return iter->key_attr;
}

dsos_schema_t dsos_iter_schema(dsos_iter_t iter)
{
	return iter->schema;
}

static void reset_obj_tree(struct ods_rbt *obj_tree)
{
	sos_obj_t obj;
	dsos_tree_ref_t ref;
	struct ods_rbn *rbn;

	while (NULL != (rbn = ods_rbt_min(obj_tree))) {
		ref = container_of(rbn, struct dsos_tree_ref_s, rbn);
		obj = ref->obj;
		ods_rbt_del(obj_tree, rbn);
		sos_value_put(&ref->key_value);
		sos_obj_put(obj);
		free(ref);
	}
}

/*
 * Remove all objects from the iterator's object tree
 */
static inline void reset_iter_obj_tree(dsos_iter_t iter)
{
	merge_reset(&iter->merge);
}

/*
 * Completion for REQ_ITER_OBJ: queue the server's batch for the merge
 * and update the server's streaming state.
 * Runs on the thread that waits for the request.
 * res->res[client_id] is ENOENT if the server returned no objects,
 * which marks the server as finished.
 */
static int iter_obj_complete_fn(dsos_client_t client,
				dsos_client_request_t request,
				dsos_res_t *res)
{
	struct iter_obj_rqst_s *r = &request->iter_obj;
	dsos_iter_t iter = r->iter;
	int client_id = client->client_id;
	dsos_obj_entry *entries;
	int err = 0;
	u_int entry_count;

	if (request->rpc_err) {
		err = RPC_ERROR(request->rpc_err);
		goto out;
	}
	if (r->res.error) {
		err = r->res.error;
		goto out;
	}
	entry_count = r->res.dsos_obj_array_res_u.obj_array.obj_array_len;
	if (!entry_count) {
		err = ENOENT;
		goto out;
	}
	/* Take the array; xdr_free below then frees nothing of it */
	entries = r->res.dsos_obj_array_res_u.obj_array.obj_array_val;
	r->res.dsos_obj_array_res_u.obj_array.obj_array_val = NULL;
	r->res.dsos_obj_array_res_u.obj_array.obj_array_len = 0;
	merge_add(&iter->merge, client_id, entries, entry_count);
	iter->fetch[client_id].last_batch = entry_count;
out:
	if (err)
		iter->fetch[client_id].eof = 1;
	if (!request->rpc_err)
		xdr_free((xdrproc_t)xdr_dsos_obj_array_res, (char *)&r->res);
	free(r->bytes.dsos_bytes_val);
	res->res[client_id] = err;
	return 0;
}

/*
 * Send an iterator action to the servers in client_mask in parallel
 * and add the results to the object tree. Returns the result for the
 * last server in the mask (used by the single-server refill).
 */
static int iter_obj_fetch(dsos_iter_t iter, uint64_t client_mask,
			  int action, sos_key_t key)
{
	dsos_res_t res;
	int rc, client_id;
	rc = submit_wait(iter->cont->sess, client_mask, iter_obj_complete_fn, &res,
			 REQ_ITER_OBJ, iter, action, key);
	if (rc == ENOMEM)
		return rc;
	rc = 0;
	for (client_id = 0; client_id < res.count; client_id++)
		if ((1L << client_id) & client_mask)
			rc = res.res[client_id];
	return rc;
}

/*
 * Called after an object from client_id is consumed. Requests the
 * server's next batch without waiting once its buffered count reaches
 * the low-water mark, and waits for it only when nothing from the
 * server is left, so that the merge can always see every server's
 * next object.
 */
static void iter_obj_refill(dsos_iter_t iter, int client_id)
{
	struct dsos_fetch_s *f = &iter->fetch[client_id];
	if (f->eof)
		return;
	if (!f->inflight && f->count <= fetch_low_water(f))
		f->inflight = submit(iter->cont->sess, 1L << client_id,
				     iter_obj_complete_fn, REQ_ITER_OBJ,
				     iter, iter->action, NULL);
	if (f->count)
		return;
	if (!f->inflight) {
		f->eof = 1;	/* ENOMEM */
		return;
	}
	fetch_wait(f);
	if (!f->count)
		f->eof = 1;
}

static void iter_refill_cb(void *ctx, int client_id)
{
	iter_obj_refill(ctx, client_id);
}

static sos_obj_t iter_obj_next(dsos_iter_t iter)
{
	return merge_next(&iter->merge, iter_refill_cb, iter);
}

sos_obj_t dsos_iter_begin(dsos_iter_t iter)
{
	int client_id;
	reset_iter_obj_tree(iter);
	iter->merge.desc = 0;
	iter->action = DSOS_ITER_BEGIN;
	(void)iter_obj_fetch(iter, -1, iter->action, NULL);
	iter->action = DSOS_ITER_NEXT;
	return iter_obj_next(iter);
}

sos_obj_t dsos_iter_end(dsos_iter_t iter)
{
	int client_id;
	reset_iter_obj_tree(iter);
	iter->merge.desc = 1;
	iter->action = DSOS_ITER_END;
	(void)iter_obj_fetch(iter, -1, iter->action, NULL);
	iter->action = DSOS_ITER_PREV;
	return iter_obj_next(iter);
}

sos_obj_t dsos_iter_next(dsos_iter_t iter)
{
	return iter_obj_next(iter);
}

/*
 * The merge emits in the direction set by the last positioning call
 * (descending after dsos_iter_end(), ascending otherwise), so next and
 * prev both return the following object in that direction.
 */
sos_obj_t dsos_iter_prev(dsos_iter_t iter)
{
	return iter_obj_next(iter);
}

/*
 * Each server positions at its own greatest key <= key and returns
 * that object first, followed by larger ones. All of the per-server
 * GLBs are <= key and everything after them is > key, so the first
 * objects the ascending merge emits are exactly those GLBs, smallest
 * first. The answer is the last of them, the largest; the others are
 * smaller than it and are dropped so that next continues from it.
 */
sos_obj_t dsos_iter_find_le(dsos_iter_t iter, sos_key_t key)
{
	int client_id, found = 0;
	sos_obj_t obj = NULL;
	reset_iter_obj_tree(iter);
	iter->merge.desc = 0;
	iter->action = DSOS_ITER_GLB;
	(void)iter_obj_fetch(iter, -1, iter->action, key);
	iter->action = DSOS_ITER_NEXT;
	for (client_id = 0; client_id < iter->cont->sess->client_count; client_id++)
		if (iter->fetch[client_id].count)
			found++;
	while (found--) {
		if (obj)
			sos_obj_put(obj);
		obj = iter_obj_next(iter);
		if (!obj)
			break;
	}
	return obj;
}

sos_obj_t dsos_iter_find_ge(dsos_iter_t iter, sos_key_t key)
{
	int client_id;
	reset_iter_obj_tree(iter);
	iter->merge.desc = 0;
	iter->action = DSOS_ITER_LUB;
	(void)iter_obj_fetch(iter, -1, iter->action, key);
	iter->action = DSOS_ITER_NEXT;
	return iter_obj_next(iter);
}

sos_obj_t dsos_iter_find_glb(dsos_iter_t iter, sos_key_t key)
{
	return dsos_iter_find_le(iter, key);
}

sos_obj_t dsos_iter_find_lub(dsos_iter_t iter, sos_key_t key)
{
	return dsos_iter_find_ge(iter, key);
}

sos_obj_t dsos_iter_find(dsos_iter_t iter, sos_key_t key)
{
	int client_id;
	reset_iter_obj_tree(iter);
	iter->merge.desc = 0;
	iter->action = DSOS_ITER_FIND;
	(void)iter_obj_fetch(iter, -1, iter->action, key);
	iter->action = DSOS_ITER_NEXT;
	return iter_obj_next(iter);
}

dsos_iter_stats_t dsos_iter_stats(dsos_iter_t iter)
{
	enum clnt_stat rpc_err;
	int i;
	dsos_container_t cont;
	dsos_iter_stats_res stats_res;
	dsos_iter_stats_t stats;

	memset(&stats, 0, sizeof(stats));

	cont = iter->cont;
	if (!cont)
		goto out;

	for (i = 0; i < cont->handle_count; i++) {
		dsos_client_t client = &cont->sess->clients[i];
		memset(&stats_res, 0, sizeof(stats_res));
		pthread_mutex_lock(&client->rpc_lock);
		rpc_err = iter_stats_1(cont->handles[i], iter->handles[i],
				       &stats_res, client->client);
		pthread_mutex_unlock(&client->rpc_lock);
		if (rpc_err != RPC_SUCCESS) {
			fprintf(stderr, "iter_stats_1 failed on client %d with RPC error %s\n",
				i, rpc_err_str(rpc_err));
			errno = ENETDOWN;
			goto out;
		}
		if (stats_res.error) {
			fprintf(stderr, "iter_stats_1 failed on client %d with error %d\n",
				i, stats_res.error);
			errno = stats_res.error;
			goto out;
		}
		stats.cardinality += stats_res.dsos_iter_stats_res_u.stats.cardinality;
		stats.duplicates += stats_res.dsos_iter_stats_res_u.stats.duplicates;
		stats.size_bytes += stats_res.dsos_iter_stats_res_u.stats.size_bytes;
	}
 out:
	return stats;
}

int dsos_attr_value_min(dsos_container_t cont, sos_attr_t attr)
{
	return ENOSYS;
}

int dsos_attr_value_max(dsos_container_t cont, sos_attr_t attr)
{
	return ENOSYS;
}
/*
 * Query
 */
static int
query_create_complete_fn(dsos_client_t client,
		   dsos_client_request_t request,
		   dsos_res_t *res)
{
	struct dsos_query_create_res *cres = &request->query_create.res;
	dsos_query_t query = request->query_create.query;
	if (request->rpc_err) {
		if (!res->any_err)
			res->any_err = RPC_ERROR(request->rpc_err);
		res->res[client->client_id] = RPC_ERROR(request->rpc_err);
	} else if (request->query_create.res.error) {
		if (!res->any_err)
			res->any_err = cres->error;
		res->res[client->client_id] = cres->error;
	} else {
		request->query_create.query->handles[client->client_id] =
			request->query_create.res.dsos_query_create_res_u.query_id;
	}
	xdr_free((xdrproc_t)xdr_dsos_query_create_res, (char *)&request->query_create.res);
	return 0;
}

/*
 * Objects per QUERY_NEXT2 batch. Smaller batches than the server's
 * default (65536) let the first objects arrive sooner and keep the
 * pipeline full; DSOS_QUERY_BATCH overrides it, 0 means the server
 * default.
 */
static u_int dsos_query_batch(void)
{
	static long batch = -1;
	if (batch < 0) {
		const char *s = getenv("DSOS_QUERY_BATCH");
		batch = s ? strtol(s, NULL, 0) : 16384;
		if (batch < 0)
			batch = 0;
	}
	return (u_int)batch;
}

dsos_query_t dsos_query_create(dsos_container_t cont)
{
	dsos_res_t res;
	dsos_query_t query;

	query = calloc(1, sizeof *query);
	if (!query)
		return NULL;
	query->cont = cont;
	query->conn = __sync_fetch_and_add(&cont->sess->next_conn, 1);
	query->handles = calloc(cont->handle_count, sizeof(dsos_query_id));
	if (!query->handles) {
		errno = ENOMEM;
		goto err_0;
	}
	if (merge_init(&query->merge, cont->handle_count)) {
		errno = ENOMEM;
		goto err_1;
	}
	query->fetch = query->merge.fetch;
	query->batch = dsos_query_batch();

	int rc = submit_wait(cont->sess, -1, query_create_complete_fn, &res,
			 REQ_QUERY_CREATE, query);

	if (!rc)
		query->state = DSOS_QUERY_INIT;
	else
		goto err_2;
	return query;
err_2:
	merge_free(&query->merge);
err_1:
	free(query->handles);
err_0:
	free(query);
	return NULL;
}



static int
query_destroy_complete_fn(dsos_client_t client,
			  dsos_client_request_t request,
			  dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_query_destroy_res *dres = &request->query_destroy.res;

	if (request->rpc_err) {
		res->any_err = RPC_ERROR(request->rpc_err);
		res->res[client->client_id] = res->any_err;
	} else if (dres->error) {
		res->any_err = dres->error;
		res->res[client->client_id] = res->any_err;
	} else {
		res->res[client->client_id] = 0;
	}

	xdr_free((xdrproc_t)xdr_dsos_query_destroy_res, (char *)dres);
	return 0;
}

void dsos_query_destroy(dsos_query_t query)
{
	dsos_res_t res;
	int rc;

	merge_reset(&query->merge);
	rc = submit_wait(query->cont->sess, -1, query_destroy_complete_fn, &res,
			 REQ_QUERY_DESTROY, query);
	if (rc)
		fprintf(stderr, "%s: submit_wait failed with error code %d\n",
			__func__, rc);
	merge_free(&query->merge);
	sos_schema_free(query->schema);
	free(query->handles);
	free(query);
}

static int
query_select_complete_fn(dsos_client_t client,
		   dsos_client_request_t request,
		   dsos_res_t *res)
{
	enum dsos_error derr = 0;
	struct dsos_query_select_res *sres = &request->query_select.res;

	if (request->rpc_err) {
		derr = RPC_ERROR(request->rpc_err);
	} else {
		derr = sres->error;
		if (derr == 0) {
			if (request->query_select.query->schema != NULL)
				sos_schema_free(request->query_select.query->schema);
			request->query_select.query->schema =
				dsos_schema_from_spec(sres->dsos_query_select_res_u.select.spec);
			if (!request->query_select.query->schema)
				derr = DSOS_ERR_SCHEMA;
			request->query_select.query->key_attr =
				sos_schema_attr_by_id(request->query_select.query->schema,
						      sres->dsos_query_select_res_u.select.key_attr_id);
			if (!request->query_select.query->key_attr)
				derr = DSOS_ERR_ATTR;
		}
		if (derr) {
			strcpy(request->query_select.query->err_msg, sres->dsos_query_select_res_u.error_msg);
		}
	}
	if (!res->any_err)
		res->any_err = derr;
	res->res[client->client_id] = derr;
	xdr_free((xdrproc_t)xdr_dsos_query_select_res, (char *)&request->query_select.res);
	return 0;
}

int dsos_query_select(dsos_query_t query, const char *clause)
{
	dsos_res_t res;
	int rc;

	/* A prefetched batch from the previous select must not leak in */
	merge_reset(&query->merge);
	rc = submit_wait(query->cont->sess, -1, query_select_complete_fn, &res,
			 REQ_QUERY_SELECT, query, clause);
	if (rc)
		return rc;
	if (res.any_err == 0) {
		query->state = DSOS_QUERY_SELECT;
		merge_set_key(&query->merge, query->schema, query->key_attr, 1);
	}
	else
		snprintf(g_last_errmsg, sizeof(g_last_errmsg), query->err_msg);
	return res.any_err;
}

int dsos_query_select2(dsos_query_t query, const char *clause)
{
	struct dsql_query *pq;
	struct dsql_error err;
	dsos_ql_query xq;
	dsos_res_t res;
	int rc;

	pq = dsql_parse(clause, &err);
	if (!pq) {
		if (errno == ENOMEM)
			return DSOS_ERR_MEMORY;
		snprintf(query->err_msg, sizeof(query->err_msg),
			 "%.200s at line %d, column %d", err.msg,
			 err.loc.first_line, err.loc.first_column);
		snprintf(g_last_errmsg, sizeof(g_last_errmsg), "%s",
			 query->err_msg);
		return DSOS_ERR_QUERY_BAD_SELECT;
	}
	rc = dsql_query_encode(pq, &xq);
	dsql_query_free(pq);
	if (rc)
		return DSOS_ERR_MEMORY;

	/* A prefetched batch from the previous select must not leak in */
	merge_reset(&query->merge);
	rc = submit_wait(query->cont->sess, -1, query_select_complete_fn, &res,
			 REQ_QUERY_SELECT2, query, clause, &xq);
	dsql_query_xdr_free(&xq);
	if (rc)
		return rc;
	if (res.any_err == 0) {
		query->state = DSOS_QUERY_SELECT;
		merge_set_key(&query->merge, query->schema, query->key_attr, 1);
	} else {
		snprintf(g_last_errmsg, sizeof(g_last_errmsg), "%s",
			 query->err_msg);
	}
	return res.any_err;
}


/*
 * Completion for REQ_QUERY_NEXT (v1) and QUERY_NEXT2 (v2): add the
 * server's batch to the object tree and update its streaming state.
 * Runs on the thread that waits for the request.
 */
static int
query_next_complete_fn(dsos_client_t client,
		       dsos_client_request_t request,
		       dsos_res_t *res)
{
	dsos_query_t query = request->query_next.query;
	struct dsos_fetch_s *f = &query->fetch[client->client_id];
	dsos_obj_entry *entries;
	u_int entry_count;
	int error, eof;

	if (request->rpc_err) {
		f->eof = 1;
		return 0;
	}
	if (request->query_next.v2) {
		error = request->query_next.res2.error;
		entries = request->query_next.res2.dsos_query_next2_res_u.result.obj_array.obj_array_val;
		entry_count = request->query_next.res2.dsos_query_next2_res_u.result.obj_array.obj_array_len;
		eof = request->query_next.res2.dsos_query_next2_res_u.result.eof;
	} else {
		error = request->query_next.res.error;
		entries = request->query_next.res.dsos_query_next_res_u.result.obj_array.obj_array_val;
		entry_count = request->query_next.res.dsos_query_next_res_u.result.obj_array.obj_array_len;
		eof = 0;
	}
	/*
	 * On error (including DSOS_ERR_QUERY_EMPTY) the result union
	 * holds error_msg, not the object array. This server has no
	 * more data.
	 */
	if (error) {
		f->eof = 1;
		goto out;
	}
	/* Take the array; xdr_free below then frees nothing of it */
	if (request->query_next.v2) {
		request->query_next.res2.dsos_query_next2_res_u.result.obj_array.obj_array_val = NULL;
		request->query_next.res2.dsos_query_next2_res_u.result.obj_array.obj_array_len = 0;
	} else {
		request->query_next.res.dsos_query_next_res_u.result.obj_array.obj_array_val = NULL;
		request->query_next.res.dsos_query_next_res_u.result.obj_array.obj_array_len = 0;
	}
	merge_add(&query->merge, client->client_id, entries, entry_count);
	f->last_batch = entry_count;
	if (eof || !entry_count)
		f->eof = 1;
out:
	if (request->query_next.v2)
		xdr_free((xdrproc_t)xdr_dsos_query_next2_res, (char *)&request->query_next.res2);
	else
		xdr_free((xdrproc_t)xdr_dsos_query_next_res, (char *)&request->query_next.res);
	return 0;
}

/* See iter_obj_refill() */
static void query_obj_refill(dsos_query_t query, int client_id)
{
	struct dsos_fetch_s *f = &query->fetch[client_id];
	if (f->eof)
		return;
	if (!f->inflight && f->count <= fetch_low_water(f))
		f->inflight = submit(query->cont->sess, 1L << client_id,
				     query_next_complete_fn, REQ_QUERY_NEXT, query);
	if (f->count)
		return;
	if (!f->inflight) {
		f->eof = 1;	/* ENOMEM */
		return;
	}
	fetch_wait(f);
	if (!f->count)
		f->eof = 1;
}

static void query_refill_cb(void *ctx, int client_id)
{
	query_obj_refill(ctx, client_id);
}

sos_obj_t dsos_query_next(dsos_query_t query)
{
	dsos_res_t res;
	sos_obj_t obj;
	int rc;
	switch (query->state) {
	case DSOS_QUERY_NEXT:
		break;
	case DSOS_QUERY_SELECT:
		/* Fill from every server, then refill from each as needed */
		query->state = DSOS_QUERY_EMPTY;
		rc = submit_wait(query->cont->sess, -1, query_next_complete_fn,
				 &res, REQ_QUERY_NEXT, query);
		if (!rc)
			query->state = DSOS_QUERY_NEXT;
		break;
	case DSOS_QUERY_INIT:
		errno = EINVAL;
		return NULL;
	case DSOS_QUERY_EMPTY:
		errno = ENOENT;
		return NULL;
	}
	obj = merge_next(&query->merge, query_refill_cb, query);
	if (!obj)
		errno = ENOENT;
	return obj;
}

/**
 * @brief Return the temporary schema for the \c query
 *
 * @param query The query handle
 * @return sos_schema_t The temporary SOS schema
 */
sos_schema_t dsos_query_schema(dsos_query_t query)
{
	return query->schema;
}

sos_attr_t dsos_query_index_attr(dsos_query_t query)
{
	return query->key_attr;
}

static sos_obj_t __client_index_find(dsos_index_find_action_t act,
			dsos_container_t cont, int client_id,
			dsos_schema_t dschema,
			sos_attr_t attr, sos_key_t key)
{
	if (!sos_attr_is_indexed(attr)) {
		errno = EINVAL;
		return NULL;
	}

	dsos_container_id cont_id = cont->handles[client_id];
	dsos_client_t client = &cont->sess->clients[client_id];
	int schema_id = dschema->handles[client_id];

	enum clnt_stat rpc_err = 0;
	dsos_obj_array_res obj_res;
	dsos_obj_entry *obj_e;
	sos_obj_t obj;
	int count = 0;
	int attr_id;
	dsos_bytes bytes;

	bytes.dsos_bytes_len = sos_key_len(key);
	bytes.dsos_bytes_val = malloc(bytes.dsos_bytes_len);
	if (!bytes.dsos_bytes_val) {
		errno = ENOMEM;
		return NULL;
	}
	memcpy(bytes.dsos_bytes_val, sos_key_value(key), bytes.dsos_bytes_len);
	memset(&obj_res, 0, sizeof(obj_res));
	pthread_mutex_lock(&client->rpc_lock);

	attr_id = sos_attr_id(attr);

	switch (act) {
	case DSOS_INDEX_FIND:
		rpc_err = index_find_1(cont_id, schema_id, attr_id, bytes,
					&obj_res, client->client);
		break;
	case DSOS_INDEX_FIND_LE:
		rpc_err = index_find_le_1(cont_id, schema_id, attr_id, bytes,
					&obj_res, client->client);
		break;
	case DSOS_INDEX_FIND_GE:
		rpc_err = index_find_ge_1(cont_id, schema_id, attr_id, bytes,
					&obj_res, client->client);
		break;
	default:
		assert("Invalid INDEX_FIND action");
		break;
	}

	pthread_mutex_unlock(&client->rpc_lock);
	if (rpc_err != RPC_SUCCESS) {
		errno = RPC_ERROR(rpc_err);
		return NULL;
	}
	if (obj_res.error) {
		errno = obj_res.error;
		return NULL;
	}

	int entry_count = obj_res.dsos_obj_array_res_u.obj_array.obj_array_len;
	if (!entry_count) {
		errno = ENOENT;
		return NULL;
	}

	obj_e = &obj_res.dsos_obj_array_res_u.obj_array.obj_array_val[count];
	obj = sos_obj_from_entry(client_id, dschema->schema, obj_e);
	xdr_free((xdrproc_t)xdr_dsos_obj_array_res, (char *)&obj_res);
	return obj;
}

static sos_obj_t __index_find(dsos_index_find_action_t act,
			      dsos_container_t cont, dsos_schema_t dschema,
			      sos_attr_t attr, sos_key_t key)
{
	int client_id;
	struct ods_rbt rbt;
	struct ods_rbn *rbn;
	sos_obj_t obj;
	dsos_tree_ref_t tree_ref;

	ods_rbt_init(&rbt, key_comparator, NULL);

	for (client_id = 0; client_id < cont->sess->client_count; client_id++) {
		obj = __client_index_find(act, cont, client_id, dschema,
				   attr, key);
		if (obj)
			cache_sos_object(&rbt, obj, attr);
	}

	rbn = ods_rbt_min(&rbt);
	if (!rbn) {
		/* errno should've been set from one of the __index_find() call
		 * above */
		return NULL;
	}
	tree_ref = container_of(rbn, struct dsos_tree_ref_s, rbn);
	obj = tree_ref->obj;
	ods_rbt_del(&rbt, rbn);
	sos_value_put(&tree_ref->key_value);
	free(tree_ref);
	reset_obj_tree(&rbt);
	return obj;
}

sos_obj_t dsos_index_find(dsos_container_t cont, dsos_schema_t dschema,
			  sos_attr_t attr, sos_key_t key)
{
	return __index_find(DSOS_INDEX_FIND, cont, dschema, attr, key);
}

sos_obj_t dsos_index_find_le(dsos_container_t cont, dsos_schema_t dschema,
			  sos_attr_t attr, sos_key_t key)
{
	return __index_find(DSOS_INDEX_FIND_LE, cont, dschema, attr, key);
}

sos_obj_t dsos_index_find_ge(dsos_container_t cont, dsos_schema_t dschema,
			  sos_attr_t attr, sos_key_t key)
{
	return __index_find(DSOS_INDEX_FIND_GE, cont, dschema, attr, key);
}
