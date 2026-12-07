/* -*- c-basic-offset: 8 -*- */
#define _GNU_SOURCE
#include <sos/sos.h>
#include <inttypes.h>
#include <pthread.h>
#include <time.h>
#include <ods/ods_rbt.h>
#include "sosapi.h"
#include <rpc/rpc.h>
#include <rpc/pmap_clnt.h>
#include <dirent.h>
#include <errno.h>
#include <assert.h>
#include <sys/queue.h>
#include <syslog.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <jansson.h>
#include "dsos.h"
#include "sosapi.h"          /* Created by rpcgen */
#include "sosapi_common.h"
#include "ast.h"
#include "dsql_ast.h"
#include "dsql_xdr.h"
#include "dsosd.h"

/*
 * Weak defaults so this file can also be linked into libdsos, which
 * does not contain dsosd_main.c.
 */
__attribute__((weak)) struct dsosd_conn *dsosd_conn_current(void)
{
	return NULL;
}
__attribute__((weak)) int dsosd_conn_on_close(struct dsosd_conn *conn,
					      dsosd_conn_close_fn fn, void *arg)
{
	return ENOSYS;
}

static struct timespec ZERO_TIME = {
	0, 0
};

static int dir_read = 0;
struct dir_entry_s {
	char *name;
	char *path;
	struct ods_rbn rbn;
};

static int64_t name_comparator(void *a, const void *b, void *arg);
static struct ods_rbt dir_tree = ODS_RBT_INITIALIZER(name_comparator);

/*
 * Map a container name to a local path
 *
 * If a name mapping exists, return the mapped name, otherwise
 * return the name argument.
 */
static char *get_container_path(char *name)
{
	struct ods_rbn *rbn = ods_rbt_find(&dir_tree, name);
	if (!rbn)
		return name;

	struct dir_entry_s *entry = container_of(rbn, struct dir_entry_s, rbn);
	return entry->path;
}

static pthread_mutex_t dir_lock = PTHREAD_MUTEX_INITIALIZER;
static void __read_directory(void);
static void read_directory(void)
{
	pthread_mutex_lock(&dir_lock);
	__read_directory();
	pthread_mutex_unlock(&dir_lock);
}

static void __read_directory(void)
{
	const char *path = getenv("DSOSD_DIRECTORY");
	const char *server_id = getenv("DSOSD_SERVER_ID");
	char hostname[PATH_MAX];
	json_t *dir, *entry;
	json_t *server;
	json_error_t error;
	struct dir_entry_s *dir_entry;
	int rc;
	FILE *dir_file;
	if (dir_read)
		return;
	dir_read = 1;
	if (!path)
		return;
	dir_file = fopen(path, "r");
	if (!dir_file)
		return;
	dir = json_loadf(dir_file, 0, &error);
	if (!dir) {
		printf("Error parsing container directory:\n");
		printf("    %s\n", error.text);
		printf("    %s\n", error.source);
		printf("    %*s\n", error.column, "^");
		return;
	}
	/* Look up the container name mappings for this hostname */
	if (!server_id) {
		rc = gethostname(hostname, PATH_MAX);
		if (rc)
			goto out;
		server_id = hostname;
	}
	if (!json_is_object(dir)) {
		printf("Expected a dictionary, the directory is invalid.\n");
		goto out;
	}
	server = json_object_get(dir, server_id);
	if (!server)
		goto out;
	if (!json_is_object(server)) {
		printf("Expected a directory with name %s but the entry value is a %d\n",
		       server_id, json_typeof(server));
		goto out;
	}
	const char *name;
	json_object_foreach(server, name, entry) {
		if (!json_is_string(entry)) {
			printf("Expected \"<container-name>\" : \"<container-path>\", "
			       "but the entry is not a string\n");
			continue;
		}
		dir_entry = malloc(sizeof(*dir_entry));
		if (!dir_entry) {
			printf("%s[%d] : Memory allocation failure\n", __func__, __LINE__);
			continue;
		}
		dir_entry->name = strdup(name);
		if (!dir_entry->name)
			assert(0 == "Memory allocation failure.");
		dir_entry->path = strdup(json_string_value(entry));
		if (!dir_entry->path)
			assert(0 == "Memory allocation failure.");
		ods_rbn_init(&dir_entry->rbn, dir_entry->name);
		ods_rbt_ins(&dir_tree, &dir_entry->rbn);
	}
 out:
	json_decref(dir);
}

struct dsos_session {
	uint64_t handle;
	int ref_count;		/* tree reference + one per request in progress */
	int closed;		/* removed from the client tree */
	pthread_mutex_t x_lock;	/* protects the transaction times */
	SVCXPRT *xprt;
	struct timespec open_time;
	struct timespec acc_time;
	struct timespec x_start_time;
	struct timespec x_end_time;

	sos_t sos;
	int result;
	pthread_mutex_t schema_tree_lock;
	struct ods_rbt schema_id_tree;
	struct ods_rbt schema_name_tree;
	struct ods_rbt schema_uuid_tree;
	pthread_mutex_t part_tree_lock;
	struct ods_rbt part_id_tree;
	struct ods_rbt part_name_tree;
	struct ods_rbt part_uuid_tree;
	pthread_mutex_t iter_tree_lock;
	struct ods_rbt iter_tree;
	pthread_mutex_t query_tree_lock;
	struct ods_rbt query_tree;
	struct ods_rbn rbn;
};

struct dsos_object {
	uint64_t handle;
	sos_obj_t obj;
	struct ods_rbn rbn;
};

struct dsos_iter {
	uint64_t handle;
	int ref_count;
	pthread_mutex_t lock;	/* serializes use of the sos_iter_t */
	dsos_container_id cont_id;
	dsos_schema_id schema_id;
	sos_iter_t iter;
	uint32_t count;		/* number of objects to return at a time */
	struct ods_rbn rbn;
};

struct dsos_schema {
	uint64_t handle;
	sos_schema_t schema;
	dsos_schema_spec *spec;
	struct ods_rbn id_rbn;
	struct ods_rbn name_rbn;
	struct ods_rbn uuid_rbn;
};

struct dsos_part {
	uint64_t handle;
	sos_part_t part;
	struct ods_rbn id_rbn;
	struct ods_rbn name_rbn;
	struct ods_rbn uuid_rbn;
	dsos_part_spec spec;
};

struct dsos_query {
	uint64_t handle;
	int ref_count;
	pthread_mutex_t lock;	/* serializes use of the AST and its sos_iter_t */
	enum dsos_query_state_e {
		DSOSQ_STATE_INIT = 0,
		DSOSQ_STATE_BEGIN,
		DSOSQ_STATE_NEXT,
		DSOSQ_STATE_EMPTY
	} state;
	uint32_t count;		/* number of objects to return at a time */
	dsos_container_id cont_id;
	struct ast *ast;
	struct ods_rbn rbn;	/* client->query_tree rbn */
	/*
	 * Read-ahead: the next batch, built by a read-ahead thread
	 * after the previous one was returned. Protected by lock.
	 */
	enum dsos_query_ra_e {
		DSOSQ_RA_NONE = 0,	/* nothing built or queued */
		DSOSQ_RA_QUEUED,	/* a read-ahead thread will build it */
		DSOSQ_RA_READY		/* ra_res/ra_eof hold the next batch */
	} ra_state;
	dsos_query_next_res ra_res;
	int ra_eof;
};

static uint64_t next_handle = 1;
static inline uint64_t get_next_handle() {
	uint64_t maybe = __sync_add_and_fetch(&next_handle, 1);
	return maybe ? maybe : __sync_add_and_fetch(&next_handle, 1);
}
pthread_mutex_t client_tree_lock = PTHREAD_MUTEX_INITIALIZER;
static int64_t handle_comparator(void *a, const void *b, void *arg)
{
	uint64_t a_ = *(uint64_t *)a;
	uint64_t b_ = *(uint64_t *)b;
	if (a_ < b_)
		return -1;
	if (a_ > b_)
		return 1;
	return 0;
}
static int64_t name_comparator(void *a, const void *b, void *arg)
{
	return strcmp(a, b);
}

static int64_t uuid_comparator(void *a, const void *b, void *arg)
{
	return uuid_compare(a, b);
}

static struct ods_rbt client_tree = ODS_RBT_INITIALIZER( handle_comparator );

static bool_t authenticate_request(struct svc_req *rqstp, const char *op)
{
	struct authsys_parms *sys_cred;
	struct authdes_parms *des_cred;

	switch(rqstp->rq_cred.oa_flavor) {
	case AUTH_SYS:
		sys_cred = (struct authsys_parms *) rqstp->rq_clntcred;
		syslog(LOG_INFO, "DSOS AUTH_SYS[%s]: node %s, uid %d, gid %d\n",
		       op,
		       sys_cred->aup_machname,
		       sys_cred->aup_uid,
		       sys_cred->aup_gid);
		break;
	case AUTH_DES:
		assert(0 == "unsupported authentication");
		break;
	default:
		svcerr_weakauth(rqstp->rq_xprt);
		return FALSE;
	}
	return TRUE;
}

static void put_query(struct dsos_session *client, struct dsos_query *query);
static void put_iter(struct dsos_iter *iter);

/*
 * Session lifetime
 *
 * A session is referenced by the client tree and by every request
 * that is using it (get_client()/put_client()). session_close()
 * removes the session from the tree and drops the tree reference;
 * the session is freed when the last request releases it. This lets
 * a client disconnect while another thread is still servicing a
 * request on the same session.
 */
static void session_free(struct dsos_session *client)
{
	struct ods_rbn *rbn;

	/* Clean up any open iterators */
	rbn = ods_rbt_min(&client->iter_tree);
	while (rbn) {
		struct dsos_iter *iter = container_of(rbn, struct dsos_iter, rbn);
		ods_rbt_del(&client->iter_tree, rbn);
		put_iter(iter);
		rbn = ods_rbt_min(&client->iter_tree);
	}

	/* Free up any query */
	rbn = ods_rbt_min(&client->query_tree);
	while (rbn) {
		struct dsos_query *query = container_of(rbn, struct dsos_query, rbn);
		put_query(client, query); /* The session reference */
		rbn = ods_rbt_min(&client->query_tree);
	}

	/* Free any cached schema */
	rbn = ods_rbt_min(&client->schema_id_tree);
	while (rbn) {
		struct dsos_schema *schema = container_of(rbn, struct dsos_schema, id_rbn);
		ods_rbt_del(&client->schema_id_tree, &schema->id_rbn);
		ods_rbt_del(&client->schema_name_tree, &schema->name_rbn);
		ods_rbt_del(&client->schema_uuid_tree, &schema->uuid_rbn);
	//	sos_schema_free(schema->schema);
		free(schema);
		rbn = ods_rbt_min(&client->schema_id_tree);
	}

	/* Free any cached partitions */
	rbn = ods_rbt_min(&client->part_id_tree);
	while (rbn) {
		struct dsos_part *part = container_of(rbn, struct dsos_part, id_rbn);
		ods_rbt_del(&client->part_id_tree, &part->id_rbn);
		ods_rbt_del(&client->part_name_tree, &part->name_rbn);
		ods_rbt_del(&client->part_uuid_tree, &part->uuid_rbn);
		dsos_part_spec_free(&part->spec);
		sos_part_put(part->part);
		free(part);
		rbn = ods_rbt_min(&client->part_id_tree);
	}

	/* Close the container */
	sos_container_close(client->sos, SOS_COMMIT_SYNC);

	free(client);
}

static struct dsos_session *get_client(dsos_container_id handle)
{
	struct ods_rbn *rbn;
	struct dsos_session *client = NULL;
	pthread_mutex_lock(&client_tree_lock);
	rbn = ods_rbt_find(&client_tree, &handle);
	if (!rbn)
		goto out;
	client = container_of(rbn, struct dsos_session, rbn);
	__sync_add_and_fetch(&client->ref_count, 1);
out:
	pthread_mutex_unlock(&client_tree_lock);
	return client;
}

static void put_client(struct dsos_session *client)
{
	if (!client)
		return;
	if (0 == __sync_sub_and_fetch(&client->ref_count, 1))
		session_free(client);
}

/*
 * Remove the session from the client tree and drop the tree's
 * reference. Safe to call more than once.
 */
static void session_close(struct dsos_session *client)
{
	int closed;
	pthread_mutex_lock(&client_tree_lock);
	closed = client->closed;
	if (!closed) {
		client->closed = 1;
		ods_rbt_del(&client_tree, &client->rbn);
	}
	pthread_mutex_unlock(&client_tree_lock);
	if (!closed)
		put_client(client);
}

/*
 * Connection close callback. Holds a session reference so the
 * session can't be freed by an explicit CLOSE before the connection
 * goes away.
 */
static void conn_close_session(void *arg)
{
	struct dsos_session *client = arg;
	syslog(LOG_INFO, "DSOS CLIENT DISCONNECT: client %p\n", client);
	session_close(client);
	put_client(client);
}

bool_t
open_1_svc(char *path, int perm, int mode, dsos_open_res *res,  struct svc_req *req)
{
	struct authsys_parms *sys_cred;
	uid_t euid;
	gid_t egid;
	char err_msg[256];
	sos_t sos;
	char *lpath;

	if (!authenticate_request(req, __func__))
		return FALSE;

	read_directory();

	/* Map the specified path to the local path */
	lpath = get_container_path(path);
	if (lpath)
		path = lpath;

	switch(req->rq_cred.oa_flavor) {
	case AUTH_SYS:
		sys_cred = (struct authsys_parms *) req->rq_clntcred;
		euid = sys_cred->aup_uid;
		egid = sys_cred->aup_gid;
		syslog(LOG_INFO, "DSOS OPEN(path %s, uid %d, gid %d)\n",
		       path, euid, egid);
		break;
	default:
		svcerr_weakauth(req->rq_xprt);
		return FALSE;
	}
	if (euid != 0 || egid != 0) {
		/* Create/open the container as a particular user.group */
		perm |= SOS_PERM_USER;
		if (perm & SOS_PERM_CREAT) {
			sos = sos_container_open(path, perm, mode, euid, egid);
		} else {
			sos = sos_container_open(path, perm, euid, egid);
		}
	} else {
		sos = sos_container_open(path, perm, mode);
	}
	if (!sos) {
		res->error = errno;
		snprintf(err_msg, sizeof(err_msg), "Error %d opening the container", errno);
		res->dsos_open_res_u.error_msg = strdup(err_msg);
		return TRUE;
	}
	struct dsos_session *client = malloc(sizeof *client);
	if (!client) {
		res->error = errno;
		snprintf(err_msg, sizeof(err_msg), "Error %d opening the container", errno);
		res->dsos_open_res_u.error_msg = strdup(err_msg);
		sos_container_close(sos, SOS_COMMIT_ASYNC);
		return TRUE;
	}
	client->handle = get_next_handle();
	client->ref_count = 1;	/* The client tree reference */
	client->closed = 0;
	pthread_mutex_init(&client->x_lock, NULL);
	client->xprt = req->rq_xprt;
	client->sos = sos;
	client->x_start_time = ZERO_TIME;
	client->x_end_time = ZERO_TIME;
	pthread_mutex_init(&client->schema_tree_lock, NULL);
	ods_rbt_init(&client->schema_id_tree, handle_comparator, NULL);
	ods_rbt_init(&client->schema_uuid_tree, uuid_comparator, NULL);
	ods_rbt_init(&client->schema_name_tree, name_comparator, NULL);
	pthread_mutex_init(&client->part_tree_lock, NULL);
	ods_rbt_init(&client->part_id_tree, handle_comparator, NULL);
	ods_rbt_init(&client->part_uuid_tree, uuid_comparator, NULL);
	ods_rbt_init(&client->part_name_tree, name_comparator, NULL);
	pthread_mutex_init(&client->iter_tree_lock, NULL);
	ods_rbt_init(&client->iter_tree, handle_comparator, NULL);
	pthread_mutex_init(&client->query_tree_lock, NULL);
	ods_rbt_init(&client->query_tree, handle_comparator, NULL);
	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	client->open_time = client->acc_time;
	ods_rbn_init(&client->rbn, &client->handle);
	pthread_mutex_lock(&client_tree_lock);
	ods_rbt_ins(&client_tree, &client->rbn);
	res->error = 0;
	res->dsos_open_res_u.cont = client->handle;
	pthread_mutex_unlock(&client_tree_lock);
	/*
	 * Close the session when the connection that opened it goes
	 * away. A session opened without a dsosd connection (over UDP)
	 * lives until CLOSE.
	 */
	struct dsosd_conn *conn = dsosd_conn_current();
	if (conn) {
		__sync_add_and_fetch(&client->ref_count, 1);
		if (dsosd_conn_on_close(conn, conn_close_session, client))
			put_client(client);
	} else {
		syslog(LOG_INFO, "DSOS: session %p not tied to a connection, "
		       "it is closed only by CLOSE\n", client);
	}
	return TRUE;
}

bool_t close_1_svc(uint64_t handle, int *res, struct svc_req *req)
{
	struct dsos_session *client;
	*res = ENOENT;
	if (!authenticate_request(req, __func__))
		return FALSE;
	client = get_client(handle);
	if (!client)
		goto out;
	session_close(client);
	put_client(client);
	*res = 0;
out:
	return TRUE;
}

bool_t destroy_1_svc(char *path, int *res, struct svc_req *req)
{
	struct authsys_parms *sys_cred;
	uid_t euid;
	gid_t egid;
	char err_msg[256];
	char *lpath;

	if (!authenticate_request(req, __func__))
		return FALSE;

	read_directory();

	/* Map the specified path to the local path */
	lpath = get_container_path(path);
	if (lpath)
		path = lpath;

	switch(req->rq_cred.oa_flavor) {
	case AUTH_SYS:
		sys_cred = (struct authsys_parms *) req->rq_clntcred;
		euid = sys_cred->aup_uid;
		egid = sys_cred->aup_gid;
		syslog(LOG_INFO, "DSOS DESTROY(path %s, uid %d, gid %d)\n",
		       path, euid, egid);
		break;
	default:
		svcerr_weakauth(req->rq_xprt);
		return FALSE;
	}

	/* TODO: Remove all files associated with the local instance of the container. */
	*res = 0;
	return TRUE;
}

bool_t commit_1_svc(uint64_t handle, int *res, struct svc_req *req)
{
	struct dsos_session *client;
	if (!authenticate_request(req, __func__))
		return FALSE;
	*res = ENOENT;
	client = get_client(handle);
	if (!client)
		goto out;
	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	sos_container_commit(client->sos, SOS_COMMIT_SYNC);
	put_client(client);
	*res = 0;
out:
	return TRUE;
}

bool_t transaction_begin_1_svc(dsos_container_id cont, dsos_timespec tv, dsos_transaction_res *res, struct svc_req *rqstp)
{
	struct dsos_session *client;
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	res->error = 0;
	client = get_client(cont);
	if (!client)
		goto out;
	pthread_mutex_lock(&client->x_lock);
	if (client->x_start_time.tv_sec) {
		res->error = EBUSY;
		res->dsos_transaction_res_u.error_msg = strdup("A transaction is already open");
	} else {
		clock_gettime(CLOCK_REALTIME, &client->x_start_time);
		client->x_end_time = ZERO_TIME;
	}
	pthread_mutex_unlock(&client->x_lock);
	put_client(client);
out:
	return TRUE;
}

bool_t transaction_end_1_svc(dsos_container_id cont, dsos_transaction_res *res, struct svc_req *rqstp)
{
	struct dsos_session *client;
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	res->error = 0;
	client = get_client(cont);
	if (!client)
		goto out;
	pthread_mutex_lock(&client->x_lock);
	if (client->x_end_time.tv_sec) {
		res->error = EINVAL;
		res->dsos_transaction_res_u.error_msg = strdup("No transaction is open");
		pthread_mutex_unlock(&client->x_lock);
		goto put;
	}
	client->x_start_time = ZERO_TIME;
	pthread_mutex_unlock(&client->x_lock);
	sos_container_commit(client->sos, SOS_COMMIT_SYNC);
	pthread_mutex_lock(&client->x_lock);
	clock_gettime(CLOCK_REALTIME, &client->x_end_time);
	pthread_mutex_unlock(&client->x_lock);
put:
	put_client(client);
out:
	return TRUE;
}

static struct dsos_schema *get_schema(struct dsos_session *client, dsos_schema_id schema_handle)
{
	struct ods_rbn *schema_rbn;
	struct dsos_schema *schema = NULL;

	pthread_mutex_lock(&client->schema_tree_lock);
	schema_rbn = ods_rbt_find(&client->schema_id_tree, &schema_handle);
	if (schema_rbn)
		schema = container_of(schema_rbn, struct dsos_schema, id_rbn);
	pthread_mutex_unlock(&client->schema_tree_lock);
	return schema;
}
static void put_schema(struct dsos_schema *schema) {}

static struct dsos_part *get_part(struct dsos_session *client, dsos_part_id part_handle)
{
	struct ods_rbn *part_rbn;
	struct dsos_part *part = NULL;

	pthread_mutex_lock(&client->part_tree_lock);
	part_rbn = ods_rbt_find(&client->part_id_tree, &part_handle);
	if (part_rbn)
		part = container_of(part_rbn, struct dsos_part, id_rbn);
	pthread_mutex_unlock(&client->part_tree_lock);
	return part;
}
static void put_part(struct dsos_part *part) {}

 static struct dsos_iter *get_iter(struct dsos_session *client, dsos_iter_id iter_handle)
{
	struct dsos_iter *iter = NULL;
	struct ods_rbn *iter_rbn;
	pthread_mutex_lock(&client->iter_tree_lock);
	iter_rbn = ods_rbt_find(&client->iter_tree, &iter_handle);
	if (iter_rbn) {
		iter = container_of(iter_rbn, struct dsos_iter, rbn);
		__sync_add_and_fetch(&iter->ref_count, 1);
	}
	pthread_mutex_unlock(&client->iter_tree_lock);
	return iter;
}

static void put_iter(struct dsos_iter *iter)
{
	if (!iter)
		return;
	if (0 == __sync_sub_and_fetch(&iter->ref_count, 1)) {
		sos_iter_free(iter->iter);
		pthread_mutex_destroy(&iter->lock);
		free(iter);
	}
}

/* Look up query in tree and return with an additional reference */
static struct dsos_query *get_query(struct dsos_session *client, dsos_query_id query_id)
{
	struct dsos_query *query = NULL;
	struct ods_rbn *query_rbn;
	pthread_mutex_lock(&client->query_tree_lock);
	query_rbn = ods_rbt_find(&client->query_tree, &query_id);
	if (query_rbn) {
		query = container_of(query_rbn, struct dsos_query, rbn);
		__sync_add_and_fetch(&query->ref_count, 1);
	}
	pthread_mutex_unlock(&client->query_tree_lock);
	return query;
}

static void put_query(struct dsos_session *client, struct dsos_query *query)
{
	if (!query)
		return;
	if (0 == __sync_sub_and_fetch(&query->ref_count, 1)) {
		if (query->ra_state == DSOSQ_RA_READY)
			xdr_free((xdrproc_t)xdr_dsos_query_next_res,
				 (char *)&query->ra_res);
		if (query->ast)
			ast_destroy(query->ast);

		/* Remove query from query tree */
		ods_rbt_del(&client->query_tree, &query->rbn);
		pthread_mutex_destroy(&query->lock);
		free(query);
	}
}

/*
 * Locked lookups in the per-session caches. Cached schema and
 * partitions are only freed when the session is freed, so the
 * pointers remain valid while the caller holds a session reference.
 */
static void *tree_find(pthread_mutex_t *lock, struct ods_rbt *tree,
		       const void *key, size_t rbn_offset)
{
	struct ods_rbn *rbn;
	pthread_mutex_lock(lock);
	rbn = ods_rbt_find(tree, key);
	pthread_mutex_unlock(lock);
	if (!rbn)
		return NULL;
	return (char *)rbn - rbn_offset;
}
#define find_schema(_c_, _tree_, _key_, _rbn_) \
	((struct dsos_schema *)tree_find(&(_c_)->schema_tree_lock, &(_c_)->_tree_, \
		(_key_), offsetof(struct dsos_schema, _rbn_)))
#define find_part(_c_, _tree_, _key_, _rbn_) \
	((struct dsos_part *)tree_find(&(_c_)->part_tree_lock, &(_c_)->_tree_, \
		(_key_), offsetof(struct dsos_part, _rbn_)))

static struct dsos_schema *
cache_schema(struct dsos_session *client, sos_schema_t schema)
{
	struct dsos_schema *dschema, *found;
	struct ods_rbn *rbn;

	/* See if it's already cached */
	found = find_schema(client, schema_name_tree, sos_schema_name(schema), name_rbn);
	if (found)
		return found;
	dschema = malloc(sizeof *dschema);
	if (!dschema)
		return NULL;
	dschema->spec = dsos_spec_from_schema(schema);
	if (!dschema->spec)
		goto err_0;
	dschema->spec->id = dschema->handle = get_next_handle();
	dschema->schema = schema;
	pthread_mutex_lock(&client->schema_tree_lock);
	/* Another thread may have cached it while we built the spec */
	rbn = ods_rbt_find(&client->schema_name_tree, dschema->spec->name);
	if (rbn) {
		pthread_mutex_unlock(&client->schema_tree_lock);
		dsos_spec_free(dschema->spec);
		free(dschema);
		return container_of(rbn, struct dsos_schema, name_rbn);
	}
	/* Id tree */
	ods_rbn_init(&dschema->id_rbn, &dschema->handle);
	ods_rbt_ins(&client->schema_id_tree, &dschema->id_rbn);
	/* Name tree */
	ods_rbn_init(&dschema->name_rbn, dschema->spec->name);
	ods_rbt_ins(&client->schema_name_tree, &dschema->name_rbn);
	/* UUID tree */
	ods_rbn_init(&dschema->uuid_rbn, dschema->spec->uuid);
	ods_rbt_ins(&client->schema_uuid_tree, &dschema->uuid_rbn);
	pthread_mutex_unlock(&client->schema_tree_lock);

	return dschema;
err_0:
	free(dschema);
	return NULL;
}
bool_t schema_create_1_svc(dsos_container_id cont_id, dsos_schema_spec spec, dsos_schema_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	sos_schema_t schema;
	int rc;
	struct dsos_schema *dschema;
	char err_msg[256];

	memset(res, 0, sizeof *res);
	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "Invalid container id %d in request.", (int)cont_id);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	schema = dsos_schema_from_spec(&spec);
	if (!schema) {
		res->error = errno;
		sprintf(err_msg, "Error %d decoding schema specification.", res->error);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	rc = sos_schema_add(client->sos, schema);
	if (rc) {
		res->error = rc;
		if (rc == EEXIST)
			sprintf(err_msg, "A schema named '%s' already exists in the container.",
				sos_schema_name(schema));
		else
			sprintf(err_msg, "Error %d adding the schema to the container.", rc);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	dschema = cache_schema(client, schema);
	if (!dschema) {
		res->error = errno;
		sprintf(err_msg, "Error %d caching the schema.", res->error);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	spec.id = dschema->spec->id;
	res->error = 0;
	res->dsos_schema_res_u.spec = dsos_schema_spec_dup(&spec);
	assert(res->dsos_schema_res_u.spec);
	put_client(client);
	return TRUE;
out_2:
	sos_schema_free(schema);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t schema_find_by_id_1_svc(dsos_container_id cont_id, dsos_schema_id schema_id, dsos_schema_res *res, struct svc_req *rqstp)
{
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_schema *dschema;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	dschema = find_schema(client, schema_id_tree, &schema_id, id_rbn);
	if (!dschema) {
		res->error = ENOENT;
		goto out_1;
	}
	res->error = 0;
	res->dsos_schema_res_u.spec = dsos_schema_spec_dup(dschema->spec);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t schema_find_by_name_1_svc(dsos_container_id cont_id, char *name,
				dsos_schema_res *res, struct svc_req *rqstp)
{
	char err_msg[256];
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_schema *dschema;
	sos_schema_t schema;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "The container %ld does not exist.", cont_id);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}

	dschema = find_schema(client, schema_name_tree, name, name_rbn);
	if (dschema) {
		res->error = 0;
		res->dsos_schema_res_u.spec = dsos_schema_spec_dup(dschema->spec);
		if (!res->dsos_schema_res_u.spec) {
			res->error = errno ? errno : EINVAL;
			snprintf(err_msg, sizeof(err_msg),
				"Error %d duplicating the schema", res->error);
			res->dsos_schema_res_u.error_msg = strdup(err_msg);
		}
		goto out_1;
	}
	schema = sos_schema_by_name(client->sos, name);
	if (!schema) {
		res->error = errno;
		snprintf(err_msg, sizeof(err_msg),
			"The schema '%s' does not exist in container %ld", name, cont_id);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto  out_1;
	}
	dschema = cache_schema(client, schema);
	if (!dschema) {
		res->error = errno ? errno : EINVAL;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d encoding the schema", res->error);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
		goto  out_1;
	}
	res->error = 0;
	res->dsos_schema_res_u.spec = dsos_schema_spec_dup(dschema->spec);
	if (!res->dsos_schema_res_u.spec) {
		res->error = errno ? errno : EINVAL;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d duplicating the schema", res->error);
		res->dsos_schema_res_u.error_msg = strdup(err_msg);
	}
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t schema_find_by_uuid_1_svc(dsos_container_id cont_id, char *uuid, dsos_schema_res *res, struct svc_req *rqstp)
{
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_schema *dschema;
	sos_schema_t schema;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	dschema = find_schema(client, schema_uuid_tree, uuid, uuid_rbn);
	if (dschema) {
		res->error = 0;
		res->dsos_schema_res_u.spec = dsos_schema_spec_dup(dschema->spec);
		goto out_1;
	}
	schema = sos_schema_by_uuid(client->sos, (unsigned char *)uuid);
	if (!schema) {
		res->error = errno;
		goto  out_1;
	}
	dschema = cache_schema(client, schema);
	if (!dschema) {
		res->error = errno;
		goto out_1;
	}
	res->error = 0;
	res->dsos_schema_res_u.spec = dsos_schema_spec_dup(dschema->spec);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t schema_query_1_svc(dsos_container_id cont_id, dsos_schema_query_res *res, struct svc_req *rqstp)
{
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	struct dsos_session *client;
	int count, array_size;
	sos_schema_t schema;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	array_size = 0;
	for (schema = sos_schema_first(client->sos); schema; schema = sos_schema_next(schema))
		array_size += 1;

	res->dsos_schema_query_res_u.names.names_val = calloc(array_size, sizeof(char *));
	res->dsos_schema_query_res_u.names.names_len = array_size;
	res->error = 0;
	count = 0;
	for (schema = sos_schema_first(client->sos); schema; schema = sos_schema_next(schema)) {
		res->dsos_schema_query_res_u.names.names_val[count] = strdup(sos_schema_name(schema));
		count += 1;
	}
	put_client(client);
out_0:
	return TRUE;
}

static struct dsos_part *
cache_part(struct dsos_session *client, sos_part_t part)
{
	struct dsos_part *dpart, *found;
	struct ods_rbn *rbn;
	const char *name = sos_part_name(part);

	/* See if it's already cached */
	found = find_part(client, part_name_tree, name, name_rbn);
	if (found)
		return found;
	dpart = malloc(sizeof *dpart);
	if (!dpart)
		return NULL;
	int rc = dsos_part_spec_from_part(&dpart->spec, part);
	if (rc) {
		errno = rc;
		free(dpart);
		return NULL;
	}
	dpart->part = sos_part_get(part);
	dpart->handle = get_next_handle();
	dpart->spec.id = dpart->handle;

	pthread_mutex_lock(&client->part_tree_lock);
	/* Another thread may have cached it while we built the spec */
	rbn = ods_rbt_find(&client->part_name_tree, dpart->spec.name);
	if (rbn) {
		pthread_mutex_unlock(&client->part_tree_lock);
		sos_part_put(dpart->part);
		// xdr_free((xdrproc_t)xdr_dsos_part_spec, (char *)&dpart->spec);
		dsos_part_spec_free(&dpart->spec);
		free(dpart);
		return container_of(rbn, struct dsos_part, name_rbn);
	}
	/* Id tree */
	ods_rbn_init(&dpart->id_rbn, &dpart->handle);
	ods_rbt_ins(&client->part_id_tree, &dpart->id_rbn);
	/* Name tree, keyed on the spec's copy of the name */
	ods_rbn_init(&dpart->name_rbn, dpart->spec.name);
	ods_rbt_ins(&client->part_name_tree, &dpart->name_rbn);
	/* UUID tree, keyed on the spec's copy of the UUID (not a stack copy) */
	ods_rbn_init(&dpart->uuid_rbn, dpart->spec.uuid);
	ods_rbt_ins(&client->part_uuid_tree, &dpart->uuid_rbn);
	pthread_mutex_unlock(&client->part_tree_lock);

	return dpart;
}

static const char *perm_mask_to_str(uint32_t mask)
{
	static __thread char s_[16];
	char *s;
	static struct xlat_perm_s {
		 int bit;
		 char c;
	} translate[] = {
		{ 0001, 'x' },
		{ 0002, 'w' },
		{ 0004, 'r' },
		{ 0010, 'x' },
		{ 0020, 'w' },
		{ 0040, 'r' },
		{ 0100, 'x' },
		{ 0200, 'w' },
		{ 0400, 'r' }
	};
	struct xlat_perm_s *x;
	int i;
	s = s_;
	for (i = (sizeof(translate)/sizeof(translate[0])); i; i--) {
		x = &translate[i];
		if (0 != (x->bit & mask))
			*s = x->c;
		else
			*s = '-';
		s++;
	}
	*s = '\0';
	return s_;
}

bool_t part_create_1_svc(dsos_container_id cont_id, dsos_part_spec spec,
			 dsos_part_res *res, struct svc_req *rqst)
{
	char err_msg[256];
	struct dsos_session *client;
	struct dsos_part *dpart;
	sos_part_t part;
	int rc;

	if (!authenticate_request(rqst, __func__))
		return FALSE;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "The container %ld does not exist.", cont_id);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	/* Create the partition */
	part = sos_part_open(spec.path,
			SOS_PERM_RW | SOS_PERM_CREAT,
			spec.perm, spec.desc);
	if (!part) {
		res->error = errno ? errno : EACCES;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d creating the partition %s", errno, spec.path);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	/* Apply the uid/gid from the request */
	rc = sos_part_chown(part, spec.user_id, spec.group_id);
	if (rc) {
		res->error = rc;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d changing the owner/group to %ld:%ld on partition %s",
			rc, spec.user_id, spec.group_id, spec.name);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	/* Apply the permissions from the request */
	rc = sos_part_chmod(part, spec.perm);
	if (rc) {
		res->error = rc;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d changing the permissions to %s on partition '%s'",
			rc, perm_mask_to_str(spec.perm), spec.name);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	/* Attach the partition to the container */
	rc = sos_part_attach(client->sos, spec.name, spec.path);
	if (rc) {
		res->error = rc;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d attaching the partition %s to the container as %s",
			rc, spec.path, spec.name);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	/* Put our naked partition handle and look up the one from the container */
	sos_part_put(part);
	part = sos_part_by_name(client->sos, spec.name);
	if (!part) {
		res->error = errno;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d looking up the partition '%s' in the container",
			rc, spec.name);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	/* Make the partition active */
	rc = sos_part_state_set(part, SOS_PART_STATE_ACTIVE);
	if (rc) {
		res->error = rc;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d setting the partition state to ACTIVE on the partition %s",
			rc, spec.name);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}
	/* Create and cache the DSOS partition */
	dpart = cache_part(client, part);
	if (!dpart) {
		res->error = errno ? errno : EINVAL;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d caching the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto  out_2;
	}
	rc = dsos_part_spec_from_part(&res->dsos_part_res_u.spec, part);
	if (rc) {
		res->error = errno ? errno : ENOMEM;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d encoding the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto  out_2;
	}
	res->dsos_part_res_u.spec.id = dpart->handle;
	res->error = 0;
out_2:
	sos_part_put(part);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_find_by_id_1_svc(dsos_container_id cont_id, dsos_part_id part_id,
			     dsos_part_res *res, struct svc_req *rqst)
{
	char err_msg[256];
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	memset(res, 0, sizeof(*res));
	res->error = ENOSYS;
	sprintf(err_msg, "This interface is deprecated.");
	res->dsos_part_res_u.error_msg = strdup(err_msg);
	return TRUE;
}

bool_t part_find_by_name_1_svc(dsos_container_id cont_id, char *name,
			       dsos_part_res *res, struct svc_req *rqst)
{
	char err_msg[256];
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_part *dpart;
	sos_part_t part;
	int rc;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "The container %ld does not exist.", cont_id);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	dpart = find_part(client, part_name_tree, name, name_rbn);
	if (dpart) {
		res->error = 0;
		goto copy_spec;
	}
	part = sos_part_by_name(client->sos, name);
	if (!part) {
		res->error = errno ? errno : ENOENT;
		snprintf(err_msg, sizeof(err_msg),
			"The partition '%s' does not exist in container %ld",
			name, cont_id);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	dpart = cache_part(client, part);
	sos_part_put(part);	/* cache part takes it's own reference */
	if (!dpart) {
		res->error = errno ? errno : EINVAL;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d caching the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
copy_spec:
	rc = dsos_part_spec_copy(&res->dsos_part_res_u.spec, &dpart->spec);
	if (rc) {
		res->error = errno ? errno : ENOMEM;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d encoding the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	res->dsos_part_res_u.spec.id = dpart->handle;
	res->error = 0;
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_find_by_uuid_1_svc(dsos_container_id cont_id, char *uuid,
			       dsos_part_res *res, struct svc_req *rqst)
{
	char err_msg[256];
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_part *dpart;
	sos_part_t part;
	int rc;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "The container %ld does not exist.", cont_id);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}

	dpart = find_part(client, part_uuid_tree, uuid, uuid_rbn);
	if (dpart) {
		res->error = 0;
		goto copy_spec;
	}
	part = sos_part_by_uuid(client->sos, (unsigned char *)uuid);
	if (!part) {
		res->error = errno ? errno : ENOENT;
		snprintf(err_msg, sizeof(err_msg),
			"The partition with UUID '%s' does not exist in container %ld",
			 uuid, cont_id);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	dpart = cache_part(client, part);
	sos_part_put(part);	/* cache part takes it's own reference */
	if (!dpart) {
		res->error = errno ? errno : EINVAL;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d caching the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
copy_spec:
	rc = dsos_part_spec_copy(&res->dsos_part_res_u.spec, &dpart->spec);
	if (rc) {
		res->error = errno ? errno : ENOMEM;
		snprintf(err_msg, sizeof(err_msg),
			"Error %d encoding the partition", res->error);
		res->dsos_part_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	res->dsos_part_res_u.spec.id = dpart->handle;
	res->error = 0;
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_state_set_1_svc(dsos_container_id cont_id, dsos_part_id part_id, long part_state,
			    int *res, struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_part *dpart;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		*res = EINVAL;
		goto out_0;
	}
	dpart = find_part(client, part_id_tree, &part_id, id_rbn);
	if (!dpart) {
		*res = ENOENT;
		goto out_1;
	}
	*res = sos_part_state_set(dpart->part, part_state);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_chown_1_svc(dsos_container_id cont_id, dsos_part_id part_id,
			long uid, long gid, int *res, struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_part *dpart;

	client = get_client(cont_id);
	if (!client) {
		*res = EINVAL;
		goto out_0;
	}
	dpart = find_part(client, part_id_tree, &part_id, id_rbn);
	if (!dpart) {
		*res = ENOENT;
		goto out_1;
	}
	*res = sos_part_chown(dpart->part, uid, gid);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_chmod_1_svc(dsos_container_id cont_id, dsos_part_id part_id,
			long mode, int *res, struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct ods_rbn *rbn;
	struct dsos_part *dpart;

	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		*res = EINVAL;
		goto out_0;
	}

	dpart = find_part(client, part_id_tree, &part_id, id_rbn);
	if (!dpart) {
		*res = ENOENT;
		goto out_1;
	}
	*res = sos_part_chmod(dpart->part, mode);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t part_query_1_svc(dsos_container_id cont_id, dsos_part_query_res *res, struct svc_req *rqst)
{
	struct dsos_session *client;
	int count, array_size;
	sos_part_t part;

	if (!authenticate_request(rqst, __func__))
		return FALSE;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	array_size = 0;
	sos_part_iter_t iter = sos_part_iter_new(client->sos);
	for (part = sos_part_first(iter); part; part = sos_part_next(iter)) {
		sos_part_put(part);
		array_size += 1;
	}
	res->dsos_part_query_res_u.names.names_val = calloc(array_size, sizeof(char *));
	res->dsos_part_query_res_u.names.names_len = array_size;
	res->error = 0;
	count = 0;
	for (part = sos_part_first(iter); part; part = sos_part_next(iter)) {
		res->dsos_part_query_res_u.names.names_val[count] = strdup(sos_part_name(part));
		sos_part_put(part);
		count += 1;
	}
	sos_part_iter_free(iter);
	put_client(client);
out_0:
	return TRUE;
}

/*
 * Per-call cache of the session and schema used by the object
 * operations so that a batch of objects for the same container
 * takes one session reference instead of one per object.
 */
struct obj_op_ctxt {
	struct dsos_session *client;
	struct dsos_schema *schema;
};

static int obj_op_lookup(struct obj_op_ctxt *ctxt, dsos_obj_entry *obj_e)
{
	if (!ctxt->client || ctxt->client->handle != obj_e->cont_id) {
		put_client(ctxt->client);
		ctxt->schema = NULL;
		ctxt->client = get_client(obj_e->cont_id);
		if (!ctxt->client || !ctxt->client->sos)
			return DSOS_ERR_CLIENT;
	}
	if (!ctxt->schema || ctxt->schema->handle != obj_e->schema_id) {
		ctxt->schema = get_schema(ctxt->client, obj_e->schema_id);
		if (!ctxt->schema)
			return DSOS_ERR_SCHEMA;
	}
	return 0;
}

static void obj_op_done(struct obj_op_ctxt *ctxt)
{
	put_schema(ctxt->schema);
	put_client(ctxt->client);
	ctxt->schema = NULL;
	ctxt->client = NULL;
}

static int __obj_create(struct obj_op_ctxt *ctxt, dsos_obj_entry *obj_e)
{
	struct dsos_part *part = NULL;
	sos_obj_t obj;
	int rc;

	rc = obj_op_lookup(ctxt, obj_e);
	if (rc)
		return rc;
	clock_gettime(CLOCK_REALTIME, &ctxt->client->acc_time);
	obj = sos_obj_new_from_data(ctxt->schema->schema,
				    obj_e->value.dsos_obj_value_val,
				    obj_e->value.dsos_obj_value_len);
	if (!obj)
		return errno ? errno : ENOMEM;
	if (obj_e->part_id)
		part = get_part(ctxt->client, obj_e->part_id);
	sos_obj_commit_part(obj, part ? part->part : NULL);
	put_part(part);
	sos_obj_index(obj);
	sos_obj_put(obj);
	return 0;
}

static int __obj_delete(struct obj_op_ctxt *ctxt, dsos_obj_entry *obj_e)
{
	union sos_obj_ref_s ref;
	struct dsos_part *part;
	sos_obj_t obj;
	int rc;

	rc = obj_op_lookup(ctxt, obj_e);
	if (rc)
		return rc;
	if (!obj_e->part_id)
		return DSOS_ERR_PARAMETER;
	part = get_part(ctxt->client, obj_e->part_id);
	if (!part)
		return DSOS_ERR_PARAMETER;
	clock_gettime(CLOCK_REALTIME, &ctxt->client->acc_time);

	/* obj from obj_ref */
	ref.ref.obj = obj_e->obj_ref;
	sos_part_uuid(part->part, ref.ref.part_uuid);
	put_part(part);
	obj = sos_ref_as_obj(ctxt->client->sos, ref);
	if (!obj)
		return ENOENT;
	sos_obj_remove(obj);
	sos_obj_delete(obj);
	sos_obj_put(obj);
	return 0;
}

static int __obj_update(struct obj_op_ctxt *ctxt, dsos_obj_entry *obj_e)
{
	union sos_obj_ref_s ref;
	struct dsos_part *part;
	sos_obj_t obj, obj_m;
	sos_attr_t attr;
	sos_index_t index;
	size_t obj_sz;
	char *obj_data;
	SOS_VALUE(v);
	SOS_VALUE(v_m);
	int reindex;
	int rc;

	rc = obj_op_lookup(ctxt, obj_e);
	if (rc)
		return rc;
	if (!obj_e->part_id)
		return DSOS_ERR_PARAMETER;
	part = get_part(ctxt->client, obj_e->part_id);
	if (!part)
		return DSOS_ERR_PARAMETER;
	clock_gettime(CLOCK_REALTIME, &ctxt->client->acc_time);

	/* obj from obj_ref */
	ref.ref.obj = obj_e->obj_ref;
	sos_part_uuid(part->part, ref.ref.part_uuid);
	obj = sos_ref_as_obj(ctxt->client->sos, ref);
	if (!obj) {
		put_part(part);
		return ENOENT;
	}

	obj_sz = sos_obj_size(obj);
	if (obj_sz < obj_e->value.dsos_obj_value_len) {
		/* need rellocation, just delete the old object
		 * and create a new one. */
		sos_obj_remove(obj);
		sos_obj_delete(obj);
		sos_obj_put(obj);
		obj = sos_obj_new_from_data(ctxt->schema->schema,
				obj_e->value.dsos_obj_value_val,
				obj_e->value.dsos_obj_value_len);
		if (!obj) {
			put_part(part);
			return errno ? errno : ENOMEM;
		}
		sos_obj_index(obj);
		goto out;
	}

	/* no need for reallocation */
	/* compare the updates; we may not need reindexing */
	obj_m = sos_obj_new_from_data(ctxt->schema->schema,
			obj_e->value.dsos_obj_value_val,
			obj_e->value.dsos_obj_value_len);
	reindex = 0;
	for (attr = sos_schema_attr_first(ctxt->schema->schema);
			attr; attr = sos_schema_attr_next(attr)) {
		index = sos_attr_index(attr);
		if (!index)
			continue;
		sos_value_init(v, obj, attr);
		sos_value_init(v_m, obj_m, attr);
		if (sos_value_cmp(v, v_m)) {
			reindex = 1;
			sos_value_put(v);
			sos_value_put(v_m);
			break;
		}
		sos_value_put(v);
		sos_value_put(v_m);
	}
	sos_obj_put(obj_m);

	/* update */
	if (reindex)
		sos_obj_remove(obj);
	obj_data = sos_obj_ptr(obj);
	memcpy(obj_data, obj_e->value.dsos_obj_value_val,
			 obj_e->value.dsos_obj_value_len);
	sos_obj_commit_part(obj, part->part);
	if (reindex)
		sos_obj_index(obj);
out:
	sos_obj_put(obj);
	put_part(part);
	return 0;
}

/*
 * Apply op to each entry of a linked list of objects. Stops at the
 * first error, returns that error and the number of objects applied.
 */
static int obj_list_apply(dsos_obj_entry *obj_e, u_int *applied,
			  int (*op)(struct obj_op_ctxt *, dsos_obj_entry *))
{
	struct obj_op_ctxt ctxt = { NULL, NULL };
	int rc = 0;
	u_int count = 0;

	for (; obj_e; obj_e = obj_e->next) {
		rc = op(&ctxt, obj_e);
		if (rc)
			break;
		count++;
	}
	obj_op_done(&ctxt);
	if (applied)
		*applied = count;
	return rc;
}

bool_t obj_create_1_svc(dsos_obj_array obj_array, dsos_obj_create_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	memset(res, 0, sizeof(*res));
	res->error = obj_list_apply(obj_array, NULL, __obj_create);
	if (res->error)
		res->dsos_obj_create_res_u.error_msg = strdup("Object create failed");
	else
		res->dsos_obj_create_res_u.obj_id = 0;
	return TRUE;
}

/*
 * SOSVERS2: create an array of objects in one container. On error,
 * accepted says how many were created first.
 */
bool_t obj_create2_2_svc(dsos_container_id cont_id, dsos_obj_vec objs,
			 dsos_obj_create2_res *res, struct svc_req *req)
{
	struct obj_op_ctxt ctxt = { NULL, NULL };
	char err_msg[128];
	u_int i;
	int rc = 0;

	if (!authenticate_request(req, __func__))
		return FALSE;
	memset(res, 0, sizeof(*res));
	for (i = 0; i < objs.dsos_obj_vec_len; i++) {
		dsos_obj_entry *obj_e = &objs.dsos_obj_vec_val[i];
		obj_e->cont_id = cont_id;
		rc = __obj_create(&ctxt, obj_e);
		if (rc)
			break;
	}
	obj_op_done(&ctxt);
	res->error = rc;
	res->accepted = i;
	if (rc)
		snprintf(err_msg, sizeof(err_msg),
			 "Object create failed with error %d after %u objects", rc, i);
	else
		err_msg[0] = '\0';
	res->error_msg = strdup(err_msg);
	return TRUE;
}

bool_t obj_delete_1_svc(dsos_obj_array obj_array, int *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	*res = obj_list_apply(obj_array, NULL, __obj_delete);
	return TRUE;
}

bool_t obj_update_1_svc(dsos_obj_array obj_array, int *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	*res = obj_list_apply(obj_array, NULL, __obj_update);
	return TRUE;
}

#define DSOS_ITER_OBJ_COUNT	4096
bool_t iter_create_1_svc(dsos_container_id cont_id, dsos_schema_id schema_id, dsos_attr_name attr_name,
			dsos_iter_res *res, struct svc_req *rqstp)
{
	if (!authenticate_request(rqstp, __func__))
		return FALSE;
	sos_iter_t iter;
	struct dsos_iter *diter;
	struct dsos_session *client;
	struct dsos_schema *schema;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	schema = get_schema(client, schema_id);
	if (!schema) {
		res->error = DSOS_ERR_SCHEMA;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	sos_attr_t attr = sos_schema_attr_by_name(schema->schema, attr_name);
	if (!attr) {
		res->error = DSOS_ERR_ATTR;
		goto out_2;
	}

	iter = sos_attr_iter_new(attr);
	if (!iter) {
		res->error = errno;
		goto out_2;
	}

	diter = malloc(sizeof *diter);
	if (!diter) {
		res->error = errno;
		goto out_3;
	}

	diter->cont_id = cont_id;
	diter->schema_id = schema_id;
	diter->iter = iter;
	diter->count = DSOS_ITER_OBJ_COUNT;
	diter->handle = get_next_handle();
	diter->ref_count = 1;	/* iter_tree reference */
	pthread_mutex_init(&diter->lock, NULL);
	ods_rbn_init(&diter->rbn, &diter->handle);
	pthread_mutex_lock(&client->iter_tree_lock);
	ods_rbt_ins(&client->iter_tree, &diter->rbn);
	pthread_mutex_unlock(&client->iter_tree_lock);
	res->error = 0;
	res->dsos_iter_res_u.iter_id = diter->handle;
	goto out_2;

out_3:
	sos_iter_free(iter);
out_2:
	put_schema(schema);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t iter_delete_1_svc(dsos_container_id cont, dsos_iter_id iter_id, int *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;

	client = get_client(cont);
	if (!client) {
		*res = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		*res = DSOS_ERR_ITER;
		goto out_1;
	}

	pthread_mutex_lock(&client->iter_tree_lock);
	if (ods_rbt_find(&client->iter_tree, &diter->handle) == &diter->rbn) {
		ods_rbt_del(&client->iter_tree, &diter->rbn);
		put_iter(diter);	/* the iter_tree reference */
	}
	pthread_mutex_unlock(&client->iter_tree_lock);
	put_iter(diter);	/* our reference */
	*res = 0;
out_1:
	put_client(client);
out_0:
	return TRUE;
}

static int __make_obj_array(struct dsos_session *client,
			    dsos_obj_array_res *result, struct dsos_iter *diter)
{
	int count;
	int rc = 0;
	sos_obj_ref_t ref;
	sos_part_t sos_part;
	struct dsos_part *dsos_part;

	struct dsos_obj_entry *entry = NULL;

	memset(result, 0, sizeof(*result));
	result->dsos_obj_array_res_u.obj_array.obj_array_len = 0;
	result->dsos_obj_array_res_u.obj_array.obj_array_val =
		calloc(diter->count, sizeof(*entry));
	assert(result->dsos_obj_array_res_u.obj_array.obj_array_val);
	result->error = DSOS_ERR_ITER_EMPTY;
	count = 0;
	while (!rc && count < diter->count) {
		result->error = 0;
		sos_obj_t obj = sos_iter_obj(diter->iter);
		if (!obj) {
			result->error = errno;
			goto err_0;
		}
		entry = &result->dsos_obj_array_res_u.obj_array.obj_array_val[count];
		entry->next = NULL;
		result->dsos_obj_array_res_u.obj_array.obj_array_len = count + 1;

		entry->cont_id = diter->cont_id;
		entry->schema_id = diter->schema_id;

		ref = sos_obj_ref(obj);
		sos_part = sos_obj_part(obj);
		dsos_part = cache_part(client, sos_part);
		entry->obj_ref = ref.ref.obj;
		entry->part_id = dsos_part->handle;

		void *obj_data = sos_obj_ptr(obj);
		entry->value.dsos_obj_value_len = sos_obj_size(obj);
		entry->value.dsos_obj_value_val = malloc(entry->value.dsos_obj_value_len);
		memcpy(entry->value.dsos_obj_value_val, obj_data, entry->value.dsos_obj_value_len);


		sos_obj_put(obj);
		count ++;
		if (count < diter->count)
			rc = sos_iter_next(diter->iter);
	}
	return 0;
err_0:
	return -1;
}

bool_t iter_begin_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_obj_array_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;
	int rc;

	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		res->error = DSOS_ERR_ITER;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);

	pthread_mutex_lock(&diter->lock);
	rc = sos_iter_begin(diter->iter);
	if (!rc) {
		rc = __make_obj_array(client, res, diter);
	} else {
		res->error = rc;
	}
	pthread_mutex_unlock(&diter->lock);
	put_iter(diter);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t iter_end_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_obj_array_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;
	int rc;

	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		res->error = DSOS_ERR_ITER;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);

	pthread_mutex_lock(&diter->lock);
	rc = sos_iter_end(diter->iter);
	if (!rc) {
		rc = __make_obj_array(client, res, diter);
	} else {
		res->error = rc;
	}
	pthread_mutex_unlock(&diter->lock);
	put_iter(diter);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t iter_next_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_obj_array_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;
	int rc;

	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		res->error = DSOS_ERR_ITER;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);

	pthread_mutex_lock(&diter->lock);
	rc = sos_iter_next(diter->iter);
	if (!rc) {
		rc = __make_obj_array(client, res, diter);
	} else {
		res->error = rc;
	}
	pthread_mutex_unlock(&diter->lock);
	put_iter(diter);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t iter_prev_1_svc(dsos_container_id cont, dsos_iter_id iter, dsos_obj_array_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	/* Not implemented; don't encode an uninitialized result */
	memset(res, 0, sizeof(*res));
	res->error = ENOSYS;
	return TRUE;
}

static bool_t __iter_find(dsos_container_id cont, dsos_iter_id iter_id,
			  dsos_bytes bytes, dsos_obj_array_res *res, struct
			  svc_req *req,
			  int (*iter_fn)(sos_iter_t, sos_key_t))
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;
	int rc;
	sos_key_t key;

	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		res->error = DSOS_ERR_ITER;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);

	key = sos_key_new(bytes.dsos_bytes_len);
	if (!key) {
		res->error = DSOS_ERR_MEMORY;
		put_iter(diter);
		goto out_1;
	}
	sos_key_set(key, bytes.dsos_bytes_val, bytes.dsos_bytes_len);

	pthread_mutex_lock(&diter->lock);
	rc = iter_fn(diter->iter, key);
	if (!rc) {
		rc = __make_obj_array(client, res, diter);
	}
	res->error = rc;
	pthread_mutex_unlock(&diter->lock);
	put_iter(diter);

	free(key);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t iter_find_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __iter_find(cont, iter_id, bytes, res, req, sos_iter_find);
}
bool_t iter_find_glb_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __iter_find(cont, iter_id, bytes, res, req, sos_iter_inf);
}
bool_t iter_find_lub_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __iter_find(cont, iter_id, bytes, res, req, sos_iter_sup);
}

bool_t iter_stats_1_svc(dsos_container_id cont, dsos_iter_id iter_id, dsos_iter_stats_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_iter *diter;
	int rc;
	memset(res, 0, sizeof(*res));
	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	diter = get_iter(client, iter_id);
	if (!diter) {
		res->error = DSOS_ERR_ITER;
		goto out_1;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);

	pthread_mutex_lock(&diter->lock);
	res->dsos_iter_stats_res_u.stats.cardinality = sos_iter_card(diter->iter);
	res->dsos_iter_stats_res_u.stats.duplicates = sos_iter_dups(diter->iter);
	res->dsos_iter_stats_res_u.stats.size_bytes = sos_iter_size(diter->iter);
	pthread_mutex_unlock(&diter->lock);
	put_iter(diter);
 out_1:
	put_client(client);
 out_0:
	return TRUE;
}

bool_t query_create_1_svc(dsos_container_id cont_id, dsos_query_options opts, dsos_query_create_res *res, struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_query *query;
	struct dsos_session *client;

	client = get_client(cont_id);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	query = calloc(1, sizeof *query);
	if (!query) {
		res->error = errno;
		goto out_1;
	}
	query->state = DSOSQ_STATE_INIT;
	query->cont_id = cont_id;
	query->handle = get_next_handle();
	query->ref_count = 1;	/* query_tree reference */
	pthread_mutex_init(&query->lock, NULL);
	ods_rbn_init(&query->rbn, &query->handle);
	pthread_mutex_lock(&client->query_tree_lock);
	ods_rbt_ins(&client->query_tree, &query->rbn);
	pthread_mutex_unlock(&client->query_tree_lock);
	res->error = 0;
	res->dsos_query_create_res_u.query_id = query->handle;

out_1:
	put_client(client);
out_0:
	return TRUE;
}

/* Forget a read-ahead batch. The caller must hold query->lock. */
static void query_ra_discard(struct dsos_query *query)
{
	if (query->ra_state == DSOSQ_RA_READY)
		xdr_free((xdrproc_t)xdr_dsos_query_next_res, (char *)&query->ra_res);
	memset(&query->ra_res, 0, sizeof(query->ra_res));
	/* A queued job finds DSOSQ_RA_NONE and does nothing */
	query->ra_state = DSOSQ_RA_NONE;
}

/*
 * Plan the query 'query_str', or the already parsed 'pq', for the
 * query 'query_id' and return its result schema in 'res'.
 */
static void __query_select(dsos_container_id cont_id, dsos_query_id query_id,
			   char *query_str, const struct dsql_query *pq,
			   dsos_query_select_res *res)
{
	struct dsos_session *client;
	struct dsos_query *query;
	int rc;
	char err_msg[256];
	client = get_client(cont_id);
	memset(res, 0, sizeof(*res));
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		sprintf(err_msg, "Invalid container id %ld\n", cont_id);
		res->dsos_query_select_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	query = get_query(client, query_id);
	if (!query) {
		res->error = DSOS_ERR_QUERY_ID;
		sprintf(err_msg, "Invalid query id %ld\n", query_id);
		res->dsos_query_select_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	pthread_mutex_lock(&query->lock);
	query_ra_discard(query);
	if (query->ast)
		ast_destroy(query->ast);
	query->ast = ast_create(client->sos, query->handle);
	if (!query->ast) {
		res->error = DSOS_ERR_MEMORY;
		sprintf(err_msg, "Error allocating AST for query id %ld\n", query_id);
		res->dsos_query_select_res_u.error_msg = strdup(err_msg);
		goto out_2;
	}

	if (pq)
		rc = ast_parse_query(query->ast, pq);
	else
		rc = ast_parse(query->ast, query_str);
	res->error = rc;
	if (rc) {
		res->dsos_query_select_res_u.error_msg = strdup(query->ast->error_msg);
		ast_destroy(query->ast);
		query->ast = NULL;
	} else {
		sos_attr_t res_key_attr =
			sos_schema_attr_by_name(query->ast->result_schema,
						sos_attr_name(query->
							      ast->iter_attr_e->src_attr));
		assert(res_key_attr);
		res->dsos_query_select_res_u.select.key_attr_id = sos_attr_id(res_key_attr);
		res->dsos_query_select_res_u.select.spec = dsos_spec_from_schema(query->ast->result_schema);
	}
	if (0 == res->error)
		query->state = DSOSQ_STATE_BEGIN;
out_2:
	pthread_mutex_unlock(&query->lock);
	put_query(client, query);
out_1:
	put_client(client);
out_0:
	return;
}

bool_t query_select_1_svc(dsos_container_id cont_id, dsos_query_id query_id,
			  dsos_query query_str, dsos_query_select_res *res,
			  struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	__query_select(cont_id, query_id, query_str, NULL, res);
	return TRUE;
}

/*
 * SOSVERS2: the client sends the query it parsed with dsql_parse().
 * The tree is untrusted, dsql_query_decode() validates it.
 */
bool_t query_select2_2_svc(dsos_container_id cont_id, dsos_query_id query_id,
			   dsos_ql_query xq, dsos_query_select_res *res,
			   struct svc_req *rqst)
{
	struct dsql_query *pq;
	struct dsql_error err;
	char err_msg[300];

	if (!authenticate_request(rqst, __func__))
		return FALSE;
	pq = dsql_query_decode(&xq, &err);
	if (!pq) {
		memset(res, 0, sizeof(*res));
		if (errno == ENOMEM) {
			res->error = DSOS_ERR_MEMORY;
			snprintf(err_msg, sizeof(err_msg),
				 "Error allocating the query");
		} else {
			res->error = DSOS_ERR_QUERY_BAD_SELECT;
			snprintf(err_msg, sizeof(err_msg),
				 "Invalid query: %s", err.msg);
		}
		res->dsos_query_select_res_u.error_msg = strdup(err_msg);
		return TRUE;
	}
	__query_select(cont_id, query_id, NULL, pq, res);
	dsql_query_free(pq);
	return TRUE;
}

#define QUERY_OBJECT_COUNT	(65536)
static int __make_query_obj_array(struct dsos_session *client, struct ast *ast,
				  dsos_query_next_res *result, int count, int *eof)
{
	enum ast_eval_e eval;
	sos_iter_t iter = ast->sos_iter;
	sos_obj_t obj;
	struct dsos_obj_entry *entry = NULL;
	int obj_id, rc = 0;
	ast_attr_entry_t attr_e;

	memset(result, 0, sizeof(*result));
	*eof = 0;
	result->error = DSOS_ERR_QUERY_EMPTY;
	result->dsos_query_next_res_u.result.obj_array.obj_array_val =
		calloc(count, sizeof(dsos_obj_entry));

	obj_id = 0;
	while (!rc && count) {
		obj = sos_iter_obj(iter);
		if (!obj) {
			result->error = errno;
			goto err_0;
		}
		eval = ast_eval(ast, obj);
		switch (eval) {
		case AST_EVAL_NOMATCH:
			sos_obj_put(obj);
			rc = sos_iter_next(iter);
			continue;
		case AST_EVAL_EMPTY:
			sos_obj_put(obj);
			*eof = 1;
			goto out;
		case AST_EVAL_MATCH:
			break;
		}
		sos_obj_t result_obj = sos_obj_malloc(ast->result_schema);
		TAILQ_FOREACH(attr_e, &ast->select_list, link) {
			if (attr_e->expr) {
				SOS_VALUE(value);
				sos_type_t attr_type = -1;
				char v_str[1024];
				sos_value_init(value, result_obj, attr_e->res_attr);
				ast_expr_eval(ast, attr_e->expr, value, &attr_type, obj);
				/*
				 * For a plain attribute ast_expr_eval re-points
				 * value at obj, dropping the reference on
				 * result_obj without releasing it. Release both
				 * references, or every result object and its
				 * source object leak.
				 */
				if (value->obj != result_obj)
					sos_obj_put(result_obj);
				sos_value_put(value);
			} else {
				sos_obj_attr_copy(result_obj, attr_e->res_attr,
						  obj, attr_e->src_attr);
			}
		}
		struct dsos_part *dpart;
		sos_part_t part = sos_obj_part(obj);
		uuid_t uuid;
		sos_part_uuid(part, uuid);
		dpart = cache_part(client, part);
		if (!dpart) {
			char err_msg[512];
			rc = result->error = errno ? errno : EINVAL;
			snprintf(err_msg, sizeof(err_msg),
				 "Error %d caching the partition", result->error);
			result->dsos_query_next_res_u.error_msg = strdup(err_msg);
			goto out;
		}
		result->error = 0;
		entry = &result->dsos_query_next_res_u.result.obj_array.obj_array_val[obj_id++];
		result->dsos_query_next_res_u.result.obj_array.obj_array_len += 1;
		result->dsos_query_next_res_u.result.format = 0;
		entry->next = NULL;
		entry->cont_id = client->handle;
		entry->part_id = dpart->spec.id;
		entry->schema_id = 0;
		sos_obj_ref_t ref = sos_obj_ref(obj);
		entry->obj_ref = ref.ref.obj;
		count --;
		void *obj_data = sos_obj_ptr(result_obj);
		entry->value.dsos_obj_value_len = sos_obj_size(result_obj);
		entry->value.dsos_obj_value_val = malloc(entry->value.dsos_obj_value_len);
		memcpy(entry->value.dsos_obj_value_val, obj_data, entry->value.dsos_obj_value_len);
		sos_obj_put(obj);
		sos_obj_put(result_obj);
		if (count)
			rc = sos_iter_next(iter);
		if (ast->result_limit && ast->result_count >= ast->result_limit)
			rc = ENOENT;
	}
out:
	if (rc)
		/* The iterator ran out or the limit was reached */
		*eof = 1;
	return result->error;
err_0:
	return -1;
}

static int __make_query_obj_bins(struct dsos_session *client, struct ast *ast,
				  dsos_query_next_res *result, int count, int *eof)
{
	enum ast_eval_e eval;
	sos_iter_t iter = ast->sos_iter;
	sos_obj_t obj;
	struct dsos_obj_entry *entry = NULL;
	int obj_id, rc = 0;
	ast_attr_entry_t attr_e;

	memset(result, 0, sizeof(*result));
	*eof = 0;
	result->error = DSOS_ERR_QUERY_EMPTY;
	result->dsos_query_next_res_u.result.obj_array.obj_array_val =
		calloc(count, sizeof(dsos_obj_entry));

	while (!rc && count > ast->bin_tree.card) {
		obj = sos_iter_obj(iter);
		if (!obj) {
			result->error = errno;
			goto err_0;
		}
		eval = ast_eval(ast, obj);
		switch (eval) {
		case AST_EVAL_NOMATCH:
			sos_obj_put(obj);
			rc = sos_iter_next(iter);
			continue;
		case AST_EVAL_EMPTY:
			sos_obj_put(obj);
			*eof = 1;
			goto out;
		case AST_EVAL_MATCH:
			break;
		}
		rc = ast_resample_obj_add(ast, obj);
		if (!rc)
			rc = sos_iter_next(iter);
	}
	if (rc)
		*eof = 1;
out:
	obj_id = 0;
	result->error = 0;
	while (NULL != (obj = ast_resample_obj_next(ast))) {
		sos_obj_ref_t ref;
		void *obj_data;
		entry = &result->dsos_query_next_res_u.result.obj_array.obj_array_val[obj_id++];
		result->dsos_query_next_res_u.result.obj_array.obj_array_len += 1;
		result->dsos_query_next_res_u.result.format = 0;
		entry->next = NULL;
		entry->cont_id = client->handle;
		entry->part_id = 0;
		entry->schema_id = 0;
		ref = sos_obj_ref(obj);
		entry->obj_ref = ref.ref.obj;
		obj_data = sos_obj_ptr(obj);
		entry->value.dsos_obj_value_len = sos_obj_size(obj);
		entry->value.dsos_obj_value_val =
			malloc(entry->value.dsos_obj_value_len);
		memcpy(entry->value.dsos_obj_value_val, obj_data,
		       entry->value.dsos_obj_value_len);
		sos_obj_put(obj);
	}
	return result->error;
err_0:
	return -1;
}

static int __make_query_obj_group(struct dsos_session *client, struct ast *ast,
				  dsos_query_next_res *result, int count, int *eof)
{
	enum ast_eval_e eval;
	sos_iter_t iter = ast->sos_iter;
	sos_obj_t obj;
	struct dsos_obj_entry *entry = NULL;
	int obj_id, rc = 0;
	ast_attr_entry_t attr_e;

	memset(result, 0, sizeof(*result));
	*eof = 0;
	result->error = DSOS_ERR_QUERY_EMPTY;
	result->dsos_query_next_res_u.result.obj_array.obj_array_val =
		calloc(count, sizeof(dsos_obj_entry));

	while (!rc && count > ast->group_tree.card) {
		obj = sos_iter_obj(iter);
		if (!obj) {
			result->error = errno;
			goto err_0;
		}
		eval = ast_eval(ast, obj);
		switch (eval) {
		case AST_EVAL_NOMATCH:
			sos_obj_put(obj);
			rc = sos_iter_next(iter);
			continue;
		case AST_EVAL_EMPTY:
			sos_obj_put(obj);
			*eof = 1;
			goto out;
		case AST_EVAL_MATCH:
			break;
		}
		rc = ast_group_obj_add(ast, obj);
		if (!rc)
			rc = sos_iter_next(iter);
	}
	if (rc)
		*eof = 1;
out:
	obj_id = 0;
	result->error = 0;
	while (NULL != (obj = ast_group_obj_next(ast))) {
		sos_obj_ref_t ref;
		void *obj_data;
		entry = &result->dsos_query_next_res_u.result.obj_array.obj_array_val[obj_id++];
		result->dsos_query_next_res_u.result.obj_array.obj_array_len += 1;
		result->dsos_query_next_res_u.result.format = 0;
		entry->next = NULL;
		entry->cont_id = client->handle;
		entry->part_id = 0;
		entry->schema_id = 0;
		ref = sos_obj_ref(obj);
		entry->obj_ref = ref.ref.obj;
		obj_data = sos_obj_ptr(obj);
		entry->value.dsos_obj_value_len = sos_obj_size(obj);
		entry->value.dsos_obj_value_val =
			malloc(entry->value.dsos_obj_value_len);
		memcpy(entry->value.dsos_obj_value_val, obj_data,
		       entry->value.dsos_obj_value_len);
		sos_obj_put(obj);
	}
	return result->error;
err_0:
	return -1;
}

struct ast_term *query_find_term(struct dsos_query *query, sos_attr_t filt_attr)
{
	return ast_find_term(query->ast->where, sos_attr_name(filt_attr));
}

/*
 * Build the next batch of query results into res. The caller must
 * hold query->lock.
 */
static void query_next_build(struct dsos_session *client,
			     struct dsos_query *query,
			     dsos_query_next_res *res, int *eof)
{
	int rc;
	int count = query->count ? query->count : QUERY_OBJECT_COUNT;

	*eof = 0;
	char err_msg[256];
	SOS_KEY(key);

	memset(res, 0, sizeof(*res));
	switch (query->state) {
	case DSOSQ_STATE_INIT:
		sprintf(err_msg,
			"There is no valid 'select' pending on query %ld",
			query->handle);
		res->error = DSOS_ERR_QUERY_BAD_SELECT;
		res->dsos_query_next_res_u.error_msg = strdup(err_msg);
		return;
	case DSOSQ_STATE_BEGIN:
		rc = ast_start_key(query->ast, key);
		if (rc == ESRCH) {
			rc = sos_iter_sup(query->ast->sos_iter, key);
		} else {
			rc = sos_iter_begin(query->ast->sos_iter);
		}
		if (rc)
			goto empty;
		if (query->ast->bin_width)
			rc = __make_query_obj_bins(client, query->ast, res, count, eof);
		else if (!TAILQ_EMPTY(&query->ast->group_list))
			rc = __make_query_obj_group(client, query->ast, res, count, eof);
		else
			rc = __make_query_obj_array(client, query->ast, res, count, eof);
		if (rc)
			goto empty;
		query->state = *eof ? DSOSQ_STATE_EMPTY : DSOSQ_STATE_NEXT;
		return;
	case DSOSQ_STATE_NEXT:
		if (query->ast->result_limit
		    && query->ast->result_count >= query->ast->result_limit)
			goto empty;
		rc = sos_iter_next(query->ast->sos_iter);
		if (rc)
			goto empty;
		if (query->ast->bin_width)
			rc = __make_query_obj_bins(client, query->ast, res, count, eof);
		else if (!TAILQ_EMPTY(&query->ast->group_list))
			rc = __make_query_obj_group(client, query->ast, res, count, eof);
		else
			rc = __make_query_obj_array(client, query->ast, res, count, eof);
		if (rc)
			goto empty;
		if (*eof)
			query->state = DSOSQ_STATE_EMPTY;
		return;
	case DSOSQ_STATE_EMPTY:
		goto empty;
	}
	return;
empty:
	/* A builder may have allocated an (empty) array before failing */
	free(res->dsos_query_next_res_u.result.obj_array.obj_array_val);
	memset(res, 0, sizeof(*res));
	query->state = DSOSQ_STATE_EMPTY;
	*eof = 1;
	sprintf(err_msg, "No more data for query %ld.", query->handle);
	res->error = DSOS_ERR_QUERY_EMPTY;
	res->dsos_query_next_res_u.error_msg = strdup(err_msg);
}

/*
 * Query read-ahead
 *
 * After a QUERY_NEXT returns a batch that is not the last, the next
 * batch is built by a read-ahead thread while the client consumes
 * this one, so that the following QUERY_NEXT finds it ready. The
 * build runs under query->lock, so a QUERY_NEXT that arrives while
 * it runs waits for it and returns it. One that finds the job still
 * queued takes it over and builds the batch itself.
 *
 * DSOSD_READAHEAD sets the number of read-ahead threads (default 2,
 * 0 disables read-ahead).
 */
struct query_ra_job {
	struct dsos_session *client;	/* holds a reference */
	struct dsos_query *query;	/* holds a reference */
	TAILQ_ENTRY(query_ra_job) link;
};
static TAILQ_HEAD(, query_ra_job) query_ra_q = TAILQ_HEAD_INITIALIZER(query_ra_q);
static pthread_mutex_t query_ra_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t query_ra_cond = PTHREAD_COND_INITIALIZER;
static pthread_once_t query_ra_once = PTHREAD_ONCE_INIT;
static int query_ra_threads;

static void *query_ra_proc(void *arg)
{
	struct query_ra_job *job;
	struct dsos_query *query;
	/* Otherwise it inherits the name of the dsosd:conn thread that
	 * started the pool, and looks like a connection to monitoring. */
	pthread_setname_np(pthread_self(), "dsosd:ra");
	for (;;) {
		pthread_mutex_lock(&query_ra_lock);
		while (TAILQ_EMPTY(&query_ra_q))
			pthread_cond_wait(&query_ra_cond, &query_ra_lock);
		job = TAILQ_FIRST(&query_ra_q);
		TAILQ_REMOVE(&query_ra_q, job, link);
		pthread_mutex_unlock(&query_ra_lock);

		query = job->query;
		pthread_mutex_lock(&query->lock);
		if (query->ra_state == DSOSQ_RA_QUEUED) {
			query_next_build(job->client, query,
					 &query->ra_res, &query->ra_eof);
			query->ra_state = DSOSQ_RA_READY;
		}
		pthread_mutex_unlock(&query->lock);
		put_query(job->client, query);
		put_client(job->client);
		free(job);
	}
	return NULL;
}

static void query_ra_init(void)
{
	pthread_t thread;
	const char *s = getenv("DSOSD_READAHEAD");
	int i, n = s ? atoi(s) : 2;
	for (i = 0; i < n; i++) {
		if (pthread_create(&thread, NULL, query_ra_proc, NULL))
			break;
		pthread_detach(thread);
	}
	query_ra_threads = i;
}

/* Queue a read-ahead of the next batch. The caller must hold query->lock. */
static void query_ra_start(struct dsos_session *client, struct dsos_query *query)
{
	struct query_ra_job *job;

	pthread_once(&query_ra_once, query_ra_init);
	if (!query_ra_threads)
		return;
	job = malloc(sizeof(*job));
	if (!job)
		return;
	__sync_add_and_fetch(&client->ref_count, 1);
	__sync_add_and_fetch(&query->ref_count, 1);
	job->client = client;
	job->query = query;
	query->ra_state = DSOSQ_RA_QUEUED;
	pthread_mutex_lock(&query_ra_lock);
	TAILQ_INSERT_TAIL(&query_ra_q, job, link);
	pthread_cond_signal(&query_ra_cond);
	pthread_mutex_unlock(&query_ra_lock);
}

/*
 * Return the next batch, from the read-ahead if there is one, and
 * start reading ahead the batch after it. The caller must hold
 * query->lock.
 */
static void query_next_get(struct dsos_session *client,
			   struct dsos_query *query,
			   dsos_query_next_res *res, int *eof)
{
	if (query->ra_state == DSOSQ_RA_READY) {
		*res = query->ra_res;
		*eof = query->ra_eof;
		memset(&query->ra_res, 0, sizeof(query->ra_res));
		query->ra_state = DSOSQ_RA_NONE;
	} else {
		/* Nothing built yet: take over a queued job */
		query->ra_state = DSOSQ_RA_NONE;
		query_next_build(client, query, res, eof);
	}
	if (!res->error && !*eof)
		query_ra_start(client, query);
}

bool_t query_next_1_svc(dsos_container_id cont_id, dsos_query_id query_id, dsos_query_next_res *res, struct svc_req *rqst)
{
	if (!authenticate_request(rqst, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_query *query;
	char err_msg[256];
	int eof;

	client = get_client(cont_id);
	if (!client) {
		sprintf(err_msg, "Invalid container id %ld", cont_id);
		res->error = DSOS_ERR_CLIENT;
		res->dsos_query_next_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	query = get_query(client, query_id);
	if (!query) {
		sprintf(err_msg, "Invalid query id %ld", query_id);
		res->error = DSOS_ERR_QUERY_ID;
		res->dsos_query_next_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	pthread_mutex_lock(&query->lock);
	query_next_get(client, query, res, &eof);
	pthread_mutex_unlock(&query->lock);
	put_query(client, query);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

/* Largest batch a client may ask for */
#define QUERY_OBJECT_COUNT_MAX	(1024 * 1024)

/*
 * SOSVERS2: the client chooses the batch size and is told when the
 * batch is the last one.
 */
bool_t query_next2_2_svc(dsos_container_id cont_id, dsos_query_id query_id,
			 u_int max_count, dsos_query_next2_res *res,
			 struct svc_req *rqst)
{
	struct dsos_session *client;
	struct dsos_query *query;
	dsos_query_next_res res1;
	char err_msg[256];
	int eof;

	if (!authenticate_request(rqst, __func__))
		return FALSE;
	memset(res, 0, sizeof(*res));
	client = get_client(cont_id);
	if (!client) {
		sprintf(err_msg, "Invalid container id %ld", cont_id);
		res->error = DSOS_ERR_CLIENT;
		res->dsos_query_next2_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	clock_gettime(CLOCK_REALTIME, &client->acc_time);
	query = get_query(client, query_id);
	if (!query) {
		sprintf(err_msg, "Invalid query id %ld", query_id);
		res->error = DSOS_ERR_QUERY_ID;
		res->dsos_query_next2_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	pthread_mutex_lock(&query->lock);
	if (max_count)
		query->count = max_count < QUERY_OBJECT_COUNT_MAX
			? max_count : QUERY_OBJECT_COUNT_MAX;
	query_next_get(client, query, &res1, &eof);
	pthread_mutex_unlock(&query->lock);
	put_query(client, query);

	/* Move the version 1 result into the version 2 result */
	res->error = res1.error;
	if (res1.error) {
		res->dsos_query_next2_res_u.error_msg =
			res1.dsos_query_next_res_u.error_msg;
	} else {
		res->dsos_query_next2_res_u.result.format =
			res1.dsos_query_next_res_u.result.format;
		res->dsos_query_next2_res_u.result.eof = eof;
		res->dsos_query_next2_res_u.result.obj_array.obj_array_len =
			res1.dsos_query_next_res_u.result.obj_array.obj_array_len;
		res->dsos_query_next2_res_u.result.obj_array.obj_array_val =
			res1.dsos_query_next_res_u.result.obj_array.obj_array_val;
	}
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t query_destroy_1_svc(dsos_container_id cont_id, dsos_query_id query_id,
			   dsos_query_destroy_res *res, struct svc_req *rqst)
{
	struct dsos_session *client;
	struct dsos_query *query;
	char err_msg[256];

	memset(res, 0, sizeof(*res));
	if (!authenticate_request(rqst, __func__))
		return FALSE;

	client = get_client(cont_id);
	if (!client) {
		sprintf(err_msg, "Invalid container id %ld", cont_id);
		res->error = DSOS_ERR_CLIENT;
		res->dsos_query_destroy_res_u.error_msg = strdup(err_msg);
		goto out_0;
	}
	query = get_query(client, query_id);
	if (!query) {
		sprintf(err_msg, "Invalid query id %ld", query_id);
		res->error = DSOS_ERR_QUERY_ID;
		res->dsos_query_destroy_res_u.error_msg = strdup(err_msg);
		goto out_1;
	}
	put_query(client, query); /* the get_query reference */
	put_query(client, query); /* the session reference */
 out_1:
	put_client(client);
 out_0:
	return TRUE;
}

int sosdb_2_freeresult (SVCXPRT *transp, xdrproc_t xdr_result, caddr_t result)
{
	xdr_free (xdr_result, result);
	return 1;
}

int sosdb_1_freeresult (SVCXPRT *transp, xdrproc_t xdr_result, caddr_t result)

{
	xdr_free (xdr_result, result);

	/*
	 * Insert additional freeing code here, if needed
	 */

	return 1;
}

static int __make_obj(struct dsos_session *client, dsos_container_id cont,
		      struct dsos_schema *dschema, dsos_obj_array_res *res,
		      sos_obj_t obj)
{
	sos_obj_ref_t ref;
	sos_part_t sos_part;
	struct dsos_part *dsos_part;
	struct dsos_obj_entry *entry = NULL;
	void *mem;

	memset(res, 0, sizeof(*res));
	res->dsos_obj_array_res_u.obj_array.obj_array_len = 0;
	mem = calloc(1, sizeof(*entry));
	if (!mem)
		return ENOMEM;
	res->dsos_obj_array_res_u.obj_array.obj_array_val = mem;
	assert(res->dsos_obj_array_res_u.obj_array.obj_array_val);
	res->error = 0;

	entry = &res->dsos_obj_array_res_u.obj_array.obj_array_val[0];
	entry->next = NULL;
	res->dsos_obj_array_res_u.obj_array.obj_array_len = 1;

	entry->cont_id = cont;
	entry->schema_id = dschema->handle;
	ref = sos_obj_ref(obj);
	sos_part = sos_obj_part(obj);
	dsos_part = cache_part(client, sos_part);
	if (!dsos_part)
		return errno;
	entry->obj_ref = ref.ref.obj;
	entry->part_id = dsos_part->handle;
	void *obj_data = sos_obj_ptr(obj);
	entry->value.dsos_obj_value_len = sos_obj_size(obj);
	entry->value.dsos_obj_value_val = malloc(entry->value.dsos_obj_value_len);
	memcpy(entry->value.dsos_obj_value_val, obj_data, entry->value.dsos_obj_value_len);

	return 0;
}

bool_t __index_find(sos_obj_t (*find_fn)(sos_index_t, sos_key_t),
		    dsos_container_id cont, dsos_schema_id schema_id,
		    dsos_schema_attr attr_id, dsos_bytes bytes,
		    dsos_obj_array_res *res, struct svc_req *req)
{
	if (!authenticate_request(req, __func__))
		return FALSE;
	struct dsos_session *client;
	struct dsos_schema *dschema;
	sos_attr_t attr;
	sos_index_t index;
	sos_obj_t obj;

	sos_key_t key;

	client = get_client(cont);
	if (!client) {
		res->error = DSOS_ERR_CLIENT;
		goto out_0;
	}

	dschema = get_schema(client, schema_id);
	if (!dschema) {
		res->error = DSOS_ERR_SCHEMA;
		goto out_1;
	}

	attr = sos_schema_attr_by_id(dschema->schema, attr_id);
	if (!attr) {
		res->error = DSOS_ERR_PARAMETER;
		goto out_1;
	}

	index = sos_attr_index(attr);
	if (!index) {
		res->error = DSOS_ERR_PARAMETER;
		goto out_1;
	}

	key = sos_key_new(bytes.dsos_bytes_len);
	if (!key) {
		res->error = DSOS_ERR_MEMORY;
		goto out_1;
	}
	sos_key_set(key, bytes.dsos_bytes_val, bytes.dsos_bytes_len);

	obj = find_fn(index, key);
	if (!obj) {
		res->error = ENOENT;
		goto out_2;
	}

	res->error = __make_obj(client, cont, dschema, res, obj);

	sos_obj_put(obj);

out_2:
	free(key);
out_1:
	put_client(client);
out_0:
	return TRUE;
}

bool_t index_find_1_svc(dsos_container_id cont, dsos_schema_id schema_id,
		dsos_schema_attr attr_id,
		dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __index_find(sos_index_find, cont, schema_id, attr_id, bytes,
			    res, req);
}

bool_t index_find_le_1_svc(dsos_container_id cont, dsos_schema_id schema_id,
		dsos_schema_attr attr_id,
		dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __index_find(sos_index_find_le, cont, schema_id, attr_id, bytes,
			    res, req);
}

bool_t index_find_ge_1_svc(dsos_container_id cont, dsos_schema_id schema_id,
		dsos_schema_attr attr_id,
		dsos_bytes bytes, dsos_obj_array_res *res, struct svc_req *req)
{
	return __index_find(sos_index_find_ge, cont, schema_id, attr_id, bytes,
			    res, req);
}
