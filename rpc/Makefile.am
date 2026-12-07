AUTOMAKE_OPTIONS=subdir-objects
SUBDIRS = . # python
EXTRA_DIST=
lib_LTLIBRARIES =
sbin_PROGRAMS =
bin_PROGRAMS =

BUILT_SOURCES = sosapi.h sosapi_svc.c sosapi_clnt.c sosapi_xdr.c
noinst_HEADERS = sosapi_common.h sosapi.x dsosql.h dsosd.h
nobase_include_HEADERS = dsos.h

xdr-files : FORCE
	rm -f $(srcdir)/sosapi.h
FORCE :

$(BUILT_SOURCES) : sosapi.x

# dsosd provides its own main in dsosd_main.c, so the service
# dispatch code (sosapi_svc.c) is generated without one (-m).
sosapi.h : sosapi.x xdr-files
	$(RPCGEN) -N -M $(srcdir)/sosapi.x
	rm -f $(srcdir)/sosapi_svc.c
	$(RPCGEN) -N -M -m -o $(srcdir)/sosapi_svc.c $(srcdir)/sosapi.x

AM_CFLAGS = -Wno-unused-variable \
	$(TIRPC_CFLAGS) \
	-I$(srcdir)/../include \
	-I$(top_srcdir)/ods/include \
	-I$(top_srcdir)/sos/include \
	-I$(top_srcdir)/sos/src \
	-I$(top_srcdir)/ods/src

libdsos_la_SOURCES = sosapi_client.c sosapi_server.c sosapi_common.c \
	../ods/src/ods_rbt.c sosapi_svc.c sosapi_xdr.c sosapi_clnt.c \
	ast.c ast.h dsql_xdr.c dsql_xdr.h

libdsos_la_LIBADD = libdsql.la ../ods/src/libods.la ../sos/src/libsos.la \
	$(TIRPC_LIBS) \
	-ldl -lpthread -luuid -lm
libdsos_la_CFLAGS = $(AM_CFLAGS)
lib_LTLIBRARIES += libdsos.la

# The server code, the AST and ods_rbt come from libdsos. Compiling
# them into the programs again gave each program two copies of their
# globals (e.g. two client_tree_locks), which ASan reports as an ODR
# violation.
dsosd_SOURCES = dsosd_main.c sosapi.h ast.h
dsosd_CFLAGS = $(AM_CFLAGS)
dsosd_LDADD = ../sos/src/libsos.la libdsos.la -lpthread -luuid -lm $(TIRPC_LIBS) -ljansson
bin_PROGRAMS += dsosd

dsosql_SOURCES = dsosql.c dsosql_commands.c ast.h

dsosql_CFLAGS = $(AM_CFLAGS) $(READLINE_CFLAGS)
dsosql_LDADD = ../sos/src/libsos.la libdsos.la -lpthread -luuid $(READLINE_LIBS) -lm -ljansson
bin_PROGRAMS += dsosql

AM_YFLAGS = -d

#
# DSOS/QL parser: Bison grammar (dsql_parse.y), Flex scanner
# (dsql_lex.l) and the AST they produce (dsql_ast.[ch]).
#
DSQL_GENERATED = dsql_parse.c dsql_parse.h dsql_lex.c dsql_lex.h
BUILT_SOURCES += $(DSQL_GENERATED)
CLEANFILES = $(DSQL_GENERATED) dsql_parse_test.out ast_query_test.out
EXTRA_DIST += dsql_parse.y dsql_lex.l \
	dsql_parse_test.sh dsql_parse_test.in dsql_parse_test.exp \
	dsql_xdr_test.sh \
	ast_query_test.sh ast_query_test.in ast_query_test.exp

# The grammar has '%expect 0', so any conflict fails the build
dsql_parse.h: dsql_parse.c
dsql_parse.c: $(srcdir)/dsql_parse.y
	$(AM_V_GEN)$(BISON) -Wall --defines=dsql_parse.h -o dsql_parse.c $(srcdir)/dsql_parse.y

dsql_lex.h: dsql_lex.c
dsql_lex.c: $(srcdir)/dsql_lex.l dsql_parse.h
	$(AM_V_GEN)$(LEX) --header-file=dsql_lex.h -o dsql_lex.c $(srcdir)/dsql_lex.l

noinst_LTLIBRARIES = libdsql.la
libdsql_la_SOURCES = dsql_ast.c dsql_ast.h
nodist_libdsql_la_SOURCES = $(DSQL_GENERATED)

check_PROGRAMS = dsql_parse_test dsql_xdr_test ast_query_test
dsql_parse_test_SOURCES = dsql_parse_test.c
dsql_parse_test_LDADD = libdsql.la
dsql_xdr_test_SOURCES = dsql_xdr_test.c dsql_xdr.c dsql_xdr.h sosapi_xdr.c
dsql_xdr_test_LDADD = libdsql.la $(TIRPC_LIBS) -lpthread
ast_query_test_SOURCES = ast_query_test.c ast.c ast.h
ast_query_test_LDADD = libdsql.la ../sos/src/libsos.la ../ods/src/libods.la \
	-ldl -lpthread -luuid -lm
TESTS = dsql_parse_test.sh dsql_xdr_test.sh ast_query_test.sh

dist_man8_MANS= dsosd.man dsosd_directory.man dsosql.man

