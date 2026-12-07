# D/SOS API tests. `make check` builds the C test programs, stages the
# Python bindings from the build tree and runs the pytest suite against
# locally started dsosd servers, once per configuration in DSOS_MATRIX
# (servers:protocol). JUnit XML lands in test-results/.
#
#   make check                              # full matrix
#   make check DSOS_MATRIX="3:2"            # one configuration
#   make check PYTEST_ARGS="-k query -x"    # extra pytest arguments

check_PROGRAMS = dsos_test_ingest dsos_test_query dsos_test_iter \
	dsos_test_select2

AM_CFLAGS = -I$(top_srcdir)/rpc -I$(top_srcdir)/sos/include \
	-I$(top_srcdir)/ods/include $(TIRPC_CFLAGS)
LDADD = ../rpc/libdsos.la ../sos/src/libsos.la $(TIRPC_LIBS)

dsos_test_ingest_SOURCES = c/dsos_test_ingest.c c/dtest.h
dsos_test_query_SOURCES = c/dsos_test_query.c c/dtest.h
dsos_test_iter_SOURCES = c/dsos_test_iter.c c/dtest.h
dsos_test_select2_SOURCES = c/dsos_test_select2.c c/dtest.h

EXTRA_DIST = conftest.py pytest.ini test_dsos_api.py

PYTEST = python3 -m pytest
DSOS_MATRIX = 1:2 3:2 1:1 3:1
PYTEST_ARGS =
DSOS_TEST_LEAKS = 0

# The build-tree binaries are libtool wrappers; the real executables are
# in .libs and need the build-tree libraries on LD_LIBRARY_PATH.
TEST_LD_PATH = $(abs_top_builddir)/rpc/.libs:$(abs_top_builddir)/sos/src/.libs:$(abs_top_builddir)/ods/src/.libs
TEST_ENV = LD_LIBRARY_PATH=$(TEST_LD_PATH)$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH} \
	PYTHONPATH=$(abs_builddir)/pystage$${PYTHONPATH:+:$$PYTHONPATH} \
	DSOSD=$(abs_top_builddir)/rpc/.libs/dsosd \
	DSOS_TEST_BIN=$(abs_builddir)/.libs

if ENABLE_ASAN
# Python is not built with ASan, so the runtime is preloaded for it,
# together with libtirpc: ASan intercepts the xdr_* functions and must
# find the real ones when it starts, before Python loads the bindings.
# conftest.py drops the preload for dsosd and the C programs and sends
# their reports to files it checks; `make check DSOS_TEST_LEAKS=1` adds
# exit-time leak reports.
TEST_ENV += LD_PRELOAD="$(ASAN_LIB) libtirpc.so.3" ASAN_OPTIONS=detect_leaks=0 DSOS_TEST_ASAN=1 \
	DSOS_TEST_LEAKS=$(DSOS_TEST_LEAKS)
endif

# Stage an importable "sosdb" package from the build tree. If the
# bindings were not built (--disable-python) the directory stays empty
# and the Python-only tests skip themselves.
pystage-dir:
	$(MKDIR_P) pystage/sosdb
	if test -f $(top_builddir)/sos/python/.libs/Sos.so; then \
		ln -sf $(abs_top_srcdir)/sos/python/__init__.py pystage/sosdb/__init__.py; \
		ln -sf $(abs_top_srcdir)/sos/python/DataSet.py pystage/sosdb/DataSet.py; \
		ln -sf $(abs_top_builddir)/sos/python/.libs/Sos.so pystage/sosdb/Sos.so; \
	fi

check-local: $(check_PROGRAMS) pystage-dir
	@$(MKDIR_P) test-results; rc=0; \
	for cfg in $(DSOS_MATRIX); do \
		n=$${cfg%%:*}; p=$${cfg##*:}; \
		echo "=== D/SOS tests: $$n server(s), protocol v$$p"; \
		$(TEST_ENV) $(PYTEST) -c $(abs_srcdir)/pytest.ini \
			--rootdir=$(abs_srcdir) -p no:cacheprovider -m dsos \
			--dsos-servers=$$n --dsos-protocol=$$p \
			--junitxml=test-results/dsos-$$n-v$$p.xml \
			$(PYTEST_ARGS) $(abs_srcdir) || rc=1; \
	done; exit $$rc

clean-local:
	-rm -rf pystage test-results

.PHONY: pystage-dir
