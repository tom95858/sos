"""D/SOS API tests driven through the C test programs.

The programs in test/c do the checking and exit non-zero on failure;
these tests choose the data, the client tuning knobs and the failure
injection. The client caches its knobs (DSOS_QUERY_BATCH, DSOS_PREFETCH,
DSOS_OBJ_CHUNK, ...) per process, which is why every variation runs as
its own process. conftest.py supplies the servers and checks after each
test that no server-side connection was leaked.
"""
import random
import signal
import time

import pytest

pytestmark = pytest.mark.dsos

TOTAL = 20000


@pytest.fixture(scope="module")
def api_cont(dsos_prog):
    rc, out = dsos_prog("dsos_test_ingest", "api_cont", TOTAL)
    assert "ingest: %d objects" % TOTAL in out
    return "api_cont"


@pytest.mark.parametrize("knobs", [
    {},
    {"DSOS_QUERY_BATCH": "7"},
    {"DSOS_QUERY_BATCH": "0"},
    {"DSOS_PREFETCH": "0"},
    {"DSOS_CONN_PER_SERVER": "2"},
], ids=lambda k: ",".join("%s=%s" % i for i in k.items()) or "defaults")
def test_query(dsos_prog, api_cont, knobs):
    dsos_prog("dsos_test_query", api_cont, TOTAL, 5, env=knobs)


def test_select2_empty(dsos_prog):
    """QUERY_SELECT2 agrees with QUERY_SELECT, on a container with no data."""
    dsos_prog("dsos_test_select2", "select2_empty")


def test_select2(dsos_prog, api_cont):
    """QUERY_SELECT2 agrees with QUERY_SELECT, on the ingested data."""
    dsos_prog("dsos_test_select2", api_cont)


def test_iter(dsos_prog, api_cont):
    dsos_prog("dsos_test_iter", api_cont, TOTAL)


def test_small_container(dsos_prog):
    """Fewer objects than servers and than one query batch."""
    dsos_prog("dsos_test_ingest", "small_cont", 2)
    dsos_prog("dsos_test_query", "small_cont", 2, 2)
    dsos_prog("dsos_test_iter", "small_cont", 2)


def test_chunked_ingest(dsos_prog):
    """Small object chunks and a narrow window exercise the write pipeline."""
    knobs = {"DSOS_OBJ_CHUNK": "100", "DSOS_OBJ_WINDOW": "2"}
    dsos_prog("dsos_test_ingest", "chunk_cont", 5000, env=knobs)
    dsos_prog("dsos_test_query", "chunk_cont", 5000, 1)


def test_concurrent_queries(dsos_prog, api_cont):
    procs = [dsos_prog.popen("dsos_test_query", api_cont, TOTAL, 2)
             for _ in range(4)]
    for p in procs:
        out, _ = p.communicate(timeout=300)
        assert p.returncode == 0, out


@pytest.mark.slow
def test_client_killed_mid_query(dsos_prog, api_cont):
    """Servers reclaim the connections of clients that die mid-query."""
    rng = random.Random(1)
    for _ in range(10):
        p = dsos_prog.popen("dsos_test_query", api_cont, TOTAL, 50)
        time.sleep(rng.uniform(0.05, 0.4))
        p.send_signal(signal.SIGKILL)
        p.communicate()
    # The servers still answer correctly afterwards.
    dsos_prog("dsos_test_query", api_cont, TOTAL, 1)
