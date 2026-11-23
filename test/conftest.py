"""pytest fixtures for the D/SOS API tests.

Tests marked ``dsos`` (and every test in a module named ``dsos_*.py`` or
``test_dsos*.py``) get a private cluster of dsosd servers, started once
per pytest session on free localhost ports, each in its own scratch
directory. The session file is written to a temporary path and exported
as DSOS_TEST_SESSION, which sosunittest.SosTestCase.session() honours, so
the existing unittest-style D/SOS tests run unchanged.

Options (each also has an environment variable):

  --dsos-servers N    number of dsosd servers (DSOS_TEST_SERVERS, default 1)
  --dsos-protocol V   client protocol version 1 or 2 (DSOS_TEST_PROTOCOL, default 2)
  --dsosd PATH        dsosd binary (DSOSD, default: dsosd on PATH)
  --dsos-bin DIR      directory of the C test programs (DSOS_TEST_BIN)

After every D/SOS test, each server's connection threads and socket fds
must return to what they were before the test; a test that leaks a
server-side connection fails. At the end of the session the servers are
stopped with SIGTERM, must exit 0, and their logs must be free of
AddressSanitizer reports (relevant with --enable-asan; set
DSOS_TEST_LEAKS=1 to add LeakSanitizer's exit-time leak reports).
"""
import os
import shutil
import signal
import socket
import subprocess
import time

import pytest

ASAN_RE = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer")


def pytest_addoption(parser):
    g = parser.getgroup("dsos")
    g.addoption("--dsos-servers", type=int,
                default=int(os.environ.get("DSOS_TEST_SERVERS", "1")),
                help="number of local dsosd servers to start")
    g.addoption("--dsos-protocol", type=int, choices=(1, 2),
                default=int(os.environ.get("DSOS_TEST_PROTOCOL", "2")),
                help="D/SOS client protocol version")
    g.addoption("--dsosd", default=os.environ.get("DSOSD"),
                help="path to the dsosd binary")
    g.addoption("--dsos-bin", default=os.environ.get("DSOS_TEST_BIN"),
                help="directory holding the dsos_test_* programs")


def _is_dsos_module(item):
    name = item.module.__name__.rsplit(".", 1)[-1] if item.module else ""
    return name.startswith("dsos_") or name.startswith("test_dsos")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if _is_dsos_module(item):
            item.add_marker(pytest.mark.dsos)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port, proc, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _asan_env(env, log_prefix):
    """ASan settings for an ASan-built dsosd or C test program.

    Reports go to files that are checked after each run. Exit-time leak
    detection is off unless DSOS_TEST_LEAKS=1, because libods/libsos do
    not yet free everything at exit and the reports would bury real
    errors; connection leaks are caught by dsos_leak_check instead.
    """
    if os.environ.get("DSOS_TEST_ASAN"):
        env.pop("LD_PRELOAD", None)
        leaks = "1" if os.environ.get("DSOS_TEST_LEAKS") == "1" else "0"
        env["ASAN_OPTIONS"] = "detect_leaks=%s:log_path=%s" % (leaks, log_prefix)
    return env


def _asan_reports(directory):
    found = []
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        with open(path, errors="replace") as f:
            text = f.read()
        if any(s in text for s in ASAN_RE):
            found.append(path)
    return found


def _die_with_parent():
    """Child setup: SIGTERM the server if pytest itself dies."""
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
    except Exception:
        pass


class DsosServer:
    def __init__(self, dsosd, workdir, server_id):
        self.workdir = workdir
        self.server_id = server_id
        self.port = _free_port()
        os.makedirs(workdir)
        self.log_path = os.path.join(workdir, "dsosd.log")
        env = dict(os.environ)
        env.pop("DSOSD_DIRECTORY", None)
        env["DSOSD_PORT"] = str(self.port)
        env["DSOSD_SERVER_ID"] = str(server_id)
        _asan_env(env, os.path.join(workdir, "asan"))
        self.log = open(self.log_path, "w")
        self.proc = subprocess.Popen([dsosd], cwd=workdir, env=env,
                                     stdout=self.log, stderr=subprocess.STDOUT,
                                     preexec_fn=_die_with_parent)
        if not _wait_port(self.port, self.proc):
            self.stop()
            raise RuntimeError("dsosd %d did not start; log:\n%s%s"
                               % (server_id, self.read_log(),
                                  "".join(open(f, errors="replace").read()
                                          for f in _asan_reports(workdir))))

    @property
    def address(self):
        return "localhost:%d" % self.port

    def read_log(self):
        with open(self.log_path, errors="replace") as f:
            return f.read()

    def counts(self):
        """(connection threads, socket fds) in this server."""
        pid = self.proc.pid
        threads = 0
        for tid in os.listdir("/proc/%d/task" % pid):
            try:
                with open("/proc/%d/task/%s/comm" % (pid, tid)) as f:
                    if f.read().strip() == "dsosd:conn":
                        threads += 1
            except OSError:
                pass
        socks = 0
        for fd in os.listdir("/proc/%d/fd" % pid):
            try:
                if os.readlink("/proc/%d/fd/%s" % (pid, fd)).startswith("socket:"):
                    socks += 1
            except OSError:
                pass
        return threads, socks

    def stop(self, timeout=15.0):
        rc = self.proc.poll()
        if rc is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                rc = self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                rc = "timeout"
        self.log.close()
        return rc


class DsosCluster:
    def __init__(self, config, tmpdir):
        self.nservers = config.getoption("--dsos-servers")
        self.protocol = config.getoption("--dsos-protocol")
        dsosd = config.getoption("--dsosd") or shutil.which("dsosd")
        if not dsosd or not os.access(dsosd, os.X_OK):
            pytest.exit("dsosd not found: pass --dsosd or set DSOSD", 2)
        self.bindir = config.getoption("--dsos-bin")
        self.tmpdir = str(tmpdir)
        self.servers = []
        try:
            for i in range(self.nservers):
                self.servers.append(DsosServer(
                    dsosd, os.path.join(self.tmpdir, "dsosd%d" % (i + 1)), i + 1))
        except Exception:
            self.stop()
            raise
        self.session_file = os.path.join(self.tmpdir, "session.cfg")
        with open(self.session_file, "w") as f:
            for s in self.servers:
                f.write(s.address + "\n")

    def client_env(self, extra=None):
        """Environment for a client process: protocol plus any tuning knobs."""
        env = dict(os.environ)
        env["DSOS_PROTOCOL_VERSION"] = str(self.protocol)
        if extra:
            env.update(extra)
        return env

    def counts(self):
        return [s.counts() for s in self.servers]

    def stop(self):
        problems = []
        for s in self.servers:
            rc = s.stop()
            if rc != 0:
                problems.append("dsosd %d exited %r; log:\n%s"
                                % (s.server_id, rc, s.read_log()))
            for path in _asan_reports(s.workdir):
                with open(path, errors="replace") as f:
                    problems.append("sanitizer report from dsosd %d (%s):\n%s"
                                    % (s.server_id, path, f.read()))
        return problems


@pytest.fixture(scope="session", autouse=True)
def dsos_cluster(request, tmp_path_factory):
    """Start the servers, but only if a D/SOS test was collected."""
    if not any(item.get_closest_marker("dsos") for item in request.session.items):
        yield None
        return
    cluster = DsosCluster(request.config, tmp_path_factory.mktemp("dsos"))
    saved = {k: os.environ.get(k)
             for k in ("DSOS_TEST_SESSION", "DSOS_PROTOCOL_VERSION")}
    # In-process clients (the Python bindings) read these once, so they
    # are set before any test runs.
    os.environ["DSOS_TEST_SESSION"] = cluster.session_file
    os.environ["DSOS_PROTOCOL_VERSION"] = str(cluster.protocol)
    yield cluster
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    problems = cluster.stop()
    if problems:
        pytest.fail("\n\n".join(problems), pytrace=False)


@pytest.fixture(autouse=True)
def dsos_leak_check(request, dsos_cluster):
    """Fail a D/SOS test that leaves server connections behind."""
    if dsos_cluster is None or not request.node.get_closest_marker("dsos"):
        yield
        return
    before = dsos_cluster.counts()
    yield
    deadline = time.monotonic() + 5.0
    while True:
        after = dsos_cluster.counts()
        if all(a[0] <= b[0] and a[1] <= b[1] for a, b in zip(after, before)):
            return
        if time.monotonic() > deadline:
            break
        time.sleep(0.1)
    pytest.fail("dsosd connection leak: (threads, sockets) per server "
                "before %s, after %s" % (before, after), pytrace=False)


@pytest.fixture(scope="session")
def dsos_session(dsos_cluster):
    """Path of the session file naming every server in the cluster."""
    if dsos_cluster is None:
        pytest.skip("no D/SOS cluster")
    return dsos_cluster.session_file


@pytest.fixture(scope="session")
def dsos_prog(dsos_cluster):
    """Run a dsos_test_* program: dsos_prog(name, *args, env={}, check=True)."""
    if dsos_cluster is None:
        pytest.skip("no D/SOS cluster")
    bindir = dsos_cluster.bindir
    if not bindir or not os.path.isdir(bindir):
        pytest.skip("C test programs not found: pass --dsos-bin or set DSOS_TEST_BIN")
    logdir = os.path.join(dsos_cluster.tmpdir, "client-asan")
    os.makedirs(logdir, exist_ok=True)
    seen = set()

    def popen(name, *args, env=None):
        path = os.path.join(bindir, name)
        if not os.access(path, os.X_OK):
            pytest.skip("%s not built" % name)
        e = _asan_env(dsos_cluster.client_env(env), os.path.join(logdir, name))
        return subprocess.Popen([path, dsos_cluster.session_file] + [str(a) for a in args],
                                env=e, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)

    def run(name, *args, env=None, check=True, timeout=300):
        p = popen(name, *args, env=env)
        out, _ = p.communicate(timeout=timeout)
        print(out, end="")
        if check:
            assert p.returncode == 0, "%s %s exited %d:\n%s" % (
                name, " ".join(map(str, args)), p.returncode, out)
            reports = [f for f in _asan_reports(logdir)
                       if os.path.basename(f).startswith(name) and f not in seen]
            seen.update(reports)
            assert not reports, "sanitizer reports: %s" % reports
        return p.returncode, out

    run.popen = popen
    return run
