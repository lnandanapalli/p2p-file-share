"""Shared helpers for the tests: load p2p.py, drive real send/recv
processes through their prompts, and run a local relay behind TLS."""

import importlib.util
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PEER = os.path.join(HERE, "peer.py")
PS1 = os.path.join(ROOT, "p2p.ps1")
PWSH = shutil.which("pwsh")


def load_p2p():
    spec = importlib.util.spec_from_file_location("p2p_under_test", os.path.join(ROOT, "p2p.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def python_cmd(*args):
    return [sys.executable, "-u", PEER, *args]


def pwsh_cmd(*args):
    return [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", PS1, *args]


class Proc:
    """A running p2p process whose output we can wait on."""

    def __init__(self, cmd, cwd, env=None):
        self.buf = []
        self.p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding="utf-8", errors="replace")
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for ch in iter(lambda: self.p.stdout.read(1), ""):
            self.buf.append(ch)

    @property
    def out(self):
        return "".join(self.buf).replace("\r", "\n")

    def wait_for(self, pattern, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, "".join(self.buf), re.S)
            if m:
                return m
            if self.p.poll() is not None and not re.search(pattern, "".join(self.buf), re.S):
                time.sleep(0.2)
                m = re.search(pattern, "".join(self.buf), re.S)
                if m:
                    return m
                raise AssertionError(f"process exited before {pattern!r}:\n{self.out[-3000:]}")
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting for {pattern!r}:\n{self.out[-3000:]}")

    def type(self, text):
        self.p.stdin.write(text + "\n")
        self.p.stdin.flush()

    def wait(self, timeout):
        try:
            return self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            raise AssertionError(f"process did not finish in {timeout}s:\n{self.out[-3000:]}")

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(10)
        for f in (self.p.stdin, self.p.stdout):
            try:
                f.close()
            except OSError:
                pass


class Dirs:
    """A sender folder holding a test file, and an empty receiver folder."""

    def __init__(self, size, name="file.bin"):
        self.tmp = tempfile.mkdtemp(prefix="p2ptest-")
        self.send = os.path.join(self.tmp, "send")
        self.recv = os.path.join(self.tmp, "recv")
        os.makedirs(self.send)
        os.makedirs(self.recv)
        self.name = name
        self.data = os.urandom(size)
        with open(os.path.join(self.send, name), "wb") as f:
            f.write(self.data)

    def received(self, name=None):
        with open(os.path.join(self.recv, name or self.name), "rb") as f:
            return f.read()

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


_CODE_BLOCK = r"--\s*{}[^\n]*\n[^\n]*\n\s*\n\s+([a-z ]+?)\s*\n"


def long_code_transfer(send_cmd, recv_cmd, dirs, env=None, accept=True, timeout=300,
                       recv_env=None):
    """--long-code direct transfer: copy the send code over, the recv code
    back, accept. Returns (sender, receiver) after both exit."""
    snd = Proc(send_cmd, dirs.send, env)
    try:
        scode = snd.wait_for(_CODE_BLOCK.format("give this to the receiver"), 60).group(1)
        rcv = Proc(recv_cmd, dirs.recv, recv_env or env)
        try:
            rcv.wait_for(r"Paste sender's code")
            rcv.type(scode)
            rcode = rcv.wait_for(_CODE_BLOCK.format("give this back to the sender"), 60).group(1)
            snd.type(rcode)
            rcv.wait_for(r"Accept this file", 120)
            rcv.type("y" if accept else "n")
            rcv.wait(timeout)
            snd.wait(timeout)
            return snd, rcv
        finally:
            rcv.kill()
    finally:
        snd.kill()


def short_code_transfer(send_cmd, recv_cmd, dirs, env=None, timeout=300):
    """Default short-code flow (needs a relay): read the code, type it in, accept."""
    snd = Proc(send_cmd, dirs.send, env)
    try:
        code = snd.wait_for(r"\n\s+(\d{6}-[a-z]+-[a-z]+-[a-z]+)\s*\n", 60).group(1)
        rcv = Proc(recv_cmd, dirs.recv, env)
        try:
            rcv.wait_for(r"Paste sender's code")
            rcv.type(code)
            rcv.wait_for(r"Accept this file", 120)
            rcv.type("y")
            rcv.wait(timeout)
            snd.wait(timeout)
            return snd, rcv
        finally:
            rcv.kill()
    finally:
        snd.kill()


# ---- local relay ------------------------------------------------------------


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _TlsFront:
    """Terminates TLS on 127.0.0.1 and forwards to the plain-HTTP relay,
    the way Azure App Service does in production."""

    def __init__(self, cert, key, upstream_port):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.upstream = upstream_port
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    @staticmethod
    def _pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

    def _handle(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
            u = socket.create_connection(("127.0.0.1", self.upstream))
        except OSError:
            c.close()
            return
        threading.Thread(target=self._pipe, args=(t, u), daemon=True).start()
        self._pipe(u, t)

    def close(self):
        self.sock.close()


class LocalRelay:
    """The real Go relay (relay/), built once, behind a local TLS front with a
    throwaway certificate. Clients trust it through SSL_CERT_FILE."""

    _binary = None

    @classmethod
    def available(cls):
        return bool((os.environ.get("P2P_RELAY_BIN") or shutil.which("go")) and shutil.which("openssl"))

    @classmethod
    def _build(cls):
        if cls._binary:
            return cls._binary
        b = os.environ.get("P2P_RELAY_BIN")
        if not b:
            b = os.path.join(tempfile.mkdtemp(prefix="p2prelay-"), "relay" + (".exe" if os.name == "nt" else ""))
            subprocess.run(["go", "build", "-o", b, "."], cwd=os.path.join(ROOT, "relay"), check=True)
        cls._binary = b
        return b

    def __init__(self, **relay_env):
        self.dir = tempfile.mkdtemp(prefix="p2prelaycert-")
        self.cert = os.path.join(self.dir, "cert.pem")
        key = os.path.join(self.dir, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", self.cert, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port = _free_port()
        env = dict(os.environ, RELAY_ADDR=f"127.0.0.1:{port}", **relay_env)
        self.proc = subprocess.Popen([self._build()], env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        self.front = _TlsFront(self.cert, key, port)
        self.host = f"localhost:{self.front.port}"

    def env(self):
        return dict(os.environ, SSL_CERT_FILE=self.cert)

    def close(self):
        self.front.close()
        self.proc.kill()
        self.proc.wait(10)
        shutil.rmtree(self.dir, ignore_errors=True)


def skip_without_pwsh(f):
    return unittest.skipUnless(PWSH, "pwsh not installed")(f)
