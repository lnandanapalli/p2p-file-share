"""Runs p2p.py the way a user would, with knobs for tests.

    python tests/peer.py [p2p.py arguments...]

Environment:
    P2P_LOSS    fraction of DATA/ACK packets to drop on the way out (e.g. 0.02)
    P2P_DELAY   seconds to hold every outgoing UDP packet (one-way delay)
    P2P_STALL   override STALL_TIMEOUT (seconds), so failures show up fast
    P2P_DROP_LAST_ACK  "1": drop the ACK for the final chunk once (receiver)

STUN is always off, so peers use their local addresses and nothing leaves
the machine. Everything else is the real code path.
"""

import heapq
import importlib.util
import os
import queue
import random
import socket as _socket
import struct
import sys
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("p2p", os.path.join(HERE, "..", "p2p.py"))
p2p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p2p)

p2p.STUN_SERVERS = []
if os.environ.get("P2P_STALL"):
    p2p.STALL_TIMEOUT = float(os.environ["P2P_STALL"])

loss = float(os.environ.get("P2P_LOSS", "0") or 0)
drop_last_ack = os.environ.get("P2P_DROP_LAST_ACK") == "1"
if loss or drop_last_ack:
    rnd = random.Random(os.getpid())
    orig_encrypt = p2p.Cipher.encrypt
    state = {"dropped_last": False}

    def encrypt(self, ptype, plaintext):
        pkt = orig_encrypt(self, ptype, plaintext)
        if loss and ptype in (p2p.T_DATA, p2p.T_ACK) and rnd.random() < loss:
            return b"\0" * len(pkt)                     # fails the MAC: a lost packet
        if (drop_last_ack and not state["dropped_last"] and ptype == p2p.T_ACK
                and len(plaintext) == 4):
            seq = struct.unpack(">I", plaintext)[0]
            last = int(os.environ["P2P_LAST_SEQ"])
            if seq == last:
                state["dropped_last"] = True
                return b"\0" * len(pkt)
        return pkt

    p2p.Cipher.encrypt = encrypt

delay = float(os.environ.get("P2P_DELAY", "0") or 0)
if delay:
    class _DelayQueue:
        # The main thread only hands packets over with SimpleQueue.put, which
        # is safe even if Ctrl+C lands in the middle of it. A Condition shared
        # with the main thread was not: a KeyboardInterrupt inside notify()
        # could leave it broken, and the next send (the receiver's CANCEL)
        # failed with "release unlocked lock" (seen on Python 3.8 in CI).
        def __init__(self):
            self._in = queue.SimpleQueue()
            threading.Thread(target=self._run, daemon=True).start()

        def put(self, when, fn):
            self._in.put((when, fn))

        def _run(self):
            heap, n = [], 0
            while True:
                timeout = max(0.0, heap[0][0] - time.time()) if heap else None
                try:
                    when, fn = self._in.get(timeout=timeout)
                    n += 1
                    heapq.heappush(heap, (when, n, fn))
                except queue.Empty:
                    pass
                now = time.time()
                while heap and heap[0][0] <= now:
                    _, _, fn = heapq.heappop(heap)
                    try:
                        fn()
                    except OSError:
                        pass

    _queue = _DelayQueue()

    class _DelayedSocket:
        def __init__(self, *a, **k):
            self._s = _socket.socket(*a, **k)

        def __getattr__(self, name):
            return getattr(self._s, name)

        def fileno(self):
            return self._s.fileno()

        def sendto(self, data, addr):
            data = bytes(data)
            _queue.put(time.time() + delay, lambda: self._s.sendto(data, addr))

    fake = types.ModuleType("socket")
    fake.__dict__.update(_socket.__dict__)
    fake.socket = _DelayedSocket
    p2p.socket = fake

sys.argv = ["p2p.py"] + sys.argv[1:]
p2p.main()
