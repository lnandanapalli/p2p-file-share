"""End-to-end transfers between real p2p.py / p2p.ps1 processes on this
machine. Direct mode needs nothing; PowerShell tests need pwsh; relay tests
build and run the Go relay (needs Go and openssl).

    python -m unittest discover -s tests -v
"""

import os
import signal
import time
import unittest

from support import (Dirs, LocalRelay, long_code_transfer, pwsh_cmd, python_cmd,
                     short_code_transfer, skip_without_pwsh, Proc, _CODE_BLOCK)

CHUNK = 1400


def env(**kv):
    e = dict(os.environ)
    e.update({k: str(v) for k, v in kv.items()})
    return e


class DirectPython(unittest.TestCase):
    def setUp(self):
        self.d = Dirs(300_000)

    def tearDown(self):
        self.d.cleanup()

    def assert_ok(self, snd, rcv):
        self.assertEqual(rcv.p.returncode, 0, rcv.out[-2000:])
        self.assertEqual(snd.p.returncode, 0, snd.out[-2000:])
        self.assertEqual(self.d.received(), self.d.data)

    def test_basic(self):
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d)
        self.assert_ok(snd, rcv)
        self.assertIn("Done -- file sent successfully!", snd.out)

    def test_lost_final_ack_still_succeeds_on_both_sides(self):
        # Before the fix the receiver left as soon as the last chunk arrived; if
        # its final ACK was lost the sender kept resending until it reported a
        # failure for a transfer that had worked.
        last = (len(self.d.data) + CHUNK - 1) // CHUNK - 1
        t0 = time.time()
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d, env=env(P2P_STALL=20),
                                      recv_env=env(P2P_DROP_LAST_ACK=1, P2P_LAST_SEQ=last))
        self.assert_ok(snd, rcv)
        self.assertLess(time.time() - t0, 30)

    def test_packet_loss_and_delay(self):
        self.d = Dirs(2_000_000)
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d,
                                      env=env(P2P_LOSS=0.03, P2P_DELAY=0.01))
        self.assert_ok(snd, rcv)

    def test_decline(self):
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d, accept=False)
        self.assertNotEqual(snd.p.returncode, 0)
        self.assertIn("declined", snd.out)
        self.assertFalse(os.path.exists(os.path.join(self.d.recv, self.d.name)))

    def test_existing_file_is_kept_and_new_one_numbered(self):
        with open(os.path.join(self.d.recv, self.d.name), "wb") as f:
            f.write(b"old")
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d)
        self.assertEqual(rcv.p.returncode, 0, rcv.out[-2000:])
        self.assertIn("saved as 'file (1).bin'", rcv.out)
        self.assertEqual(self.d.received(), b"old")
        self.assertEqual(self.d.received("file (1).bin"), self.d.data)

    @unittest.skipIf(os.name == "nt", "uses SIGINT")
    def test_resume_after_interruption(self):
        self.d = Dirs(4_000_000)
        snd = Proc(python_cmd("send", self.d.name, "--long-code"), self.d.send, env(P2P_DELAY=0.01))
        rcv = Proc(python_cmd("recv"), self.d.recv, env(P2P_DELAY=0.01))
        try:
            rcv.wait_for("Paste sender's code")
            rcv.type(snd.wait_for(_CODE_BLOCK.format("give this to the receiver")).group(1))
            snd.type(rcv.wait_for(_CODE_BLOCK.format("give this back to the sender")).group(1))
            rcv.wait_for("Accept this file", 60)
            rcv.type("y")
            rcv.wait_for(r"Progress: +[2-7]\d%", 120)
            rcv.p.send_signal(signal.SIGINT)
            rcv.wait(30)
            partial = rcv.wait_for(r'--resume "([^"]+)"').group(1)
        finally:
            snd.kill()
            rcv.kill()
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv", "--resume", partial), self.d)
        self.assert_ok(snd, rcv)
        self.assertRegex(rcv.out, r"Prefix verified|Go-back-N matched|Binary search found")


@skip_without_pwsh
class DirectPowerShell(unittest.TestCase):
    def setUp(self):
        self.d = Dirs(500_000)

    def tearDown(self):
        self.d.cleanup()

    def check(self, snd, rcv, name=None):
        self.assertEqual(rcv.p.returncode, 0, rcv.out[-2000:])
        self.assertEqual(snd.p.returncode, 0, snd.out[-2000:])
        self.assertEqual(self.d.received(name), self.d.data)

    def test_python_to_powershell(self):
        snd, rcv = long_code_transfer(python_cmd("send", self.d.name, "--long-code"),
                                      pwsh_cmd("recv"), self.d, env=env(P2P_LOSS=0.02))
        self.check(snd, rcv)

    def test_powershell_to_python(self):
        snd, rcv = long_code_transfer(pwsh_cmd("send", self.d.name, "--long-code"),
                                      python_cmd("recv"), self.d, env=env(P2P_LOSS=0.02))
        self.check(snd, rcv)

    def test_powershell_to_powershell_with_name_taken(self):
        with open(os.path.join(self.d.recv, self.d.name), "wb") as f:
            f.write(b"old")
        snd, rcv = long_code_transfer(pwsh_cmd("send", self.d.name, "--long-code"),
                                      pwsh_cmd("recv"), self.d)
        self.check(snd, rcv, "file (1).bin")
        self.assertEqual(self.d.received(), b"old")


@unittest.skipUnless(LocalRelay.available(), "needs Go (or P2P_RELAY_BIN) and openssl")
class ThroughRelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = LocalRelay()

    @classmethod
    def tearDownClass(cls):
        cls.relay.close()

    def setUp(self):
        self.d = Dirs(3_000_000)

    def tearDown(self):
        self.d.cleanup()

    def run_pair(self, send_cmd, recv_cmd):
        snd, rcv = short_code_transfer(send_cmd, recv_cmd, self.d, env=self.relay.env())
        self.assertEqual(rcv.p.returncode, 0, rcv.out[-2000:])
        self.assertEqual(snd.p.returncode, 0, snd.out[-2000:])
        self.assertEqual(self.d.received(), self.d.data)
        return snd, rcv

    def host(self):
        return ("--relay-host", self.relay.host)

    def test_short_code_direct_python(self):
        self.run_pair(python_cmd("send", self.d.name, *self.host()), python_cmd("recv", *self.host()))

    def test_short_code_relay_python(self):
        _, rcv = self.run_pair(python_cmd("send", self.d.name, "--relay", *self.host()),
                               python_cmd("recv", *self.host()))
        self.assertIn("goes through the relay", rcv.out)

    def test_long_code_relay_python(self):
        snd = Proc(python_cmd("send", self.d.name, "--long-code", "--relay", *self.host()),
                   self.d.send, self.relay.env())
        rcv = Proc(python_cmd("recv", "--relay", *self.host()), self.d.recv, self.relay.env())
        try:
            rcv.wait_for("Paste sender's code")
            rcv.type(snd.wait_for(_CODE_BLOCK.format("give this to the receiver")).group(1))
            rcv.wait_for("Accept this file", 60)
            rcv.type("y")
            self.assertEqual(rcv.wait(120), 0, rcv.out[-2000:])
            self.assertEqual(snd.wait(60), 0, snd.out[-2000:])
        finally:
            snd.kill()
            rcv.kill()
        self.assertEqual(self.d.received(), self.d.data)

    @skip_without_pwsh
    def test_short_code_relay_python_to_powershell(self):
        self.run_pair(python_cmd("send", self.d.name, "--relay", *self.host()), pwsh_cmd("recv", *self.host()))

    @skip_without_pwsh
    def test_short_code_relay_powershell_to_python(self):
        self.run_pair(pwsh_cmd("send", self.d.name, "--relay", *self.host()), python_cmd("recv", *self.host()))

    @skip_without_pwsh
    def test_short_code_direct_powershell_to_python(self):
        self.run_pair(pwsh_cmd("send", self.d.name, *self.host()), python_cmd("recv", *self.host()))



def _sparse_file(dirs, size):
    """Replace the test file with a sparse one of `size` bytes (cheap on disk)."""
    with open(os.path.join(dirs.send, dirs.name), "wb") as f:
        f.truncate(size)


@unittest.skipUnless(LocalRelay.available(), "needs Go (or P2P_RELAY_BIN) and openssl")
class RelayLimits(unittest.TestCase):
    """The relay's caps (relay/budget.go) and how the clients report them."""

    @classmethod
    def setUpClass(cls):
        # 1 MB per transfer, so a 3 MB file runs into the cap mid-transfer.
        cls.relay = LocalRelay(RELAY_SESSION_MAX_MB="1")

    @classmethod
    def tearDownClass(cls):
        cls.relay.close()

    def setUp(self):
        self.d = Dirs(3_000_000)

    def tearDown(self):
        self.d.cleanup()

    def host(self):
        return ("--relay-host", self.relay.host)

    def check_cap_stops_transfer(self, send_cmd, recv_cmd):
        snd, rcv = short_code_transfer(send_cmd, recv_cmd, self.d, env=self.relay.env(), timeout=120)
        self.assertNotEqual(snd.p.returncode, 0, snd.out[-2000:])
        self.assertNotEqual(rcv.p.returncode, 0, rcv.out[-2000:])
        self.assertIn("relay's limit was reached", snd.out + rcv.out)

    def test_cap_stops_transfer_python(self):
        self.check_cap_stops_transfer(python_cmd("send", self.d.name, "--relay", *self.host()),
                                      python_cmd("recv", *self.host()))

    @skip_without_pwsh
    def test_cap_stops_transfer_powershell(self):
        self.check_cap_stops_transfer(pwsh_cmd("send", self.d.name, "--relay", *self.host()),
                                      pwsh_cmd("recv", *self.host()))

    def check_too_big_up_front(self, cmd):
        _sparse_file(self.d, 121_000_000)
        snd = Proc(cmd("send", self.d.name, "--relay", *self.host()), self.d.send, self.relay.env())
        try:
            self.assertEqual(snd.wait(60), 1, snd.out[-2000:])
        finally:
            snd.kill()
        self.assertIn("too big to send through the relay", snd.out)

    def test_too_big_for_relay_up_front_python(self):
        self.check_too_big_up_front(python_cmd)

    @skip_without_pwsh
    def test_too_big_for_relay_up_front_powershell(self):
        self.check_too_big_up_front(pwsh_cmd)

    def check_receiver_picks_relay(self, send_cmd, recv_cmd):
        _sparse_file(self.d, 121_000_000)
        snd, rcv = short_code_transfer(send_cmd, recv_cmd, self.d, env=self.relay.env(), timeout=120)
        self.assertNotEqual(snd.p.returncode, 0, snd.out[-2000:])
        self.assertIn("too big to send through the relay", snd.out)
        self.assertIn("can't go through the relay", rcv.out)

    def test_receiver_picks_relay_for_big_file_python(self):
        self.check_receiver_picks_relay(python_cmd("send", self.d.name, *self.host()),
                                        python_cmd("recv", "--relay", *self.host()))

    @skip_without_pwsh
    def test_receiver_picks_relay_for_big_file_powershell(self):
        self.check_receiver_picks_relay(pwsh_cmd("send", self.d.name, *self.host()),
                                        pwsh_cmd("recv", "--relay", *self.host()))


if __name__ == "__main__":
    unittest.main()
