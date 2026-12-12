"""Unit tests for p2p.py: crypto, codes, SPAKE2, file names, resume hashing,
saving. Standard library only, like p2p.py itself:

    python -m unittest discover -s tests -v
"""

import contextlib
import hashlib
import io
import os
import shutil
import struct
import tempfile
import unittest

from support import load_p2p

p2p = load_p2p()


def quiet(fn, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


class CipherTests(unittest.TestCase):
    def pair(self, aes=False):
        secret, salt = os.urandom(32), os.urandom(16)
        return (p2p.Cipher(secret, salt, is_sender=True, aes=aes),
                p2p.Cipher(secret, salt, is_sender=False, aes=aes))

    def ciphers(self):
        yield "sha256-ctr", self.pair(False)
        if p2p._aes_available():
            yield "aes-256-ctr", self.pair(True)

    def test_round_trip_both_directions(self):
        for name, (s, r) in self.ciphers():
            with self.subTest(name):
                for n in (0, 1, 31, 32, 33, 1400, 32 * 1024):
                    msg = os.urandom(n)
                    self.assertEqual(r.decrypt(s.encrypt(p2p.T_DATA, msg)), (p2p.T_DATA, msg))
                    self.assertEqual(s.decrypt(r.encrypt(p2p.T_ACK, msg)), (p2p.T_ACK, msg))

    def test_tampering_is_rejected(self):
        for name, (s, r) in self.ciphers():
            with self.subTest(name):
                pkt = bytearray(s.encrypt(p2p.T_DATA, b"hello world"))
                for i in (0, 3, 12, len(pkt) - 1):          # type, nonce, body, mac
                    bad = bytearray(pkt)
                    bad[i] ^= 1
                    self.assertEqual(r.decrypt(bytes(bad)), (None, None))
                self.assertEqual(r.decrypt(bytes(pkt[:10])), (None, None))

    def test_replay_is_rejected(self):
        s, r = self.pair()
        pkt = s.encrypt(p2p.T_DATA, b"once")
        self.assertEqual(r.decrypt(pkt)[1], b"once")
        self.assertEqual(r.decrypt(pkt), (None, None))

    def test_wrong_direction_key_fails(self):
        s, _ = self.pair()
        self.assertEqual(s.decrypt(s.encrypt(p2p.T_DATA, b"x")), (None, None))

    @unittest.skipUnless(p2p._aes_available(), "no OpenSSL AES here")
    def test_aes_matches_nist_vector(self):
        ctr = p2p._AesCtr(p2p._AES_KAT_KEY)
        self.assertEqual(ctr.xor_iv(p2p._AES_KAT_IV, p2p._AES_KAT_PT), p2p._AES_KAT_CT)


class DiffieHellmanTests(unittest.TestCase):
    def test_shared_secret_agrees(self):
        a, A = p2p._dh_keypair()
        b, B = p2p._dh_keypair()
        self.assertEqual(p2p._dh_shared_secret(a, B), p2p._dh_shared_secret(b, A))

    def test_rejects_degenerate_keys(self):
        a, _ = p2p._dh_keypair()
        for bad in (0, 1, p2p._DH_P - 1):
            with self.assertRaises(ValueError):
                p2p._dh_shared_secret(a, bad.to_bytes(256, "big"))


class Spake2Tests(unittest.TestCase):
    def test_same_password_same_key(self):
        a = p2p.Spake2(b"123456-apple-cactus-jungle", True)
        b = p2p.Spake2(b"123456-apple-cactus-jungle", False)
        self.assertEqual(a.finish(b.msg), b.finish(a.msg))

    def test_different_password_different_key(self):
        a = p2p.Spake2(b"123456-apple-cactus-jungle", True)
        b = p2p.Spake2(b"123456-apple-cactus-judge", False)
        self.assertNotEqual(a.finish(b.msg), b.finish(a.msg))

    def test_rejects_elements_outside_the_group(self):
        a = p2p.Spake2(b"pw", True)
        for bad in (b"\0" * 256, b"\0" * 255 + b"\1", (p2p._DH_P - 1).to_bytes(256, "big"), b"\1" * 10):
            with self.assertRaises(ValueError):
                a.finish(bad)

    def test_pake_seal_open(self):
        key = (os.urandom(32), os.urandom(32))
        sealed = p2p._pake_seal(key, b"A", b"addresses")
        self.assertEqual(p2p._pake_open(key, b"A", sealed[5:]), b"addresses")
        self.assertIsNone(p2p._pake_open(key, b"B", sealed[5:]))


class CodeTests(unittest.TestCase):
    def test_short_code_shape(self):
        for _ in range(200):
            code = p2p.make_pake_code()
            num, *words = code.split("-")
            self.assertEqual(len(num), 6)
            self.assertTrue(100000 <= int(num) <= 999999)
            self.assertEqual(len(words), p2p.PAKE_WORDS)
            self.assertEqual(p2p.parse_pake_code(code)[0], num)

    def test_parse_is_forgiving(self):
        a = p2p.parse_pake_code("123456-apple-cactus-jungle")
        self.assertEqual(p2p.parse_pake_code("  123456 Apple CACTUS  jungle "), a)
        self.assertEqual(p2p.parse_pake_code("4821-apple-cactus-jungle")[0], "4821")  # old 4-digit codes

    def test_parse_rejects_bad_codes(self):
        self.assertIsNone(p2p.parse_pake_code("apple cactus jungle"))      # a long code
        for bad in ("123456-apple-river", "123456-apple-cactus-notaword", "1234567-apple-cactus-jungle"):
            with self.assertRaises(ValueError):
                p2p.parse_pake_code(bad)

    def test_long_codes_round_trip(self):
        old = p2p.USE_IPV6
        try:
            for v6, pub, loc in ((False, "203.0.113.7", "192.168.1.20"),
                                 (True, "2001:db8::1", "2001:db8::2")):
                p2p.USE_IPV6 = v6
                secret, salt = os.urandom(16), os.urandom(16)
                code = p2p.encode_sender_code(secret, salt, pub, 40000, loc, 40001)
                self.assertEqual(p2p.decode_sender_code(code), (secret, salt, pub, 40000, loc, 40001, v6))
                rcode = p2p.encode_recv_code(pub, 1, loc, 2, secret)
                self.assertEqual(p2p.decode_recv_code(rcode, secret), (pub, 1, loc, 2))
                self.assertIsNone(p2p.decode_recv_code(rcode, os.urandom(16)))
        finally:
            p2p.USE_IPV6 = old

    def test_relay_code_round_trip(self):
        secret = os.urandom(16)
        code = p2p.encode_relay_code(secret)
        self.assertEqual(len(code.split()), p2p.RELAY_CODE_WORDS)
        self.assertEqual(p2p.decode_relay_code(code), secret)


class FileNameTests(unittest.TestCase):
    CASES = {
        "report.pdf": "report.pdf",
        "../../etc/passwd": "passwd",
        "C:\\Users\\x\\a.txt": "a.txt",
        "a:b.txt": "a_b.txt",                 # NTFS alternate data stream
        "evil\x1b[31mred.txt": "evil_[31mred.txt",
        "CON": "_CON",
        "nul.tar.gz": "_nul.tar.gz",
        "name. . ": "name",
        "x" * 300 + ".zip": "x" * 196 + ".zip",
        "what?.txt": "what_.txt",
    }

    def test_safe_filename(self):
        for raw, want in self.CASES.items():
            with self.subTest(raw=raw[:40]):
                self.assertEqual(p2p._safe_filename(raw), want)

    def test_printable_strips_escapes(self):
        self.assertEqual(p2p._printable("ok\x1b]0;x\x07 done"), "ok?]0;x? done")
        self.assertEqual(len(p2p._printable("a" * 1000)), 200)


class SaveTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def receive(self, name, data):
        tmp = os.path.join(self.d, ".incoming")
        with open(tmp, "wb") as f:
            f.write(data)
        return quiet(p2p._save_received, tmp, self.d, name), tmp

    def test_numbered_like_a_browser(self):
        names = []
        for i, name in enumerate(["a.zip", "a.zip", "a.zip", "b.tar.gz", "b.tar.gz", "README", "README"]):
            path, _ = self.receive(name, str(i).encode())
            names.append(os.path.basename(path))
        self.assertEqual(names, ["a.zip", "a (1).zip", "a (2).zip", "b.tar.gz", "b (1).tar.gz",
                                 "README", "README (1)"])
        with open(os.path.join(self.d, "a.zip"), "rb") as f:
            self.assertEqual(f.read(), b"0")          # never overwritten

    def test_folder_with_that_name_is_skipped(self):
        os.mkdir(os.path.join(self.d, "notes.txt"))
        path, _ = self.receive("notes.txt", b"x")
        self.assertEqual(os.path.basename(path), "notes (1).txt")

    def test_failed_save_keeps_the_data(self):
        tmp = os.path.join(self.d, ".incoming")
        with open(tmp, "wb") as f:
            f.write(b"precious")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertIsNone(p2p._save_received(tmp, os.path.join(self.d, "missing"), "x.bin"))
        with open(tmp, "rb") as f:
            self.assertEqual(f.read(), b"precious")
        self.assertIn(tmp, out.getvalue())


class BitsTests(unittest.TestCase):
    def test_set_get_count(self):
        b = p2p._Bits(1000)
        b.set_range(13)
        self.assertEqual(b.count, 13)
        self.assertTrue(b.get(12))
        self.assertFalse(b.get(13))
        self.assertTrue(b.set(999))
        self.assertFalse(b.set(999))
        self.assertEqual(b.count, 14)

    def test_set_range_edges(self):
        for n in (0, 1, 7, 8, 9, 64, 65):
            b = p2p._Bits(100)
            b.set_range(n)
            self.assertEqual([i for i in range(100) if b.get(i)], list(range(n)))


    def test_prefix_is_the_first_missing_chunk(self):
        b = p2p._Bits(100)
        self.assertEqual(b.prefix(), 0)
        b.set_range(17)
        b.set(40)                       # out of order, past a gap
        self.assertEqual(b.prefix(), 17)
        for i in range(17, 100):
            b.set(i)
        self.assertEqual(b.prefix(), 100)


class PrefixHashTests(unittest.TestCase):
    def test_matches_plain_sha256_for_any_prefix(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "f")
            data = os.urandom(3 * 1024 * 1024 + 17)
            with open(path, "wb") as f:
                f.write(data)
            h = p2p._PrefixHasher()
            h.CHECKPOINT = 1024 * 1024          # small, so checkpoints get exercised
            for n in (len(data), 2 * 1024 * 1024 + 5, 1024 * 1024, 7, 0, len(data) + 100, 1024 * 1024):
                self.assertEqual(h.digest(path, n), hashlib.sha256(data[:n]).digest(), n)
            with open(path, "r+b") as f:            # a changed file must not reuse old state
                f.write(b"X")
            os.utime(path, ns=(1, 1))
            self.assertEqual(h.digest(path, 10), hashlib.sha256(b"X" + data[1:10]).digest())
        finally:
            shutil.rmtree(d)


class RelayBatchTests(unittest.TestCase):
    def test_round_trip(self):
        pkts = [b"", b"a", os.urandom(32 * 1024)]
        self.assertEqual(p2p._decode_relay_batch(p2p._encode_relay_batch(pkts)), pkts)

    def test_truncated_batches_are_safe(self):
        body = p2p._encode_relay_batch([b"abc", b"defg"])
        for cut in range(len(body)):
            p2p._decode_relay_batch(body[:cut])       # must not raise
        self.assertEqual(p2p._decode_relay_batch(struct.pack(">H", 5)), [])


class ProgressTests(unittest.TestCase):
    def test_final_line_covers_longer_earlier_line(self):
        a = p2p._progress_text(99, 1023 * 1024 * 1024, 1024 ** 3)
        b = p2p._progress_text(100, 1024 ** 3, 1024 ** 3)
        self.assertGreaterEqual(len(b), len(a))


if __name__ == "__main__":
    unittest.main()
