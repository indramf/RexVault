import os, subprocess, sys, tempfile, unittest, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "app"))
import hybrid_crypto as hc

KEY = hc.generate_rsa_keypair(2048)
PUB = KEY.public_key()
HELPER = str(pathlib.Path(__file__).parent / "node_helper.js")

class TestCore(unittest.TestCase):
    def test_roundtrip_sizes(self):
        for n in (0, 1, 15, 16, 17, 1000, 65536, 1_000_003):
            d = os.urandom(n)
            self.assertEqual(hc.decrypt(hc.encrypt(d, PUB), KEY), d)

    def test_overhead_exact(self):
        d = os.urandom(5000)
        self.assertEqual(len(hc.encrypt(d, PUB)) - len(d), hc.container_overhead(2048))

    def test_probabilistic(self):
        d = b"A" * 1000
        self.assertNotEqual(hc.encrypt(d, PUB), hc.encrypt(d, PUB))

    def test_tamper_every_region(self):
        blob = hc.encrypt(b"rahasia" * 100, PUB)
        for pos in (0, 3, 4, 5, 6, 100, 261, 262, 273, 274, 400, len(blob) - 1):
            bad = bytearray(blob); bad[pos] ^= 0x01
            with self.assertRaises(hc.DecryptionError, msg=f"pos {pos}"):
                hc.decrypt(bytes(bad), KEY)

    def test_wrong_key(self):
        other = hc.generate_rsa_keypair(2048)
        with self.assertRaises(hc.DecryptionError):
            hc.decrypt(hc.encrypt(b"x" * 50, PUB), other)

    def test_truncated(self):
        blob = hc.encrypt(b"x" * 50, PUB)
        for cut in (3, 10, 200, len(blob) - 1):
            with self.assertRaises(hc.DecryptionError):
                hc.decrypt(blob[:cut], KEY)

class TestInterop(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.p = pathlib.Path(self.t.name)
        (self.p / "pub.pem").write_bytes(hc.public_key_to_pem(KEY))
        (self.p / "priv.pem").write_bytes(hc.private_key_to_pem(KEY))
    def tearDown(self): self.t.cleanup()

    def run_node(self, *a):
        r = subprocess.run(["node", HELPER, *map(str, a)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_js_encrypt_python_decrypt(self):
        d = os.urandom(300_000); (self.p / "in").write_bytes(d)
        self.run_node("enc", self.p / "pub.pem", self.p / "in", self.p / "enc")
        self.assertEqual(hc.decrypt((self.p / "enc").read_bytes(), KEY), d)

    def test_python_encrypt_js_decrypt(self):
        d = os.urandom(300_000); (self.p / "enc").write_bytes(hc.encrypt(d, PUB))
        self.run_node("dec", self.p / "priv.pem", self.p / "enc", self.p / "out")
        self.assertEqual((self.p / "out").read_bytes(), d)

    def test_js_detects_tamper(self):
        blob = bytearray(hc.encrypt(b"abc" * 100, PUB)); blob[-5] ^= 1
        (self.p / "enc").write_bytes(bytes(blob))
        r = subprocess.run(["node", HELPER, "dec", str(self.p / "priv.pem"), str(self.p / "enc"), str(self.p / "o")], capture_output=True)
        self.assertNotEqual(r.returncode, 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
