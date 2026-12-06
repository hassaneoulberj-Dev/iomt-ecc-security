"""Tests of the cryptographic and IPFS-simulation cores of both applications.

The GUI is not started. If Tkinter is unavailable (headless server), the GUI
modules are replaced by light stubs so that the core classes can be imported.
"""
import base64
import importlib
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidTag

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))


def _install_gui_stubs():
    try:
        import tkinter  # noqa: F401
        import customtkinter  # noqa: F401
        return
    except ImportError:
        pass
    ctk = mock.MagicMock()
    ctk.CTk = type("CTk", (), {})
    tk = types.ModuleType("tkinter")
    for name in ("ttk", "scrolledtext", "messagebox"):
        setattr(tk, name, mock.MagicMock())
        sys.modules[f"tkinter.{name}"] = getattr(tk, name)
    sys.modules["tkinter"] = tk
    sys.modules["customtkinter"] = ctk
    backend = types.ModuleType("matplotlib.backends.backend_tkagg")
    backend.FigureCanvasTkAgg = mock.MagicMock()
    sys.modules["matplotlib.backends.backend_tkagg"] = backend
    import matplotlib
    matplotlib.use = lambda *a, **k: None  # keep the default headless backend


_install_gui_stubs()
app = importlib.import_module("iomt_ecc_app")
simulation = importlib.import_module("Simulation")

CURVES = ("secp256k1", "secp384r1", "secp521r1")
MESSAGE = json.dumps({"patient": "PAT-0000", "bpm": 72, "note": "données fictives é✓"}, ensure_ascii=False)


def b58decode(text):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = 0
    for char in text:
        num = num * 58 + alphabet.index(char)
    return num.to_bytes((num.bit_length() + 7) // 8, "big")


def tamper(b64):
    data = bytearray(base64.b64decode(b64))
    data[0] ^= 1
    return base64.b64encode(bytes(data)).decode()


class DarkAppCryptoTests(unittest.TestCase):
    def test_roundtrip_from_transmitted_fields_only(self):
        for curve in CURVES:
            with self.subTest(curve=curve):
                ecc = app.ECCCrypto(curve)
                ecc.generate_keys()
                enc = ecc.encrypt(MESSAGE)
                self.assertNotIn("_raw", enc)
                # Simulate a transfer: only JSON-serialisable fields survive.
                packet = json.loads(json.dumps({k: enc[k] for k in
                    ("ephemeral_pub_pem", "nonce_hex", "tag_hex", "ciphertext_b64")}))
                self.assertEqual(ecc.decrypt(packet)["decrypted_text"], MESSAGE)
                self.assertTrue(ecc.decrypt(enc)["verified"])

    def test_tampered_ciphertext_is_rejected(self):
        ecc = app.ECCCrypto("secp256k1")
        ecc.generate_keys()
        enc = ecc.encrypt(MESSAGE)
        enc["ciphertext_b64"] = tamper(enc["ciphertext_b64"])
        with self.assertRaises(InvalidTag):
            ecc.decrypt(enc)

    def test_other_recipient_cannot_decrypt(self):
        sender_view, other = app.ECCCrypto("secp256k1"), app.ECCCrypto("secp256k1")
        sender_view.generate_keys()
        other.generate_keys()
        with self.assertRaises(InvalidTag):
            other.decrypt(sender_view.encrypt(MESSAGE))

    def test_curve_mismatch_is_reported(self):
        a, b = app.ECCCrypto("secp256k1"), app.ECCCrypto("secp384r1")
        a.generate_keys()
        b.generate_keys()
        with self.assertRaises(ValueError):
            b.decrypt(a.encrypt(MESSAGE))

    def test_cid_v0_format(self):
        result = app.IPFSSimulator.add("contenu chiffré")
        cid = result["cid"]
        self.assertTrue(cid.startswith("Qm"))
        self.assertEqual(len(cid), 46)
        self.assertFalse(cid.startswith("QmQm"))
        # Decoding the CID must give the multihash 0x12 0x20 + SHA-256 of the content.
        self.assertEqual(b58decode(cid), bytes([0x12, 0x20]) + bytes.fromhex(result["sha256"]))
        self.assertEqual(app.IPFSSimulator.get(cid)["content"], "contenu chiffré")


class LightAppCryptoTests(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        for curve in CURVES:
            with self.subTest(curve=curve):
                ecc = simulation.ECCCrypto(curve)
                ecc.generer_cles()
                enc = ecc.chiffrer(MESSAGE)
                self.assertNotIn("_raw", enc)
                result = ecc.dechiffrer(enc)
                self.assertEqual(result["texte_dechiffre"], MESSAGE)
                self.assertTrue(result["verifie"])
                enc["ciphertext_b64"] = tamper(enc["ciphertext_b64"])
                with self.assertRaises(InvalidTag):
                    ecc.dechiffrer(enc)

    def test_cid_v0_format(self):
        cid = simulation.SimulateurIPFS.ajouter("contenu")["cid"]
        self.assertTrue(cid.startswith("Qm"))
        self.assertEqual(len(cid), 46)


if __name__ == "__main__":
    unittest.main()
