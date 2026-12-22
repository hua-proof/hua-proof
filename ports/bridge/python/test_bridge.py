"""Real test of the bridge from Python: python -m unittest test_bridge (Node.js 24.24+ required)."""
import os
import shutil
import sys
import tempfile
import unittest

from hua_proof_bridge import Bridge, BridgeError, decode_bytes, encode_bytes, find_node


class BridgeTest(unittest.TestCase):
    def test_two_systems_linked_by_a_signed_command(self):
        with Bridge() as bridge:
            store = bridge.create("IdentityStore")
            centre = bridge.call("createIdentity", {"id": "control-centre", "role": "service"})
            bridge.invoke(store, "enroll", {"id": centre["id"], "role": "service", "publicKey": centre["publicKey"]})
            expected = {"subject": "control-centre", "role": "service", "purpose": "command", "audience": "door-4"}
            token = bridge.call("signPacket", centre, {"purpose": "command", "audience": "door-4", "body": encode_bytes(b"open")})
            verdict = bridge.call("verifyPacket", store, token, expected)
            self.assertEqual(verdict["status"], "accepted")
            self.assertEqual(decode_bytes(verdict["body"]), b"open")
            self.assertEqual(bridge.call("verifyPacket", store, token, expected)["reason"], "already_received")
            other = dict(expected, audience="door-5")
            token2 = bridge.call("signPacket", centre, {"purpose": "command", "audience": "door-4", "body": encode_bytes(b"open")})
            self.assertEqual(bridge.call("verifyPacket", store, token2, other)["reason"], "wrong_context")

    def test_no_private_key_in_clear(self):
        with Bridge() as bridge:
            ident = bridge.call("createIdentity", {"id": "k", "role": "service"})
            with self.assertRaisesRegex(BridgeError, "no methods"):
                bridge.invoke(ident["privateKey"], "export", {"format": "pem", "type": "pkcs8"})
            with self.assertRaisesRegex(BridgeError, "unknown function"):
                bridge.call("eval", "1")

    def test_a_missing_bridge_script_is_said_at_once(self):
        # A client copied out of the source repository no longer finds the bridge at its default place: it must say
        # so immediately and name the argument to give, not wait for a start-up that will never come.
        missing = os.path.join(tempfile.gettempdir(), "hua-proof-no-such-folder", "bridge.mjs")
        with self.assertRaises(BridgeError) as raised:
            Bridge(script=missing, timeout=30)
        self.assertIn("script=", str(raised.exception))
        self.assertIn("bridge.mjs", str(raised.exception))

    def test_node_is_never_taken_from_the_current_folder(self):
        # A program named like Node.js, dropped in the folder the application runs from (here a copy of the Python
        # interpreter: harmless, and certainly not the bridge), must not be started in place of the real one.
        real = find_node()
        self.assertTrue(os.path.isabs(real))
        before = os.getcwd()
        folder = tempfile.mkdtemp(prefix="hua-proof-bridge-test-")
        try:
            name = "node.exe" if os.name == "nt" else "node"
            shutil.copy(sys.executable, os.path.join(folder, name))
            os.chmod(os.path.join(folder, name), 0o755)
            os.chdir(folder)
            self.assertEqual(os.path.normcase(find_node()), os.path.normcase(real))
            saved = os.environ["PATH"]
            try:
                # Even when PATH itself names the current folder, by "." or by its full name.
                os.environ["PATH"] = os.pathsep.join([".", "", folder, saved])
                self.assertEqual(os.path.normcase(find_node()), os.path.normcase(real))
                os.environ["PATH"] = os.pathsep.join([".", folder])
                with self.assertRaisesRegex(BridgeError, "not found in PATH"):
                    find_node()
            finally:
                os.environ["PATH"] = saved
            with Bridge(timeout=20) as bridge:
                self.assertIn("verifyPacket", bridge.functions)
        finally:
            os.chdir(before)
            shutil.rmtree(folder, ignore_errors=True)
        with self.assertRaisesRegex(BridgeError, "not found at the given path"):
            find_node(os.path.join(folder, "node-that-does-not-exist"))


if __name__ == "__main__":
    unittest.main()
