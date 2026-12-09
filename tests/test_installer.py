"""Offline checks. No system packages, real Docker daemon or external services are used."""
import contextlib
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import uuid

BASE = Path(__file__).resolve().parents[1]
SCRIPT = (BASE / "install.sh").read_text(encoding="utf-8")
SETUP = SCRIPT.split("<<'PY_NODE_SETUP'\n", 1)[1].split("\nPY_NODE_SETUP", 1)[0]
M = {"__name__": "installer_tests"}
exec(compile(SETUP, "install.sh", "exec"), M)
ARCHIVE = BASE / "dist/pg-node-linux-amd64.gz"


def make_chain(path, domain="second.example.org", ip=False):
    """Use ephemeral local certificates for the handshake tests."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-node")])
    san = x509.IPAddress(ipaddress.ip_address(domain)) if ip else x509.DNSName(domain)
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .sign(key, hashes.SHA256()))
    c, k = path / "cert.pem", path / "key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def test_english_prompts_and_firewall_default(self):
        opts = SimpleNamespace(ip=None, bind=None, domain=None, port=None, firewall_confirmed=False)
        prompts = []
        answers = iter(["192.0.2.10", "second.example.org", "", ""])

        def fake_ask(text, default=""):
            prompts.append(text)
            return next(answers) or default

        with patch.dict(M, {"ask": fake_ask, "check_ports": lambda *a: None}):
            with self.assertRaisesRegex(ValueError, "restrict access to the management port"):
                M["single_install"](opts)
        self.assertIn("Node IPv4 address", prompts[0])
        self.assertIn("TLS certificate", prompts[1])
        self.assertEqual(prompts[2], "AnyTLS TCP port")
        self.assertIn("192.0.2.10:62050", prompts[3])
        self.assertTrue(prompts[3].endswith("(y/N)"))
        self.assertTrue(all(prompt.isascii() for prompt in prompts))

    def test_domain_and_management_bind(self):
        self.assertEqual(M["domain_name"]("Node2.Example.org."), "node2.example.org")
        for value in ("*.example.com", "../host", "1.2.3.4", "https://example.org", "node:443"):
            with self.assertRaises(ValueError):
                M["domain_name"](value)
        for value in ("0.0.0.0", "127.0.0.1", "10.1.1.1\nAPI_KEY=test", "224.0.0.1"):
            with self.assertRaises(ValueError):
                M["valid_ip"](value)

    def test_ports(self):
        for port in (0, 65536, 19080, 62050, 62051):
            with self.assertRaisesRegex(ValueError, "conflicts"):
                M["check_ports"]("127.0.0.1", port)
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            with patch.dict(M, {"MGMT": busy.getsockname()[1]}), self.assertRaisesRegex(ValueError, "Cannot bind"):
                M["check_ports"]("127.0.0.1", 443)

    def test_binary_integrity(self):
        raw = ARCHIVE.read_bytes()
        self.assertEqual(hashlib.sha256(M["node_bytes"](raw)).hexdigest(), M["BINARY"])
        with self.assertRaisesRegex(ValueError, "mismatch"):
            M["node_bytes"](raw[:-1])

    def test_tls_and_non_destructive_renewal(self):
        c, k = make_chain(self.tmp)
        check = M["tls_check"]
        check(c, k, "second.example.org", c)
        with self.assertRaises(ssl.SSLError):
            check(c, k, "wrong.example.org", c)
        with self.assertRaises(ssl.SSLError):
            check(c, k, "second.example.org")
        settings = {"cert": str(c), "key": str(k), "domain": "second.example.org"}
        with patch.dict(M, {"tls_check": lambda a, b, d: check(a, b, d, c)}):
            M["update_tls"](self.tmp, settings)
            saved = (self.tmp / "tls/key.pem").read_bytes()
            other = self.tmp / "other"
            other.mkdir()
            _, wrong_key = make_chain(other)
            with self.assertRaises(ssl.SSLError):
                M["update_tls"](self.tmp, dict(settings, key=str(wrong_key)))
            self.assertEqual(saved, (self.tmp / "tls/key.pem").read_bytes())

    def test_profile_and_docker(self):
        core = M["profile"]("second.example.org", 8443)
        entry = core["singBox"]["inbounds"][0]
        self.assertEqual((entry["tag"], entry["listen_port"]), ("AnyTLS-N2", 8443))
        self.assertEqual(core["inbounds"][0]["listen"], "127.0.0.1")
        self.assertNotIn("users", entry)
        args = M["docker_args"](self.tmp, "abcd")
        self.assertEqual(args[-2], "/app/pg-node")
        self.assertIn("@sha256:", args[-1])
        self.assertNotIn("--privileged", args)
        self.assertTrue(all(args[i + 1].endswith(":ro") for i, a in enumerate(args) if a == "-v"))

    def test_existing_install_is_preserved(self):
        marker = self.tmp / "node.env"
        marker.write_text("unchanged")
        with patch.dict(M, {"ROOT": self.tmp}), patch.dict(os.environ, {"DOCKER_HOST": ""}), patch.object(sys, "argv", ["install.sh"]), \
             patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="amd64"), \
             patch.object(os, "geteuid", create=True, return_value=0), patch.object(os, "umask"):
            with self.assertRaisesRegex(ValueError, "preserved"):
                M["main"]()
        self.assertEqual(marker.read_text(), "unchanged")

    def test_dry_host_install_and_resume(self):
        c, k = make_chain(self.tmp)
        root = self.tmp / "installation"
        check = M["tls_check"]
        calls = []
        running = False

        def fake_run(*args, **kwargs):
            nonlocal running
            if args[0] == "openssl":
                nodetls = self.tmp / "node-tls"
                nodetls.mkdir()
                chain, key = make_chain(nodetls, "192.0.2.10", ip=True)
                shutil.copyfile(chain, args[args.index("-out") + 1])
                shutil.copyfile(key, args[args.index("-keyout") + 1])
                return
            self.assertEqual(args[0], "docker")
            calls.append(args[1])
            if args[1] == "ps":
                return M["NAME"] if running else ""
            if args[1] == "inspect":
                if "Running" in args[3]:
                    return str(running).lower()
                return json.loads((root / "settings.json").read_text())["install_id"]
            if args[1] == "start":
                running = True
            return ""

        opts = SimpleNamespace(ip="192.0.2.10", bind="10.0.0.2", domain="second.example.org",
                               port=443, firewall_confirmed=True, cert=str(c), key=str(k), archive=str(ARCHIVE))
        out = io.StringIO()
        with patch.dict(M, {"ROOT": root, "run": fake_run, "healthy": lambda *a: None,
                            "require_tools": lambda *a: None, "check_ports": lambda *a: None,
                            "tls_check": lambda a, b, d, trust=None: check(a, b, d, trust or c)}), \
             contextlib.redirect_stdout(out):
            M["single_install"](opts)
            env = (root / "node.env").read_text()
            token = env.splitlines()[0].split("=")[1]
            self.assertEqual(uuid.UUID(token).version, 4)
            self.assertIn("NODE_HOST=10.0.0.2", env)
            M["start"](json.loads((root / "settings.json").read_text()))
            self.assertEqual(calls.count("create"), 1)
            self.assertEqual(calls.count("start"), 1)
            self.assertNotIn(token, out.getvalue())
            self.assertIn("Panel settings", out.getvalue())
            self.assertIn("create a host for AnyTLS-N2", out.getvalue())
            self.assertNotRegex(out.getvalue(), r"[\u0600-\u06ff]")
            self.assertEqual(env, (root / "node.env").read_text())

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL CLI")
    def test_real_openssl_management(self):
        M["management"](self.tmp, "192.0.2.10", "10.0.0.2")
        self.assertLess((self.tmp / "server-ca.pem").stat().st_size, 2048)


if __name__ == "__main__":
    unittest.main()
