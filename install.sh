#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Python 3.9+ is required. On Debian/Ubuntu install python3 first.' >&2
  exit 1
fi
exec python3 -I - "$@" <<'PY_NODE_SETUP'
"""Install a dedicated PasarGuard node on a new Linux amd64 host."""
import argparse
import contextlib
import gzip
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path("/opt/pg-anytls-node")
NAME = "pg-anytls-node"
IMAGE = "pasarguard/node@sha256:abfbf411ad38c0df08f07edbe834b8e588ec8566af75b827ee4c7efce841560b"
URL = ("https://raw.githubusercontent.com/sabialballa/pasarguard-anytls-node/"
       "a53c0fcde3e76106f018dcc5f0cdcfb9f6a48885/dist/pg-node-linux-amd64.gz")
PACKED = "91e71c15fb7e323021813098b40ae30b2dbecfd3bb150092f9efe20c47f79005"
BINARY = "c64cde0953555cc9f9ccfe9c5a72573335c35a1830cb57d45f883d5fc160be09"
MGMT, XRAY_API, LOCAL_TEST = 62050, 62051, 19080
TAG = "AnyTLS-N2"
LABEL = "org.pg-anytls-node.install-id"


def ensure(ok, message):
    if not ok:
        raise ValueError(message)


def ask(text, default=""):
    try:
        with open("/dev/tty", "r", encoding="utf-8") as tty:
            print(text + (" [" + default + "]" if default else "") + " > ", end="", flush=True)
            line = tty.readline()
            ensure(line, "The terminal closed before you entered a response.")
            return line.strip() or default
    except OSError:
        raise ValueError("This prompt requires an interactive terminal. See --help.")


def confirm(text):
    # Keep accepting the Persian equivalent of "yes" for existing users.
    return ask(text + " (y/N)").lower() in ("y", "yes", "\u0628\u0644\u0647")


def run(*args, capture=False, interactive=False):
    with contextlib.ExitStack() as stack:
        stdin = stack.enter_context(open("/dev/tty", "rb")) if interactive else subprocess.DEVNULL
        result = subprocess.run([str(x) for x in args], check=True, stdin=stdin,
                                stdout=subprocess.PIPE if capture else None, text=True)
    return result.stdout.strip() if capture else None


def require_tools(names):
    missing = [n for n in names if not shutil.which(n)]
    if not missing:
        return
    ensure(shutil.which("apt-get"), "Missing tools: " + ", ".join(missing))
    packages = [{"docker": "docker.io"}.get(n, n) for n in missing]
    ensure(confirm(f"Install {' '.join(packages)} with apt?"), "Dependency installation cancelled.")
    run("apt-get", "update")
    run("apt-get", "install", "-y", "--no-remove", *packages)
    ensure(all(shutil.which(n) for n in names), "A required command is still missing.")


def valid_ip(value):
    addr = ipaddress.IPv4Address(value)
    ensure(not (addr.is_loopback or addr.is_unspecified or addr.is_multicast or
                addr.is_link_local or addr.is_reserved), "A reachable IPv4 address is required.")
    return str(addr)


def domain_name(value):
    value = value.strip().rstrip(".").lower().encode("idna").decode("ascii")
    labels = value.split(".")
    ensure(len(value) <= 253 and len(labels) >= 2 and not labels[-1].isdigit() and
           all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels),
           "Enter a DNS name without a protocol or port.")
    return value


def check_ports(bind_ip, port):
    ensure(1 <= port <= 65535 and port not in (MGMT, XRAY_API, LOCAL_TEST),
           "AnyTLS port conflicts with the node or Xray.")
    with contextlib.ExitStack() as stack:
        for host, p in ((bind_ip, MGMT), ("127.0.0.1", XRAY_API),
                        ("127.0.0.1", LOCAL_TEST), ("0.0.0.0", port)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            try:
                sock.bind((host, p))
                sock.listen(1)
            except OSError as exc:
                raise ValueError(f"Cannot bind {host}:{p}. Check the local IP and existing services. {exc}")


def profile(domain, port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "Local-VLESS-N2", "listen": "127.0.0.1", "port": LOCAL_TEST,
                      "protocol": "vless", "settings": {"clients": [], "decryption": "none"}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "singBox": {"inbounds": [{"type": "anytls", "tag": TAG, "listen": "0.0.0.0",
                                  "listen_port": port, "server_name": domain,
                                  "certificate_path": "/var/lib/pasarguard/certs/fullchain.pem",
                                  "key_path": "/var/lib/pasarguard/certs/key.pem"}]},
    }


def tls_check(cert, key, domain, trust=None):
    """Check the actual cert/key pair, name, dates and chain entirely in memory."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(str(cert), str(key), password=lambda: b"")
    client = ssl.create_default_context(cafile=str(trust) if trust else None)
    if hasattr(client, "hostname_checks_common_name"):
        client.hostname_checks_common_name = False
    ci, co, si, so = (ssl.MemoryBIO() for _ in range(4))
    c = client.wrap_bio(ci, co, server_hostname=domain)
    s = server.wrap_bio(si, so, server_side=True)
    for _ in range(16):
        ready = 0
        for session, output, incoming in ((c, co, si), (s, so, ci)):
            try:
                session.do_handshake()
                ready += 1
            except ssl.SSLWantReadError:
                pass
            if output.pending:
                incoming.write(output.read())
        if ready == 2:
            return
    raise ValueError("Local TLS verification did not finish.")


def tls_inputs(domain, cert, key):
    ensure(bool(cert) == bool(key), "Use both --cert and --key.")
    live = Path("/etc/letsencrypt/live") / domain
    chain = Path(cert) if cert else live / "fullchain.pem"
    secret = Path(key) if key else live / "privkey.pem"
    if not cert and not chain.exists() and not secret.exists():
        ensure(confirm(f"No certificate found for {domain}. Use Certbot on TCP port 80 to request one?"),
               "Provide --cert and --key, or obtain a public TLS certificate first.")
        require_tools(["certbot"])
        run("certbot", "certonly", "--standalone", "--cert-name", domain, "-d", domain,
            interactive=True)
    ensure(chain.is_absolute() and secret.is_absolute() and chain.is_file() and secret.is_file(),
           "Use absolute paths to the certificate chain and its private key.")
    return str(chain), str(secret)


def update_tls(root, meta):
    folder = root / "tls"
    folder.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as td:
        staged = Path(td)
        for src, name in ((meta["cert"], "fullchain.pem"), (meta["key"], "key.pem")):
            shutil.copyfile(src, staged / name)
            (staged / name).chmod(0o600)
        tls_check(staged / "fullchain.pem", staged / "key.pem", meta["domain"])
        for name in ("fullchain.pem", "key.pem"):
            os.replace(staged / name, folder / name)


def management(root, address, bind_ip):
    cert, key = root / "server-ca.pem", root / "server-key.pem"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-sha256", "-nodes", "-days", "730", "-subj", "/CN=pg-node",
        "-addext", "subjectAltName=IP:" + address,
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
        "-addext", "extendedKeyUsage=serverAuth",
        "-keyout", key, "-out", cert)
    ensure(cert.stat().st_size <= 2048, "Management certificate exceeds the panel limit.")
    tls_check(cert, key, address, cert)
    env = (f"API_KEY={uuid.uuid4()}\nNODE_HOST={bind_ip}\nSERVICE_PORT={MGMT}\n"
           "SERVICE_PROTOCOL=grpc\nPG_NODE_WG_HOST_ROUTING=0\n"
           "SSL_CERT_FILE=/var/lib/pg-node/certs/ssl_cert.pem\n"
           "SSL_KEY_FILE=/var/lib/pg-node/certs/ssl_key.pem\n")
    (root / "node.env").write_text(env, encoding="utf-8")
    for p in (cert, key, root / "node.env"):
        p.chmod(0o600)


def node_bytes(raw):
    ensure(hashlib.sha256(raw).hexdigest() == PACKED, "Compressed node SHA-256 mismatch.")
    binary = gzip.decompress(raw)
    ensure(hashlib.sha256(binary).hexdigest() == BINARY, "Node SHA-256 mismatch.")
    return binary


def download(local):
    if local:
        return node_bytes(Path(local).read_bytes())
    with urllib.request.urlopen(URL, timeout=100) as response:
        ensure(response.geturl().startswith("https://"), "Refusing an insecure redirect.")
        return node_bytes(response.read(16 * 1024 * 1024))


def docker_args(root, ident):
    return [
        "docker", "create", "--name", NAME, "--label", LABEL + "=" + ident,
        "--network", "host", "--restart", "unless-stopped",
        "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL",
        "--cap-add", "NET_BIND_SERVICE", "--log-driver", "local",
        "--log-opt", "max-size=10m", "--log-opt", "max-file=3",
        "--env-file", str(root / "node.env"),
        "-v", str(root / "pg-node") + ":/app/pg-node:ro",
        "-v", str(root / "server-ca.pem") + ":/var/lib/pg-node/certs/ssl_cert.pem:ro",
        "-v", str(root / "server-key.pem") + ":/var/lib/pg-node/certs/ssl_key.pem:ro",
        "-v", str(root / "tls") + ":/var/lib/pasarguard/certs:ro",
        "--entrypoint", "/app/pg-node", IMAGE,
    ]


def healthy(root, meta):
    ctx = ssl.create_default_context(cafile=str(root / "server-ca.pem"))
    ctx.set_alpn_protocols(["h2"])
    last = "startup timeout"
    for _ in range(30):
        try:
            with socket.create_connection((meta["bind"], MGMT), timeout=2) as raw:
                with ctx.wrap_socket(raw, server_hostname=meta["ip"]) as sock:
                    ensure(sock.selected_alpn_protocol() == "h2", "Unexpected management protocol.")
                    return
        except OSError as exc:
            last = str(exc)
            time.sleep(1)
    raise RuntimeError(f"Node management TLS check failed: {last}. Inspect docker logs {NAME} locally.")


def panel_info(meta):
    print("\nPanel settings")
    print(f"Address = {meta['ip']}    gRPC = {MGMT}    Xray API = {XRAY_API}")
    print(f"Host / SNI = {meta['domain']}    AnyTLS TCP = {meta['port']}    Tag = {TAG}")
    print(f"Core JSON:  cat {ROOT}/core.json")
    print(f"Server CA:  cat {ROOT}/server-ca.pem")
    print(f"API Key:    sed -n 's/^API_KEY=//p' {ROOT}/node.env")
    print("Enter the API key only in the panel. Never upload the private key.")
    print(f"After adding the node and applying the core profile, create a host for {TAG} "
          "and add this tag to the AnyTLS group.")


def single_install(args):
    addr = valid_ip(args.ip or ask("Node IPv4 address the panel will connect to"))
    bind_ip = valid_ip(args.bind or addr)
    domain = domain_name(args.domain or ask("Domain name on this node's TLS certificate"))
    port = args.port if args.port is not None else int(ask("AnyTLS TCP port", "443"))
    check_ports(bind_ip, port)
    if not args.firewall_confirmed:
        ensure(confirm(f"Does the firewall allow only the panel's IP address to reach {bind_ip}:{MGMT} over TCP?"),
               "First, restrict access to the management port to the panel's IP address in the node firewall.")
    require_tools(["docker", "openssl"])
    run("docker", "info", "--format", "{{.ServerVersion}}", capture=True)
    names = run("docker", "ps", "-a", "--format", "{{.Names}}", capture=True)
    ensure(NAME not in names.splitlines(), "A container of the same name already exists.")
    cert, key = tls_inputs(domain, args.cert, args.key)
    meta = dict(ip=addr, bind=bind_ip, domain=domain, port=port, cert=cert, key=key,
                install_id=uuid.uuid4().hex)
    print("Checking the TLS certificate and downloading the node...", flush=True)
    if not ROOT.parent.exists():
        ROOT.parent.mkdir(mode=0o755)
    with tempfile.TemporaryDirectory(prefix=".pg-anytls-stage-", dir=ROOT.parent) as temp:
        stage = Path(temp)
        update_tls(stage, meta)
        management(stage, addr, bind_ip)
        binary = stage / "pg-node"
        binary.write_bytes(download(args.archive))
        binary.chmod(0o700)
        (stage / "core.json").write_text(json.dumps(profile(domain, port), indent=2) + "\n")
        (stage / "settings.json").write_text(json.dumps(meta, indent=2) + "\n")
        run("docker", "pull", IMAGE)
        check_ports(bind_ip, port)
        ensure(not ROOT.exists() and not ROOT.is_symlink(), "Installation path already exists.")
        stage.rename(ROOT)
    start(meta)


def start(meta):
    names = run("docker", "ps", "-a", "--format", "{{.Names}}", capture=True).splitlines()
    if NAME not in names:
        check_ports(meta["bind"], meta["port"])
        ensure(hashlib.sha256((ROOT / "pg-node").read_bytes()).hexdigest() == BINARY,
               "Stored node binary changed.")
        run(*docker_args(ROOT, meta["install_id"]), capture=True)
    ident = run("docker", "inspect", "-f", '{{ index .Config.Labels "' + LABEL + '" }}', NAME, capture=True)
    ensure(ident == meta["install_id"], "Container belongs to another installation.")
    if run("docker", "inspect", "-f", "{{.State.Running}}", NAME, capture=True) != "true":
        run("docker", "start", NAME, capture=True)
    healthy(ROOT, meta)
    print("Node management is ready over TLS and HTTP/2. "
          "Users can connect once you apply the core profile in the panel.")
    panel_info(meta)


def main():
    parser = argparse.ArgumentParser(prog="install.sh", description="PasarGuard AnyTLS + Xray | dedicated Linux amd64 node")
    parser.add_argument("--ip", help="IPv4 address entered in the panel for this node")
    parser.add_argument("--bind", help="Local IPv4 for management, if different behind NAT")
    parser.add_argument("--domain", help="Public TLS DNS name for AnyTLS")
    parser.add_argument("--port", type=int, help="AnyTLS TCP port, normally 443")
    parser.add_argument("--cert", help="Absolute path of the TLS full chain")
    parser.add_argument("--key", help="Absolute path of the unencrypted TLS key")
    parser.add_argument("--archive", help="Use a local pinned pg-node-linux-amd64.gz")
    parser.add_argument("--firewall-confirmed", action="store_true",
                        help="You already restricted management TCP 62050 to the panel")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--refresh-tls", action="store_true", help="Recheck and copy renewed TLS files")
    modes.add_argument("--start", action="store_true", help="Resume a prepared installation")
    modes.add_argument("--info", action="store_true", help="Show panel instructions without secrets")
    args = parser.parse_args()
    ensure(sys.version_info >= (3, 9), "Python 3.9+ required.")
    ensure(platform.system() == "Linux" and platform.machine().lower() in ("amd64", "x86_64"),
           "This node build requires Linux amd64.")
    ensure(os.geteuid() == 0, "Run this installer as root.")
    ensure(os.environ.get("DOCKER_HOST", "") in ("", "unix:///var/run/docker.sock"),
           "Use a local Docker daemon on the node itself.")
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    os.environ.pop("DOCKER_CONTEXT", None)
    os.umask(0o077)
    ensure(not ROOT.is_symlink(), "Refusing a symlink as the installation directory.")
    if args.info or args.refresh_tls or args.start:
        ensure(ROOT.is_dir() and ROOT.stat().st_uid == 0 and not ROOT.stat().st_mode & 0o077,
               "Missing or insecure install directory.")
        meta = json.loads((ROOT / "settings.json").read_text())
        if args.info:
            panel_info(meta)
        elif args.refresh_tls:
            update_tls(ROOT, meta)
            print("TLS certificate updated. The node will reload it within one minute.")
        else:
            start(meta)
        return
    ensure(not ROOT.exists(), "Existing installation preserved. Use --info or --start.")
    single_install(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
PY_NODE_SETUP
