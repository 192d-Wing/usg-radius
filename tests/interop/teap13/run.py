#!/usr/bin/env python3
"""Run the independent TEAP peer against an isolated, already-built server."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def run(server: Path) -> None:
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="usg-radius-teap13-") as directory:
        work = Path(directory)
        subprocess.run(["sh", here.parent / "gen-certs.sh", work], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        peer = work / "peer"
        subprocess.run(["go", "build", "-o", peer, here / "peer.go"], check=True)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as auth, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as acct:
            auth.bind(("127.0.0.1", 0))
            acct.bind(("127.0.0.1", 0))
            auth_port, acct_port = auth.getsockname()[1], acct.getsockname()[1]
        secret, password = secrets.token_hex(16), secrets.token_hex(16)
        config = {
            "listen_address": "127.0.0.1",
            "listen_port": auth_port,
            "accounting_port": acct_port,
            "transport": "udp-insecure",
            "strict_rfc_compliance": True,
            "log_level": "info",
            "clients": [{
                "address": "127.0.0.1/32", "secret": secret, "require_message_authenticator": True,
            }],
            "users": [{"username": "teapuser@usg.test", "password": password}],
            "eap": {
                "enable_teap": True,
                "tls": {
                    "cert_path": str(work / "usg-home-server.crt"),
                    "key_path": str(work / "usg-home-server.key"),
                    "require_client_cert": False,
                },
            },
        }
        config_path = work / "config.json"
        config_path.write_text(json.dumps(config))
        log = work / "server.log"
        with log.open("w") as stream, subprocess.Popen(
            [server, config_path], stdout=stream, stderr=subprocess.STDOUT,
            env=os.environ | {"RUST_LOG": "info"}
        ) as daemon:
            try:
                for _ in range(100):
                    if f"RADIUS server listening on 127.0.0.1:{auth_port}" in log.read_text():
                        break
                    if daemon.poll() is not None:
                        raise RuntimeError("test server exited before listening")
                    time.sleep(0.05)
                else:
                    raise RuntimeError("test server did not become ready")
                environment = os.environ | {"TEAP_TEST_RADIUS_SECRET": secret, "TEAP_TEST_PASSWORD": password}
                subprocess.run([peer, "-ca", work / "ca.crt", "-server", f"127.0.0.1:{auth_port}"],
                               env=environment, check=True, timeout=25)
            except (RuntimeError, subprocess.SubprocessError):
                print(log.read_text().replace(secret, "[redacted]").replace(password, "[redacted]"))
                raise
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="built usg-radius executable")
    run(parser.parse_args().server.resolve())
