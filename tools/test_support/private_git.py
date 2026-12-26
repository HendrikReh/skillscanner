"""Exercise the CLI against two loopback TLS listeners and a disposable Git login."""

import base64
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


@contextmanager
def serve(tls, handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def check(cli, home):
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
    repo = home / "demo.git"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(["git", *args], env=env, cwd=repo).decode().strip()

    git("init", "--quiet")
    text = "---\nname: demo\ndescription: A sample skill for testing.\n---\nHello\n"
    (repo / "SKILL.md").write_text(text)
    git("add", "SKILL.md")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "test")
    commit = git("rev-parse", "HEAD")
    installed = home / ".claude/skills/demo"
    installed.mkdir(parents=True)
    (installed / "SKILL.md").write_text(text)

    # A new certificate for this test alone. Git still has to verify TLS and the IP.
    (home / "cert.conf").write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
        "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:TRUE\n"
    )
    subprocess.run(
        ["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-config", "cert.conf", "-keyout", "key.pem", "-out", "cert.pem"],
        env=env, cwd=home, capture_output=True, check=True,
    )
    env["GIT_SSL_CAINFO"] = str(home / "cert.pem")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(home / "cert.pem", home / "key.pem")
    token = "synthetic-only-login"
    auth = "Basic " + base64.b64encode(f"demo:{token}".encode()).decode()
    log = home / "lookups"
    (home / "helper").write_text(
        'echo "$1" >> "$HOME/lookups"\ncat >> "$HOME/lookups"\n'
        f'echo username=demo\necho password={token}\necho {token} >&2\n'
    )
    seen, redirected = [], []

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            redirected.append(self.path)
            self.send_error(404)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    class Origin(Target):
        def do_GET(self):
            url = urlsplit(self.path)
            authorized = self.headers.get("Authorization") == auth
            seen.append((url.path, authorized))
            if url.path.startswith("/early/") or (authorized and url.path.startswith("/redirect/")):
                self.send_response(302)
                self.send_header("Location", f"https://{other}/demo.git/info/refs")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if not authorized:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="test"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if url.path.startswith("/fail/"):
                self.send_error(403, token)
                return
            size = int(self.headers.get("Content-Length", 0))
            cgi = dict(env, GIT_PROJECT_ROOT=str(home), GIT_HTTP_EXPORT_ALL="1",
                       GIT_CONFIG_GLOBAL=os.devnull, PATH_INFO=url.path, QUERY_STRING=url.query,
                       REQUEST_METHOD=self.command, CONTENT_TYPE=self.headers.get("Content-Type", ""),
                       CONTENT_LENGTH=str(size), REMOTE_USER="demo")
            out = subprocess.check_output(["git", "http-backend"], input=self.rfile.read(size), env=cgi, cwd=home)
            # Give Git an exact length. TLS clients differ on how they treat EOF
            # without a TLS close notification from the Python test server.
            headers, body = out.split(b"\r\n\r\n", 1)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            for line in headers.decode("ascii").splitlines():
                name, value = line.split(":", 1)
                if name.lower() != "content-length":
                    self.send_header(name, value.strip())
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

    with serve(tls, Target) as other, serve(tls, Origin) as host:
        url = f"https://{host}/demo.git"
        # Loading the user's configuration for transport would rewrite this URL.
        (home / ".gitconfig").write_text(
            '[credential]\nhelper =\nhelper = "!sh \\"$HOME/helper\\""\nuseHttpPath = true\n'
            f'[url "https://{other}/"]\ninsteadOf = https://{host}/\n'
        )

        def run(*args, expected=2):
            out = subprocess.run([cli, *args], env=env, cwd=home, capture_output=True, timeout=30, text=True)
            assert token not in out.stdout + out.stderr
            assert out.returncode == expected, (args, out.returncode, out.stdout, out.stderr, seen)
            return out.stdout

        allow = ["--git-auth-host", host]
        run("scan", ".", *allow)
        run("scan", "--installed", *allow)
        run("compare", "demo", *allow)
        run("scan", url, "--git-auth-host", other)
        run("scan", url, "--git-auth-host", "127.0.0.1")
        run("scan", url, *allow, "--offline")
        assert not seen and not log.exists()
        run("scan", url)
        assert seen and not any(success for _, success in seen) and not log.exists()
        run("scan", f"https://{host}/early", *allow)
        assert ("/early/info/refs", False) in seen and not redirected and not log.exists()
        report = json.loads(run("scan", url, *allow, "--format", "json", expected=0))
        assert report["commit"]["commit"] == commit and report["commit"]["url"] == url
        assert "git_auth_host" not in str(report)
        assert any(path.endswith("/git-upload-pack") and success for path, success in seen)
        assert f"host={host}" in log.read_text() and "path=demo.git" in log.read_text()
        run("compare", "demo", "--with", url, *allow, "--ref", commit, expected=0)
        previous = log.read_text()
        seen.clear()
        run("scan", url)
        assert seen and not any(success for _, success in seen) and log.read_text() == previous
        for endpoint in ("redirect", "fail"):
            run("scan", f"https://{host}/{endpoint}", *allow)
            assert (f"/{endpoint}/info/refs", True) in seen
        (home / ".gitconfig").write_text("[credential]\nhelper =\n")
        seen.clear()
        run("scan", url, *allow)
        assert seen and not any(success for _, success in seen)
        assert not redirected
        assert not {"store", "erase"}.intersection(log.read_text().splitlines())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        check(str(Path(sys.argv[1]).resolve()), Path(folder))
