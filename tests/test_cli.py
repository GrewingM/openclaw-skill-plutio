"""Offline tests: Plutio credentials never come from argv, are never echoed, never reach a URL.

Run: python -m unittest discover -s tests -v
Uses a local mock of the Plutio API; no account or network access needed.
"""
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tests" / "run_cli.py"
SCRIPT = ROOT / "scripts" / "plutio-cli.py"
APP_KEY = "SENTINELappKEY123"
SECRET = "SENTINEL secret 456"
ACCESS_TOKEN = "access-token-xyz"


def load_cli():
    spec = importlib.util.spec_from_file_location("plutio_cli_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Elsewhere(BaseHTTPRequestHandler):
    """A second origin. Redirects from the mock point here; it must never receive a request."""
    requests = []

    def log_message(self, *args):
        pass

    def _any(self):
        Elsewhere.requests.append({"path": self.path, "auth": self.headers.get("Authorization")})
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"[]")

    do_GET = do_POST = do_PUT = _any


class MockPlutio(BaseHTTPRequestHandler):
    requests = []
    fail_oauth = False
    redirect = {}  # method -> base URL to redirect that method to
    rejected_tokens = set()  # bearer tokens the API answers with 401 (revoked or expired early)

    def _redirected(self):
        target = MockPlutio.redirect.get(self.command)
        if not target:
            return False
        self.send_response(302)
        self.send_header("Location", target + self.path)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return True

    def log_message(self, *args):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8")

    def _send(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _token_rejected(self):
        return (self.headers.get("Authorization") or "").removeprefix("Bearer ") in MockPlutio.rejected_tokens

    def _record(self, body=""):
        MockPlutio.requests.append({
            "method": self.command, "path": self.path, "body": body,
            "auth": self.headers.get("Authorization"), "business": self.headers.get("Business"),
        })

    def do_POST(self):
        body = self._body()
        self._record(body)
        if self._redirected():
            return
        if self.path.endswith("/oauth/token"):
            if MockPlutio.fail_oauth:
                self._send(401, {"error": "invalid_client"})
            else:
                self._send(200, {"access_token": ACCESS_TOKEN, "expires_in": 3600})
        elif self._token_rejected():
            self._send(401, {"error": "invalid_token"})
        else:
            self._send(200, {"_id": "t1", "title": json.loads(body)["title"]})

    def do_PUT(self):
        body = self._body()
        self._record(body)
        if self._redirected():
            return
        if self.path.endswith("/oauth/token"):
            self._send(200, {"access_token": ACCESS_TOKEN, "expires_in": 3600})
        elif self._token_rejected():
            self._send(401, {"error": "invalid_token"})
        else:
            self._send(200, {"_id": "t1", "title": "T", "status": json.loads(body).get("status", "open")})

    def do_GET(self):
        self._record()
        if self._redirected():
            return
        if self._token_rejected():
            self._send(401, {"error": "invalid_token"})
            return
        self._send(200, [{"_id": "p1", "name": "Project", "status": {"title": "In progress"}}])


class CliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockPlutio)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/v1.11"
        cls.elsewhere = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
        threading.Thread(target=cls.elsewhere.serve_forever, daemon=True).start()
        cls.elsewhere_base = f"http://127.0.0.1:{cls.elsewhere.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.elsewhere.shutdown()

    def setUp(self):
        MockPlutio.requests.clear()
        MockPlutio.fail_oauth = False
        MockPlutio.redirect = {}
        MockPlutio.rejected_tokens = set()
        Elsewhere.requests.clear()
        self.home = tempfile.mkdtemp(prefix="plutio-test-")

    def run_cli(self, args, env=None, stdin=None, devnull_stdin=False):
        child_env = {k: v for k, v in os.environ.items() if not k.startswith("PLUTIO_")}
        child_env.update({"HOME": self.home, "USERPROFILE": self.home, "PYTHONIOENCODING": "utf-8"})
        child_env.update(env or {})
        return subprocess.run(
            [sys.executable, str(RUNNER), self.base, *args],
            input=None if devnull_stdin else (stdin or ""),
            stdin=subprocess.DEVNULL if devnull_stdin else None,
            capture_output=True, text=True, encoding="utf-8", env=child_env, timeout=30,
        )

    def assert_no_leak(self, result):
        for secret in (APP_KEY, SECRET):
            self.assertNotIn(secret, result.stdout)
            self.assertNotIn(secret, result.stderr)
            for req in MockPlutio.requests:
                self.assertNotIn(secret, req["path"], "credential in a URL")
                self.assertNotIn(secret.replace(" ", "+"), req["path"], "credential in a URL")

    def test_legacy_secret_flags_are_refused_and_not_echoed(self):
        for args in (["--subdomain", "s", "--app-key", APP_KEY, "--secret", SECRET, "list-projects"],
                     ["--subdomain", "s", f"--secret={SECRET}", "list-projects"],
                     ["--subdomain", "s", "--client-secret", SECRET, "list-projects"]):
            r = self.run_cli(args)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("never passed as arguments", r.stderr)
            self.assert_no_leak(r)
        self.assertEqual(MockPlutio.requests, [])

    def test_global_options_work_after_the_command_too(self):
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        r = self.run_cli(["list-projects", "--subdomain", "acme", "--json"], env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)[0]["_id"], "p1")
        self.assertEqual(MockPlutio.requests[-1]["business"], "acme")
        # a value given before the command is kept when the command does not repeat it
        MockPlutio.requests.clear()
        r = self.run_cli(["--subdomain", "first", "--json", "list-tasks", "--project-id", "p1"], env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(MockPlutio.requests[-1]["business"], "first")
        json.loads(r.stdout)
        self.assert_no_leak(r)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_token_cache_is_created_private(self):
        old = os.umask(0o022)
        try:
            r = self.run_cli(["--subdomain", "acme", "list-projects"],
                             env={"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        finally:
            os.umask(old)
        self.assertEqual(r.returncode, 0, r.stderr)
        token = Path(self.home) / ".config" / "plutio" / "token.json"
        self.assertEqual(token.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(APP_KEY, token.read_text())
        self.assertNotIn(SECRET, token.read_text())

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_existing_permissive_cache_is_tightened_before_use(self):
        import hashlib
        import time
        token = Path(self.home) / ".config" / "plutio" / "token.json"
        token.parent.mkdir(parents=True)
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        good_hash = hashlib.sha256(f"{APP_KEY}:{SECRET}".encode()).hexdigest()
        for expires_at, label in ((time.time() + 3000, "valid cache, read"), (0, "expired cache, rewritten")):
            token.write_text(json.dumps({"token": ACCESS_TOKEN, "expires_at": expires_at,
                                         "credentials_hash": good_hash}))
            token.chmod(0o644)
            r = self.run_cli(["--subdomain", "acme", "list-projects"], env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(token.stat().st_mode & 0o777, 0o600, label)

    def test_token_cache_open_uses_mode_0600(self):
        # Platform-independent check of the same fix: the file is opened with mode 0600.
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)", src)
        self.assertNotIn('open(TOKEN_FILE, "w")', src)

    def test_dry_run_shows_the_change_and_sends_nothing_without_credentials(self):
        r = self.run_cli(["--subdomain", "acme", "update-task", "--task-id", "t1", "--status", "closed",
                          "--dry-run"], devnull_stdin=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual((out["method"], out["path"], out["change"]), ("PUT", "/tasks/t1", {"status": "closed"}))
        self.assertRegex(out["confirm"], r"^[0-9a-f]{12}$")
        self.assertEqual(MockPlutio.requests, [], "a dry run must not contact Plutio")

    def test_confirm_sends_exactly_the_previewed_change_and_refuses_another(self):
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        base = ["--subdomain", "acme", "create-task", "--title", "Notes", "--board-id", "b1", "--group-id", "g1",
                "--priority", "high"]
        preview = json.loads(self.run_cli(base + ["--dry-run"], devnull_stdin=True).stdout)
        # a different change (other priority) with the old code: refused before anything is read or sent
        r = self.run_cli(base[:-1] + ["low", "--confirm", preview["confirm"]], env=env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("differs from the one confirmed", r.stderr)
        self.assertEqual(MockPlutio.requests, [])
        # the approved change: the body sent is the one the preview showed
        r = self.run_cli(base + ["--confirm", preview["confirm"]], env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        post = [q for q in MockPlutio.requests if q["method"] == "POST" and q["path"].endswith("/tasks")]
        self.assertEqual(json.loads(post[-1]["body"]), preview["change"])
        self.assert_no_leak(r)

    def test_unicode_values_never_crash_preview_or_hash(self):
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        surrogate = r'{"note":"\ud800"}'  # valid JSON; decodes to a lone surrogate
        upd = ["--subdomain", "acme", "update-task", "--task-id", "t1", "--custom-fields", surrogate]
        r = self.run_cli(upd + ["--dry-run"], devnull_stdin=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        code = json.loads(r.stdout)["confirm"]
        r = self.run_cli(upd + ["--confirm", code], env=env)
        self.assertEqual(r.returncode, 0, r.stderr)

        # non-Latin title on a legacy console encoding
        r = self.run_cli(["--subdomain", "acme", "create-task", "--title", "任务", "--board-id", "b1",
                          "--group-id", "g1", "--dry-run"], env={"PYTHONIOENCODING": "cp1252"}, devnull_stdin=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["change"]["title"], "任务")

    def test_changes_without_dry_run_or_confirm_are_refused(self):
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        for args in (["update-task", "--task-id", "t1", "--status", "closed"],
                     ["create-task", "--title", "T", "--board-id", "b1", "--group-id", "g1"]):
            r = self.run_cli(["--subdomain", "acme", *args], env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("Changes need confirmation", r.stderr)
        self.assertEqual(MockPlutio.requests, [], "nothing may be sent, not even the token request")

    def test_confirm_must_look_like_a_code(self):
        r = self.run_cli(["--subdomain", "acme", "update-task", "--task-id", "t1", "--status", "closed",
                          "--confirm", "not-a-code-SENTINEL"], devnull_stdin=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("Invalid value for --confirm", r.stderr)
        self.assertNotIn("SENTINEL", r.stderr)

    def test_unknown_flags_never_echo_their_values(self):
        r = self.run_cli(["--subdomain", "s", "--bogus", SECRET, "list-projects"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("Invalid arguments. Run with --help.", r.stderr)
        self.assertNotIn("--bogus", r.stderr, "unknown flag names are user input too")
        self.assert_no_leak(r)
        r = self.run_cli(["--subdomain", "s", "list-projects", "--whatever", SECRET])
        self.assertEqual(r.returncode, 2)
        self.assertIn("Invalid arguments. Run with --help.", r.stderr)
        self.assertNotIn("--whatever", r.stderr)
        self.assert_no_leak(r)

    def test_redirects_are_refused_so_no_credential_reaches_another_origin(self):
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        for methods in (("GET",), ("POST",)):  # API call with the bearer token; OAuth with the credentials
            MockPlutio.requests.clear()
            self.home = tempfile.mkdtemp(prefix="plutio-test-")  # no cached token from the last round
            MockPlutio.redirect = {m: self.elsewhere_base for m in methods}
            r = self.run_cli(["--subdomain", "s", "list-projects"], env=env)
            self.assertEqual(r.returncode, 1, methods)
            self.assertIn("Redirects are not followed", r.stderr, methods)
            self.assertNotIn(ACCESS_TOKEN, r.stdout + r.stderr)
            self.assert_no_leak(r)
            self.assertEqual(Elsewhere.requests, [], f"the redirect target received a request ({methods})")
            self.assertTrue(MockPlutio.requests, "the mock was asked first")

    def test_parser_errors_are_fixed_text(self):
        sentinel = "SENTINELparseQ7"
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        cases = [
            (["--subdomain", "s", "list-projects", "--limit", sentinel], "(--limit)"),      # type conversion
            (["--subdomain", "s", f"--json=x'{sentinel}", "list-projects"], "(--json)"),    # quoted value
            (["--subdomain", "s", f"--jso=x'{sentinel}", "list-projects"], "(--json)"),     # prefix + quote
            (["--subdomain", "s", f"--secret{sentinel}secret", "list-projects"], "Credential options are not supported"),
            (["--subdomain", "s", f"--cred{sentinel}", "list-projects"], "Invalid arguments. Run with --help."),
            (["--subdomain", "s", f"x'{sentinel}"], "Invalid arguments. Run with --help."),  # invalid command
        ]
        for args, expected in cases:
            r = self.run_cli(args, env=env)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(expected, r.stderr, args)
            self.assertNotIn(sentinel, r.stdout, args)
            self.assertNotIn(sentinel, r.stderr, args)
            self.assert_no_leak(r)
        self.assertEqual(MockPlutio.requests, [])

    def test_request_values_are_shape_checked_before_any_request(self):
        sentinel = "SENTINELshapeQ5"
        env = {"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET}
        cases = [
            (["--subdomain", f"s/{sentinel}", "list-projects"], "--subdomain"),
            (["--subdomain", "s", "list-tasks", "--project-id", f"../{sentinel}?x=1"], "--project-id"),
            (["--subdomain", "s", "update-task", "--task-id", f"{sentinel}/x", "--title", "t"], "--task-id"),
            (["--subdomain", "s", "create-task", "--title", "t", "--due-date", f"{sentinel}"], "--due-date"),
            (["--subdomain", "s", "create-task", "--title", "t", "--label-ids", f"a,b/{sentinel}"], "--label-ids"),
            (["--subdomain", "s", "create-task", "--title", "t", "--custom-fields", f"[\"{sentinel}\"]"], "--custom-fields"),
            (["--subdomain", "s", "list-people", "--limit", "-1"], "--limit"),
        ]
        for args, option in cases:
            r = self.run_cli(args, env=env)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(f"Invalid value for {option}", r.stderr, args)
            self.assertNotIn(sentinel, r.stdout + r.stderr, args)
        r = self.run_cli(["list-projects"], env={**env, "PLUTIO_SUBDOMAIN": f"bad?{sentinel}"})
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(sentinel, r.stdout + r.stderr)
        self.assertEqual(MockPlutio.requests, [])

    def test_flag_with_explicit_value_is_refused_and_not_echoed(self):
        # argparse's own message would be "ignored explicit argument 'SENTINEL'"
        sentinel = "SENTINELcredZQ9"
        for flag in ("--credentials-stdin", "--credentials", "--json"):  # exact, prefix, other flag
            r = self.run_cli(["--subdomain", "s", f"{flag}={sentinel}", "list-projects"], stdin=f"{APP_KEY}\n{SECRET}\n")
            self.assertEqual(r.returncode, 2, flag)
            self.assertNotIn(sentinel, r.stdout, flag)
            self.assertNotIn(sentinel, r.stderr, flag)
            self.assert_no_leak(r)
        self.assertEqual(MockPlutio.requests, [])

    def test_no_credentials_and_no_terminal_fails_fast(self):
        r = self.run_cli(["--subdomain", "s", "list-projects"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("PLUTIO_APP_KEY", r.stderr)
        self.assertEqual(MockPlutio.requests, [])

    def test_null_device_stdin_does_not_hang(self):
        # On Windows the NUL device claims to be a terminal; the CLI must not wait for a prompt.
        r = self.run_cli(["--subdomain", "s", "list-projects"], devnull_stdin=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("PLUTIO_APP_KEY", r.stderr)

    def test_missing_subdomain(self):
        r = self.run_cli(["list-projects"], env={"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        self.assertEqual(r.returncode, 2)
        self.assertIn("PLUTIO_SUBDOMAIN", r.stderr)

    def test_env_credentials_only_in_oauth_body_and_bearer_header(self):
        r = self.run_cli(["--json", "list-projects"], env={
            "PLUTIO_SUBDOMAIN": "acme", "PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)[0]["_id"], "p1")
        oauth, get = MockPlutio.requests
        self.assertTrue(oauth["path"].endswith("/oauth/token"))
        self.assertIn(f"client_id={APP_KEY}", oauth["body"])
        self.assertIn("client_secret=SENTINEL+secret+456", oauth["body"])
        self.assertEqual(get["auth"], f"Bearer {ACCESS_TOKEN}")
        self.assertEqual(get["business"], "acme")
        self.assert_no_leak(r)

    def test_credentials_stdin_two_lines_crlf(self):
        r = self.run_cli(["--subdomain", "acme", "--credentials-stdin", "list-projects"],
                         stdin=f"{APP_KEY}\r\n{SECRET}\r\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("client_secret=SENTINEL+secret+456", MockPlutio.requests[0]["body"])
        self.assert_no_leak(r)

    def test_credentials_stdin_needs_two_lines(self):
        r = self.run_cli(["--subdomain", "acme", "--credentials-stdin", "list-projects"], stdin=APP_KEY)
        self.assertEqual(r.returncode, 2)
        self.assertIn("two lines", r.stderr)
        self.assert_no_leak(r)

    def test_api_error_does_not_leak_credentials(self):
        MockPlutio.fail_oauth = True
        r = self.run_cli(["list-projects"], env={
            "PLUTIO_SUBDOMAIN": "acme", "PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        self.assertEqual(r.returncode, 1)
        self.assertIn("401", r.stderr)
        self.assertIn("invalid_client", r.stderr)
        self.assert_no_leak(r)

    def _write_cache(self, token):
        import hashlib
        import time
        path = Path(self.home) / ".config" / "plutio" / "token.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"token": token, "expires_at": time.time() + 3000,
                                    "credentials_hash": hashlib.sha256(f"{APP_KEY}:{SECRET}".encode()).hexdigest()}))
        if os.name == "posix":
            path.chmod(0o600)
        return path

    def test_rejected_cached_token_is_renewed_once(self):
        # The API rejects a cached token that has not expired yet: the CLI gets a new one and retries,
        # so nobody has to delete the cache file by hand.
        cache = self._write_cache("stale-token")
        MockPlutio.rejected_tokens = {"stale-token"}
        r = self.run_cli(["--subdomain", "acme", "list-projects"], env={"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        self.assertEqual(r.returncode, 0, r.stderr)
        auths = [q["auth"] for q in MockPlutio.requests if not q["path"].endswith("/oauth/token")]
        self.assertEqual(auths, ["Bearer stale-token", f"Bearer {ACCESS_TOKEN}"])
        self.assertEqual(sum(q["path"].endswith("/oauth/token") for q in MockPlutio.requests), 1)
        self.assertEqual(json.loads(cache.read_text())["token"], ACCESS_TOKEN)  # the cache holds the new token
        self.assert_no_leak(r)

    def _confirmed_write(self, args):
        """Preview a change, then run it with its code; return (result, writes, oauth calls, preview)."""
        preview = json.loads(self.run_cli(args + ["--dry-run"], devnull_stdin=True).stdout)
        r = self.run_cli(args + ["--confirm", preview["confirm"]], env={"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        writes = [q for q in MockPlutio.requests if q["method"] in ("POST", "PUT") and not q["path"].endswith("/oauth/token")]
        oauth = sum(q["path"].endswith("/oauth/token") for q in MockPlutio.requests)
        return r, writes, oauth, preview

    WRITES = (["--subdomain", "acme", "create-task", "--title", "Notes", "--board-id", "b1", "--group-id", "g1"],
              ["--subdomain", "acme", "update-task", "--task-id", "t1", "--status", "closed"])

    def test_confirmed_write_with_rejected_cached_token_is_replayed_unchanged(self):
        for args in self.WRITES:
            with self.subTest(args[2]):
                MockPlutio.requests.clear()
                self._write_cache("stale-token")
                MockPlutio.rejected_tokens = {"stale-token"}
                r, writes, oauth, preview = self._confirmed_write(args)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(oauth, 1, "exactly one renewal")
                self.assertEqual([w["auth"] for w in writes], ["Bearer stale-token", f"Bearer {ACCESS_TOKEN}"])
                first, retry = writes
                self.assertEqual((retry["method"], retry["path"]), (first["method"], first["path"]))
                self.assertEqual(json.loads(retry["body"]), json.loads(first["body"]))
                self.assertEqual(json.loads(retry["body"]), preview["change"], "the approved change, nothing else")
                self.assertEqual(first["method"], preview["method"])
                self.assert_no_leak(r)

    def test_confirmed_write_stops_when_the_new_token_is_rejected_too(self):
        for args in self.WRITES:
            with self.subTest(args[2]):
                MockPlutio.requests.clear()
                self._write_cache("stale-token")
                MockPlutio.rejected_tokens = {"stale-token", ACCESS_TOKEN}
                r, writes, oauth, _ = self._confirmed_write(args)
                self.assertEqual(r.returncode, 1)
                self.assertIn("401", r.stderr)
                self.assertEqual((len(writes), oauth), (2, 1), "one write, one renewal, one replay, then stop")
                self.assertNotIn(ACCESS_TOKEN, r.stdout + r.stderr)
                self.assert_no_leak(r)

    def test_rejected_new_token_is_not_retried_again(self):
        self._write_cache("stale-token")
        MockPlutio.rejected_tokens = {"stale-token", ACCESS_TOKEN}
        r = self.run_cli(["--subdomain", "acme", "list-projects"], env={"PLUTIO_APP_KEY": APP_KEY, "PLUTIO_SECRET": SECRET})
        self.assertEqual(r.returncode, 1)
        self.assertIn("401", r.stderr)
        self.assertEqual(sum(q["path"].endswith("/oauth/token") for q in MockPlutio.requests), 1)
        self.assertEqual(sum(not q["path"].endswith("/oauth/token") for q in MockPlutio.requests), 2)
        self.assertNotIn(ACCESS_TOKEN, r.stdout + r.stderr)
        self.assert_no_leak(r)


class ResolveCredentialsTest(unittest.TestCase):
    def setUp(self):
        self.cli = load_cli()

    def test_env_wins_over_stdin(self):
        env = {"PLUTIO_APP_KEY": "k", "PLUTIO_SECRET": "s"}
        self.assertEqual(self.cli.resolve_credentials(True, env=env, stdin=io.StringIO("x\ny\n")), ("k", "s"))

    def test_partial_env_with_stdin_reads_both_from_stdin(self):
        env = {"PLUTIO_APP_KEY": "k"}
        self.assertEqual(self.cli.resolve_credentials(True, env=env, stdin=io.StringIO("a\nb\n")), ("a", "b"))

    def test_no_terminal_raises_without_reading(self):
        stream = io.StringIO("should not be read\nx\n")
        with self.assertRaises(self.cli.CredentialError):
            self.cli.resolve_credentials(False, env={}, stdin=stream)
        self.assertEqual(stream.tell(), 0)

    def test_stringio_is_not_interactive(self):
        self.assertFalse(self.cli.stdin_is_interactive(io.StringIO("")))

    def test_credentials_stdin_reads_two_lines_without_waiting_for_eof(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"key-1\r\nsecret two\r\nthird line, never read")  # write end stays open
        stdin = io.TextIOWrapper(os.fdopen(read_fd, "rb"))
        result = {}
        worker = threading.Thread(target=lambda: result.update(
            creds=self.cli.resolve_credentials(True, env={}, stdin=stdin)), daemon=True)
        worker.start()
        worker.join(5)
        os.close(write_fd)
        self.assertFalse(worker.is_alive(), "resolve_credentials waited for EOF")
        self.assertEqual(result["creds"], ("key-1", "secret two"))

    def test_credentials_stdin_on_a_terminal_is_refused_without_reading(self):
        from unittest import mock
        stream = io.StringIO("typed-key\ntyped-secret\n")
        with mock.patch.object(self.cli, "stdin_is_interactive", return_value=True):
            with self.assertRaises(self.cli.CredentialError) as ctx:
                self.cli.resolve_credentials(True, env={}, stdin=stream)
        self.assertEqual(stream.tell(), 0, "nothing may be read from an echoing terminal")
        self.assertIn("expects piped input", str(ctx.exception))

    def test_getpass_echo_fallback_is_an_error_and_reads_nothing(self):
        # Simulate a terminal where echo cannot be turned off: getpass then uses its fallback,
        # which warns and reads with echo. The warning must stop it before anything is read.
        import getpass
        from unittest import mock
        stdin = io.StringIO("would-be-echoed\n")
        with mock.patch.object(getpass, "getpass", getpass.fallback_getpass), \
                mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(self.cli.CredentialError) as ctx:
                self.cli.hidden_prompt("Plutio secret (input hidden): ")
        self.assertEqual(stdin.tell(), 0, "nothing may be read with echo")
        self.assertNotIn("would-be-echoed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
