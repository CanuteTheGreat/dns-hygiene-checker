"""Tests of the Errant command-line standard (docs/CLI-STANDARD.md) for dns-hygiene-checker 2.1.0: --fail-on, --timeout,
error style, no-arguments help, legacy exit line, help width.

Real subprocesses against local fixtures only: a tiny DNS-over-HTTPS JSON server on 127.0.0.1 (--doh-url), slow local
servers for the --timeout tests. No mocks, no real resolver, no real host. Needs no port below 1024.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "dns_hygiene_checker.py")
TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "TXT": 16, "MX": 15, "NS": 2, "SRV": 33, "DS": 43, "CAA": 257, "SOA": 6}
ZONE = {
    ("bucket.sev.test", "CNAME"): ["forgotten-bucket.s3.amazonaws.com."],   # FAIL: claimable and gone
    ("oldcdn.sev.test", "CNAME"): ["d999gone.cloudfront.net."],              # WARN: dangling, provider verifies ownership
}
EXISTS = {"sev.test", "empty.test"}
LEGACY = "exit 2 (legacy: unreachable target)"


class Doh(BaseHTTPRequestHandler):
    delay = 0.0

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.delay:
            time.sleep(self.delay)
        q = parse_qs(urlparse(self.path).query)
        name, rtype = q["name"][0].rstrip("."), q["type"][0]
        known = name in EXISTS or any(k[0] == name for k in ZONE)
        answers = ZONE.get((name, rtype), []) if known else []
        body = json.dumps({"Status": 0 if known else 3, "AD": False, "Answer": [
            {"name": name + ".", "type": TYPES[rtype], "TTL": 60, "data": d} for d in answers]}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass


def serve(delay=0.0):
    handler = type("H", (Doh,), {"delay": delay})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d/" % srv.server_address[1]


def closed_url():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return "http://127.0.0.1:%d/dns-query" % port


def run(*args, env=None, timeout=120):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run([sys.executable, TOOL] + list(args), env=e, timeout=timeout, universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.doh = serve()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def go(self, *args, **kw):
        return run(*args, "--doh-url", self.doh, **kw)


# (arguments, exit code per --fail-on value)
SEVERITIES = {
    "info only": (["empty.test", "--subdomains", "nope", "--no-apex-checks"], {"high": 0, "medium": 0, "low": 1, "never": 0}),
    "warn only": (["sev.test", "--subdomains", "oldcdn", "--no-apex-checks"], {"high": 0, "medium": 1, "low": 1, "never": 0}),
    "fail": (["sev.test", "--subdomains", "bucket", "--no-apex-checks"], {"high": 1, "medium": 1, "low": 1, "never": 0}),
}


class TestFailOn(Base):
    def test_severity_of_the_fixtures(self):
        # the findings the matrix relies on really have these levels
        for name, level in (("info only", "INFO"), ("warn only", "WARN"), ("fail", "FAIL")):
            rc, out, err = self.go(*SEVERITIES[name][0], "--json", "--fail-on", "never")
            levels = {f["level"] for f in json.loads(out)["results"][SEVERITIES[name][0][0]]}
            self.assertEqual(levels, {level}, (name, levels))

    def test_every_value_on_every_severity(self):
        for name, (args, want) in SEVERITIES.items():
            for value, code in want.items():
                rc, out, err = self.go(*args, "--fail-on", value)
                self.assertEqual(rc, code, "%s --fail-on %s: %s%s" % (name, value, out, err))

    def test_default_is_high_which_is_the_old_behaviour(self):
        # before 2.1.0: exit 1 on a FAIL finding only, WARN and INFO exit 0
        for name, (args, want) in SEVERITIES.items():
            self.assertEqual(self.go(*args)[0], want["high"], name)
            self.assertEqual(self.go(*args)[0], self.go(*args, "--fail-on", "high")[0], name)

    def test_json_exit_code_follows_fail_on(self):
        args = SEVERITIES["warn only"][0]
        self.assertEqual(json.loads(self.go(*args, "--json", "--fail-on", "medium")[1])["exit_code"], 1)
        self.assertEqual(json.loads(self.go(*args, "--json", "--fail-on", "high")[1])["exit_code"], 0)

    def test_discovery_notes_are_not_findings(self):
        # --fail-on low with a zone file that is read fine: the "N subdomain name(s) discovered" INFO note alone is exit 0
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            zone = os.path.join(d, "z.zone")
            with open(zone, "w") as f:
                f.write("$ORIGIN empty.test.\nhost1 IN A 192.0.2.1\n")
            rc, out, err = self.go("empty.test", "--subdomains", "nope", "--no-apex-checks", "--zone-file", zone,
                                   "--fail-on", "medium")
            self.assertEqual(rc, 0, out + err)
            self.assertIn("zone file: 1 subdomain name(s) discovered", out)

    def test_never_keeps_legacy_2_for_an_unreachable_resolver(self):
        rc, out, err = run("empty.test", "--subdomains", "www", "--doh-url", closed_url(), "--fail-on", "never")
        self.assertEqual(rc, 2, out + err)

    def test_bad_value_is_a_usage_error_with_suggestion(self):
        rc, out, err = self.go("empty.test", "--fail-on", "hihg")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("dns-hygiene-checker: error: invalid value 'hihg' for --fail-on (did you mean 'high'?", err)


class TestTimeout(Base):
    def test_default_and_help(self):
        rc, out, err = run("--help")
        self.assertIn("--timeout SECONDS", out)
        self.assertIn("(default 10)", " ".join(out.split()))

    def test_bad_values(self):
        for bad in ("0", "-1", "abc", "nan"):
            rc, out, err = self.go("empty.test", "--timeout", bad)
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn("dns-hygiene-checker: error: --timeout: must be a number of seconds above 0", err)

    def test_timeout_limits_each_doh_request(self):
        srv, url = serve(delay=3.0)
        try:
            t0 = time.time()
            rc, out, err = run("empty.test", "--subdomains", "www", "--no-apex-checks", "--doh-url", url,
                               "--timeout", "0.3", "--json")
            elapsed = time.time() - t0
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(rc, 2, out + err)
        self.assertIn(LEGACY, err)
        msgs = " ".join(f["message"] for f in json.loads(out)["results"]["empty.test"])
        self.assertIn("timed out", msgs)
        # every request would take 3 s: the run is over after a few 0.3 s waits, not after 3 s per request
        self.assertLess(elapsed, 3.0, "took %.1f s" % elapsed)

    def test_a_larger_timeout_lets_a_slow_answer_through(self):
        srv, url = serve(delay=0.6)
        try:
            rc, out, err = run("empty.test", "--subdomains", "nope", "--no-apex-checks", "--doh-url", url,
                               "--timeout", "10")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(rc, 0, out + err)

    def test_timeout_limits_discovery_requests_when_given(self):
        srv, url = serve(delay=3.0)  # plays crt.sh and Cert Spotter: answers late
        try:
            t0 = time.time()
            rc, out, err = self.go("empty.test", "--subdomains", "nope", "--no-apex-checks", "--ct",
                                   "--ct-url", url, "--certspotter-url", url, "--timeout", "0.3", "--json")
            elapsed = time.time() - t0
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(rc, 2, out + err)
        self.assertIn("CT discovery", " ".join(f["message"] for f in json.loads(out)["results"]["empty.test"]))
        self.assertLess(elapsed, 3.0, "took %.1f s" % elapsed)


class TestErrorsAndHelp(Base):
    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = run()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: dns-hygiene-checker", err)
        self.assertIn("Exit codes:", err)

    def test_missing_domain_prints_help_and_names_it(self):
        rc, out, err = run("--json")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: dns-hygiene-checker", err)
        self.assertIn("dns-hygiene-checker: error: missing required argument: domain", err)

    def test_option_typo_suggests_the_option(self):
        rc, out, err = run("example.test", "--fail-o", "high")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("dns-hygiene-checker: error: unknown option --fail-o (did you mean --fail-on?", err)

    def test_abbreviations_are_not_accepted(self):
        rc, out, err = run("example.test", "--sub", "www")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("dns-hygiene-checker: error: unknown option --sub (did you mean --subdomains?", err)

    def test_usage_error_from_tool_code_uses_the_error_style(self):
        rc, out, err = run("example.test", "--only-discovered")
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "dns-hygiene-checker: error: --only-discovered needs a source of names "
                              "(add --ct, --zone-file or --cloudflare)\n")

    def test_unexpected_error_is_one_line_and_exit_3(self):
        rc, out, err = run("example.test", env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith("dns-hygiene-checker: error: unexpected RuntimeError: "), err)

    def test_legacy_line_only_with_exit_2(self):
        rc, out, err = run("empty.test", "--subdomains", "www", "--doh-url", closed_url())
        self.assertEqual(rc, 2)
        self.assertEqual([l for l in err.splitlines() if "legacy" in l], [LEGACY])
        rc, out, err = self.go(*SEVERITIES["fail"][0])
        self.assertEqual(rc, 1)
        self.assertNotIn("legacy", err)
        rc, out, err = self.go(*SEVERITIES["info only"][0])
        self.assertEqual(rc, 0)
        self.assertNotIn("legacy", err)

    def test_findings_beat_the_legacy_2_and_print_no_legacy_line(self):
        rc, out, err = self.go(*SEVERITIES["fail"][0], "--zone-file", os.path.join(HERE, "no-such.zone"))
        self.assertEqual(rc, 1, out + err)
        self.assertNotIn("legacy", err)

    def test_help_is_at_most_80_columns_wide(self):
        for cols in ("200", "80", "40"):
            rc, out, err = run("--help", env={"COLUMNS": cols, "NO_COLOR": "1"})
            self.assertEqual(rc, 0)
            self.assertLessEqual(max(len(l) for l in out.splitlines()), 80, cols)

    def test_help_has_the_standard_layout(self):
        rc, out, err = run("--help")
        paras = out.split("\n\n")
        self.assertEqual(paras[1], "Find dangling DNS records and other DNS hygiene problems.")
        for title in ("Target:", "Output:", "Failing:", "Network:", "Examples:", "Exit codes:"):
            self.assertIn("\n" + title + "\n", out)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("  $ dns-hygiene-checker ")]), 4)
        for needle in ("FAIL = high", "WARN = medium", "INFO =", "(default high)"):
            self.assertIn(needle, " ".join(out.split()))
        for code in "0123":
            self.assertRegex(out, r"(?m)^  %s  \S" % code)

    def test_help_is_short(self):
        # the old ~50-line description before the first option is gone: the summary is the only text before the groups
        rc, out, err = run("--help")
        paras = out.split("\n\n")
        self.assertEqual(paras[1], "Find dangling DNS records and other DNS hygiene problems.")
        self.assertRegex(paras[2], r"^(options|optional arguments):\n")  # (the title differs across Pythons)


if __name__ == "__main__":
    unittest.main()
