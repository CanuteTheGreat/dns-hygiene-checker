"""The words and wiring of dns-hygiene-checker's own parser and options (the shared parser's are in test_errant_parser.py):
description, groups, every option's help, metavar and default, --timeout bookkeeping, the DoH and HTTP helpers.
No network: urlopen and the sockets are stubbed."""
import contextlib
import io
import os
import socket
import ssl
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import dns_hygiene_checker as dhc  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = dhc.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestParser(unittest.TestCase):
    def setUp(self):
        self.ap = dhc.build_parser()
        self.by = {a.dest: a for a in self.ap._actions}

    def test_description_and_groups(self):
        self.assertEqual(self.ap.description, "Find dangling DNS records and other DNS hygiene problems.")
        self.assertEqual([g.title for g in self.ap._action_groups][2:], ["Target", "Output", "Failing", "Network"])

    def test_metavars_and_help(self):
        want = {
            "domains": ("domain", "domain(s) to check, e.g. example.com"),
            "subdomains": ("LIST", "comma-separated list of subdomains to check instead of the built-in common list"),
            "ct": (None, "also check every subdomain found in Certificate Transparency logs (crt.sh, Cert Spotter)"),
            "zone_file": ("FILE", "also check every name in this BIND-style zone file"),
            "cloudflare": (None, "also check every record in the domain's Cloudflare zone (CLOUDFLARE_API_TOKEN)"),
            "only_discovered": (None, "skip the built-in/--subdomains list; check only discovered names"),
            "no_apex_checks": (None, "skip the MX/SRV/CAA/DNSSEC checks"),
            "json": (None, "print one JSON document instead of text"),
            "quiet": (None, "print nothing on stdout; the exit code (and errors on stderr) are the result"),
            "fail_on": ("{high,medium,low,never}",
                        "exit 1 when a finding (FAIL = high, WARN = medium, INFO = low) is at or above this severity; "
                        "never = always exit 0 for findings (default high)."),
            "doh_url": ("URL", "DNS-over-HTTPS JSON endpoint to query (default: %(default)s; e.g. https://dns.google/resolve)"),
            "timeout": ("SECONDS", "give up on a DNS-over-HTTPS request after SECONDS (default 10)"),
        }
        for dest, (metavar, text) in want.items():
            self.assertEqual((self.by[dest].metavar, self.by[dest].help), (metavar, text), dest)

    def test_defaults(self):
        d = self.ap.parse_args(["example.com"])
        self.assertEqual((d.fail_on, d.timeout, d.doh_url), ("high", 10.0, "https://cloudflare-dns.com/dns-query"))
        self.assertEqual((d.ct_url, d.certspotter_url, d.cloudflare_api),
                         ("https://crt.sh/", "https://api.certspotter.com/v1/issuances",
                          "https://api.cloudflare.com/client/v4"))
        self.assertEqual((d.ct, d.cloudflare, d.only_discovered, d.no_apex_checks, d.json, d.quiet),
                         (False,) * 6)
        self.assertEqual((d.subdomains, d.zone_file), (None, None))
        for dest in ("ct_url", "certspotter_url", "cloudflare_api"):
            self.assertEqual(self.by[dest].help, "==SUPPRESS==")
        self.assertEqual(self.by["domains"].nargs, "+")
        self.assertEqual(self.by["quiet"].option_strings, ["-q", "--quiet"])


class Reply(object):
    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestHttpHelpers(unittest.TestCase):
    def setUp(self):
        self.saved = (dhc.TIMEOUT, dhc.TIMEOUT_GIVEN, list(dhc.RESOLVER_FAILURES))
        del dhc.RESOLVER_FAILURES[:]

    def tearDown(self):
        dhc.TIMEOUT, dhc.TIMEOUT_GIVEN = self.saved[:2]
        dhc.RESOLVER_FAILURES[:] = self.saved[2]

    def test_dcap(self):
        dhc.TIMEOUT_GIVEN = None
        self.assertEqual(dhc._dcap(30), 30)
        dhc.TIMEOUT_GIVEN = 5
        self.assertEqual(dhc._dcap(30), 5)
        self.assertEqual(dhc._dcap(2), 2)

    def test_doh_query_uses_the_given_timeout_and_asks_for_json(self):
        dhc.TIMEOUT = 10.0
        with mock.patch.object(dhc.urllib.request, "urlopen", return_value=Reply(b'{"Status": 0}')) as uo:
            self.assertEqual(dhc.doh_query("a.example", "A", timeout=3), {"Status": 0})
            self.assertEqual(uo.call_args[1]["timeout"], 3)
            self.assertEqual(uo.call_args[0][0].get_header("Accept"), "application/dns-json")
            dhc.doh_query("a.example", "A")
            self.assertEqual(uo.call_args[1]["timeout"], 10.0)

    def test_doh_answer_that_is_not_an_object(self):
        with mock.patch.object(dhc.urllib.request, "urlopen", return_value=Reply(b"[1]")):
            self.assertIsNone(dhc.doh_query("a.example", "A"))
        self.assertEqual(dhc.RESOLVER_FAILURES, ["a.example/A: resolver answer is not a JSON object"])

    def test_http_json_sends_user_agent_and_caps_the_timeout(self):
        dhc.TIMEOUT_GIVEN = 4
        with mock.patch.object(dhc.urllib.request, "urlopen", return_value=Reply(b'{"a": 1}')) as uo:
            self.assertEqual(dhc._http_json("https://x.example/", headers={"X-Key": "k"}, timeout=60), {"a": 1})
        self.assertEqual(uo.call_args[1]["timeout"], 4)
        req = uo.call_args[0][0]
        self.assertEqual(req.get_header("User-agent"), "dns-hygiene-checker/%s" % dhc.__version__)
        self.assertEqual(req.get_header("Accept"), "application/json")
        self.assertEqual(req.get_header("X-key"), "k")


class FakeTls(object):
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.recvs = 0
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        self.recvs += 1
        if not self.chunks:
            return b""
        c = self.chunks.pop(0)
        if isinstance(c, Exception):
            raise c
        return c


class TestHttpClaimCheck(unittest.TestCase):
    HOST = "gone.herokuapp.com"

    def check(self, chunks, host=None):
        tls = FakeTls(chunks)
        ctx = mock.MagicMock()
        ctx.wrap_socket.return_value = tls
        with mock.patch.object(dhc.ssl, "create_default_context", return_value=ctx), \
                mock.patch.object(dhc.socket, "create_connection", return_value=object()):
            res = dhc.http_claim_check(host or self.HOST, ["192.0.2.1"])
        return res, tls, ctx

    def test_sni_and_host_header_are_the_platform_name(self):
        res, tls, ctx = self.check([b"HTTP/1.1 404 Not Found\r\n\r\nNo such app"])
        self.assertEqual(ctx.wrap_socket.call_args[1], {"server_hostname": self.HOST})
        self.assertIn(b"Host: gone.herokuapp.com\r\n", tls.sent)
        self.assertEqual(res, (True, 'HTTP 404 with unclaimed-resource fingerprint ("no such app") on %s' % self.HOST))

    def test_reads_at_most_16384_bytes(self):
        first = b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * (4096 - 19)
        res, tls, _ = self.check([first] + [b"y" * 4096] * 10)
        self.assertEqual(tls.recvs, 4)
        self.assertEqual(res, (False, "HTTP 200, no unclaimed-resource fingerprint on %s" % self.HOST))

    def test_a_close_without_close_notify_keeps_what_was_read(self):
        res, _, _ = self.check([b"HTTP/1.1 404 Not Found\r\n\r\nNo such app", ssl.SSLError("eof")])
        self.assertTrue(res[0])

    def test_the_body_starts_after_the_first_blank_line(self):
        res, _, _ = self.check([b"HTTP/1.1 404 Not Found\r\n\r\nno such app\r\n\r\nfooter"])
        self.assertTrue(res[0])

    def test_a_status_line_with_two_spaces_is_inconclusive(self):
        res, _, _ = self.check([b"HTTP/1.1  404 Not Found\r\n\r\nNo such app"])
        self.assertEqual(res, (None, None))


class TestTimeoutGiven(unittest.TestCase):
    def setUp(self):
        self.saved = (dhc.TIMEOUT, dhc.TIMEOUT_GIVEN, dhc.DOH_URL, dhc.CT_URL, dhc.CERTSPOTTER_URL, dhc.CLOUDFLARE_API)

    def tearDown(self):
        (dhc.TIMEOUT, dhc.TIMEOUT_GIVEN, dhc.DOH_URL, dhc.CT_URL, dhc.CERTSPOTTER_URL, dhc.CLOUDFLARE_API) = self.saved

    def given(self, argv, sys_argv=None):
        with mock.patch.object(dhc, "audit", return_value=[]), mock.patch.object(sys, "argv", sys_argv or ["x"]):
            run(argv)
        return dhc.TIMEOUT_GIVEN

    def test_only_an_explicit_timeout_counts(self):
        self.assertIsNone(self.given(["example.com", "-q"]))
        self.assertEqual(self.given(["example.com", "-q", "--timeout", "5"]), 5)
        self.assertEqual(self.given(["example.com", "-q", "--timeout=6"]), 6)

    def test_argv_none_reads_sys_argv_from_the_second_item(self):
        with mock.patch.object(dhc, "audit", return_value=[]), \
                mock.patch.object(sys, "argv", ["prog", "--timeout", "7", "example.com", "-q"]):
            self.assertEqual(dhc.main(None), 0)
        self.assertEqual(dhc.TIMEOUT_GIVEN, 7)


if __name__ == "__main__":
    unittest.main()
