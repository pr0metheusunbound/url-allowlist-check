import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_allowlist as app


def run(*argv, stdin=""):
    output = io.StringIO()
    with patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        code = app.main(list(argv))
    return code, output.getvalue()


class Policy(unittest.TestCase):
    def check(self, url, expected, allowed=("shop.example",), subs=False):
        self.assertEqual(app.check_url(url, allowed, subs)[0], expected)

    def test_standard_ports(self):
        for url in ["https://shop.example/", "http://shop.example:80/", "https://shop.example:443/"]:
            self.check(url, "ALLOW")

    def test_case(self):
        self.check("HTTPS://SHOP.Example/", "ALLOW")

    def test_root_dot(self):
        self.check("https://shop.example./", "ALLOW")
        self.check("https://shop.example../", "INVALID")

    def test_other_host(self):
        self.check("https://other.invalid/", "DENY")

    def test_subdomain_option(self):
        self.check("https://docs.shop.example/", "DENY")
        self.check("https://docs.shop.example/", "ALLOW", subs=True)

    def test_multiple_domains(self):
        self.check("https://news.example/", "ALLOW", ["shop.example", " NEWS.EXAMPLE. "])

    def test_port_policy(self):
        self.check("https://shop.example:8443/", "DENY")
        self.check("http://shop.example:443/", "DENY")

    def test_invalid_ports(self):
        for port in ["0","65536","abc","","-1"]:
            self.check("https://shop.example:" + port, "INVALID")

    def test_unsupported_schemes(self):
        for url in ["ftp://shop.example/", "//shop.example", "shop.example", "https:///"]:
            self.check(url, "INVALID")

    def test_bad_domains(self):
        for domain in ["", " ", "shop..example", "shop.example/path", "shop.example:443",
                       "https://shop.example", "*.example", "127.0.0.1", "пример.рф", "a-.example"]:
            self.check("https://shop.example", "INVALID", ["shop.example", domain])

    def test_bad_input(self):
        for url in ["", "not a url", "https://[", "https://shop.example/ a", "https://shop.example/%",
                    "https://shop.example/\n", "https://shop.example/" + "a"*8192]:
            self.check(url, "INVALID")

    def test_credentials(self):
        self.check("https://name@shop.example/", "DENY")

    def test_empty_allowlist(self):
        self.check("https://shop.example", "INVALID", [])


class Demonstration(unittest.TestCase):
    def test_exact_counts(self):
        d = app.demo()
        self.assertEqual((len(d["rows"]), d["total"], d["differences"]), (7, 7, 5))
        self.assertEqual(sum(r["hostname_match"] for r in d["rows"]), 0)
        self.assertEqual([r["different"] for r in d["rows"]], [True]*4+[False,False,True])

    def test_positive_controls(self):
        d = app.demo()
        self.assertEqual(len(d["controls"]), 2)
        self.assertTrue(all(r["prefix_match"] and r["hostname_match"] for r in d["controls"]))

    def test_demo_stays_separate(self):
        for arg in [("--allow", "shop.example"), ("--url", "https://shop.example"),
                    ("--stdin",), ("--allow-subdomains",)]:
            self.assertEqual(run("--demo", *arg)[0], 2)

    def test_json(self):
        code, text = run("--demo","--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text)["status"], "DEMO")

    def test_text(self):
        self.assertIn("5 из 7", run("--demo")[1])


class CLI(unittest.TestCase):
    def test_codes(self):
        for url, code, result in [("https://shop.example",0,"ALLOW"),
                                  ("https://other.invalid",1,"DENY"),
                                  ("bad",2,"INVALID")]:
            exitcode, text = run("--allow","shop.example","--url",url,"--json")
            data = json.loads(text)
            self.assertEqual((exitcode,data["exit_code"],data["status"]),(code,code,result))

    def test_multiple_allows(self):
        code, _ = run("--allow","a.example","--allow"," b.example ","--url","https://b.example")
        self.assertEqual(code,0)

    def test_no_implicit_demo(self):
        for args in [(), ("--allow","shop.example"), ("--url","https://shop.example"),
                     ("--allow","shop.example","--url","")]:
            code,text = run(*args, "--json")
            self.assertEqual(code,2)
            self.assertEqual(json.loads(text)["status"],"INVALID")

    def test_no_echo(self):
        for url in ["https://shop.example/SECRET?q=SECRET#SECRET", "https://SECRET@shop.example/",
                    "https://SECRET.example/", "https://shop.example:SECRET/"]:
            for opt in [(), ("--json",)]:
                for mode, stdin in [(("--url",url),""), (("--stdin",),url+"\n")]:
                    _, text = run("--allow","shop.example",*mode,*opt,stdin=stdin)
                    self.assertNotIn("SECRET",text)

    def test_parser_does_not_echo(self):
        code,text=run("--allow","shop.example","--unknown=SECRET","--json")
        self.assertNotIn("SECRET",text)
        self.assertEqual(code,2)

    def test_stdin(self):
        self.assertEqual(run("--allow","shop.example","--stdin",stdin="https://shop.example/\r\n")[0],0)

    def test_stdin_rejects_multiple(self):
        for raw in ["", "\n", "https://shop.example/\nhttps://shop.example/\n"]:
            self.assertEqual(run("--allow","shop.example","--stdin",stdin=raw)[0],2)

    def test_offline(self):
        with patch("socket.getaddrinfo",side_effect=AssertionError), patch("socket.socket",side_effect=AssertionError):
            self.assertEqual(run("--allow","shop.example","--url","https://shop.example/")[0],0)
            self.assertEqual(run("--demo")[0],0)


if __name__ == "__main__":
    unittest.main()
