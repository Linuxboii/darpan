import csv
import io
import json
import os
import unittest
from datetime import datetime, timezone
from unittest import mock

from darpan import cli, ct, dns

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "crtsh_example.json")
NOW = datetime(2026, 11, 27, tzinfo=timezone.utc)


def load_fixture():
    with open(FIXTURE, encoding="utf-8") as fh:
        return json.load(fh)


class NormalizeTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(ct.normalize_name("  WWW.Example.COM. "), ("www.example.com", False))

    def test_wildcard(self):
        self.assertEqual(ct.normalize_name("*.api.example.com"), ("api.example.com", True))

    def test_rejects_garbage(self):
        for raw in ("admin@example.com", "foo*.example.com", "", "a b.example.com", "-bad.example.com", "x" * 64 + ".com"):
            self.assertIsNone(ct.normalize_name(raw), raw)

    def test_idn_to_punycode(self):
        self.assertEqual(ct.normalize_name("bücher.example.com"), ("xn--bcher-kva.example.com", False))

    def test_normalize_domain(self):
        self.assertEqual(ct.normalize_domain("https://Example.com/"), "example.com")
        self.assertEqual(ct.normalize_domain("*.example.com"), "example.com")
        with self.assertRaises(ValueError):
            ct.normalize_domain("localhost")

    def test_scope(self):
        self.assertTrue(ct.in_scope("a.example.com", "example.com"))
        self.assertTrue(ct.in_scope("example.com", "example.com"))
        self.assertFalse(ct.in_scope("notexample.com", "example.com"))
        self.assertFalse(ct.in_scope("example.com.evil.net", "example.com"))


class ParseEntriesTests(unittest.TestCase):
    def setUp(self):
        self.records = ct.parse_entries(load_fixture(), "example.com", now=NOW)

    def test_names_deduped_and_scoped(self):
        self.assertEqual(
            ct.sort_names(self.records),
            [
                "example.com",
                "api.example.com",
                "cdn.example.com",
                "mail.example.com",
                "dev.staging.example.com",
                "www.example.com",
                "xn--bcher-kva.example.com",
            ],
        )

    def test_wildcard_flags(self):
        self.assertTrue(self.records["cdn.example.com"].wildcard_only)
        api = self.records["api.example.com"]
        self.assertTrue(api.seen_wildcard and api.seen_plain)
        self.assertFalse(api.wildcard_only)
        self.assertFalse(self.records["www.example.com"].seen_wildcard)

    def test_dates_and_counts(self):
        www = self.records["www.example.com"]
        self.assertEqual(www.first_seen, "2025-03-01")
        self.assertEqual(www.last_seen, "2026-11-30")
        self.assertEqual(www.cert_ids, {9001001, 9001002})
        self.assertEqual(www.issuers, {"Let's Encrypt (R3)"})

    def test_current_only_drops_expired(self):
        recs = ct.parse_entries(load_fixture(), "example.com", current_only=True, now=NOW)
        self.assertNotIn("mail.example.com", recs)
        self.assertEqual(recs["www.example.com"].cert_ids, {9001002})

    def test_bad_input(self):
        with self.assertRaises(ct.CTError):
            ct.parse_entries({"error": "x"}, "example.com")
        self.assertEqual(ct.parse_entries([None, 3, {}], "example.com"), {})

    def test_url(self):
        url = ct.build_url("example.com", current_only=True)
        self.assertIn("q=%25.example.com", url)
        self.assertIn("output=json", url)
        self.assertIn("exclude=expired", url)


class DnsTests(unittest.TestCase):
    def fake_resolver(self, table):
        def resolver(name):
            if name in table:
                return table[name]
            if name.startswith("sd-") and name.endswith(".cdn.example.com"):
                return ["192.0.2.50"]
            return []
        return resolver

    def test_wildcard_detection_and_classify(self):
        table = {
            "img.cdn.example.com": ["192.0.2.50"],
            "www.example.com": ["192.0.2.10"],
            "real.cdn.example.com": ["192.0.2.77"],
        }
        resolver = self.fake_resolver(table)
        wmap = dns.probe_wildcards({"example.com", "cdn.example.com"}, resolver=resolver)
        self.assertEqual(wmap, {"cdn.example.com": {"192.0.2.50"}})
        self.assertEqual(dns.classify("img.cdn.example.com", table["img.cdn.example.com"], wmap), dns.STATUS_WILDCARD)
        self.assertEqual(dns.classify("real.cdn.example.com", table["real.cdn.example.com"], wmap), dns.STATUS_RESOLVED)
        self.assertEqual(dns.classify("www.example.com", table["www.example.com"], wmap), dns.STATUS_RESOLVED)
        self.assertEqual(dns.classify("gone.example.com", [], wmap), dns.STATUS_UNRESOLVED)

    def test_resolve_many(self):
        out = dns.resolve_many(["a", "b"], threads=2, resolver=lambda n: [n + "-ip"])
        self.assertEqual(out, {"a": ["a-ip"], "b": ["b-ip"]})


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", io.StringIO()):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_txt_from_input(self):
        code, out = self.run_cli("example.com", "-i", FIXTURE, "--no-wildcards")
        self.assertEqual(code, 0)
        names = out.split()
        self.assertIn("www.example.com", names)
        self.assertNotIn("cdn.example.com", names)

    def test_json_output(self):
        code, out = self.run_cli("example.com", "-i", FIXTURE, "--json")
        doc = json.loads(out)
        self.assertEqual(doc["domain"], "example.com")
        self.assertEqual(doc["count"], 7)
        api = next(r for r in doc["results"] if r["name"] == "api.example.com")
        self.assertTrue(api["wildcard_cert"])
        self.assertEqual(api["cert_count"], 1)

    def test_csv_output(self):
        code, out = self.run_cli("example.com", "-i", FIXTURE, "-f", "csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual(len(rows), 7)
        cdn = next(r for r in rows if r["name"] == "cdn.example.com")
        self.assertEqual(cdn["wildcard_only"], "yes")

    def test_no_results_exit_code(self):
        code, out = self.run_cli("other.org", "-i", FIXTURE)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_invalid_domain(self):
        code, _ = self.run_cli("not a domain", "-i", FIXTURE)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
