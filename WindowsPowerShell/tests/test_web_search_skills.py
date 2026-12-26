"""Run offline with python -B WindowsPowerShell/tests/test_web_search_skills.py."""

import io
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


def load_script(name):
    """Load the standalone script directly without running the command line."""
    root = Path(__file__).resolve().parents[2] / "ai-skills"
    path = root / f"web-search-{name}" / "scripts" / f"search_{name}.py"
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ddg = load_script("ddg")
startpage = load_script("startpage")
HOME = b'<input value="fixture&amp;token" type="hidden" name="sc">'
RESULT = b"""
<a href="https://example.org" class="css-test result-link result-title">
<style>ignored</style><h2>A &amp; B</h2></a>
<style>ignored</style><p class="css-test description">one&nbsp; <b>two</b></p>
"""


class WebSearchTests(unittest.TestCase):
    """Check request construction, parsing and failures without network calls."""

    def test_ddg(self):
        """Decode attributes, nested text and the outer redirect only."""
        html = b"""
        <div class="result"><a class="result__a" href="https://skip.org">Skipped</a></div>
        <div class="result results_links">
        <a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fa%252Fb&amp;x=y"
           class="result__a">A &amp; <b>B</b></a>
        <a class="result__snippet">one&nbsp; <b>two</b></a></div>
        """
        with patch.object(ddg, "urlopen", return_value=io.BytesIO(html)) as request:
            rows = ddg.search("C++ & C")
        self.assertEqual(rows, [{"title": "A & B", "link": "https://example.org/a%2Fb", "snippet": "one two"}])
        url = request.call_args[0][0].full_url
        self.assertEqual(parse_qs(urlsplit(url).query), {"q": ["C++ & C"]})
        self.assertEqual(ddg.destination("https://example.org/?uddg=test"), "https://example.org/?uddg=test")
        self.assertFalse(ddg.destination("javascript:void(0)"))

    def test_ddg_failures(self):
        """Distinguish a challenge and markup drift from a genuine zero-result page."""
        for fixture in ('<form id="challenge-form">', "<style>.no-results{}</style>"):
            with self.assertRaises(ValueError):
                ddg.parse_results(fixture)
        self.assertEqual(ddg.parse_results('<div class="no-results">'), [])

    def test_startpage(self):
        """Reuse one token across two pages and submit the literal interstitial form once."""
        form = b'<script>var data = {"sgt":"abc+123", "segment":"organic"};</script>'
        responses = [io.BytesIO(data) for data in (HOME, form, RESULT, RESULT)]
        with patch.object(startpage, "urlopen", side_effect=responses) as request:
            rows = startpage.search("C++", pages=2)
        self.assertEqual(rows, [{"title": "A & B", "link": "https://example.org", "snippet": "one two"}] * 2)
        calls = [call[0][0] for call in request.call_args_list]
        self.assertEqual(calls[0].get_method(), "GET")
        fields = [parse_qs(call.data.decode()) for call in calls[1:]]
        self.assertEqual(fields[0]["sc"], ["fixture&token"])
        self.assertEqual(fields[1]["sgt"], ["abc+123"])
        self.assertEqual(fields[2]["page"], ["2"])
        self.assertEqual(fields[2]["query"], ["C++"])

    def test_startpage_verification(self):
        """Stop at a verification page before submitting the search form."""
        home = b'<script id="anubis_challenge" type="application/json">{}</script>'
        with patch.object(startpage, "urlopen", return_value=io.BytesIO(home)) as request:
            with self.assertRaisesRegex(ValueError, "verification required"):
                startpage.search("fixture")
            request.assert_called_once()

    def test_startpage_failures(self):
        """Fail closed on an absent token, CAPTCHA, broken interstitial or unknown page."""
        for fixture in ([b"missing"], [HOME, b'<form action="/sp/captcha">'],
                        [HOME, b"var data = {bad}"], [HOME, b"<html></html>"]):
            with patch.object(startpage, "urlopen", side_effect=map(io.BytesIO, fixture)):
                with self.assertRaises(ValueError):
                    startpage.search("fixture")


if __name__ == "__main__":
    unittest.main()
