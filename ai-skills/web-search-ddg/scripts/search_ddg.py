"""Search public DuckDuckGo HTML and emit a JSON array."""

import argparse
import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen


def destination(href):
    """Unwrap DuckDuckGo redirects once, preserving the destination's own escapes."""
    if href.startswith("//"):
        href = "https:" + href
    url = urlsplit(href)
    if url.path == "/l/" and url.hostname in (None, "duckduckgo.com", "html.duckduckgo.com"):
        href = parse_qs(url.query).get("uddg", [""])[0]
        url = urlsplit(href)
    return href if url.scheme in ("http", "https") and url.hostname else ""


class Results(HTMLParser):
    """Collect text inside result anchors, including nested highlights."""

    def __init__(self):
        super().__init__()
        self.rows = []
        self.row = {}
        self.field = None

    def handle_starttag(self, tag, attrs):
        """Reset at block boundaries so an incomplete result cannot borrow a snippet."""
        attrs = dict(attrs)
        classes = (attrs.get("class") or "").split()
        if tag == "div" and "result" in classes:
            self.row = {}
            self.field = None
        if tag == "a":
            self.field = None
            if "result__a" in classes:
                self.row = {"link": destination(attrs.get("href") or ""), "title": ""}
                self.field = "title"
            elif "result__snippet" in classes and self.row:
                self.row["snippet"] = ""
                self.field = "snippet"

    def handle_data(self, data):
        """Keep decoded text only."""
        if self.field:
            self.row[self.field] += data

    def handle_endtag(self, tag):
        """Emit only complete results."""
        if tag == "a" and self.field:
            self.row[self.field] = " ".join(self.row[self.field].split())
            if self.field == "snippet":
                if all(self.row.values()):
                    self.rows.append(self.row)
                self.row = {}
            self.field = None


def parse_results(html):
    """Report blocked or unfamiliar pages separately from explicit no-match pages."""
    if re.search(r'anomaly-modal|challenge-form|id=["\']captcha|verify you are human', html, re.I):
        raise ValueError("DuckDuckGo verification required. Stop and back off.")
    parser = Results()
    parser.feed(html)
    parser.close()
    if not parser.rows and not re.search(r'<[^>]+(?:class|id)=["\'][^"\']*\bno-results\b', html, re.I):
        raise ValueError("No complete DuckDuckGo results. Check page markup or blocking.")
    return parser.rows


def search(query):
    """Fetch a single HTML results page without credentials."""
    url = "https://html.duckduckgo.com/html/?" + urlencode({"q": query})
    request = Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    with urlopen(request, timeout=20) as response:
        return parse_results(response.read().decode("utf-8", errors="replace"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("query")
    args = cli.parse_args()
    try:
        print(json.dumps(search(args.query)))
    except (OSError, ValueError) as error:
        cli.exit(1, f"DuckDuckGo search failed: {error}\n")
