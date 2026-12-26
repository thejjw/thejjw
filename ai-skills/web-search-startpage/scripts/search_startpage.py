"""Search Startpage public web results and emit a JSON array."""

import argparse
import json
import re
from html.parser import HTMLParser
from time import monotonic
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

ORIGIN = "https://www.startpage.com"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Origin": ORIGIN,
    "Referer": ORIGIN + "/",
}


class Page(HTMLParser):
    """Extract the form token, result headings and following descriptions."""

    def __init__(self, html):
        super().__init__()
        self.token = ""
        self.rows = []
        self.row = None
        self.in_link = False
        self.field = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        """Ignore CSS hashes and accept any attribute order."""
        attrs = dict(attrs)
        classes = (attrs.get("class") or "").split()
        if tag == "input" and attrs.get("name") == "sc":
            self.token = attrs.get("value") or ""
        elif tag == "a" and {"result-title", "result-link"}.issubset(classes):
            link = attrs.get("href") or ""
            url = urlsplit(link)
            self.row = None
            if url.scheme in ("http", "https") and url.hostname:
                self.row = {"title": "", "link": link, "snippet": ""}
            self.in_link = True
            self.field = None
        elif self.row and tag == "h2" and self.in_link:
            self.field = "title"
        elif self.row and tag == "p" and "description" in classes and not self.in_link:
            self.field = "snippet"

    def handle_data(self, data):
        """Collect visible text inside the active heading or paragraph."""
        if self.field:
            self.row[self.field] += data

    def handle_endtag(self, tag):
        """Update the latest result in place when its optional snippet arrives."""
        if tag == "a":
            self.in_link = False
        if (tag, self.field) in (("h2", "title"), ("p", "snippet")):
            self.row[self.field] = " ".join(self.row[self.field].split())
            if self.field == "title" and self.row["title"]:
                self.rows.append(self.row)
            else:
                self.row = None
            self.field = None


def fetch(fields=None):
    """GET the home page or POST form data to the fixed search endpoint."""
    data = None if fields is None else urlencode(fields).encode("ascii")
    url = ORIGIN + ("/" if data is None else "/sp/search")
    with urlopen(Request(url, data=data, headers=HEADERS), timeout=20) as response:
        html = response.read().decode("utf-8", errors="replace")
    challenge = re.search(r'/sp/captcha|(?:id|class)=["\'][^"\']*captcha', html, re.I)
    verification = re.search(r'verify you are human|human verification|security check', html, re.I)
    if challenge or "anubis_challenge" in html or (verification and "result-title" not in html):
        raise ValueError("Startpage verification required. Stop and back off.")
    return html


def search(query, page=1, pages=1):
    """Reuse the form token in memory for up to 30 minutes across requested pages."""
    if page < 1 or pages < 1:
        raise ValueError("Page and page count must be positive.")
    token = None
    rows = []
    for number in range(page, page + pages):
        if token is None or monotonic() >= expires:
            token = Page(fetch()).token
            if not token:
                raise ValueError("Startpage home page is missing the sc token.")
            expires = monotonic() + 1800
        fields = dict(query=query, cat="web", t="device", sc=token, abp=1, abd=1, abe=1)
        if number > 1:
            fields.update(page=number, segment="organic", lui="english", language="english",
                          qsr="all", qadf="moderate", with_date="")
        html = fetch(fields)
        results = Page(html).rows
        # Some responses contain a second form as literal JSON. Never execute page scripts.
        redirect = re.search(r"\bvar\s+data\s*=\s*(?=\{)", html)
        if not results and redirect:
            form, _ = json.JSONDecoder().raw_decode(html, redirect.end())
            if not form.get("sgt") or not form.get("segment"):
                raise ValueError("Unexpected Startpage interstitial form.")
            html = fetch(form)
            results = Page(html).rows
        if not results:
            if re.search(r'<[^>]+(?:class|id)=["\'][^"\']*\bno-results\b', html, re.I):
                break
            raise ValueError("No Startpage results parsed. Check page markup or blocking.")
        rows.extend(results)
    return rows


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("query")
    cli.add_argument("--page", type=int, default=1, help="First page (default 1)")
    cli.add_argument("--pages", type=int, default=1, help="Number of pages (default 1)")
    args = cli.parse_args()
    try:
        print(json.dumps(search(args.query, args.page, args.pages)))
    except (OSError, ValueError) as error:
        cli.exit(1, f"Startpage search failed: {error}\n")
