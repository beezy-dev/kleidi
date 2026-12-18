#!/usr/bin/env python3
"""Unit and accessibility structure tests for https://kleidi.beezy.dev docs site."""

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import unittest

SITE_DIR = Path(__file__).parent.resolve()
HTML_PAGES = [
    SITE_DIR / "index.html",
    SITE_DIR / "v2" / "index.html",
    SITE_DIR / "v1" / "index.html",
    SITE_DIR / "packages" / "index.html",
]


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.html_lang = None
        self.in_title = False
        self.titles = []
        self.current_title = []
        self.main_count = 0
        self.h1_count = 0
        self.heading_levels = []
        self.nav_labels = []
        self.aria_currents = []
        self.local_refs = []
        self.tables = []
        self._cur_table = None
        self.a11y_pressed = None

    def handle_starttag(self, tag, attrs):
        am = dict(attrs)
        if tag == "html":
            self.html_lang = am.get("lang")
        elif tag == "title":
            self.in_title = True
            self.current_title = []
        elif tag == "main":
            self.main_count += 1
        elif tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            lvl = int(tag[1])
            self.heading_levels.append(lvl)
            if lvl == 1:
                self.h1_count += 1
        elif tag == "nav":
            self.nav_labels.append(am.get("aria-label", ""))
        elif tag == "a":
            href = am.get("href", "")
            if am.get("aria-current") == "page":
                self.aria_currents.append(href)
            self._record_ref(href)
        elif tag == "link":
            self._record_ref(am.get("href", ""))
        elif tag == "script":
            self._record_ref(am.get("src", ""))
        elif tag == "button" and am.get("id") == "a11y-badge":
            self.a11y_pressed = am.get("aria-pressed")
        elif tag == "table":
            self._cur_table = {"caption": False, "th_scope": 0, "td_total": 0, "td_label": 0}
        elif self._cur_table is not None:
            if tag == "caption":
                self._cur_table["caption"] = True
            elif tag == "th" and am.get("scope") in {"col", "row", "colgroup", "rowgroup"}:
                self._cur_table["th_scope"] += 1
            elif tag == "td":
                self._cur_table["td_total"] += 1
                if am.get("data-label"):
                    self._cur_table["td_label"] += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
            self.titles.append("".join(self.current_title).strip())
        elif tag == "table" and self._cur_table is not None:
            self.tables.append(self._cur_table)
            self._cur_table = None

    def handle_data(self, data):
        if self.in_title:
            self.current_title.append(data)

    def _record_ref(self, ref):
        if not ref or ref.startswith(("#", "http://", "https://", "mailto:")):
            return
        self.local_refs.append(ref.split("#", 1)[0])


class TestKleidiDocsSite(unittest.TestCase):
    def test_core_assets_exist(self):
        required = [
            SITE_DIR / ".nojekyll",
            SITE_DIR / "CNAME",
            SITE_DIR / "images" / "favicon.png",
            SITE_DIR / "assets" / "style.css",
            SITE_DIR / "assets" / "site.js",
            *HTML_PAGES,
        ]
        for path in required:
            self.assertTrue(path.exists(), f"Missing required site file: {path}")
        self.assertEqual((SITE_DIR / "CNAME").read_text(encoding="utf-8").strip(), "kleidi.beezy.dev")
        self.assertGreater((SITE_DIR / "images" / "favicon.png").stat().st_size, 0)

    def test_html_semantics_accessibility_and_links(self):
        seen_titles = set()
        for page in HTML_PAGES:
            parser = _PageParser()
            parser.feed(page.read_text(encoding="utf-8"))

            self.assertEqual(parser.html_lang, "en", f"{page}: missing lang='en'")
            self.assertEqual(len(parser.titles), 1, f"{page}: expected single <title>")
            title = parser.titles[0]
            self.assertTrue(title, f"{page}: empty <title>")
            self.assertNotIn(title, seen_titles, f"Duplicate <title>: {title}")
            seen_titles.add(title)

            self.assertEqual(parser.main_count, 1, f"{page}: expected exactly 1 <main>")
            self.assertEqual(parser.h1_count, 1, f"{page}: expected exactly 1 <h1>")
            self.assertEqual(parser.a11y_pressed, "false", f"{page}: missing #a11y-badge toggle")
            self.assertTrue(any(lbl == "Primary" for lbl in parser.nav_labels), f"{page}: missing Primary nav label")
            self.assertGreaterEqual(len(parser.aria_currents), 1, f"{page}: missing aria-current='page'")

            prev = 0
            for lvl in parser.heading_levels:
                if prev > 0:
                    self.assertLessEqual(lvl, prev + 1, f"{page}: skipped heading level {prev} -> {lvl}")
                prev = lvl

            for tbl in parser.tables:
                self.assertTrue(tbl["caption"], f"{page}: table missing <caption>")
                self.assertGreater(tbl["th_scope"], 0, f"{page}: table missing <th scope=...>")
                self.assertEqual(tbl["td_total"], tbl["td_label"], f"{page}: table <td> missing data-label")

            for rel in parser.local_refs:
                target = Path(os.path.normpath(page.parent / rel))
                self.assertTrue(target.exists(), f"{page}: broken local ref {rel} -> {target}")

    def test_v1_v2_and_repo_content(self):
        root_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
        v2_html = (SITE_DIR / "v2" / "index.html").read_text(encoding="utf-8")
        v1_html = (SITE_DIR / "v1" / "index.html").read_text(encoding="utf-8")
        pkg_html = (SITE_DIR / "packages" / "index.html").read_text(encoding="utf-8")

        self.assertIn("https://kleidi.beezy.dev/apt", root_html)
        self.assertIn("https://kleidi.beezy.dev/rpm/$basearch", root_html)
        self.assertIn("https://kleidi.beezy.dev/gpg.asc", root_html)

        for token in ["core.Provider", "tpm2", "hvault", "softhsm", "kleidi.crypto.v1", "approle", "65532:65532"]:
            self.assertIn(token, v2_html, f"v2 docs missing {token}")

        for token in ["release-1.3", "v1.3.0", "Maintenance Track", "vault-v1.3.0", "hsm-v1.3.0"]:
            self.assertIn(token, v1_html, f"v1 docs missing {token}")

        for token in ["kleidi.sources", "kleidi.repo", "repo_gpgcheck=1", "cosign verify-blob", "InRelease"]:
            self.assertIn(token, pkg_html, f"packages docs missing {token}")

    def test_css_theme_and_accessibility_rules(self):
        css = (SITE_DIR / "assets" / "style.css").read_text(encoding="utf-8")
        for token in [
            "#874bfd",
            "#d62e6e",
            "#43bf6d",
            "a11y-high-contrast",
            "forced-colors: active",
            "prefers-reduced-motion",
            "pointer: coarse",
            "@container (width < 560px)",
        ]:
            self.assertIn(token, css, f"style.css missing {token}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
