#!/usr/bin/env python3
"""Unit and accessibility structure tests for https://kleidi.beezy.dev docs site."""

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

SITE_DIR = Path(__file__).parent.resolve()
HTML_PAGES = [
    SITE_DIR / "index.html",
    SITE_DIR / "v2" / "index.html",
    SITE_DIR / "v1" / "index.html",
    SITE_DIR / "roadmap" / "index.html",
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
        self._in_primary_nav = False
        self._in_nav_link = False
        self._nav_link_text = []
        self.primary_nav_links = []
        self.aria_currents = []
        self.local_refs = []
        self.imgs = []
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
            label = am.get("aria-label", "")
            self.nav_labels.append(label)
            if label == "Primary":
                self._in_primary_nav = True
        elif tag == "a":
            href = am.get("href", "")
            if am.get("aria-current") == "page":
                self.aria_currents.append(href)
            if self._in_primary_nav:
                self._in_nav_link = True
                self._nav_link_text = []
            self._record_ref(href)
        elif tag == "img":
            self.imgs.append({"src": am.get("src", ""), "alt": am.get("alt")})
            self._record_ref(am.get("src", ""))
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
        elif tag == "a" and self._in_nav_link:
            self._in_nav_link = False
            self.primary_nav_links.append("".join(self._nav_link_text).strip())
        elif tag == "nav" and self._in_primary_nav:
            self._in_primary_nav = False
        elif tag == "table" and self._cur_table is not None:
            self.tables.append(self._cur_table)
            self._cur_table = None

    def handle_data(self, data):
        if self.in_title:
            self.current_title.append(data)
        if self._in_nav_link:
            self._nav_link_text.append(data)

    def _record_ref(self, ref):
        if not ref or ref.startswith(("#", "http://", "https://", "mailto:")):
            return
        self.local_refs.append(ref.split("#", 1)[0].split("?", 1)[0])


class TestKleidiDocsSite(unittest.TestCase):
    def test_core_assets_exist(self):
        required = [
            SITE_DIR / ".nojekyll",
            SITE_DIR / "CNAME",
            SITE_DIR / "images" / "favicon.png",
            SITE_DIR / "images" / "arch-v2-overview.svg",
            SITE_DIR / "images" / "arch-v2-tpm2-ha.svg",
            SITE_DIR / "v2" / "NOTICE.txt",
            SITE_DIR / "v1" / "NOTICE.txt",
            SITE_DIR / "assets" / "style.css",
            SITE_DIR / "assets" / "site.js",
            *HTML_PAGES,
        ]
        for path in required:
            self.assertTrue(path.exists(), f"Missing required site file: {path}")
        self.assertEqual((SITE_DIR / "CNAME").read_text(encoding="utf-8").strip(), "kleidi.beezy.dev")
        self.assertGreater((SITE_DIR / "images" / "favicon.png").stat().st_size, 0)
        for svg in [SITE_DIR / "images" / "arch-v2-overview.svg", SITE_DIR / "images" / "arch-v2-tpm2-ha.svg"]:
            self.assertGreater(svg.stat().st_size, 0)
            root = ET.parse(svg).getroot()
            self.assertTrue(root.tag.endswith("svg"), f"{svg}: root element is not <svg>")
        for notice in [SITE_DIR / "v2" / "NOTICE.txt", SITE_DIR / "v1" / "NOTICE.txt"]:
            self.assertGreater(notice.stat().st_size, 0)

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
            for nav_item in ("v1.x Docs", "Roadmap", "Packages"):
                self.assertIn(nav_item, parser.primary_nav_links, f"{page}: missing nav link {nav_item}")
            idx_v1 = parser.primary_nav_links.index("v1.x Docs")
            idx_rm = parser.primary_nav_links.index("Roadmap")
            idx_pkg = parser.primary_nav_links.index("Packages")
            self.assertTrue(idx_v1 < idx_rm < idx_pkg, f"{page}: expected Roadmap between v1.x Docs and Packages, got {parser.primary_nav_links}")
            for img in parser.imgs:
                self.assertIsNotNone(img["alt"], f"{page}: <img> missing alt attribute: {img['src']}")
                self.assertTrue(img["alt"].strip(), f"{page}: <img> has empty alt text: {img['src']}")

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

        for token in ["core.Provider", "tpm2", "hvault", "softhsm", "kleidi.crypto.v1", "approle", "65532:65532", "arch-v2-overview.svg", "arch-v2-tpm2-ha.svg", "What's New", "Limitations", "Bugs", "NOTICE.txt"]:
            self.assertIn(token, v2_html, f"v2 docs missing {token}")

        for token in ["release-1.3", "v1.3.0", "Maintenance Track", "vault-v1.3.0", "hsm-v1.3.0", "What's New", "Limitations", "Bugs", "NOTICE.txt"]:
            self.assertIn(token, v1_html, f"v1 docs missing {token}")

        roadmap_html = (SITE_DIR / "roadmap" / "index.html").read_text(encoding="utf-8")
        for token in ["v2.1", "v2.2", "AWS KMS", "Azure Key Vault", "Google Cloud KMS", "TPM2_PolicyAuthorize"]:
            self.assertIn(token, roadmap_html, f"roadmap docs missing {token}")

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
            "max-inline-size: min(100%, 106rem)",
            "overflow: clip",
            ".arch-figure img",
        ]:
            self.assertIn(token, css, f"style.css missing {token}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
