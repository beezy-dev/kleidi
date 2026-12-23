#!/usr/bin/env python3
"""Unit tests for scripts/notice_gen.py."""

import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import notice_gen


class TestDetectLicense(unittest.TestCase):
    def _write_license(self, tmpdir, filename, content):
        path = os.path.join(tmpdir, filename)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return tmpdir

    def test_apache_2(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(d, "LICENSE", "Apache License\nVersion 2.0, January 2004\n")
            self.assertEqual(notice_gen.detect_license(d), "Apache-2.0")

    def test_mit(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                "MIT License\nPermission is hereby granted, free of charge, to any person.",
            )
            self.assertEqual(notice_gen.detect_license(d), "MIT")

    def test_mit_without_title(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENCE.txt",
                "Permission is hereby granted, free of charge. The above copyright notice shall be included.",
            )
            self.assertEqual(notice_gen.detect_license(d), "MIT")

    def test_bsd_3_clause_neither_name(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                "Redistribution and use in source and binary forms, with or without modification.\n"
                "Neither the name of the copyright holder may be used.",
            )
            self.assertEqual(notice_gen.detect_license(d), "BSD-3-Clause")

    def test_bsd_3_clause_endorse_or_promote(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                "Redistribution and use in source and binary forms, with or without modification.\n"
                "May not be used to endorse or promote products derived from this software.",
            )
            self.assertEqual(notice_gen.detect_license(d), "BSD-3-Clause")

    def test_bsd_2_clause(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "COPYING",
                "Redistribution and use in source and binary forms, with or without modification.",
            )
            self.assertEqual(notice_gen.detect_license(d), "BSD-2-Clause")

    def test_isc(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                "ISC License\nPermission to use, copy, modify, and/or distribute this software.",
            )
            self.assertEqual(notice_gen.detect_license(d), "ISC")

    def test_mpl_2(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(d, "LICENSE", "Mozilla Public License Version 2.0\n")
            self.assertEqual(notice_gen.detect_license(d), "MPL-2.0")

    def test_bsl_1_1_mariadb_ibm_header(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                'License text copyright (c) 2020 MariaDB Corporation Ab, All Rights Reserved.\n'
                '"Business Source License" is a trademark of MariaDB Corporation Ab.\n\n'
                "Licensor: International Business Machines Corporation (IBM)\n"
                "Business Source License 1.1\n",
            )
            self.assertEqual(notice_gen.detect_license(d), "BSL-1.1")

    def test_bsl_other_version_returns_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(
                d,
                "LICENSE",
                'License text copyright (c) 2026 Example Corp.\n'
                "Business Source License 2.0\n",
            )
            self.assertEqual(notice_gen.detect_license(d), "UNKNOWN")

    def test_unknown_unrecognized_text(self):
        with tempfile.TemporaryDirectory() as d:
            self._write_license(d, "LICENSE", "Custom proprietary terms.\n")
            self.assertEqual(notice_gen.detect_license(d), "UNKNOWN")

    def test_unknown_missing_dir(self):
        self.assertEqual(notice_gen.detect_license("/nonexistent/path/kleidi-test"), "UNKNOWN")
        self.assertEqual(notice_gen.detect_license(""), "UNKNOWN")


class TestValidateLicenses(unittest.TestCase):
    def test_allowed_licenses_pass(self):
        modules = {
            f"example.com/pkg-{i}": {"version": "v1.0.0", "license": lic}
            for i, lic in enumerate(sorted(notice_gen.ALLOWED_LICENSES))
        }
        err = io.StringIO()
        violations = notice_gen.validate_licenses(modules, exceptions={}, stderr=err)
        self.assertEqual(violations, [])

    def test_matching_exceptions_pass(self):
        modules = {
            "github.com/hashicorp/vault/api/auth/cert": {
                "version": "v0.0.0",
                "license": "BSL-1.1",
            },
            "github.com/hashicorp/vault/api": {
                "version": "v1.23.0",
                "license": "MPL-2.0",
            },
        }
        exceptions = {
            "github.com/hashicorp/vault/api/auth/cert": ("BSL-1.1", "temp"),
            "github.com/hashicorp/vault/api": ("MPL-2.0", "temp"),
        }
        err = io.StringIO()
        violations = notice_gen.validate_licenses(modules, exceptions=exceptions, stderr=err)
        self.assertEqual(violations, [])
        self.assertEqual(err.getvalue(), "")

    def test_unknown_license_fails(self):
        modules = {"example.com/mystery": {"version": "v0.1.0", "license": "UNKNOWN"}}
        violations = notice_gen.validate_licenses(modules, exceptions={}, stderr=io.StringIO())
        self.assertEqual(len(violations), 1)
        self.assertIn("UNKNOWN", violations[0])

    def test_unlisted_bsl_fails(self):
        modules = {"example.com/bsl": {"version": "v1.0.0", "license": "BSL-1.1"}}
        violations = notice_gen.validate_licenses(modules, exceptions={}, stderr=io.StringIO())
        self.assertEqual(len(violations), 1)
        self.assertIn("BSL-1.1", violations[0])

    def test_unlisted_mpl_fails(self):
        modules = {"example.com/mpl": {"version": "v1.0.0", "license": "MPL-2.0"}}
        violations = notice_gen.validate_licenses(modules, exceptions={}, stderr=io.StringIO())
        self.assertEqual(len(violations), 1)
        self.assertIn("MPL-2.0", violations[0])

    def test_unlisted_gpl_fails(self):
        modules = {"example.com/gpl": {"version": "v1.0.0", "license": "GPL-3.0"}}
        violations = notice_gen.validate_licenses(modules, exceptions={}, stderr=io.StringIO())
        self.assertEqual(len(violations), 1)
        self.assertIn("GPL-3.0", violations[0])

    def test_exception_license_change_fails(self):
        modules = {
            "example.com/changed": {"version": "v2.0.0", "license": "BSL-1.1"},
        }
        exceptions = {
            "example.com/changed": ("MPL-2.0", "was MPL"),
        }
        violations = notice_gen.validate_licenses(modules, exceptions=exceptions, stderr=io.StringIO())
        self.assertEqual(len(violations), 1)
        self.assertIn("expected excepted license MPL-2.0, got BSL-1.1", violations[0])

    def test_unused_exception_warns_to_stderr(self):
        err = io.StringIO()
        violations = notice_gen.validate_licenses(
            {},
            exceptions={"example.com/gone": ("MPL-2.0", "removed")},
            stderr=err,
        )
        self.assertEqual(violations, [])
        self.assertIn("unused license exception for example.com/gone", err.getvalue())


class TestParseAndRender(unittest.TestCase):
    def test_parse_skips_self_and_deduplicates(self):
        objs = [
            {"Module": {"Path": "github.com/beezy-dev/kleidi/v2", "Version": "", "Dir": "/repo"}},
            {"Module": {"Path": "github.com/beezy-dev/kleidi", "Version": "v1.0.0", "Dir": "/old"}},
            {"Module": {"Path": "example.com/z", "Version": "v2.0.0", "Dir": "/z"}},
            {"Module": {"Path": "example.com/a", "Version": "v1.0.0", "Dir": "/a"}},
            {"Module": {"Path": "example.com/a", "Version": "v1.0.0", "Dir": "/a"}},
            {"ImportPath": "fmt"},
        ]
        stream = "\n".join(json.dumps(o) for o in objs)
        parsed = notice_gen.parse_go_list_deps(stream)
        self.assertEqual(sorted(parsed.keys()), ["example.com/a", "example.com/z"])

    def test_render_deterministic_and_includes_upstream_notice(self):
        modules = {
            "example.com/z": {
                "path": "example.com/z",
                "version": "v2.0.0",
                "dir": "",
                "license": "MIT",
                "notice": "",
            },
            "example.com/a": {
                "path": "example.com/a",
                "version": "v1.0.0",
                "dir": "",
                "license": "Apache-2.0",
                "notice": "Copyright Example A",
            },
        }
        rendered = notice_gen.render_notice(modules)
        self.assertLess(
            rendered.index("- example.com/a v1.0.0 [Apache-2.0]"),
            rendered.index("- example.com/z v2.0.0 [MIT]"),
        )
        self.assertIn("Upstream NOTICE Excerpts", rendered)
        self.assertIn("--- example.com/a v1.0.0 ---\nCopyright Example A", rendered)
        self.assertNotIn("--- example.com/z v2.0.0 ---", rendered)


class TestMain(unittest.TestCase):
    def test_empty_stdin_fails_with_error(self):
        orig_stdin, orig_stderr = sys.stdin, sys.stderr
        buf_err = io.StringIO()
        try:
            sys.stdin = io.StringIO("")
            sys.stderr = buf_err
            code = notice_gen.main()
        finally:
            sys.stdin, sys.stderr = orig_stdin, orig_stderr
        self.assertEqual(code, 1)
        self.assertIn("no third-party Go modules parsed", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
