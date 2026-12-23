#!/usr/bin/env python3
"""Generate Kleidi's deterministic NOTICE file and enforce the license policy."""

import json
import os
import sys

SELF_MODULES = frozenset({
    "github.com/beezy-dev/kleidi",
    "github.com/beezy-dev/kleidi/v2",
})

ALLOWED_LICENSES = frozenset({
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
})

_VAULT_MPL_REASON = (
    "Temporary exception via HashiCorp Vault SDK; tracked in dependency posture plan"
)

LICENSE_EXCEPTIONS = {
    "github.com/hashicorp/vault/api/auth/cert": (
        "BSL-1.1",
        "Temporary exception; scheduled for local replacement in Phase 4",
    ),
    "github.com/hashicorp/errwrap": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-cleanhttp": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-multierror": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-retryablehttp": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-rootcerts": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-secure-stdlib/parseutil": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-secure-stdlib/strutil": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/go-sockaddr": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/hcl": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/vault/api": ("MPL-2.0", _VAULT_MPL_REASON),
    "github.com/hashicorp/vault/api/auth/kubernetes": ("MPL-2.0", _VAULT_MPL_REASON),
}


def parse_go_list_deps(raw_json_stream):
    """Parse a stream of JSON objects produced by `go list -deps -json`."""
    dec = json.JSONDecoder()
    idx = 0
    n = len(raw_json_stream)
    modules = {}

    while idx < n:
        while idx < n and raw_json_stream[idx].isspace():
            idx += 1
        if idx >= n:
            break
        obj, end = dec.raw_decode(raw_json_stream, idx)
        idx = end
        mod = obj.get("Module")
        if not mod:
            continue
        path = mod.get("Path", "")
        if not path or path in SELF_MODULES:
            continue
        modules[path] = {
            "path": path,
            "version": mod.get("Version", ""),
            "dir": mod.get("Dir", ""),
        }

    return modules


def detect_license(mod_dir):
    """Classify the SPDX license identifier from a Go module directory."""
    if not mod_dir or not os.path.isdir(mod_dir):
        return "UNKNOWN"
    try:
        entries = sorted(os.listdir(mod_dir))
    except OSError:
        return "UNKNOWN"

    candidates = [
        e for e in entries if e.upper().startswith(("LICENSE", "LICENCE", "COPYING"))
    ]
    for name in candidates:
        p = os.path.join(mod_dir, name)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read(8192)
        except OSError:
            continue
        low = txt.lower()
        if "apache license" in low and "version 2.0" in low:
            return "Apache-2.0"
        if "mozilla public license" in low and "2.0" in low:
            return "MPL-2.0"
        if "business source license 1.1" in low:
            return "BSL-1.1"
        if "permission is hereby granted, free of charge" in low and (
            "mit license" in low or "the above copyright notice" in low
        ):
            return "MIT"
        if "redistribution and use in source and binary forms" in low:
            if "neither the name of" in low or "endorse or promote" in low:
                return "BSD-3-Clause"
            return "BSD-2-Clause"
        if "isc license" in low or (
            "permission to use, copy, modify, and/or distribute this software" in low
        ):
            return "ISC"
    return "UNKNOWN"


def read_notice(mod_dir):
    """Read an upstream NOTICE file if present in mod_dir."""
    if not mod_dir or not os.path.isdir(mod_dir):
        return ""
    try:
        entries = sorted(os.listdir(mod_dir))
    except OSError:
        return ""
    for name in entries:
        if name.upper().startswith("NOTICE"):
            p = os.path.join(mod_dir, name)
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read().strip()
                    if content:
                        return content
                except OSError:
                    continue
    return ""


def validate_licenses(resolved_modules, allowed=ALLOWED_LICENSES, exceptions=LICENSE_EXCEPTIONS, stderr=None):
    """Validate detected licenses against the allowlist and audited exceptions.

    Returns a list of violation strings. Emits informational notes to stderr when
    entries in exceptions are no longer present in resolved_modules.
    """
    if stderr is None:
        stderr = sys.stderr

    violations = []
    for path in sorted(resolved_modules):
        mod = resolved_modules[path]
        lic = mod.get("license", "UNKNOWN")
        ver = mod.get("version") or "(unversioned)"

        if path in exceptions:
            expected_lic, _reason = exceptions[path]
            if lic != expected_lic:
                violations.append(
                    f"{path} {ver}: expected excepted license {expected_lic}, got {lic}"
                )
            continue

        if lic == "UNKNOWN":
            violations.append(f"{path} {ver}: unrecognized or missing license (UNKNOWN)")
        elif lic not in allowed:
            violations.append(
                f"{path} {ver}: license {lic} is not in allowlist ({', '.join(sorted(allowed))})"
            )

    for path in sorted(exceptions):
        if path not in resolved_modules:
            stderr.write(
                f"NOTE: unused license exception for {path} (consider removing from LICENSE_EXCEPTIONS)\n"
            )

    return violations


def render_notice(resolved_modules):
    """Render deterministic NOTICE content from resolved modules."""
    lines = [
        "Kleidi",
        "Copyright 2024-2026 The Kleidi Authors (https://github.com/beezy-dev/kleidi)",
        "",
        "This product includes software developed under the Apache License, Version 2.0.",
        "",
        "Portions of Kleidi were originally derived from the Kubernetes KMSv2 mockup example:",
        "  Kubernetes KMS (https://github.com/kubernetes/kms)",
        "  Copyright The Kubernetes Authors — Licensed under the Apache License, Version 2.0.",
        "",
        "================================================================================",
        "Third-Party Go Module Dependencies (compiled into ./cmd/kleidi)",
        "Generated deterministically by scripts/generate-notice.sh",
        "================================================================================",
        "",
    ]

    upstream_notices = []
    for path in sorted(resolved_modules):
        m = resolved_modules[path]
        lic = m.get("license", "UNKNOWN")
        ver = m.get("version") or "(unversioned)"
        lines.append(f"- {path} {ver} [{lic}]")
        notice_txt = m.get("notice")
        if notice_txt is None:
            notice_txt = read_notice(m.get("dir", ""))
        if notice_txt:
            upstream_notices.append((path, ver, notice_txt))

    if upstream_notices:
        lines.extend([
            "",
            "================================================================================",
            "Upstream NOTICE Excerpts",
            "================================================================================",
        ])
        for path, ver, notice_txt in upstream_notices:
            lines.extend(["", f"--- {path} {ver} ---", notice_txt])

    return "\n".join(lines) + "\n"


def main():
    raw = sys.stdin.read()
    modules = parse_go_list_deps(raw)
    if not modules:
        sys.stderr.write("ERROR: no third-party Go modules parsed from stdin\n")
        return 1
    resolved = {}
    for path, mod in modules.items():
        resolved[path] = {
            **mod,
            "license": detect_license(mod["dir"]),
        }

    violations = validate_licenses(resolved)
    if violations:
        sys.stderr.write("ERROR: License policy violations detected:\n")
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        return 1

    sys.stdout.write(render_notice(resolved))
    return 0


if __name__ == "__main__":
    sys.exit(main())
