# 作者: Passwd Word
"""Version consistency gate shared by ci/release/docker workflows.

B-M4/B-L10: a version bump must update all seven places in one
sweep (Cargo.toml, Cargo.lock, README.md, .env.example,
docs/ACCEPTANCE.md, deploy/tauri-shell/tauri.conf.json,
crates/iptv-api/tests/openapi_m21.rs). This script is the single
implementation; CI, Release and Docker all run it, so a tag pushed
before CI goes red cannot ship stale-version docs/packages.

Checks are exact token matches, not substrings: "v0.1.3" must not
satisfy a "v0.1.35" requirement and vice versa.

Usage: python3 .github/workflows/version_check.py [--tag vX.Y.Z]
Exit 0 when consistent, 1 with one ::error:: line per mismatch.
Output is pure ASCII (Windows runner safe).
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def fail(errors, msg):
    errors.append(msg)
    print("::error::version-check: " + msg)


def workspace_version(errors):
    text = read("Cargo.toml")
    m = re.search(
        r"\[workspace\.package\][^\[]*?^version\s*=\s*\"([^\"]+)\"",
        text,
        re.M | re.S,
    )
    if not m:
        fail(errors, "Cargo.toml: workspace.package version not found")
        return None
    return m.group(1)


def workspace_members():
    text = read("Cargo.toml")
    m = re.search(r"^members\s*=\s*\[(.*?)\]", text, re.M | re.S)
    if not m:
        return []
    return re.findall(r'"([^"]+)"', m.group(1))


def check_first_line(errors, rel, version):
    first = read(rel).splitlines()[0] if read(rel) else ""
    token = "v" + version
    # Exact token: not preceded/followed by a digit or dot, so
    # v0.1.3 does not match inside v0.1.35 (B-L10).
    if not re.search(r"(?<![0-9A-Za-z.])" + re.escape(token) + r"(?![0-9.])", first):
        fail(errors, "%s first line must contain exact %s: %r" % (rel, token, first))


def check_tauri(errors, version):
    rel = "deploy/tauri-shell/tauri.conf.json"
    try:
        data = json.loads(read(rel))
    except Exception as exc:  # noqa: BLE001 - report and fail closed
        fail(errors, "%s: cannot parse JSON: %s" % (rel, exc))
        return
    if data.get("version") != version:
        fail(errors, "%s version %r != %r" % (rel, data.get("version"), version))


def check_cargo_lock(errors, version):
    members = workspace_members()
    names = set()
    for member in members:
        manifest = os.path.join(member, "Cargo.toml")
        try:
            text = read(manifest)
        except OSError:
            fail(errors, "%s: member manifest missing" % manifest)
            continue
        # Only members inheriting workspace.package version
        # (xtask carries its own version and is exempt).
        if not re.search(r"^version\.workspace\s*=\s*true", text, re.M):
            continue
        m = re.search(r"\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", text, re.M | re.S)
        if m:
            names.add(m.group(1))
    lock = read("Cargo.lock")
    found = {}
    for block in re.split(r"\[\[package\]\]", lock)[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name and ver and name.group(1) in names:
            found.setdefault(name.group(1), set()).add(ver.group(1))
    for name in sorted(names):
        versions = found.get(name)
        if not versions:
            fail(errors, "Cargo.lock: workspace member %s missing" % name)
        elif versions != {version}:
            fail(
                errors,
                "Cargo.lock: %s version(s) %s != %s"
                % (name, ",".join(sorted(versions)), version),
            )


def check_openapi(errors, version):
    rel = "crates/iptv-api/tests/openapi_m21.rs"
    text = read(rel)
    m = re.search(
        r'doc\["info"\]\["version"\]\.as_str\(\)\.unwrap\(\),\s*"([^"]+)"', text
    )
    if not m:
        fail(errors, "%s: hardcoded openapi version assert not found" % rel)
    elif m.group(1) != version:
        fail(errors, "%s openapi version %r != %r" % (rel, m.group(1), version))


def main(argv):
    tag = None
    if "--tag" in argv:
        idx = argv.index("--tag")
        if idx + 1 < len(argv):
            tag = argv[idx + 1]
    errors = []
    version = workspace_version(errors)
    if version is None:
        return 1
    check_first_line(errors, "README.md", version)
    check_first_line(errors, ".env.example", version)
    check_first_line(errors, "docs/ACCEPTANCE.md", version)
    check_tauri(errors, version)
    check_cargo_lock(errors, version)
    check_openapi(errors, version)
    if tag:
        if tag != "v" + version:
            fail(errors, "tag %r != v%s" % (tag, version))
    if errors:
        print("version-check: %d mismatch(es) for version %s" % (len(errors), version))
        return 1
    print("version-check: all seven places agree on %s" % version)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
