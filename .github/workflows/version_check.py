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
       python3 .github/workflows/version_check.py --print-version
A prerelease tag v<version>-<pre> is accepted (B37-M3): the
release/docker workflows and install scripts all support -rc
suffixes, so the gate must not make them unpublishable. The
pre charset matches install.sh valid_version.
Exit 0 when consistent, 1 with one ::error:: line per mismatch,
2 on argument errors (B37-L1: no fail-open on unknown/empty).
Output is pure ASCII (Windows runner safe).
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class ReadError(Exception):
    pass


def read(rel):
    # B37-L2: a missing/unreadable file is a gate failure with a
    # ::error:: line, not a traceback.
    try:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise ReadError("%s: cannot read: %s" % (rel, exc))


def fail(errors, msg):
    errors.append(msg)
    print("::error::version-check: " + msg)


def workspace_version(errors):
    try:
        text = read("Cargo.toml")
    except ReadError as exc:
        fail(errors, str(exc))
        return None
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
    try:
        text = read(rel)
    except ReadError as exc:
        fail(errors, str(exc))
        return
    first = text.splitlines()[0] if text else ""
    # B37-L2: any OTHER vX.Y.Z token on the first line means a
    # stale version survived next to the new one; fail.
    for other in re.findall(r"(?<![0-9A-Za-z.])v(\d+\.\d+\.\d+)(?![0-9.])", first):
        if other != version:
            fail(
                errors,
                "%s first line carries stale version v%s next to v%s"
                % (rel, other, version),
            )
    token = "v" + version
    # Exact token: not preceded/followed by a digit or dot, so
    # v0.1.3 does not match inside v0.1.35 (B-L10).
    if not re.search(r"(?<![0-9A-Za-z.])" + re.escape(token) + r"(?![0-9.])", first):
        fail(errors, "%s first line must contain exact %s: %r" % (rel, token, first))


def check_body_versions(errors, rel, version):
    # B44-L7: the first-line check alone let a stale "current
    # version" mention deeper in the file ship. Historical
    # version mentions are legitimate (changelogs, acceptance
    # matrices), so only two shapes fail: a version NEWER than
    # the workspace version anywhere (docs ahead of the code),
    # and a different version on a line that claims to name
    # the current/latest release.
    try:
        text = read(rel)
    except ReadError as exc:
        fail(errors, str(exc))
        return
    cur = tuple(int(x) for x in version.split("."))
    for lineno, line in enumerate(text.splitlines(), 1):
        for other in re.findall(r"(?<![0-9A-Za-z.])v(\d+)\.(\d+)\.(\d+)(?![0-9.])", line):
            found = tuple(int(x) for x in other)
            if found > cur:
                fail(errors, "%s:%d mentions v%s newer than workspace v%s"
                     % (rel, lineno, ".".join(other), version))
    # A line that directly names a version as current/latest
    # ("当前版本 vX", "latest release: vX") must name this one;
    # merely mentioning both words and a historical version on
    # one line is not a claim.
    claim = re.compile(
        r"(?:current version|latest release|当前版本|最新版本|最新版)"
        r"\s*(?:is|:|：|为|是)?\s*v(\d+)\.(\d+)\.(\d+)", re.I)
    for lineno, line in enumerate(text.splitlines(), 1):
        for other in claim.findall(line):
            if tuple(int(x) for x in other) != cur:
                fail(errors, "%s:%d names v%s as current/latest, workspace is v%s"
                     % (rel, lineno, ".".join(other), version))


def check_tauri(errors, version):
    rel = "deploy/tauri-shell/tauri.conf.json"
    try:
        data = json.loads(read(rel))
    except Exception as exc:  # noqa: BLE001 - report and fail closed
        fail(errors, "%s: cannot parse JSON: %s" % (rel, exc))
        return
    if data.get("version") != version:
        fail(errors, "%s version %r != %r" % (rel, data.get("version"), version))
    # B44-L7: identity fields are part of the template contract;
    # a silent identifier/productName drift would change the
    # installed app's identity. CSP stays a known template
    # limitation (B44-L23) until a real Tauri build exists.
    if data.get("identifier") != "com.passwdword.muse-iptv":
        fail(errors, "%s identifier %r drifted" % (rel, data.get("identifier")))
    if data.get("productName") != "Muse-IPTV":
        fail(errors, "%s productName %r drifted" % (rel, data.get("productName")))


def check_cargo_lock(errors, version):
    members = workspace_members()
    names = set()
    # B37-L2: only xtask may carry an explicit version; any other
    # member with an explicit version must equal the workspace
    # version (a new member pinning a stale version must not
    # slip through the lock check).
    explicit_ok = {"xtask"}
    for member in members:
        manifest = os.path.join(member, "Cargo.toml")
        try:
            text = read(manifest)
        except ReadError:
            fail(errors, "%s: member manifest missing" % manifest)
            continue
        name_m = re.search(
            r"\[package\][^\[]*?^name\s*=\s*\"([^\"]+)\"", text, re.M | re.S
        )
        name = name_m.group(1) if name_m else member
        if not re.search(r"^version\.workspace\s*=\s*true", text, re.M):
            ver_m = re.search(
                r"\[package\][^\[]*?^version\s*=\s*\"([^\"]+)\"",
                text,
                re.M | re.S,
            )
            if name not in explicit_ok:
                if not ver_m:
                    fail(
                        errors,
                        "%s: member %s neither inherits workspace "
                        "version nor declares one" % (manifest, name),
                    )
                elif ver_m.group(1) != version:
                    fail(
                        errors,
                        "%s: member %s explicit version %s != %s"
                        % (manifest, name, ver_m.group(1), version),
                    )
                else:
                    names.add(name)
            continue
        if name_m:
            names.add(name)
    try:
        lock = read("Cargo.lock")
    except ReadError as exc:
        fail(errors, str(exc))
        return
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
    try:
        text = read(rel)
    except ReadError as exc:
        fail(errors, str(exc))
        return
    m = re.search(
        r'doc\["info"\]\["version"\]\.as_str\(\)\.unwrap\(\),\s*"([^"]+)"', text
    )
    if not m:
        fail(errors, "%s: hardcoded openapi version assert not found" % rel)
    elif m.group(1) != version:
        fail(errors, "%s openapi version %r != %r" % (rel, m.group(1), version))


PRE_RE = r"[0-9A-Za-z]+([.-][0-9A-Za-z]+)*"


def main(argv):
    # B37-L1: strict argument parsing; unknown flags or an empty
    # --tag are errors, never silently ignored.
    tag = None
    print_version = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--tag":
            # B42-L7: a repeated --tag used to silently take the
            # last value; ambiguous invocation is an error.
            if tag is not None:
                print("::error::version-check: --tag given more than once")
                return 2
            if i + 1 >= len(argv) or not argv[i + 1]:
                print("::error::version-check: --tag needs a non-empty value")
                return 2
            tag = argv[i + 1]
            i += 2
        elif arg == "--print-version":
            if print_version:
                print("::error::version-check: --print-version given more than once")
                return 2
            print_version = True
            i += 1
        else:
            print("::error::version-check: unknown argument %r" % arg)
            return 2
    # B42-L7: --print-version used to return before the tag and
    # seven-place checks, so `--tag bogus --print-version`
    # exited 0. The two modes are mutually exclusive.
    if print_version and tag is not None:
        print("::error::version-check: --print-version and --tag are mutually exclusive")
        return 2
    errors = []
    version = workspace_version(errors)
    if version is None:
        return 1
    # B42-L7: the workspace version itself must be semver-shaped;
    # seven places agreeing on "vfoo" used to pass the gate and
    # only fail in install's valid_version after publishing.
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        fail(errors, "Cargo.toml workspace version %r is not X.Y.Z" % version)
        return 1
    if print_version:
        # B37-L26: workflows ask this script for the version
        # instead of re-grepping Cargo.toml four different ways.
        print(version)
        return 0
    check_first_line(errors, "README.md", version)
    check_first_line(errors, ".env.example", version)
    check_first_line(errors, "docs/ACCEPTANCE.md", version)
    # B45-L14: body scan covers every docs/*.md, not only the
    # three first-line files; a docs page naming a newer or
    # "current" version than the workspace used to ship stale.
    body_files = ["README.md", ".env.example"]
    docs_dir = os.path.join(ROOT, "docs")
    if os.path.isdir(docs_dir):
        body_files += ["docs/" + name for name in sorted(os.listdir(docs_dir))
                       if name.endswith(".md")]
    for rel in body_files:
        check_body_versions(errors, rel, version)
    check_tauri(errors, version)
    check_cargo_lock(errors, version)
    check_openapi(errors, version)
    if tag:
        # B37-M3: v<version> or v<version>-<pre> (install.sh
        # valid_version charset); anything else fails.
        if not re.fullmatch(r"v" + re.escape(version) + r"(-" + PRE_RE + r")?", tag):
            fail(errors, "tag %r != v%s[-<pre>]" % (tag, version))
    if errors:
        print("version-check: %d mismatch(es) for version %s" % (len(errors), version))
        return 1
    print("version-check: all seven places agree on %s" % version)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
