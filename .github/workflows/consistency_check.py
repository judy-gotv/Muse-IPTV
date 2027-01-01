# 作者: Passwd Word
"""Install/release consistency gate shared by CI/Release/Docker.

B44-M8: this block used to live only in ci.yml, so a tag-only
commit could ship a compose file that silently swallows a
documented variable (the v0.1.43 API_TRUSTED_PROXIES accident:
CI red, tag already pushed, package shipped anyway). It now
lives here next to static_check.py and all three workflows run
it in preflight, before anything is built or published.

Checks (all exact, no substring passes where a comment could
fake them):
- site/pkg artifact names + the real assertion statements in
  install.sh / install.ps1 / release.yml / Dockerfile;
- seven-place version agreement (version_check.py);
- release matrix pairs vs the expected package list;
- every action pinned to a 40-hex SHA (.yml and .yaml);
- Dockerfile rust base == rust-toolchain == workflow inputs;
- compose passes every documented .env.example variable
  through as ${VAR...} interpolation (a hardcoded value does
  not count, B44-L11), documented includes backtick-quoted
  variable names in prose, and every compose interpolation
  variable is documented (B44-L12);
- every environment variable the Rust code reads (plus known
  framework variables: RUST_LOG, proxy vars, TZ) is documented
  in .env.example and reaches the container through compose,
  unless it is pinned by the entrypoint or not user-facing
  (B44-M6: IPTV_NAT64_PREFIXES / IPTV_ARGON2_CONCURRENCY /
  proxy / RUST_LOG / TZ were silently swallowed);
- the two softprops create-release steps (first try + retry)
  carry identical `with:` parameters, body included, so the
  retry path cannot drift from the first (B44-L5);
- workflow/compose/dependabot YAML parses with no duplicate
  keys (ruby Psych AST, python-yaml fallback).

A synthetic-sample self-test for the new checks runs on every
invocation. Output is pure ASCII. Exit 0 clean, 1 on failure.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

# MODE=all entrypoint pins these internal addresses;
# IPTV_PORT/IPTV_BIND/IPTV_IMAGE_TAG are compose interpolation
# variables, not container env. LEPTOS_* are set by the
# entrypoint/installer, not by the user.
PINNED = {
    "BIND_ADDR", "GATEWAY_BIND_ADDR",
    "IPTV_PORTAL_ADDR", "IPTV_ADMIN_ADDR",
    "IPTV_API_BASE", "IPTV_PORTAL_BASE", "IPTV_ADMIN_BASE",
    "IPTV_PORT", "IPTV_BIND", "IPTV_IMAGE_TAG",
    "LEPTOS_SITE_ROOT", "LEPTOS_SITE_ADDR", "MODE",
}

# Read by the code but not user configuration: HOSTNAME is set
# by the container runtime; the test flag must never be set in
# production and is deliberately undocumented.
CODE_ENV_ALLOWLIST = {"HOSTNAME", "IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS"}

# Framework variables no `env::var("...")` literal names:
# RUST_LOG via EnvFilter::from_default_env in all five
# services, the reqwest proxy family, and TZ for container
# local time (tzdata is installed in the image). B44-M6.
FRAMEWORK_VARS = {
    "RUST_LOG", "TZ",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
}

ENV_CALL_RE = re.compile(
    r"(?:env::var(?:_os)?|env_[a-z_]+|secret_from_env|non_empty)"
    r"\(\s*\"([A-Z][A-Z0-9_]+)\""
)


def code_env_vars(root):
    found = set()
    for path in sorted((root / "crates").glob("*/src/**/*.rs")):
        text = path.read_text(encoding="utf-8", errors="replace")
        found.update(ENV_CALL_RE.findall(text))
    return found


def documented_vars(env_example):
    documented = set(re.findall(r"(?m)^#?\s*([A-Z][A-Z0-9_]+)=", env_example))
    # B44-L11: a variable only mentioned in prose (backticks)
    # used to escape the check entirely.
    documented.update(re.findall(r"`([A-Z][A-Z0-9_]{2,})`", env_example))
    return documented


def compose_env_values(compose):
    values = {}
    for line in compose.splitlines():
        m = re.match(r"\s+([A-Z][A-Z0-9_]+):\s*(.*)$", line)
        if m and m.group(1) not in values:
            values[m.group(1)] = m.group(2)
    return values


def passthrough_errors(documented, compose, pinned):
    """Documented vars must reach the container as ${VAR...}.

    B44-L11: key presence alone used to pass, so a hardcoded
    `API_TRUSTED_PROXIES: ""` satisfied the gate while still
    swallowing the user's value.
    """
    values = compose_env_values(compose)
    errors = []
    for var in sorted(documented - pinned):
        if var not in values:
            errors.append(
                "deploy/docker-compose.yml swallows .env.example variable " + var)
        elif "${" + var not in values[var]:
            errors.append(
                "deploy/docker-compose.yml hardcodes %s instead of "
                "passing ${%s...} through" % (var, var))
    return errors


def create_release_with_blocks(release_text):
    """Return the `with:` blocks of both softprops create steps."""
    blocks = []
    lines = release_text.splitlines()
    i = 0
    while i < len(lines):
        if "softprops/action-gh-release@" in lines[i]:
            # Find this step's `with:` at step-key indent.
            j = i + 1
            while j < len(lines):
                m = re.match(r"^(\s*)with:\s*$", lines[j])
                if m:
                    indent = len(m.group(1))
                    body = []
                    k = j + 1
                    while k < len(lines):
                        nxt = lines[k]
                        if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent:
                            break
                        body.append(nxt[indent + 2:] if len(nxt) > indent + 2 else "")
                        k += 1
                    # Comment lines (key level, column 0 after
                    # dedent) may differ; parameters/body may not.
                    body = [ln for ln in body if not ln.startswith("#")]
                    blocks.append("\n".join(body).rstrip())
                    i = k
                    break
                if re.match(r"^\s*-\s+(name|uses|run):", lines[j]):
                    break
                j += 1
            else:
                break
            continue
        i += 1
    return blocks


def self_test(bad):
    # Hardcoded compose value must not pass as passthrough.
    errs = passthrough_errors(
        {"FOO_BAR"}, "      FOO_BAR: \"\"\n", set())
    if not errs:
        bad.append("consistency self-test: hardcoded compose value passed")
    errs = passthrough_errors(
        {"FOO_BAR"}, "      FOO_BAR: ${FOO_BAR:-}\n", set())
    if errs:
        bad.append("consistency self-test: real passthrough flagged: " + repr(errs))
    # env call extraction.
    if ENV_CALL_RE.findall('env::var("IPTV_NAT64_PREFIXES")') != ["IPTV_NAT64_PREFIXES"]:
        bad.append("consistency self-test: env::var extraction broken")
    # create-release with-block comparison.
    sample = (
        "      - uses: softprops/action-gh-release@abc\n"
        "        with:\n          body: hi\n"
        "      - uses: softprops/action-gh-release@abc\n"
        "        with:\n          body: bye\n"
    )
    blocks = create_release_with_blocks(sample)
    if len(blocks) != 2 or blocks[0] == blocks[1]:
        bad.append("consistency self-test: create-release blocks not distinguished")


def yaml_dup_check(root, bad):
    files = [str(p.relative_to(root)) for p in
             sorted((root / ".github/workflows").glob("*.yml"))]
    files += [str(p.relative_to(root)) for p in
              sorted((root / ".github/workflows").glob("*.yaml"))]
    files += [".github/dependabot.yml", "deploy/docker-compose.yml"]
    if shutil.which("ruby"):
        script = (
            "def check(node, file)\n"
            "  case node\n"
            "  when Psych::Nodes::Mapping\n"
            "    keys = node.children.each_slice(2).map { |k, _| k.value }\n"
            "    dup = keys.tally.select { |_, n| n > 1 }.keys\n"
            "    unless dup.empty?\n"
            "      warn \"yaml duplicate keys in #{file}: #{dup.join(',')}\"\n"
            "      exit 1\n"
            "    end\n"
            "    node.children.each { |c| check(c, file) }\n"
            "  when Psych::Nodes::Sequence, Psych::Nodes::Document\n"
            "    node.children.each { |c| check(c, file) }\n"
            "  end\n"
            "end\n"
            "ARGV.each do |f|\n"
            "  check(Psych.parse_file(f), f)\n"
            "  YAML.load_file(f)\n"
            "  puts \"yaml ok: #{f}\"\n"
            "end\n"
        )
        proc = subprocess.run(["ruby", "-ryaml", "-e", script] + files,
                              capture_output=True, text=True, cwd=root, timeout=120)
        sys.stdout.write(proc.stdout)
        if proc.returncode != 0:
            bad.append("YAML parse/duplicate-key check failed:\n"
                       + proc.stdout + proc.stderr)
        return
    try:
        import yaml
    except ImportError:
        bad.append("no YAML parser (ruby/python-yaml) on runner")
        return
    print("::warning::ruby not available; YAML duplicate-key check "
          "via python-yaml fallback")

    def check(node, file):
        if isinstance(node, yaml.MappingNode):
            keys = [k.value for k, _ in node.value]
            dup = sorted({k for k in keys if keys.count(k) > 1})
            if dup:
                bad.append("yaml duplicate keys in %s: %s" % (file, ",".join(dup)))
            for k, v in node.value:
                check(k, file)
                check(v, file)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                check(item, file)

    for rel in files:
        try:
            with open(root / rel, encoding="utf-8") as fh:
                check(yaml.compose(fh), rel)
            print("yaml ok: " + rel)
        except Exception as exc:  # noqa: BLE001 - gate failure, not traceback
            bad.append("yaml parse failed for %s: %s" % (rel, exc))


def main():
    root = ROOT
    os.chdir(root)
    bad = []
    self_test(bad)

    want = ["iptv-portal.js", "iptv-portal.wasm",
            "iptv-admin.js", "iptv-admin.wasm"]

    def code_lines(text):
        # Assertions must match non-comment lines; a needle
        # surviving only in a comment must not pass.
        return "\n".join(
            ln for ln in text.splitlines()
            if not ln.lstrip().startswith("#"))

    for name in ["install.sh", "install.ps1",
                 ".github/workflows/release.yml", "Dockerfile"]:
        text = code_lines((root / name).read_text(encoding="utf-8"))
        scrubbed = text.replace("_bg.wasm.d.ts", "")
        if "_bg.wasm" in scrubbed:
            bad.append(name + " references _bg.wasm (real name is .wasm)")
        for f in want:
            if f not in text:
                bad.append(name + " missing site/pkg reference " + f)
    # Presence of a filename (even in a comment) used to pass;
    # require the actual assertion statements, in code position
    # (line start, or right after ; / && / do), not inside a
    # trailing comment or a quoted string earlier on the line.
    assertions = {
        "install.sh": ['[ -f "$PKG_DIR/site/pkg/$_f" ]',
                       '[ -f "$BIN_DIR/site/pkg/$_f" ]'],
        "install.ps1": ['if (-not (Test-Path (Join-Path $PkgDir "site\\pkg\\$f")))',
                        'if (-not (Test-Path (Join-Path $InstallDir "site\\pkg\\$f")))'],
        ".github/workflows/release.yml": ['test -f "$PKG/site/pkg/$f"',
                                          'if (-not (Test-Path "$Pkg/site/pkg/$f"))'],
        "Dockerfile": ['do test -f "/out/site/pkg/$f"'],
    }

    def needle_in_code(ln, needle):
        idx = ln.find(needle)
        while idx >= 0:
            before = ln[:idx]
            if "#" not in before and before.count('"') % 2 == 0 \
                    and before.count("'") % 2 == 0:
                head = before.rstrip()
                if head == "" or head.endswith(";") \
                        or head.endswith("&&") or head.endswith("do"):
                    return True
            idx = ln.find(needle, idx + 1)
        return False

    for name, needles in assertions.items():
        lines = (root / name).read_text(encoding="utf-8").splitlines()
        code = [ln.lstrip() for ln in lines
                if not ln.lstrip().startswith("#")]
        for needle in needles:
            if not any(needle_in_code(ln, needle) for ln in code):
                bad.append(name + " missing site assertion: " + needle)

    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^\[workspace\.package\].*?^version\s*=\s*\"([^\"]+)\"", cargo)
    if not m:
        bad.append("Cargo.toml workspace version not found")
        version = ""
    else:
        version = m.group(1)
    if version:
        r = subprocess.run(
            [sys.executable, ".github/workflows/version_check.py"],
            capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            bad.append("version_check.py failed:\n" + r.stdout + r.stderr)

    rel = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
    pairs = re.findall(r"pkg_os:\s*(\w+)\s*\n\s*pkg_arch:\s*(\w+)", rel)
    if len(pairs) != 6:
        bad.append("release matrix pairs != 6: " + repr(pairs))
    for os_, arch in pairs:
        ext = "zip" if os_ == "windows" else "tar.gz"
        fname = "muse-iptv-$REF_NAME-%s-%s.%s" % (os_, arch, ext)
        if fname not in rel:
            bad.append("release expected list missing " + fname)

    # B44-L5: first create + retry must be parameter-identical.
    blocks = create_release_with_blocks(rel)
    if len(blocks) != 2:
        bad.append("release.yml softprops create steps != 2: %d" % len(blocks))
    elif blocks[0] != blocks[1]:
        bad.append("release.yml create-release retry with: block drifted "
                   "from the first create step")

    wf_files = sorted((root / ".github/workflows").glob("*.yml"))
    wf_files += sorted((root / ".github/workflows").glob("*.yaml"))
    for wf in wf_files:
        for ln in wf.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*-?\s*uses:\s*(\S+)", ln)
            if m and not re.search(r"@[0-9a-f]{40}$", m.group(1)):
                bad.append(str(wf.relative_to(root)) + " unpinned action: " + m.group(1))

    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    m = re.search(r"(?m)^FROM rust:([0-9]+\.[0-9]+)", dockerfile)
    toolchain = (root / "rust-toolchain.toml").read_text(encoding="utf-8")
    t = re.search(r'channel\s*=\s*"([0-9]+\.[0-9]+)"', toolchain)
    if not m or not t or m.group(1) != t.group(1):
        bad.append("Dockerfile rust base != rust-toolchain channel")
    if t:
        for wf in wf_files:
            for ln in wf.read_text(encoding="utf-8").splitlines():
                tm = re.match(r'\s*toolchain:\s*"?([0-9]+\.[0-9]+)"?', ln)
                if tm and tm.group(1) != t.group(1):
                    bad.append(str(wf.relative_to(root)) + " toolchain " + tm.group(1)
                               + " != rust-toolchain " + t.group(1))

    compose = (root / "deploy/docker-compose.yml").read_text(encoding="utf-8")
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    documented = documented_vars(env_example)
    bad.extend(passthrough_errors(documented, compose, PINNED))
    compose_keys = set(compose_env_values(compose))
    for var in ["GATEWAY_MAX_STATIC_REQUESTS",
                "GATEWAY_MAX_UPLOAD_REQUESTS",
                "GATEWAY_MAX_PRIORITY_REQUESTS"]:
        if var not in compose_keys:
            bad.append("deploy/docker-compose.yml missing " + var)
    # B44-L12: compose interpolation variables must be
    # documented, or deploy/.env users never learn they exist.
    for var in sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]+)", compose))):
        if var not in documented:
            bad.append("compose interpolation variable " + var
                       + " is not documented in .env.example")
    # B44-M6: code/framework env vars must be documented and
    # pass through compose (or be pinned/allowlisted).
    code_vars = code_env_vars(root) | FRAMEWORK_VARS
    for var in sorted(code_vars - CODE_ENV_ALLOWLIST):
        if var not in documented:
            bad.append("code env variable " + var
                       + " is not documented in .env.example")
    bad.extend(passthrough_errors(
        code_vars - CODE_ENV_ALLOWLIST, compose, PINNED))

    readme = (root / "README.md").read_text(encoding="utf-8")
    if "cp .env.example deploy/.env" not in readme:
        bad.append("README compose .env path != deploy/.env")

    yaml_dup_check(root, bad)

    if bad:
        # Dedupe while keeping order (documented/code overlap).
        seen = set()
        for b in bad:
            if b not in seen:
                seen.add(b)
                print("::error::consistency: " + b)
        return 1
    print("consistency ok: site/pkg names, version " + version
          + ", matrix/expected, compose passthrough, code env vars")
    return 0


if __name__ == "__main__":
    sys.exit(main())
