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
  variable is documented (B44-L12). B45-M4: only the iptv
  service's own `environment:` block counts (map, list and
  flow forms), and the value must be exactly one ${VAR...}
  interpolation of that same variable -- a same-named key in
  labels/another service, ${OTHER:-} under this key, or the
  interpolation hiding in a trailing comment no longer passes;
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
    # B45-L14: scan every .rs under crates/ and xtask/ (build.rs,
    # tests and helper modules included), not only */src/**; a
    # variable read from build.rs or a test helper used to escape
    # the documentation gate. Lowercase proxy names are the
    # B45-L5 item (needs .env.example/compose, not this script).
    found = set()
    paths = sorted((root / "crates").rglob("*.rs"))
    paths += sorted((root / "xtask").rglob("*.rs"))
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        found.update(ENV_CALL_RE.findall(text))
    return found


def documented_vars(env_example):
    documented = set(re.findall(r"(?m)^#?\s*([A-Z][A-Z0-9_]+)=", env_example))
    # B44-L11: a variable only mentioned in prose (backticks)
    # used to escape the check entirely.
    documented.update(re.findall(r"`([A-Z][A-Z0-9_]{2,})`", env_example))
    return documented


def _strip_yaml_comment(value):
    """Drop a trailing # comment outside quotes (B45-M4).

    `FOO: "" # ${FOO}` used to pass as passthrough because the
    interpolation sat in the comment. A # only starts a comment
    when preceded by whitespace (or at value start) and outside
    single/double quotes.
    """
    quote = None
    i = 0
    while i < len(value):
        ch = value[i]
        if quote:
            if ch == quote:
                if quote == "'" and value[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = None
            elif quote == '"' and ch == "\\":
                i += 1
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            return value[:i].rstrip()
        i += 1
    return value.strip()


def _unquote_yaml(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _split_flow_items(inner):
    """Split a flow mapping/sequence body on top-level commas."""
    items, depth, quote, cur = [], 0, None, []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < len(inner):
                cur.append(inner[i + 1])
                i += 1
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "[{(":
            depth += 1
            cur.append(ch)
        elif ch in "]})":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def compose_env_values(compose):
    """Environment map of the iptv service only (B45-M4).

    The old scan took the first `KEY:` line at any indent
    anywhere in the file, so a same-named key under `labels:`
    or another service satisfied the gate while the container
    never received the variable. Now only
    services.iptv.environment counts, in map, list
    (`- KEY=${KEY}` / bare `- KEY`) and flow
    (`environment: {KEY: "${KEY:-}"}` / `[KEY]`) forms.
    Anything this parser cannot see fails closed downstream
    (every documented variable reports as swallowed) instead
    of passing on a lookalike key.
    """
    lines = compose.splitlines()
    # Locate services: -> iptv: -> environment: by indentation,
    # so any consistent indent width works.
    services_indent = None
    service_indent = None
    in_iptv = False
    iptv_key_indent = None
    env_indent = None
    env_inline = None
    env_start = None
    for idx, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if services_indent is None:
            if stripped == "services:":
                services_indent = ind
            continue
        if ind <= services_indent:
            break
        if service_indent is None:
            service_indent = ind
        if ind == service_indent:
            in_iptv = stripped == "iptv:"
            iptv_key_indent = None
            continue
        if not in_iptv:
            continue
        if iptv_key_indent is None:
            iptv_key_indent = ind
        if ind == iptv_key_indent:
            m = re.match(r"environment:\s*(.*)$", stripped)
            if m:
                env_indent = ind
                env_inline = _strip_yaml_comment(m.group(1))
                env_start = idx
                break
    values = {}
    if env_indent is None:
        return values
    if env_inline:
        inner = env_inline
        if inner.startswith("{") and inner.endswith("}"):
            for item in _split_flow_items(inner[1:-1]):
                m = re.match(r"([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$", item)
                if m and m.group(1) not in values:
                    values[m.group(1)] = _strip_yaml_comment(m.group(2))
        elif inner.startswith("[") and inner.endswith("]"):
            for item in _split_flow_items(inner[1:-1]):
                _add_list_env(values, item)
        # An anchor/alias (`environment: *shared`) is not
        # resolved here: values stays empty and the gate fails
        # closed rather than trusting an unseen block.
        return values
    for line in lines[env_start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip(" "))
        if ind <= env_indent:
            break
        stripped = line.strip()
        if stripped.startswith("- "):
            _add_list_env(values, stripped[2:])
            continue
        m = re.match(r"([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$", stripped)
        if m and m.group(1) not in values:
            values[m.group(1)] = _strip_yaml_comment(m.group(2))
    return values


def _add_list_env(values, item):
    item = _strip_yaml_comment(item.strip())
    m = re.match(r"([A-Za-z][A-Za-z0-9_]*)(?:=(.*))?$", _unquote_yaml(item))
    if not m or m.group(1) in values:
        return
    # Bare `- KEY` passes the host value through by name.
    values[m.group(1)] = m.group(2) if m.group(2) is not None \
        else "${" + m.group(1) + "}"


def is_passthrough(var, value):
    """True iff value is exactly one ${VAR...} interpolation.

    B45-M4: `${FOO_BAR:-}` under key FOO, a comment-carried
    `${FOO}`, or `prefix-${FOO}` transforms/swallows the
    user's value and must not pass. Nested defaults such as
    ${PORTAL_BASE_URL:-http://127.0.0.1:${IPTV_PORT:-8081}}
    are one interpolation (brace-balanced to the end).
    """
    value = _unquote_yaml(_strip_yaml_comment(value or ""))
    if value == "$" + var:
        return True
    if not value.startswith("${"):
        return False
    depth = 0
    end = None
    i = 0
    while i < len(value):
        if value.startswith("${", i):
            depth += 1
            i += 2
            continue
        if value[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
        i += 1
    if end != len(value) - 1:
        return False
    inner = value[2:end]
    if not inner.startswith(var):
        return False
    rest = inner[len(var):]
    return rest == "" or rest[0] in ":?+-#%/^,@!"


def passthrough_errors(documented, compose, pinned):
    """Documented vars must reach the container as ${VAR...}.

    B44-L11: key presence alone used to pass, so a hardcoded
    `API_TRUSTED_PROXIES: ""` satisfied the gate while still
    swallowing the user's value. B45-M4 closes the three
    fake-passthrough shapes (wrong variable, comment-carried
    interpolation, same-named key outside environment).
    """
    values = compose_env_values(compose)
    errors = []
    for var in sorted(documented - pinned):
        if var not in values:
            errors.append(
                "deploy/docker-compose.yml swallows .env.example variable " + var)
        elif not is_passthrough(var, values[var]):
            errors.append(
                "deploy/docker-compose.yml does not pass ${%s...} "
                "through for %s (value: %s)"
                % (var, var, values[var][:80]))
    return errors


def create_release_with_blocks(release_text):
    """Return (header, with-block) for both softprops create steps.

    B45-L14: comparing only the `with:` block let the retry
    step's `if:`/`uses:`/continue-on-error drift from the first
    step (e.g. a retry that no longer fires on failure, or a
    different action SHA) without the gate noticing. The header
    is every step key except name/id (those differ by design).
    """
    blocks = []
    lines = release_text.splitlines()
    i = 0
    while i < len(lines):
        if "softprops/action-gh-release@" in lines[i]:
            uses_indent = len(lines[i]) - len(lines[i].lstrip(" "))
            # Walk back to this step's dash to collect its header.
            header = []
            j = i - 1
            while j >= 0:
                ln = lines[j]
                if re.match(r"^\s*-\s+", ln) and \
                        len(ln) - len(ln.lstrip(" ")) < uses_indent:
                    m = re.match(r"^\s*-\s+(.*)$", ln)
                    header.append(m.group(1).strip())
                    break
                if ln.strip():
                    header.append(ln.strip())
                j -= 1
            header.reverse()
            header = [h for h in header
                      if not h.startswith(("name:", "id:"))]
            header.append(lines[i].strip())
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
                    blocks.append(("\n".join(header),
                                   "\n".join(body).rstrip()))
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


def _compose_sample(env_block, extra=""):
    return ("services:\n  iptv:\n    image: x\n" + extra
            + "    environment:\n" + env_block)


def self_test(bad):
    # Hardcoded compose value must not pass as passthrough.
    errs = passthrough_errors(
        {"FOO_BAR"}, _compose_sample('      FOO_BAR: ""\n'), set())
    if not errs:
        bad.append("consistency self-test: hardcoded compose value passed")
    errs = passthrough_errors(
        {"FOO_BAR"}, _compose_sample("      FOO_BAR: ${FOO_BAR:-}\n"), set())
    if errs:
        bad.append("consistency self-test: real passthrough flagged: " + repr(errs))
    # B45-M4 fake passthrough 1: a different (prefix) variable.
    errs = passthrough_errors(
        {"FOO"}, _compose_sample("      FOO: ${FOO_BAR:-}\n"), set())
    if not errs:
        bad.append("consistency self-test: ${FOO_BAR} passed for FOO")
    # B45-M4 fake passthrough 2: interpolation in a comment.
    errs = passthrough_errors(
        {"FOO"}, _compose_sample('      FOO: "" # ${FOO}\n'), set())
    if not errs:
        bad.append("consistency self-test: comment ${FOO} passed for FOO")
    # B45-M4 fake passthrough 3: same-named key under labels /
    # another service, environment itself hardcodes the value.
    sample = ("services:\n  other:\n    environment:\n"
              "      FOO: ${FOO:-}\n"
              "  iptv:\n    labels:\n      FOO: ${FOO:-}\n"
              "    environment:\n      FOO: \"\"\n")
    if not passthrough_errors({"FOO"}, sample, set()):
        bad.append("consistency self-test: labels/other-service FOO passed")
    # List form (previously a false red) and bare-name form.
    errs = passthrough_errors(
        {"FOO", "BAR"},
        _compose_sample("      - FOO=${FOO:-}\n      - BAR\n"), set())
    if errs:
        bad.append("consistency self-test: list environment flagged: " + repr(errs))
    # Flow map/list forms.
    errs = passthrough_errors(
        {"FOO"}, "services:\n  iptv:\n    environment: {FOO: \"${FOO:-}\"}\n",
        set())
    if errs:
        bad.append("consistency self-test: flow map flagged: " + repr(errs))
    errs = passthrough_errors(
        {"FOO"}, "services:\n  iptv:\n    environment: [FOO]\n", set())
    if errs:
        bad.append("consistency self-test: flow list flagged: " + repr(errs))
    # Nested-default passthrough (PORTAL_BASE_URL shape) passes;
    # a transformed value does not.
    if not is_passthrough(
            "PORTAL_BASE_URL",
            "${PORTAL_BASE_URL:-http://127.0.0.1:${IPTV_PORT:-8081}}"):
        bad.append("consistency self-test: nested default rejected")
    if is_passthrough("FOO", "prefix-${FOO}"):
        bad.append("consistency self-test: transformed value passed")
    # env call extraction.
    if ENV_CALL_RE.findall('env::var("IPTV_NAT64_PREFIXES")') != ["IPTV_NAT64_PREFIXES"]:
        bad.append("consistency self-test: env::var extraction broken")
    # create-release parity: with-block and header both compared.
    sample = (
        "      - name: a\n        id: a\n"
        "        uses: softprops/action-gh-release@abc\n"
        "        with:\n          body: hi\n"
        "      - name: b\n        id: b\n"
        "        if: steps.a.outcome == 'failure'\n"
        "        uses: softprops/action-gh-release@abc\n"
        "        with:\n          body: hi\n"
    )
    blocks = create_release_with_blocks(sample)
    if len(blocks) != 2 or blocks[0][1] != blocks[1][1] \
            or blocks[0][0] == blocks[1][0]:
        bad.append("consistency self-test: create-release header drift "
                   "not distinguished: " + repr(blocks))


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
    else:
        def header_no_if(block):
            return "\n".join(
                ln for ln in block[0].splitlines()
                if not ln.startswith("if:"))
        if (header_no_if(blocks[0]), blocks[0][1]) != \
                (header_no_if(blocks[1]), blocks[1][1]):
            bad.append("release.yml create-release retry step drifted "
                       "from the first create step (uses/continue-on-"
                       "error or with:)")
        if any(ln.startswith("if:")
               for ln in blocks[0][0].splitlines()):
            bad.append("release.yml first create-release step gained "
                       "an if: condition")
        retry_ifs = [ln for ln in blocks[1][0].splitlines()
                     if ln.startswith("if:")]
        if retry_ifs != ["if: steps.create_release.outcome == 'failure'"]:
            bad.append("release.yml create-release retry if: drifted: "
                       + repr(retry_ifs))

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
    compose_code = "\n".join(
        ln for ln in compose.splitlines()
        if not ln.lstrip().startswith("#"))
    for var in sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]+)", compose_code))):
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
