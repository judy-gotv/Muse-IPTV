# 作者: Passwd Word
"""Static gate shared by CI / Release / Docker preflight (B42-M12/L5).

A tag-only commit used to skip every static check: release/docker
preflight only ran version_check.py, so a shellcheck error or a
broken install.ps1 could ship with the tag. This script is the
single implementation all three workflows run:

- sh -n + shellcheck --severity=warning on install.sh and
  deploy/*.sh;
- pwsh parse of install.ps1;
- every workflow `run:` block extracted and checked: bash blocks
  get bash -n + shellcheck --severity=error (SC1087 class), pwsh
  blocks get a real pwsh parse, python blocks get compiled.
  GitHub ${{ }} expressions are replaced with a placeholder word
  first, since they are not shell syntax.

B45-M5: indentation is detected rather than assumed 2-space;
flow steps, block indentation indicators, plain multi-line
scalars and anchor/alias runs extract, a mixed windows/unix
matrix block is checked under both shells, unresolved
aliases fail the gate, and each known workflow has a run-
block count floor so a future YAML reshaping cannot silently
shrink coverage. When python-yaml is present the extracted
count is also reconciled against a real YAML parse.

B44-M7/L6: the extractor is structure-aware instead of a bare
`run:` regex. It understands `- run:` inline steps, `shell:`
written after `run:` in the same step, workflow/job
`defaults.run.shell`, windows runners defaulting to pwsh,
folded (`>`) block scalars with YAML folding semantics, .yaml
workflow files, and it does not mistake an `env:`/`with:` key
named `run` for a step command. A synthetic-sample self-test
runs on every invocation so an extractor regression turns the
gate red instead of silently checking fewer blocks. Every
subprocess has a timeout; a hung tool fails the gate instead of
eating the whole preflight budget.

Missing shellcheck/pwsh is a failure, not a skip (ubuntu runners
preinstall both). Output is pure ASCII (Windows runner safe).
Exit 0 when clean, 1 with ::error:: lines otherwise.
"""

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.S)
TOOL_TIMEOUT = 120


def fail(errors, msg):
    errors.append(msg)
    print("::error::static-check: " + msg)


def run_tool(errors, label, argv, **kwargs):
    kwargs.setdefault("timeout", TOOL_TIMEOUT)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    except subprocess.TimeoutExpired:
        fail(errors, "%s: %s timed out after %ds" % (label, argv[0], TOOL_TIMEOUT))
        return False
    except OSError as exc:
        fail(errors, "%s: cannot run %s: %s" % (label, argv[0], exc))
        return False
    if proc.returncode != 0:
        out = (proc.stdout + proc.stderr).strip()
        fail(errors, "%s failed (exit %d):\n%s" % (label, proc.returncode, out[:4000]))
        return False
    return True


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return value


def _fold_block(body):
    """YAML folded (`>`) scalar semantics for (indent, text) rows.

    Single newlines fold to spaces; blank lines and more-indented
    lines keep their line breaks.
    """
    if not body:
        return ""
    base = min(ind for ind, text in body if text.strip())
    out = []
    prev_blank = True
    prev_more = False
    for ind, text in body:
        if not text.strip():
            out.append("\n")
            prev_blank = True
            prev_more = False
            continue
        more = ind > base
        if not prev_blank:
            out.append("\n" if (more or prev_more) else " ")
        out.append(text[base:] if len(text) > base else text.lstrip())
        prev_blank = False
        prev_more = more
    return "".join(out) + "\n"


def _read_block(lines, start, key_indent, style, explicit_indent=None):
    """Read a block scalar body after lines[start]; return (script, next_i).

    The body is every following line indented deeper than the
    `run:` key (blank lines included). Literal (`|`) keeps line
    breaks; folded (`>`) applies YAML folding. B45-M5: an
    explicit indentation indicator (`|2`, `>2-`) pins the body
    indent to key_indent + digit; without it the first body
    line sets the indent.
    """
    rows = []
    body_indent = (key_indent + explicit_indent
                   if explicit_indent else None)
    j = start + 1
    while j < len(lines):
        nxt = lines[j]
        if nxt.strip() == "":
            rows.append((body_indent or key_indent + 2, ""))
            j += 1
            continue
        cur = _indent(nxt)
        if body_indent is None:
            if cur <= key_indent:
                break
            body_indent = cur
        if cur < body_indent:
            break
        rows.append((cur, nxt))
        j += 1
    # Trailing blank rows belong to the next key's spacing, not
    # the script (chomping); drop them for checking purposes.
    while rows and rows[-1][1].strip() == "":
        rows.pop()
    if style.startswith(">"):
        return _fold_block(rows), j
    if body_indent is None:
        return "", j
    return "\n".join(row[body_indent:] if row else "" for _, row in rows) + "\n", j


_BLOCK_RE = re.compile(
    r"^(?:&([A-Za-z0-9_-]+)\s+)?([|>])([+-]?[0-9]?|[0-9][+-]?)\s*(?:#.*)?$")


def _block_indicator(rest):
    """Parse a block-scalar header; return (style, digit) or None."""
    m = _BLOCK_RE.match(rest)
    if not m:
        return None
    digit = None
    for ch in m.group(3):
        if ch.isdigit():
            digit = int(ch)
    return m.group(2), digit


def _read_plain(lines, start, key_indent, first):
    """Plain/quoted scalar with folded continuation lines (B45-M5).

    `run: echo one` followed by deeper-indented lines is one
    YAML scalar ("echo one two"); the old extractor checked
    only the first line. Single newlines fold to spaces, blank
    lines to newlines.
    """
    parts = [first.strip()]
    j = start + 1
    pending_blank = 0
    while j < len(lines):
        nxt = lines[j]
        if nxt.strip() == "":
            pending_blank += 1
            j += 1
            continue
        if _indent(nxt) <= key_indent:
            break
        if pending_blank:
            parts.append("\n" * pending_blank)
            pending_blank = 0
        else:
            parts.append(" ")
        parts.append(nxt.strip())
        j += 1
    # Blank lines consumed above may belong to the next key;
    # they only matter inside the scalar, and the join below
    # ignores trailing ones because parts ends with text.
    return _unquote("".join(parts).strip()) + "\n", j - pending_blank


def _collect_anchors(lines):
    """Map YAML anchor name -> script text for `key: &name ...`.

    B45-M5: `run: *script` used to be checked as the literal
    text "*script". Anchors defined on any key (the usual
    `x-script: &script |` at top level) are resolved here.
    """
    anchors = {}
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^(\s*)(?:-\s+)?[A-Za-z0-9_.-]+:\s+&([A-Za-z0-9_-]+)\s*(.*)$",
                     line)
        if not m:
            continue
        key_indent = len(m.group(1))
        rest = m.group(3).strip()
        block = _block_indicator(rest)
        if block:
            script, _ = _read_block(lines, i, key_indent, block[0], block[1])
            anchors[m.group(2)] = script
        elif rest:
            script, _ = _read_plain(lines, i, key_indent, rest)
            anchors[m.group(2)] = script
    return anchors


def _split_flow(inner):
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


def _parse_flow_step(text):
    """Parse `{run: ..., shell: ...}` flow mapping; dict or None."""
    text = text.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return None
    step = {}
    for item in _split_flow(text[1:-1]):
        m = re.match(r"([A-Za-z][A-Za-z0-9_-]*)\s*:\s*(.*)$", item, re.S)
        if m and m.group(1) in ("run", "shell"):
            step[m.group(1)] = _unquote(m.group(2).strip())
    return step


def extract_run_blocks_from_text(text):
    """Yield (shell, script, first_line_no) for each step run: block.

    B45-M5: indentation is detected, not assumed to be the
    2-space house style -- 4-space workflows, indentless step
    sequences, flow-style steps, block indentation indicators
    (`|2`), plain multi-line scalars and anchor/alias runs all
    extract. A matrix job whose runner varies by leg (windows
    + unix, no explicit shell) yields the block once per shell
    so neither leg's syntax goes unchecked. Only keys at the
    step's own key indent count, so `env: {run: x}` or a
    `with:` input named run is never mistaken for a command.
    An alias that cannot be resolved yields shell
    "unresolved-anchor", which main() fails on -- never a
    silent skip.
    """
    lines = text.splitlines()
    anchors = _collect_anchors(lines)

    # Pass 1: workflow defaults + per-job shell/runner facts.
    workflow_shell = None
    job_shell = {}
    job_windows = {}   # job -> True (windows only) / "mixed"
    jobs_indent = None
    job_indent = None
    job_starts = []    # (line_idx, job_name)
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = _indent(line)
        stripped = line.strip()
        if jobs_indent is None:
            if stripped == "jobs:":
                jobs_indent = ind
            continue
        if ind <= jobs_indent:
            jobs_indent = -1  # jobs section ended
            continue
        if jobs_indent >= 0:
            if job_indent is None:
                job_indent = ind
            if ind == job_indent:
                m = re.match(r"([A-Za-z0-9_.-]+):\s*$", stripped)
                if m:
                    job_starts.append((i, m.group(1)))
    # Workflow-level defaults live before `jobs:`.
    workflow_shell = _defaults_shell(
        lines[:job_starts[0][0]] if job_starts else lines, 0)
    for pos, (start, job) in enumerate(job_starts):
        end = job_starts[pos + 1][0] if pos + 1 < len(job_starts) else len(lines)
        segment = lines[start + 1:end]
        body = [ln for ln in segment if ln.strip()
                and not ln.lstrip().startswith("#")]
        if not body:
            continue
        key_indent = min(_indent(ln) for ln in body)
        shell = _defaults_shell(segment, key_indent)
        if shell:
            job_shell[job] = shell
        runs_on = ""
        for ln in body:
            if _indent(ln) == key_indent:
                m = re.match(r"runs-on:\s*(.+)$", ln.strip())
                if m:
                    runs_on = m.group(1)
        if "windows" in runs_on and "matrix" not in runs_on:
            job_windows[job] = True
        elif "matrix" in runs_on:
            seg_text = "\n".join(segment)
            has_win = bool(re.search(r"windows", seg_text))
            has_unix = bool(re.search(r"ubuntu|macos|linux", seg_text))
            if has_win and has_unix:
                job_windows[job] = "mixed"
            elif has_win:
                job_windows[job] = True

    # Pass 2: steps.
    blocks = []
    current_job = None
    steps_indent = None
    item_indent = None
    step = None  # dict(shell, script, line_no, key_indent, force_shell)

    def resolve_shells(step_shell):
        if step_shell:
            return [step_shell]
        shell = job_shell.get(current_job) or workflow_shell
        if shell:
            return [shell]
        win = job_windows.get(current_job)
        if win == "mixed":
            return ["bash", "pwsh"]
        return ["pwsh" if win else "bash"]

    def flush():
        nonlocal step
        if step is not None and step["script"] is not None:
            if step.get("force_shell"):
                blocks.append((step["force_shell"], step["script"],
                               step["line_no"]))
            else:
                for shell in resolve_shells(step["shell"]):
                    blocks.append((shell, step["script"], step["line_no"]))
        step = None

    def add_flow_step(flow, line_no):
        if not flow or "run" not in flow:
            return
        script = flow["run"]
        alias = re.match(r"^\*([A-Za-z0-9_-]+)$", script.strip())
        if alias:
            if alias.group(1) in anchors:
                script = anchors[alias.group(1)]
            else:
                blocks.append(("unresolved-anchor", script, line_no))
                return
        for shell in resolve_shells(flow.get("shell")):
            blocks.append((shell, script + "\n", line_no))

    job_at = {start: name for start, name in job_starts}
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent(line)
        if i in job_at:
            flush()
            current_job = job_at[i]
            steps_indent = None
            item_indent = None
            i += 1
            continue
        if ind == 0:
            flush()
            current_job = None
            steps_indent = None
            item_indent = None
            i += 1
            continue
        if current_job is None:
            i += 1
            continue
        m = re.match(r"steps:\s*(.*)$", stripped)
        if m and steps_indent is None:
            flush()
            rest = m.group(1).strip()
            if rest.startswith("["):
                # Flow sequence, possibly spanning lines.
                joined = rest
                j = i
                while joined.count("[") > joined.count("]") \
                        and j + 1 < len(lines):
                    j += 1
                    joined += " " + lines[j].strip()
                inner = joined[joined.index("[") + 1:joined.rindex("]")]
                for item in _split_flow(inner):
                    add_flow_step(_parse_flow_step(item), i + 1)
                i = j + 1
                continue
            steps_indent = ind
            item_indent = None
            i += 1
            continue
        if steps_indent is None:
            i += 1
            continue
        if ind < steps_indent or (ind == steps_indent
                                  and not stripped.startswith("- ")):
            flush()
            steps_indent = None
            item_indent = None
            continue
        item = re.match(r"^(\s*)-(\s+)(.*)$", line)
        if item and (item_indent is None and ind >= steps_indent
                     or ind == item_indent):
            # Nested lists inside a step are deeper than the
            # step items; the first dash sets the item indent.
            if item_indent is None:
                item_indent = ind
            flush()
            rest = item.group(3)
            key_indent = ind + 1 + len(item.group(2))
            flow = _parse_flow_step(rest)
            if flow is not None:
                add_flow_step(flow, i + 1)
                step = {"shell": None, "script": None, "line_no": None,
                        "key_indent": key_indent}
                i += 1
                continue
            step = {"shell": None, "script": None, "line_no": None,
                    "key_indent": key_indent}
            consumed = _step_key(lines, i, rest, key_indent, step, anchors)
            i = consumed if consumed is not None else i + 1
            continue
        if step is not None and ind == step["key_indent"]:
            consumed = _step_key(lines, i, stripped, ind, step, anchors)
            i = consumed if consumed is not None else i + 1
            continue
        i += 1
    flush()
    return blocks


def _defaults_shell(segment, parent_indent):
    """defaults.run.shell at parent_indent within a line segment."""
    defaults_indent = None
    run_indent = None
    for line in segment:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = _indent(line)
        stripped = line.strip()
        if defaults_indent is None:
            if stripped == "defaults:" and ind == parent_indent:
                defaults_indent = ind
            continue
        if ind <= defaults_indent:
            break
        if run_indent is None:
            if stripped == "run:":
                run_indent = ind
            continue
        if ind <= run_indent:
            break
        m = re.match(r"shell:\s*(\S+)", stripped)
        if m:
            return _unquote(m.group(1))
    return None


def _step_key(lines, i, text, key_indent, step, anchors):
    """Handle one step-level key; return next line index or None."""
    m = re.match(r"shell:\s*(\S+)\s*(?:#.*)?$", text)
    if m:
        step["shell"] = _unquote(m.group(1))
        return i + 1
    m = re.match(r"run:\s*(.*)$", text)
    if not m:
        return None
    rest = m.group(1).strip()
    step["line_no"] = i + 1
    block = _block_indicator(rest)
    if block:
        script, nxt = _read_block(lines, i, key_indent, block[0], block[1])
        step["script"] = script
        step["line_no"] = i + 2
        return nxt
    alias = re.match(r"^\*([A-Za-z0-9_-]+)\s*(?:#.*)?$", rest)
    if alias:
        if alias.group(1) in anchors:
            step["script"] = anchors[alias.group(1)]
        else:
            step["script"] = rest
            step["force_shell"] = "unresolved-anchor"
        return i + 1
    anchored = re.match(r"^&[A-Za-z0-9_-]+\s+(.+)$", rest)
    if anchored:
        rest = anchored.group(1).strip()
    if rest:
        script, nxt = _read_plain(lines, i, key_indent, rest)
        step["script"] = script
        return nxt
    step["script"] = ""
    return i + 1


def extract_run_blocks(path):
    with open(path, encoding="utf-8") as fh:
        return extract_run_blocks_from_text(fh.read())


SELF_TEST_CASES = [
    # (label, workflow text, expected [(shell, script-substring)])
    (
        "inline - run: step",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: |\n          echo inline\n",
        [("bash", "echo inline")],
    ),
    (
        "shell after run",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - name: x\n        run: |\n          Write-Host hi\n"
        "        shell: pwsh\n",
        [("pwsh", "Write-Host hi")],
    ),
    (
        "job defaults shell",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    defaults:\n"
        "      run:\n        shell: pwsh\n    steps:\n"
        "      - run: Write-Host hi\n",
        [("pwsh", "Write-Host hi")],
    ),
    (
        "workflow defaults shell",
        "defaults:\n  run:\n    shell: pwsh\njobs:\n  a:\n"
        "    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: Write-Host hi\n",
        [("pwsh", "Write-Host hi")],
    ),
    (
        "windows runner defaults to pwsh",
        "jobs:\n  a:\n    runs-on: windows-latest\n    steps:\n"
        "      - run: Write-Host hi\n",
        [("pwsh", "Write-Host hi")],
    ),
    (
        "env run key is not a command",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - name: x\n        env:\n          run: not-a-command\n"
        "        run: echo real\n",
        [("bash", "echo real")],
    ),
    (
        "folded block folds single newlines",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: >\n          echo one\n          two\n\n          echo next\n",
        [("bash", "echo one two\necho next")],
    ),
    (
        "two steps keep their own shells",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: echo a\n        shell: bash\n"
        "      - run: Write-Host b\n        shell: pwsh\n",
        [("bash", "echo a"), ("pwsh", "Write-Host b")],
    ),
    (
        "four-space indent",
        "jobs:\n    a:\n        runs-on: ubuntu-22.04\n        steps:\n"
        "            - run: |\n                  echo four\n",
        [("bash", "echo four")],
    ),
    (
        "indentless steps sequence",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "    - run: echo indentless\n",
        [("bash", "echo indentless")],
    ),
    (
        "block indentation indicator",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: |2\n          echo indicated\n",
        [("bash", "echo indicated")],
    ),
    (
        "folded block with indicator and chomp",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: >2-\n          echo one\n          two\n",
        [("bash", "echo one two")],
    ),
    (
        "plain multi-line run folds",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: echo one\n          two\n",
        [("bash", "echo one two")],
    ),
    (
        "flow steps sequence",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n"
        "    steps: [{run: echo flow, shell: bash}, {uses: x/y@z}]\n",
        [("bash", "echo flow")],
    ),
    (
        "flow step item",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - {run: Write-Host flow, shell: pwsh}\n",
        [("pwsh", "Write-Host flow")],
    ),
    (
        "anchor alias run resolves",
        "x-script: &s |\n  echo anchored\njobs:\n  a:\n"
        "    runs-on: ubuntu-22.04\n    steps:\n      - run: *s\n",
        [("bash", "echo anchored")],
    ),
    (
        "unresolved alias fails closed",
        "jobs:\n  a:\n    runs-on: ubuntu-22.04\n    steps:\n"
        "      - run: *missing\n",
        [("unresolved-anchor", "*missing")],
    ),
    (
        "mixed matrix checked under both shells",
        "jobs:\n  a:\n    strategy:\n      matrix:\n"
        "        os: [ubuntu-22.04, windows-latest]\n"
        "    runs-on: ${{ matrix.os }}\n    steps:\n"
        "      - run: echo mixed\n",
        [("bash", "echo mixed"), ("pwsh", "echo mixed")],
    ),
    (
        "windows-only matrix defaults to pwsh",
        "jobs:\n  a:\n    strategy:\n      matrix:\n"
        "        os: [windows-latest]\n"
        "    runs-on: ${{ matrix.os }}\n    steps:\n"
        "      - run: Write-Host win\n",
        [("pwsh", "Write-Host win")],
    ),
]


def self_test(errors):
    for label, text, expected in SELF_TEST_CASES:
        got = extract_run_blocks_from_text(text)
        if len(got) != len(expected):
            fail(errors, "extractor self-test %r: got %d blocks, want %d"
                 % (label, len(got), len(expected)))
            continue
        for (shell, script, _), (want_shell, want_text) in zip(got, expected):
            if shell != want_shell or want_text not in script:
                fail(errors, "extractor self-test %r: got (%s, %r), want (%s, %r)"
                     % (label, shell, script, want_shell, want_text))


def check_pwsh_file(errors, label, path):
    script = (
        "$t=$null; $e=$null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        "$env:STATIC_CHECK_PWSH_FILE, [ref]$t, [ref]$e); "
        "if ($e -and $e.Count -gt 0) { "
        "$e | ForEach-Object { Write-Host $_.Message }; exit 1 }"
    )
    env = dict(os.environ, STATIC_CHECK_PWSH_FILE=os.path.abspath(path))
    return run_tool(errors, label, ["pwsh", "-NoProfile", "-Command", script], env=env)



def _yaml_reconcile(errors, rel, path, extracted):
    """Cross-check extracted count against a real YAML parse.

    Only when python-yaml happens to be available (it is not
    guaranteed on runners; the per-file floors are the always-
    on guard). Mixed-matrix blocks extract twice, so extracted
    may exceed the YAML step count but never fall below it.
    """
    try:
        import yaml
    except ImportError:
        return
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except Exception as exc:  # noqa: BLE001 - gate failure
        fail(errors, "%s: YAML parse failed: %s" % (rel, exc))
        return
    want = 0
    jobs = (data or {}).get("jobs") or {}
    for job in jobs.values():
        for step in (job or {}).get("steps") or []:
            if isinstance(step, dict) and "run" in step:
                want += 1
    if extracted < want:
        fail(errors, "%s: extracted %d run blocks but YAML has %d "
             "run steps" % (rel, extracted, want))


def main():
    errors = []
    os.chdir(ROOT)
    self_test(errors)
    shell_scripts = ["install.sh", "deploy/entrypoint.sh", "deploy/healthcheck.sh"]
    for rel in shell_scripts:
        run_tool(errors, "sh -n " + rel, ["sh", "-n", rel])
    run_tool(
        errors,
        "shellcheck (warning) install/deploy scripts",
        ["shellcheck", "--severity=warning"] + shell_scripts,
    )
    check_pwsh_file(errors, "pwsh parse install.ps1", "install.ps1")
    # The gate scripts themselves must at least compile; a
    # syntax error in a checker would otherwise only surface
    # as a confusing preflight traceback.
    for name in ("static_check.py", "version_check.py", "consistency_check.py"):
        path = os.path.join(ROOT, ".github", "workflows", name)
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    compile(fh.read(), name, "exec")
            except SyntaxError as exc:
                fail(errors, "%s does not compile: %s" % (name, exc))

    wf_dir = os.path.join(ROOT, ".github", "workflows")
    # B45-M5: per-file run-block floors. Removing a block (or
    # reshaping YAML so the extractor sees fewer) turns the
    # gate red until the floor is consciously updated here.
    min_blocks = {"ci.yml": 12, "docker.yml": 12,
                  "promote-latest.yml": 3, "release.yml": 21}
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in sorted(os.listdir(wf_dir)):
            if not (name.endswith(".yml") or name.endswith(".yaml")):
                continue
            rel = ".github/workflows/" + name
            blocks = extract_run_blocks(os.path.join(wf_dir, name))
            floor = min_blocks.get(name, 0)
            if len(blocks) < floor:
                fail(errors, "%s: extracted %d run blocks, floor is %d "
                     "(extractor regression or a block was removed; "
                     "update the floor consciously)"
                     % (rel, len(blocks), floor))
            _yaml_reconcile(errors, rel, os.path.join(wf_dir, name),
                            len(blocks))
            for shell, script, line_no in blocks:
                if not script.strip():
                    fail(errors, "%s:%d run block (%s) extracted empty"
                         % (rel, line_no, shell))
                    continue
                checked += 1
                label = "%s:%d run block (%s)" % (rel, line_no, shell)
                cleaned = EXPR_RE.sub("$__GHA_EXPR__", script)
                if shell in ("pwsh", "powershell"):
                    tmp_path = os.path.join(tmp, "block.ps1")
                    with open(tmp_path, "w", encoding="utf-8") as fh:
                        fh.write(cleaned)
                    check_pwsh_file(errors, "pwsh parse " + label, tmp_path)
                elif shell in ("bash", "sh"):
                    tmp_path = os.path.join(tmp, "block.sh")
                    with open(tmp_path, "w", encoding="utf-8") as fh:
                        fh.write(cleaned)
                    run_tool(errors, "bash -n " + label, ["bash", "-n", tmp_path])
                    # error severity: syntax-class findings
                    # (SC1087 and friends) without forcing style
                    # rewrites of intentional word splitting.
                    run_tool(
                        errors,
                        "shellcheck (error) " + label,
                        ["shellcheck", "--severity=error", "--shell=bash", tmp_path],
                    )
                elif shell == "python":
                    try:
                        compile(cleaned, label, "exec")
                    except SyntaxError as exc:
                        fail(errors, label + ": python syntax error: %s" % exc)
                else:
                    fail(errors, label + ": unknown shell, not checked")
    if errors:
        print("static-check: %d failure(s)" % len(errors))
        return 1
    print(
        "static-check: ok (3 shell scripts, install.ps1, %d workflow run blocks)"
        % checked
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
