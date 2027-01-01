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


def _read_block(lines, start, key_indent, style):
    """Read a block scalar body after lines[start]; return (script, next_i).

    The body is every following line indented deeper than the
    `run:` key (blank lines included). Literal (`|`) keeps line
    breaks; folded (`>`) applies YAML folding.
    """
    rows = []
    body_indent = None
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


def extract_run_blocks_from_text(text):
    """Yield (shell, script, first_line_no) for each step run: block.

    Two passes over the lines: first collect workflow/job
    `defaults.run.shell` and each job's runner OS, then walk
    `steps:` lists collecting each step's `run:`/`shell:` keys
    in either order. Only keys at the step's own key indent
    count, so `env: {run: x}` or a `with:` input named run is
    never mistaken for a command.
    """
    lines = text.splitlines()

    # Pass 1: defaults + job boundaries/runners.
    workflow_shell = None
    job_shell = {}
    job_windows = {}
    current_job = None
    in_jobs = False
    defaults_indent = None
    defaults_run_indent = None
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = _indent(line)
        stripped = line.strip()
        if ind == 0:
            in_jobs = stripped == "jobs:"
            current_job = None
            defaults_indent = None
            defaults_run_indent = None
            if stripped == "defaults:":
                defaults_indent = 0
            continue
        if defaults_indent is not None and ind <= defaults_indent:
            defaults_indent = None
            defaults_run_indent = None
        if in_jobs and ind == 2 and re.match(r"[A-Za-z0-9_.-]+:\s*$", stripped):
            current_job = stripped[:-1]
            defaults_indent = None
            defaults_run_indent = None
            continue
        if stripped == "defaults:" and (ind == 2 or current_job is not None):
            defaults_indent = ind
            defaults_run_indent = None
            continue
        if defaults_indent is not None:
            if stripped == "run:" and ind > defaults_indent:
                defaults_run_indent = ind
                continue
            m = re.match(r"shell:\s*(\S+)", stripped)
            if m and defaults_run_indent is not None and ind > defaults_run_indent:
                shell = _unquote(m.group(1))
                if defaults_indent == 0:
                    workflow_shell = shell
                elif current_job is not None:
                    job_shell[current_job] = shell
                continue
        if current_job is not None and ind == 4:
            m = re.match(r"runs-on:\s*(.+)$", stripped)
            if m and "windows" in m.group(1):
                job_windows[current_job] = True

    # Pass 2: steps.
    blocks = []
    current_job = None
    in_jobs = False
    steps_indent = None
    step = None  # dict(shell, script, line_no, key_indent)

    def flush():
        nonlocal step
        if step is not None and step["script"] is not None:
            shell = step["shell"]
            if shell is None:
                shell = job_shell.get(current_job) or workflow_shell
            if shell is None:
                shell = "pwsh" if job_windows.get(current_job) else "bash"
            blocks.append((shell, step["script"], step["line_no"]))
        step = None

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        ind = _indent(line)
        if ind == 0:
            flush()
            in_jobs = stripped == "jobs:"
            current_job = None
            steps_indent = None
            i += 1
            continue
        if in_jobs and ind == 2 and re.match(r"[A-Za-z0-9_.-]+:\s*$", stripped):
            flush()
            current_job = stripped[:-1]
            steps_indent = None
            i += 1
            continue
        if stripped == "steps:" and current_job is not None:
            flush()
            steps_indent = ind
            i += 1
            continue
        if steps_indent is None:
            i += 1
            continue
        if ind <= steps_indent:
            flush()
            steps_indent = None
            continue
        item = re.match(r"^(\s*)-\s+(.*)$", line)
        if item and len(item.group(1)) == steps_indent + 2:
            flush()
            key_indent = steps_indent + 4
            step = {"shell": None, "script": None, "line_no": None,
                    "key_indent": key_indent}
            # The first key may share the dash line (`- run: |`).
            rest = item.group(2)
            consumed = _step_key(lines, i, rest, key_indent, step)
            i = consumed if consumed is not None else i + 1
            continue
        if step is not None and ind == step["key_indent"]:
            consumed = _step_key(lines, i, stripped, ind, step)
            i = consumed if consumed is not None else i + 1
            continue
        i += 1
    flush()
    return blocks


def _step_key(lines, i, text, key_indent, step):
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
    block = re.match(r"^([|>][+-]?)\s*(?:#.*)?$", rest)
    if block:
        script, nxt = _read_block(lines, i, key_indent, block.group(1))
        step["script"] = script
        step["line_no"] = i + 2
        return nxt
    if rest:
        step["script"] = _unquote(rest) + "\n"
        return i + 1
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
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in sorted(os.listdir(wf_dir)):
            if not (name.endswith(".yml") or name.endswith(".yaml")):
                continue
            rel = ".github/workflows/" + name
            for shell, script, line_no in extract_run_blocks(os.path.join(wf_dir, name)):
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
