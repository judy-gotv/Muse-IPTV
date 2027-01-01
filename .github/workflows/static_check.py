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
  blocks get a real pwsh parse. GitHub ${{ }} expressions are
  replaced with a placeholder word first, since they are not
  shell syntax.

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


def fail(errors, msg):
    errors.append(msg)
    print("::error::static-check: " + msg)


def run_tool(errors, label, argv, **kwargs):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    except OSError as exc:
        fail(errors, "%s: cannot run %s: %s" % (label, argv[0], exc))
        return False
    if proc.returncode != 0:
        out = (proc.stdout + proc.stderr).strip()
        fail(errors, "%s failed (exit %d):\n%s" % (label, proc.returncode, out[:4000]))
        return False
    return True


def extract_run_blocks(path):
    """Yield (shell, script, first_line_no) for each run: block.

    Handles the two shapes used in this repo: `run: |` block
    scalars (indented body) and single-line `run: <cmd>`. The
    step's `shell:` (when present before the run key at the same
    step) decides bash vs pwsh; default is bash (ubuntu) except
    a block whose step runs on windows with no shell key, which
    this repo always marks explicitly.
    """
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    blocks = []
    shell = "bash"
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        # A new step resets the shell guess.
        if re.match(r"-\s+(name|uses|run):", stripped):
            shell = "bash"
        m = re.match(r"shell:\s*(\S+)", stripped)
        if m:
            shell = m.group(1)
        m = re.match(r"(\s*)run:\s*(.*)$", line)
        if m:
            indent, rest = len(m.group(1)), m.group(2).strip()
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                body = []
                j = i + 1
                body_indent = None
                while j < len(lines):
                    nxt = lines[j]
                    if nxt.strip() == "":
                        body.append("")
                        j += 1
                        continue
                    cur = len(nxt) - len(nxt.lstrip())
                    if body_indent is None:
                        if cur <= indent:
                            break
                        body_indent = cur
                    if cur < body_indent:
                        break
                    body.append(nxt[body_indent:])
                    j += 1
                blocks.append((shell, "\n".join(body) + "\n", i + 2))
                i = j
                shell = "bash"
                continue
            elif rest:
                blocks.append((shell, rest + "\n", i + 1))
                shell = "bash"
        i += 1
    return blocks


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
    shell_scripts = ["install.sh", "deploy/entrypoint.sh", "deploy/healthcheck.sh"]
    for rel in shell_scripts:
        run_tool(errors, "sh -n " + rel, ["sh", "-n", rel])
    run_tool(
        errors,
        "shellcheck (warning) install/deploy scripts",
        ["shellcheck", "--severity=warning"] + shell_scripts,
    )
    check_pwsh_file(errors, "pwsh parse install.ps1", "install.ps1")

    wf_dir = os.path.join(ROOT, ".github", "workflows")
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in sorted(os.listdir(wf_dir)):
            if not name.endswith(".yml"):
                continue
            rel = ".github/workflows/" + name
            for shell, script, line_no in extract_run_blocks(os.path.join(wf_dir, name)):
                checked += 1
                label = "%s:%d run block (%s)" % (rel, line_no, shell)
                cleaned = EXPR_RE.sub("$__GHA_EXPR__", script)
                if shell == "pwsh":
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
