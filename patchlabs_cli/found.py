"""One optional question, asked once per machine after the first `patchlabs scan` in a terminal:
"How did you find PatchLabs?"

It is never asked in CI, in a pipe, with --json, with --offline, or when PATCHLABS_NO_ASK is set. Pressing Enter
skips it. Only a chosen answer is sent: one POST of {"p": "/found/<answer>", "r": "cli"} to PatchLabs' own cookieless
counter, which keeps a daily total per answer and nothing else (no repository data, no path, no IP kept). Either
way a marker file is written so it is never asked again.
"""
import json
import os
import sys
from urllib.request import Request, urlopen

COUNTER = "https://api.patchlabs.dev/t"
OPTIONS = (("chatgpt", "ChatGPT"), ("claude", "Claude"), ("google-ai", "Google AI answer"),
           ("perplexity", "Perplexity"), ("copilot", "Copilot"), ("google", "Google search"),
           ("github", "GitHub or MCP list"), ("linkedin", "LinkedIn"), ("friend", "A friend"), ("other", "Other"))
CI_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "JENKINS_URL", "TF_BUILD", "CODEBUILD_BUILD_ID")


def marker_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "patchlabs", "asked-how-found")


def should_ask(args, stdin=None, stdout=None):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    if os.environ.get("PATCHLABS_NO_ASK") or any(os.environ.get(v) for v in CI_VARS):
        return False
    if getattr(args, "json", False) or getattr(args, "offline", False):
        return False
    try:
        if not (stdin.isatty() and stdout.isatty()):
            return False
    except (AttributeError, ValueError):
        return False
    return not os.path.exists(marker_path())


def _remember():
    path = marker_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("asked\n")
    except OSError:
        pass


def _send(answer, timeout=3):
    body = json.dumps({"p": f"/found/{answer}", "r": "cli"}).encode()
    try:
        urlopen(Request(COUNTER, data=body, headers={"Content-Type": "text/plain"}, method="POST"), timeout=timeout).close()
        return True
    except Exception:  # a counter that is down must never break or slow a scan
        return False


def ask(read=input, write=None, send=_send):
    """Ask once; return the answer key sent, or None when skipped."""
    write = write or sys.stdout.write
    _remember()
    menu = "  ".join(f"{i}) {label}" for i, (_, label) in enumerate(OPTIONS, 1))
    write("\nOne-time question, optional: how did you find PatchLabs?\n"
          f"{menu}\n"
          "Type a number, or press Enter to skip. Only the answer is sent, as an anonymous count; "
          "it is never asked again.\n")
    try:
        raw = read("> ").strip()
    except (EOFError, KeyboardInterrupt):
        write("\n")
        return None
    if not raw.isdigit() or not 1 <= int(raw) <= len(OPTIONS):
        return None
    key = OPTIONS[int(raw) - 1][0]
    write("Thanks.\n" if send(key) else "Thanks (could not reach the counter; nothing was saved).\n")
    return key
