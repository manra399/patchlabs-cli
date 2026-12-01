"""Turn `patchlabs scan --json` output into GitHub annotations, a job summary and step outputs.

Standard library only. Evidence is left out on purpose: job summaries and annotations
are visible to anyone who can read the repository's Actions runs.
"""
import json
import os
import sys

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "info": "notice"}
ORDER = ["critical", "high", "medium", "low", "info"]


def esc(s):
    return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    return esc(s).replace(":", "%3A").replace(",", "%2C")


def cell(s):
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def page(fid):
    return f"https://patchlabs.dev/findings/{fid.lower()}"


def main(argv):
    path, fail_on, annotate = argv[1], argv[2], argv[3] == "true"
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"::error title=PatchLabs::Could not read the scan output: {esc(exc)}")
        return 0
    findings = data.get("findings", [])
    counts = data.get("stats", {}).get("counts", {})
    root = data.get("path") or "."

    if annotate:
        for f in findings:
            props = [f"title={esc_prop(f['id'] + ' ' + f.get('title', ''))}"]
            if f.get("file"):
                fp = f["file"] if root in (".", "") else os.path.join(root, f["file"])
                props.append(f"file={esc_prop(os.path.normpath(fp))}")
                if f.get("line_no"):
                    props.append(f"line={int(f['line_no'])}")
            msg = f"{f.get('fix', '')} {page(f['id'])}".strip()
            print(f"::{LEVEL.get(f.get('severity'), 'notice')} {','.join(props)}::{esc(msg)}")

    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"findings={len(findings)}\n")
            for sev in ("critical", "high"):
                fh.write(f"{sev}={counts.get(sev, 0)}\n")

    lines = ["## PatchLabs leak check", ""]
    if not findings:
        lines.append(f"No findings in `{cell(root)}` (patchlabs-cli {cell(data.get('version'))}).")
    else:
        tally = ", ".join(f"{counts[s]} {s}" for s in ORDER if counts.get(s))
        lines += [f"{len(findings)} finding(s): {tally}. Step fails at `{cell(fail_on)}` and above.", "",
                  "| Severity | Finding | Where | Fix |", "|---|---|---|---|"]
        for f in sorted(findings, key=lambda x: ORDER.index(x.get("severity", "info")) if x.get("severity") in ORDER else 9):
            where = f.get("file") or f.get("object") or ""
            if f.get("file") and f.get("line_no"):
                where += f":{f['line_no']}"
            lines.append(f"| {cell(f.get('severity'))} | [{cell(f['id'])}]({page(f['id'])}) {cell(f.get('title'))} "
                         f"| `{cell(where)}` | {cell(f.get('fix'))} |")
    lines += ["", "Static read of code and SQL; nothing was run against a live database. "
              "The hosted check at [patchlabs.dev](https://patchlabs.dev) rebuilds a copy of the database, "
              "tests who can read what, and re-tests the fix."]
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    text = "\n".join(lines) + "\n"
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
