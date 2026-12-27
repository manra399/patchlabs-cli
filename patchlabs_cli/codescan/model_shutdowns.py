"""PL-046: the app asks OpenAI for a model that is shut down, or about to be.

After a model's shutdown date OpenAI answers every request for it with an error, so the feature that calls it stops
working with no deploy on your side. AI builders wrote whatever model name was current when the app was made
(gpt-4o, gpt-4o-mini, gpt-5-mini, o3), and nobody looks at it again until users report the chat is broken.

Text only, line based. A hit is a quoted model id, or an .env value, that is exactly one of the ids on OpenAI's
deprecations page (also with an 'openai/' prefix, as OpenRouter and the AI SDK gateway write it). To keep other
strings out, the line or the one above it must mention a model, or the file must talk to OpenAI. Object keys
('gpt-4o': price) are skipped: a lookup table is not a request.
A file naming more than 8 of them is a model menu or provider catalog and gets one low finding.
Severity: high when the shutdown date has passed (requests fail now), medium within 60 days, low after that.
"""
import datetime
import re

from .common import finding, is_comment, is_test
from .model_shutdowns_data import FETCHED, MODELS, SOURCE

JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro")
PY_EXT = (".py",)
SOON_DAYS = 60
CATALOG = 8          # more distinct retired models than this in one file = a model menu

BY_ID = {m[0]: m for m in MODELS}
_IDS = "|".join(re.escape(i) for i in sorted(BY_ID, key=len, reverse=True))
LITERAL = re.compile(r"(['\"`])(?:openai/)?(" + _IDS + r")\1(\s*:)?")
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?(?:openai/)?(" + _IDS + r")['\"]?\s*(?:#.*)?$")
# the literal is compared against, not sent: x === "gpt-4o", name.includes('gpt-4'), case "o3":
COMPARED = re.compile(r"(?:[=!]==?|\b(?:includes|startsWith|endsWith|indexOf|startswith|endswith|test|match)\s*\(|"
                      r"\bin\s*\(?|\bcase|\bnot\s+in)\s*$")
MODEL_WORD = re.compile(r"model|engine|deployment|llm", re.I)
OPENAI_FILE = re.compile(r"openai|api\.openai\.com|@ai-sdk/openai|openrouter", re.I)

# OpenAI's page: the listed text-to-speech replacement can't run on /v1/audio/speech, so a name swap breaks the call.
SPEECH = re.compile(r"^(?:tts-1|gpt-4o-mini-tts)")


def _when(shutdown, today):
    d = datetime.date.fromisoformat(shutdown)
    days = (d - today).days
    pretty = f"{d.day} {d.strftime('%b %Y')}"
    if days <= 0:
        return "high", f"shut down on {pretty}: OpenAI rejects requests for it"
    if days <= SOON_DAYS:
        return "medium", f"shuts down on {pretty} ({days} days)"
    return "low", f"shuts down on {pretty}"


def _hit(rel, n, line, mid, today):
    _, shutdown, repl, alias = BY_ID[mid]
    sev, when = _when(shutdown, today)
    note = " (the undated name points at a snapshot on the same list)" if alias else ""
    fix = (f"Change the model to {repl}{note}, or read the model name from one environment variable so the next "
           f"shutdown is a one-line change. Test the feature after switching: newer models can answer in a "
           f"different format or need different parameters. Dates from {SOURCE}, read {FETCHED}.")
    if SPEECH.match(mid):
        fix = (f"Changing the name is not enough: OpenAI's replacement, {repl}, can't run on /v1/audio/speech. Move "
               f"the speech call to the Realtime API, then check the voice, the audio format and that the speech "
               f"matches your text. Dates from {SOURCE}, read {FETCHED}.")
    return finding("PL-046", sev, f"App uses OpenAI model {mid}, which {when}", rel, n, line.strip()[:200], fix,
                   obj=mid)


def check_model_shutdowns(repo, today=None):
    today = today or datetime.date.today()
    out = []
    for rel in repo.rels():
        if is_test(rel) or "/node_modules/" in "/" + rel:
            continue
        f = repo.files[rel]
        if f.base.startswith(".env"):
            for n, line in enumerate(f.lines, 1):
                m = ENV_LINE.match(line)
                if m and MODEL_WORD.search(m.group(1)):
                    out.append(_hit(rel, n, line, m.group(2), today))
            continue
        if f.ext in JS_EXT:
            kind = "code"
        elif f.ext in PY_EXT:
            kind = "hash"
        else:
            continue
        openai_file = bool(OPENAI_FILE.search(f.text))
        prev = ""
        found = []
        for n, line in enumerate(f.lines, 1):
            if is_comment(line, kind):
                prev = line
                continue
            for m in LITERAL.finditer(line):
                if m.group(3) or COMPARED.search(line[:m.start()]):   # lookup key or comparison, not a request
                    continue
                before = line[:m.start()]
                if any(before.count(q) % 2 for q in "'\"`" if q != m.group(1)):   # inside a longer string (prose)
                    continue
                if openai_file or MODEL_WORD.search(line) or MODEL_WORD.search(prev):
                    found.append(_hit(rel, n, line, m.group(2), today))
                    break
            prev = line
        if len({h["object"] for h in found}) > CATALOG:
            out.append(_catalog(rel, found))
        else:
            out.extend(found)
    return out


def _catalog(rel, found):
    """A file naming many retired models is a model menu or provider catalog, not one request: one low finding."""
    ids = sorted({h["object"] for h in found})
    first = found[0]
    return finding("PL-046", "low", f"Model list offers {len(ids)} OpenAI models that are shut down or about to be",
                   rel, first["line_no"], ", ".join(ids)[:200],
                   "Remove retired models from the list users pick from, or mark them, so nobody picks one that "
                   "fails. Each model's date and replacement: https://patchlabs.dev/tools/model-shutdown-check",
                   obj=rel)
