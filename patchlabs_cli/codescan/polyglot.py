"""Dependency versions for non-JavaScript stacks, read as text (never runs a package manager).

9 Dec 2026: PatchLabs covers every kind of app, not only Lovable/Supabase. Supported here:
  Python   requirements*.txt (== pins), poetry.lock, Pipfile.lock, uv.lock          -> OSV "PyPI"
  Ruby     Gemfile.lock                                                              -> OSV "RubyGems"
  Go       go.mod (require lines; go.sum ignored, it lists every historical hash)   -> OSV "Go"
  PHP      composer.lock                                                             -> OSV "Packagist"
  Rust     Cargo.lock                                                                -> OSV "crates.io"
  Java/Kotlin gradle.lockfile, pom.xml (literal <version> values only)               -> OSV "Maven"
Each parser returns [(name, version, direct)].
"""
import json
import re

ECOSYSTEM = {
    "poetry.lock": "PyPI", "Pipfile.lock": "PyPI", "uv.lock": "PyPI",
    "Gemfile.lock": "RubyGems", "go.mod": "Go", "composer.lock": "Packagist",
    "Cargo.lock": "crates.io", "gradle.lockfile": "Maven", "pom.xml": "Maven",
}
REQ_RE = re.compile(r"^requirements[\w.-]*\.txt$", re.I)
_VER = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+.]?[0-9A-Za-z.+-]+)?$")


def is_lockfile(base):
    return base in ECOSYSTEM or bool(REQ_RE.match(base))


def ecosystem_of(base):
    return "PyPI" if REQ_RE.match(base) else ECOSYSTEM.get(base)


def _ok(name, version):
    return bool(name) and bool(version) and len(name) < 215 and len(version) < 100 and bool(_VER.match(version))


def parse_requirements(text):
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)", line)
        if m and _ok(m.group(1), m.group(2)):
            out.append((m.group(1).lower().replace("_", "-"), m.group(2), True))
    return out


def _toml_packages(text):
    """[[package]] blocks with name = "..." and version = "..." (poetry.lock, uv.lock, Cargo.lock)."""
    out = []
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        block = re.split(r"^\[(?!\[package\])", block, maxsplit=1, flags=re.M)[0]
        n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if n and v and _ok(n.group(1), v.group(1)):
            out.append((n.group(1), v.group(1), False))
    return out


def parse_poetry_lock(text):
    return [(n.lower().replace("_", "-"), v, d) for n, v, d in _toml_packages(text)]


parse_uv_lock = parse_poetry_lock


def parse_cargo_lock(text):
    return _toml_packages(text)


def parse_pipfile_lock(text):
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = str((info or {}).get("version", "")).lstrip("=")
            if _ok(name, ver):
                out.append((name.lower().replace("_", "-"), ver, section == "default"))
    return out


def parse_gemfile_lock(text):
    out, in_specs = [], False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith(" "):
            in_specs = False
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", line) if in_specs else None
        if m:
            ver = m.group(2).split("-")[0] if re.search(r"-(x86|arm|java|universal|aarch)", m.group(2)) else m.group(2)
            if _ok(m.group(1), ver):
                out.append((m.group(1), ver, False))
    return out


def parse_go_mod(text):
    out = []
    body = re.sub(r"//[^\n]*", "", text)
    blocks = re.findall(r"^require\s*\((.*?)^\)", body, re.M | re.S)
    lines = [l for b in blocks for l in b.splitlines()] + re.findall(r"^require\s+([^\s(].*)$", body, re.M)
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and "/" in parts[0] and _ok(parts[0], parts[1]):
            out.append((parts[0], parts[1], True))
    return out


def parse_composer_lock(text):
    data = json.loads(text)
    out = []
    for section, direct in (("packages", True), ("packages-dev", False)):
        for p in data.get(section) or []:
            name, ver = p.get("name", ""), str(p.get("version", "")).lstrip("v")
            if _ok(name, ver):
                out.append((name, ver, direct))
    return out


def parse_gradle_lockfile(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^([\w.-]+):([\w.-]+):([^=\s]+)=", line.strip())
        if m and _ok(f"{m.group(1)}:{m.group(2)}", m.group(3)):
            out.append((f"{m.group(1)}:{m.group(2)}", m.group(3), False))
    return out


def parse_pom_xml(text):
    out = []
    for dep in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        g = re.search(r"<groupId>\s*([^<$\s]+)\s*</groupId>", dep)
        a = re.search(r"<artifactId>\s*([^<$\s]+)\s*</artifactId>", dep)
        v = re.search(r"<version>\s*([^<$\s]+)\s*</version>", dep)  # skips ${property} versions
        if g and a and v and _ok(f"{g.group(1)}:{a.group(1)}", v.group(1)):
            out.append((f"{g.group(1)}:{a.group(1)}", v.group(1), True))
    return out


PARSERS = {
    "poetry.lock": parse_poetry_lock, "Pipfile.lock": parse_pipfile_lock, "uv.lock": parse_uv_lock,
    "Gemfile.lock": parse_gemfile_lock, "go.mod": parse_go_mod, "composer.lock": parse_composer_lock,
    "Cargo.lock": parse_cargo_lock, "gradle.lockfile": parse_gradle_lockfile, "pom.xml": parse_pom_xml,
}


def parse(base, text):
    if REQ_RE.match(base):
        return parse_requirements(text)
    return PARSERS[base](text)
