"""PL-048: the Vite dev server listens on the network and the installed Vite has CVE-2026-140097.

CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, CVSS 9.1, read 14 Dec 2026) lets anyone who can reach a Vite dev server read any
file on the machine and run code on it, with no login. It only applies when the dev server is exposed to the network,
with server.host in vite.config or --host on the command line. Lovable's project template sets host: "::", so a
Lovable project run with `npm run dev` on cafe or office Wi-Fi, or on a cloud VM with the port open, is reachable.

Text only. For each package.json that depends on vite:
- open: the vite.config next to it sets host to anything but localhost / 127.0.0.1 / ::1 / false, or a script runs
  vite with a bare --host or --host <non-loopback>;
- affected: the version in the nearest lockfile (or, without one, the lowest version the range allows) is in the
  advisory's ranges: 4.x and 5.x (no fix on those lines), 6 < 6.4.6, 7 < 7.3.8, 8.0/8.1 < 8.1.7, 8.2 < 8.2.5,
  8.3 < 8.3.7.
Both must hold. One finding per package.json, high: the published site is not affected, only machines running the
dev server, so it is not critical for the app's users.
"""
import json
import posixpath
import re

from . import lockfiles as lf
from .common import finding

ADVISORY = "https://github.com/advisories/GHSA-p4f5-76q4-ffq7"
CONFIG_NAMES = ("vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts", "vite.config.cjs",
                "vite.config.cts")
LOOPBACK = re.compile(r"^(localhost|127\.0\.0\.1|::1|false)$")
HOST_IN_CONFIG = re.compile(r"""\bhost\s*:\s*(?:(["'`])([^"'`]*)\1|(true|false)\b)""")
HOST_FLAG = re.compile(r"--host(?:(?:=|\s+)(?!-)(\S+))?")
VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")
FIXED = {6: (6, 4, 6), 7: (7, 3, 8), (8, 0): (8, 1, 7), (8, 1): (8, 1, 7), (8, 2): (8, 2, 5), (8, 3): (8, 3, 7)}


def affected(version):
    """True / False for a version string, None when it cannot be read."""
    m = VERSION.search(version or "")
    if not m:
        return None
    v = tuple(int(x) for x in m.groups())
    if v[0] < 4:
        return False
    if v[0] in (4, 5):
        return True
    if v[0] in (6, 7):
        return v < FIXED[v[0]]
    if v[0] == 8:
        fixed = FIXED.get((8, v[1]))
        return v < fixed if fixed else False
    return False


def fixed_in(version):
    m = VERSION.search(version or "")
    major, minor = (int(m.group(1)), int(m.group(2))) if m else (5, 0)
    if major <= 5:
        return "6.4.6"
    fixed = FIXED.get(major) or FIXED.get((major, minor))
    return ".".join(map(str, fixed)) if fixed else "the latest"


def _config_host(repo, folder):
    """(rel, line_no, value) of a network host in the vite.config beside package.json, else None."""
    for name in CONFIG_NAMES:
        rel = posixpath.join(folder, name) if folder else name
        f = repo.files.get(rel)
        if not f:
            continue
        for m in HOST_IN_CONFIG.finditer(f.text):
            value = m.group(2) if m.group(1) else m.group(3)
            if value is not None and not LOOPBACK.match(value.strip()):
                return rel, f.line_of(m.start()), value
    return None


def _script_host(pkg_rel, f, scripts):
    """(rel, line_no, script) of a script that runs vite with --host on the network, else None."""
    for key, cmd in scripts.items():
        if not isinstance(cmd, str) or "vite" not in cmd:
            continue
        for m in HOST_FLAG.finditer(cmd):
            value = (m.group(1) or "").strip("'\"")
            if not value or not LOOPBACK.match(value):
                line = next((n for n, l in enumerate(f.lines, 1) if f'"{key}"' in l), 1)
                return pkg_rel, line, cmd
    return None


def _installed(repo, folder):
    """Vite's version from the nearest lockfile at or above the package folder."""
    d = folder
    while True:
        for base in lf.LOCK_PRIORITY:
            rel = posixpath.join(d, base) if d else base
            text = repo.lockfiles.get(rel)
            if text is None:
                continue
            try:
                for pkg, top in lf.PARSERS[base](text):
                    if pkg.name == "vite" and top:
                        return pkg.version, rel
                for pkg, _ in lf.PARSERS[base](text):
                    if pkg.name == "vite":
                        return pkg.version, rel
            except Exception:
                continue
        if not d:
            return None, None
        d = posixpath.dirname(d)


def check_vite_dev(repo):
    out = []
    for rel in repo.rels():
        f = repo.files[rel]
        if f.base != "package.json" or "/node_modules/" in "/" + rel:
            continue
        try:
            pj = json.loads(f.text)
        except Exception:
            continue
        if not isinstance(pj, dict):
            continue
        deps = {}
        for k in ("dependencies", "devDependencies"):
            if isinstance(pj.get(k), dict):
                deps.update(pj[k])
        if "vite" not in deps:
            continue
        folder = posixpath.dirname(rel)
        scripts = pj.get("scripts") if isinstance(pj.get("scripts"), dict) else {}
        where = _config_host(repo, folder) or _script_host(rel, f, scripts)
        if not where:
            continue
        version, lock_rel = _installed(repo, folder)
        source = f"{lock_rel}" if version else f"package.json range {deps['vite']}"
        if not version:
            version = deps["vite"] if isinstance(deps["vite"], str) else ""
        if not affected(version):
            continue
        v = VERSION.search(version).group(0)
        target = fixed_in(v)
        loc_rel, line_no, what = where
        how = f'host: "{what}" in {posixpath.basename(loc_rel)}' if loc_rel != rel else f"the script `{what}`"
        upgrade = ("npm install -D vite@^6.4.6 (Vite 4 and 5 get no fix; with @vitejs/plugin-react-swc use ^3.11.0, "
                   "with @vitejs/plugin-react use ^4.3.4)") if target == "6.4.6" else f"npm install -D vite@^{target}"
        out.append(finding(
            "PL-048", "high",
            f"Vite dev server open to the network on Vite {v} (CVE-2026-140097)",
            loc_rel, line_no,
            f"{how}; vite {v} from {source}",
            "Anyone who can reach the dev server can read any file on the machine (.env, service-role key, SSH keys, "
            "AI tool logins) and run code. Today: run it on your machine only (npm run dev -- --host 127.0.0.1, or "
            "drop the host setting). This week: " + upgrade + ", then npm run build. Your published site is not "
            "affected; the machine running npm run dev is. Free check: https://patchlabs.dev/tools/vite-check",
            obj=f"vite {v}", advisory=ADVISORY))
    return out
