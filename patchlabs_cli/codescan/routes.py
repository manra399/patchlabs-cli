"""PL-043: an API route reads or changes a record by an id from the request, with no sign-in check (9 Dec 2026).

Broken access control (OWASP A01) for apps that are not on Supabase row level security: the server route itself
decides who may read /api/orders/123. Static and heuristic: it flags a handler when, inside the handler,
  1. an id comes from the request (route params, query string, body), and
  2. the handler reads or writes a database (Prisma, Drizzle, Mongoose, Knex, Sequelize, SQLAlchemy, Django ORM,
     raw SQL, Supabase/Firebase admin clients), and
  3. nothing in the handler, its route definition or the file checks who is signed in,
and the project has no auth middleware covering it (Next.js middleware.ts with an auth call, Express app.use(auth)).
Covers Next.js (app router route.ts and pages/api), Express/Fastify/Hono style routers, FastAPI and Flask.
"""
import re

from .common import finding, is_comment, is_test

JS_EXT = (".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx")

ID_FROM_REQ = re.compile(
    r"\b(?:req|request|ctx|c)\s*\.\s*(?:params|query)\b|\bbody\s*\.\s*\w*id\b|\bbody\s*\[\s*['\"]\w*id\w*['\"]\s*\]|"
    r"\bparams\s*\.\s*\w*id\b|\bparams\s*\[\s*['\"]\w*id\w*['\"]\s*\]|searchParams\s*\.\s*get\(\s*['\"]\w*id\w*['\"]|"
    r"\bc\.req\.param\(", re.I)
DB_CALL = re.compile(
    r"\b(?:prisma|db|database|knex|sql|pool|client|supabaseAdmin|adminDb|firestore|mongoose)\s*[.\(`]|"
    r"\.(?:findUnique|findFirst|findMany|findOne|findAll|findAndCountAll|find|findById|findByPk|findOneAndUpdate|findByIdAndUpdate|"
    r"findByIdAndDelete|update|updateMany|delete|deleteMany|destroy|upsert|insert|select|query|execute|"
    r"from)\s*\(|\b\w+\.objects\.(?:get|filter|update|delete)\(|session\.(?:query|get|execute)\(|"
    r"\bdoc\(\s*\w+\s*,|getDoc\(|getDocs\(", re.I)
AUTH = re.compile(
    r"getServerSession|getSession|auth\s*\(\s*\)|currentUser|getUser\b|getAuth\(|requireAuth|requireUser|"
    r"withAuth|isAuthenticated|ensureAuth|authenticate|authorize|verifyToken|verifyIdToken|jwt\.verify|"
    r"jwtVerify|clerk|getToken\(|req\.user|request\.user|ctx\.user|c\.get\(\s*['\"]user|session\.user|"
    r"supabase\.auth\.getUser|auth\.uid|req\.auth|request\.auth|\bauth\s*\.\s*(?:required|optional|check|verify|protect)|passport\.|protect(?:ed)?\b|login_required|(?:Depends|Security)\(\s*[\w.]*(?:user|auth|token|admin|login|session|verify|role|permission|owner|staff|superuser|api_key|apikey)|"
    r"current_user|get_current_user|jwt_required|permission_classes|IsAuthenticated|@require|middleware\s*:\s*\[",
    re.I)
MIDDLEWARE_AUTH = re.compile(r"\bauth\b|clerkMiddleware|authMiddleware|NextAuth|next-auth|getToken|jwt|session|supabase\.auth|"
                             r"updateSession|kinde|auth0|lucia|better-auth", re.I)
NEXT_ROUTE = re.compile(r"^\s*export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE)\b")
NEXT_PAGES = re.compile(r"^\s*export\s+default\s+(?:async\s+)?function|^\s*export\s+default\s+\w+")
EXPRESS_START = re.compile(r"^\s*(?:app|router|api|server|r|routes|fastify|hono)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(?:['\"`]|$)", re.I)
EXPRESS_HEAD = re.compile(r"\.\s*(get|post|put|patch|delete)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,(.*?)(?:async\s*)?(?:\(\s*req|function|\(\s*\{|\(\s*c\b|\w+\s*=>)", re.I | re.S)
PY_ROUTE = re.compile(r"^\s*@(?:app|router|api|bp|blueprint)\s*\.\s*(get|post|put|patch|delete|route)\s*\(\s*['\"]([^'\"]+)['\"](.*)$", re.I)
PATH_ID = re.compile(r":\w*id\b|\{\w*id\w*\}|<(?:\w+:)?\w*id\w*>|\[\w*id\w*\]", re.I)
SKIP_PATH = re.compile(r"\.well-known/|/(?:public|webhooks?|health|status|og|sitemap|robots|auth|login|signup|callback|cron)\b", re.I)

FIX = ("Check who is signed in at the top of the handler (for example getServerSession / auth() / "
       "Depends(get_current_user)), return 401 if nobody is, and filter the query by the owner as well as the id "
       "(where: { id, userId: session.user.id }), so one user can't read or change another user's record by "
       "changing the number in the URL.")


def _middleware_protects(repo):
    """Project-wide auth middleware: Next.js middleware.ts calling an auth helper, or Express app.use(auth...)."""
    for rel, f in repo.files.items():
        base = rel.rsplit("/", 1)[-1]
        if base in ("middleware.ts", "middleware.js") and (AUTH.search(f.text) or MIDDLEWARE_AUTH.search(f.text)):
            return True
    return False


REF_ROUTE = re.compile(r"\.\s*(get|post|put|patch|delete)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,(.*?)(?:[\w.]+\.)?(\w+)\s*(?:\(\s*\))?\s*\)\s*;?\s*$", re.I | re.M | re.S)
USE_RX = re.compile(r"(?:app|router)\s*\.\s*use\(\s*['\"`]([^'\"`]+)['\"`]\s*,([^\n]*)", re.I)


def _prefix_protected(repo, path):
    """app.use('/rest/basket', isAuthorized()) style protection for a path prefix, anywhere in the project."""
    for rel, f in repo.files.items():
        if not rel.endswith(JS_EXT):
            continue
        for m in USE_RX.finditer(f.text):
            pre = re.sub(r"/:\w+.*$", "", m.group(1)).rstrip("/")
            if pre and path.startswith(pre) and re.search(r"auth|protect|guard|verify|session|isAuthorized|jwt|passport", m.group(2), re.I):
                return True
    return False


def _find_def(repo, name):
    rx = re.compile(r"(?:function\s+" + re.escape(name) + r"\s*\(|\b" + re.escape(name) + r"\s*[:=]\s*(?:async\s*)?(?:function\b|\())")
    for rel, f in repo.files.items():
        if not rel.endswith(JS_EXT) or is_test(rel) or "/node_modules/" in "/" + rel:
            continue
        for i, ln in enumerate(f.lines):
            if rx.search(ln):
                return rel, i, f.lines[i:i + 60]
    return None


def _blocks(lines, starts):
    """Yield (start_index, block_lines) from each start to the next start (max 120 lines)."""
    for k, s in enumerate(starts):
        end = starts[k + 1] if k + 1 < len(starts) else len(lines)
        yield s, lines[s:min(end, s + 120)]


def _flag(rel, f, start, block, label, sev="high"):
    body = "\n".join(l for l in block if not is_comment(l))
    if not ID_FROM_REQ.search(body) and not PATH_ID.search(block[0]):
        return None
    if not DB_CALL.search(body) or AUTH.search(body):
        return None
    return finding("PL-043", sev, f"API route reads or changes a record by id with no sign-in check: {label}",
                   rel, start + 1, block[0].strip(), FIX,
                   proof="Static read of the route handler; not run against your app.")


def check_routes(repo):
    out = []
    if _middleware_protects(repo):
        return out
    for rel in repo.rels():
        f = repo.files[rel]
        if is_test(rel) or "/node_modules/" in "/" + rel:
            continue
        lines = f.lines
        # global middleware only (app.use(auth) with no path); path-specific app.use is checked per route
        file_auth = bool(re.search(r"(?:app|router)\s*\.\s*use\(\s*(?!['\"`])[^)\n]*(?:auth|protect|requireUser|verify|session|passport)", f.text, re.I))
        if file_auth:
            continue
        if f.ext in JS_EXT:
            is_app_route = re.search(r"(?:^|/)app/(?:.*/)?api/.*route\.(?:ts|js)$|(?:^|/)app/.*/route\.(?:ts|js)$", rel)
            is_pages_api = re.search(r"(?:^|/)pages/api/", rel)
            if is_app_route or is_pages_api:
                if SKIP_PATH.search("/" + rel):
                    continue
                rx = NEXT_ROUTE if is_app_route else NEXT_PAGES
                starts = [i for i, l in enumerate(lines) if rx.search(l)]
                dyn = bool(re.search(r"\[[^\]]*\]", rel))
                for s, block in _blocks(lines, starts):
                    m = NEXT_ROUTE.search(block[0])
                    method = m.group(1) if m else "handler"
                    if not dyn and not ID_FROM_REQ.search("\n".join(block)):
                        continue
                    hit = _flag(rel, f, s, block, f"{method} /{rel.split('api/', 1)[-1].rsplit('/', 1)[0] if 'api/' in rel else rel}")
                    if hit:
                        out.append(hit)
                continue
            starts = [i for i, l in enumerate(lines) if EXPRESS_START.search(l)]
            for s, block in _blocks(lines, starts):
                head = EXPRESS_HEAD.search("\n".join(block[:6]))
                ref = None
                if not head:
                    # handler defined elsewhere: app.get('/api/x/:id', ctrl.getX()) or (..., getX)
                    m = REF_ROUTE.search("\n".join(block[:4]))
                    if not m:
                        continue
                    path, args, ref = m.group(2), m.group(3), m.group(4)
                    method = m.group(1)
                else:
                    path, args, method = head.group(2), head.group(3), head.group(1)
                if SKIP_PATH.search(path) or AUTH.search(args) or re.search(r"\bauth\w*\b|protect|guard|verify|session|deny|isAuthorized|appendUserId", args, re.I):
                    continue
                if _prefix_protected(repo, path):
                    continue
                if ref:
                    if not PATH_ID.search(path):
                        continue
                    found = _find_def(repo, ref)
                    if not found:
                        continue
                    drel, ds, dblock = found
                    hit = _flag(drel, repo.files[drel], ds, dblock, f"{method.upper()} {path}")
                    if hit:
                        hit["evidence"] = f"{block[0].strip()[:100]} -> {ref}()"
                        out.append(hit)
                    continue
                if not PATH_ID.search(path) and not ID_FROM_REQ.search("\n".join(block)):
                    continue
                hit = _flag(rel, f, s, block, f"{method.upper()} {path}")
                if hit:
                    out.append(hit)
        elif f.ext == ".py":
            # FastAPI: APIRouter(dependencies=[Depends(require_admin)]) guards every route on that router
            deps = re.findall(r"APIRouter\([^)]*?dependencies\s*=\s*\[([^\]]*)\]", f.text, re.S)
            if any(AUTH.search(d) for d in deps):
                continue
            starts = [i for i, l in enumerate(lines) if PY_ROUTE.search(l)]
            for s, block in _blocks(lines, starts):
                m = PY_ROUTE.search(block[0])
                path = m.group(2)
                if SKIP_PATH.search(path) or not PATH_ID.search(path):
                    continue
                # decorators directly above or below the route line (login_required, dependencies=[...])
                around = "\n".join(lines[max(0, s - 3):s + 4])
                if AUTH.search(around):
                    continue
                hit = _flag(rel, f, s, block, f"{m.group(1).upper()} {path}")
                if hit:
                    out.append(hit)
    return out
