"""Static read of Supabase migration SQL for risky row level security (RLS) patterns.

Pure parsing and analysis: text in, findings out. Nothing is connected to, run or rebuilt. Each finding is a
reading of the SQL text, not a test against a database. The hosted check proves what leaks in a rebuilt copy.
"""
import re
from bisect import bisect_right
from functools import lru_cache

from .codescan.common import redact

TITLES = {"PL-001": "Anyone with the public key can read personal data", "PL-002": "Any signed-in user can read all rows",
          "PL-003": "Row level security is on but the table has no policies", "PL-004": "UPDATE policy without WITH CHECK",
          "PL-005": "Policy is always true", "PL-006": "SECURITY DEFINER function exposure", "PL-007": "Public storage bucket",
          "PL-008": "Row level security is not enabled",
          "PL-012": "Strangers can change or delete other people's rows",
          "PL-014": "View skips row level security", "PL-038": "Any signed-in user can add themselves to any team",
          "PL-041": "AI document search skips row level security",
          "PL-045": "Realtime channels open to every user, with stored messages replayable",
          "PL-047": "Users can set their own paid status",
          "PL-049": "Customers' API keys stored as plain text"}
FIXES = {
    "PL-001": "Limit the policy to the row owner, for example using (auth.uid() = user_id), or drop the anon role from it.",
    "PL-002": "Scope the policy to the row owner, for example using (auth.uid() = user_id), instead of any signed-in user.",
    "PL-003": "Add the policies the app needs for this table, or drop RLS if the table should not be exposed.",
    "PL-004": "Add a WITH CHECK clause to the UPDATE policy so that a row cannot be changed into one the owner should not own.",
    "PL-005": "Replace using (true) with a condition on the row owner, for example auth.uid() = user_id.",
    "PL-006": "Set a fixed search_path (set search_path = '') and revoke EXECUTE on the function from anon and public.",
    "PL-007": "Make the bucket private and serve files through signed URLs or a policy on storage.objects.",
    "PL-008": "Run alter table ... enable row level security, then add policies for the access the app needs.",
    "PL-014": "Run alter view ... set (security_invoker = true) so the caller's policies apply; for a materialized view, revoke select "
              "from anon and authenticated and serve it through a function that filters by auth.uid().",
    "PL-038": "Don't let users insert or move their own membership rows. Drop the INSERT/UPDATE policy on the membership table and "
              "add members through a security definer function that checks an invite or that the caller is an admin of that team; "
              "or require it in the policy, for example with check (exists (select 1 from members m where m.team_id = team_id and "
              "m.user_id = auth.uid() and m.role = 'admin')).",
    "PL-041": "Filter by the caller inside the function: add where owner_id = auth.uid() (do not take the user id as a parameter), "
              "or make it security invoker so the table's owner-only policies apply; revoke execute from anon. For HNSW indexes "
              "under RLS, set hnsw.iterative_scan = relaxed_order so a user still gets their own matches.",
    "PL-045": "Check the channel in the policy: using ((select realtime.topic()) = 'room:' || (select auth.uid())::text), or join "
              "a membership table on realtime.topic() (exists (select 1 from public.room_members m where m.room_topic = "
              "(select realtime.topic()) and m.user_id = (select auth.uid()))). Give persistence (storing messages) its own "
              "INSERT policy for the people who may write history, and keep anon out unless the channel is meant to be public.",
    "PL-047": "Let only the payment webhook write paid state. Drop the user INSERT/UPDATE policy on that table, or revoke "
              "insert, update on it from anon and authenticated and grant update (only the columns users may edit), or add a "
              "before insert or update trigger that, unless auth.role() = 'service_role', sets the paid columns to the free "
              "value on insert and keeps them unchanged on update. "
              "The webhook uses the service role, so it still writes. See https://patchlabs.dev/learn/lovable-payments-paid-access",
}
FIXES["PL-049"] = (
    "Don't keep a key someone can spend with as readable text. Put it in Supabase Vault (select vault.create_secret(key, "
    "name) from a security definer function or edge function, and store only the returned secret id in your table), or "
    "encrypt it in an edge function before saving (AES-GCM with a key in your function secrets) and decrypt only on the "
    "server when you call the provider. Then drop the plain column. If it must stay for now, revoke select "
    "on the whole table from anon, authenticated and grant select (only the safe columns) back: revoking one column does nothing "
    "while the table grant stands. Show users only the last 4 characters. If the table was ever readable more widely, "
    "ask users to rotate those keys. See https://patchlabs.dev/findings/pl-049")
FIXES["PL-012"] = (
    "Scope the write to the row's owner: for update, using ((select auth.uid()) = user_id) with check ((select auth.uid()) = "
    "user_id); for delete, using ((select auth.uid()) = user_id). For shared rows, check membership of that team instead. "
    "Use your own owner column if it isn't user_id. See https://patchlabs.dev/findings/pl-012")
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PERSONAL = re.compile(r"email|phone|address|dob|birth|ssn|passport", re.I)
IDENT = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
NAME = rf"{IDENT}(?:\s*\.\s*{IDENT})?"
DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")
F = re.I | re.S
CREATE_TABLE = re.compile(rf"^create\s+(?:(?:global\s+|local\s+)?(?:temporary|temp|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?({NAME})\s*\(", F)
ALTER_TABLE = re.compile(rf"^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({NAME})\s+(.*)$", F)
DROP_TABLE = re.compile(r"^drop\s+table\s+(?:if\s+exists\s+)?", F)
TRAILING_DROP = re.compile(r"\s+(?:cascade|restrict)$", re.I)
NEXT_TUPLE = re.compile(r"\s*,")
MAX_STATEMENT, MAX_NAME = 50_000, 200
CREATE_POLICY = re.compile(rf'^create\s+policy\s+("[^"]+"|\S+)\s+on\s+({NAME})(.*)$', F)
DROP_POLICY = re.compile(rf'^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\S+)\s+on\s+({NAME})', F)
CREATE_TRIGGER = re.compile(rf"^create\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\s+{IDENT}\s+before\s+(.*?)\s+on\s+({NAME})", F)
CREATE_FUNCTION = re.compile(rf"^create\s+(?:or\s+replace\s+)?function\s+({NAME})\s*\(", F)
GRANT_FUNCTION = re.compile(rf"^grant\s+(?:execute|all)(?:\s+privileges)?\s+on\s+(?:function\s+({NAME})|all\s+functions\s+in\s+schema\s+(\w+))"
                            r".*?\bto\s+(.*)$", F)
BUCKET_INSERT = re.compile(r"^insert\s+into\s+storage\s*\.\s*buckets\s*\(([^)]*)\)\s*values\s*(.*)$", F)
BUCKET_UPDATE = re.compile(r"^update\s+storage\s*\.\s*buckets\s+set\s+(.*?)\bpublic\s*=\s*true\b(.*)$", F)
USER_SCOPED = re.compile(r"\"?auth\"?\s*\.\s*\"?(?:uid|jwt|email)\"?\s*\(\s*\)|current_user|session_user|current_setting|is_member|has_role", re.I)
SIGNED_IN_ONLY = re.compile(r"auth\s*\.\s*role\s*\(\s*\)\s*=\s*'authenticated'|auth\s*\.\s*uid\s*\(\s*\)\s+is\s+not\s+null", re.I)

CREATE_VIEW = re.compile(rf"^create\s+(?:or\s+replace\s+)?(?:(?:temporary|temp)\s+)?(?:recursive\s+)?(materialized\s+)?view\s+"
                         rf"(?:if\s+not\s+exists\s+)?({NAME})(.*)$", F)
ALTER_VIEW = re.compile(rf"^alter\s+(materialized\s+)?view\s+(?:if\s+exists\s+)?({NAME})\s+(.*)$", F)
DROP_VIEW = re.compile(r"^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?", F)
GRANT_TABLE = re.compile(rf"^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?((?:all|select|insert|update|delete|truncate|references|trigger)"
                         rf"(?:\s+privileges)?(?:\s*,\s*\w+)*)\s+on\s+(?:table\s+)?((?:{NAME})(?:\s*,\s*{NAME})*)\s+(?:to|from)\s+(.*)$", F)
INVOKER_ON = re.compile(r"\bsecurity_invoker\b\"?\s*(?:=\s*'?(?:true|on|1|yes)'?\s*)?(?=,|\)|$)", re.I)
INVOKER_OFF = re.compile(r"\bsecurity_invoker\b\"?\s*=\s*'?(?:false|off|0|no)'?", re.I)
FROM_REL = re.compile(rf"\b(?:from|join)\s+(?:only\s+)?({NAME})", re.I)
API_ROLES = {"anon", "authenticated"}
TENANT_COL = re.compile(r"^(?:org|orgs|organization|organisation|team|tenant|workspace|company|account|project|group|club|household|"
                        r"school|space|business|store|shop|clinic|practice|agency)_?id$", re.I)
MEMBER_USER_COL = re.compile(r"^(?:user|profile|member|owner|uid|auth_user)_?id$|^uid$", re.I)
CALL = re.compile(r"\b([A-Za-z_][\w$]*(?:\s*\.\s*[A-Za-z_][\w$]*)?)\s*\(")
HARMLESS_CALLS = {"coalesce", "lower", "upper", "trim", "now", "auth.uid", "auth.jwt", "auth.role", "auth.email", "nullif", "cast",
                  "in", "and", "or", "not", "check", "using"}
JOIN_GUARD = re.compile(r"\bselect\b|\bexists\b|invit|\brole\b|admin|owner", re.I)

# PL-012: "is anyone signed in?" in the forms people write it, including the (select auth.uid()) spelling
SIGNED_IN_TEST = re.compile(r"\(?\s*(?:select\s+)?auth\s*\.\s*uid\s*\(\s*\)\s*(?:as\s+\w+\s*)?\)?\s+is\s+not\s+null|"
                            r"\(?\s*(?:select\s+)?auth\s*\.\s*role\s*\(\s*\)\s*(?:as\s+\w+\s*)?\)?\s*=\s*'authenticated'(?:\s*::\s*text)?", re.I)
RESTRICTIVE = re.compile(r"\bas\s+restrictive\b", re.I)
AUTH_USERS_REF = re.compile(r"\breferences\s+auth\s*\.\s*users\b", re.I)


# ---- SQL scanning ------------------------------------------------------------------------------------------------

VECTOR_TYPE = re.compile(r"^\s*(?:\"[^\"]+\"|[A-Za-z_][\w$]*)\s+(?:\w+\s*\.\s*)?(?:vector|halfvec|sparsevec)\b", re.I)
DEFAULT_FN_PRIVS = re.compile(r"^alter\s+default\s+privileges\b(.*?)\b(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(?:execute|all)(?:\s+privileges)?"
                              r"\s+on\s+(?:functions|routines)\s+(?:to|from)\s+(.*)$", F)
# Supabase's default privileges grant EXECUTE on every new function in public to anon and authenticated, and Postgres
# grants it to PUBLIC, so a function is callable through /rest/v1/rpc unless a migration revokes it from both.
DEFAULT_FN_EXEC = {"public", "anon", "authenticated"}
REVOKE_FUNCTION = re.compile(r"^revoke\s+(?:grant\s+option\s+for\s+)?(?:execute|all)(?:\s+privileges)?\s+on\s+"
                             r"(?:(?:function|routine)s?\s+(.*?)|all\s+(?:functions|routines)\s+in\s+schema\s+(.+?))\s+from\s+(.*)$", F)
# DO $$ ... FOREACH f IN ARRAY ARRAY['fn(args)', ...] LOOP EXECUTE format('REVOKE EXECUTE ON FUNCTION public.%s FROM PUBLIC, anon', f)
DO_PRIV = re.compile(r"\b(grant|revoke)\s+(?:execute|all)(?:\s+privileges)?\s+on\s+function\s+(?:(\w+)\.)?%[sI]\s+(?:to|from)\s+([\w\s,]+?)\s*'", re.I)
FN_REF = re.compile(r'(?:"?(\w+)"?\s*\.\s*)?"?(\w+)"?\s*\(')
VECTOR_OP = re.compile(r"<=>|<#>|<->|<\+>|<~>|<%>")  # pgvector distance operators: the function runs a similarity search
OWNER_COL = re.compile(r"^(?:created_by|owner|author|author_id|creator_id|uploaded_by|tenant)$", re.I)
# Alternatives start with different characters, so matching is linear (Python 3.9 has no possessive quantifiers).
QUOTED = {"'": re.compile(r"'(?:[^']|'')*'"), '"': re.compile(r'"(?:[^"]|"")*"')}


def quoted_end(sql, i):
    """Index just past the quoted string or identifier opening at i ('' and "" escape the quote)."""
    m = QUOTED[sql[i]].match(sql, i)
    return m.end() if m else len(sql)


def dollar_end(sql, m):
    """Index just past the dollar-quoted body whose opening tag is match m."""
    k = sql.find(m.group(0), m.end())
    return len(sql) if k < 0 else k + len(m.group(0))


SPECIAL_COMMENTS, SPECIAL_STATEMENTS = re.compile(r"--|/\*|['\"$]"), re.compile(r"['\"$;]")


def strip_comments(sql):
    """Removes -- and /* */ comments (keeping line breaks) without touching strings or dollar-quoted bodies. Linear."""
    out, i, n = [], 0, len(sql)
    while (m := SPECIAL_COMMENTS.search(sql, i)):
        j, tok = m.start(), m.group(0)
        out.append(sql[i:j])
        if tok == "--":
            k = sql.find("\n", j)
            i = n if k < 0 else k
        elif tok == "/*":
            k = sql.find("*/", j + 2)
            k = n if k < 0 else k + 2
            out.append("\n" * sql.count("\n", j, k))
            i = k
        elif tok in "'\"":
            i = quoted_end(sql, j)
            out.append(sql[j:i])
        elif (d := DOLLAR.match(sql, j)):
            i = dollar_end(sql, d)
            out.append(sql[j:i])
        else:
            out.append("$")
            i = j + 1
    out.append(sql[i:])
    return "".join(out)


def statements(sql):
    """Yields (line, statement) for each top-level statement. Linear."""
    sql = strip_comments(sql)
    starts = [0] + [m.end() for m in re.finditer("\n", sql)]
    i = start = 0

    def emit(a, b):
        text = sql[a:b]
        s = text.strip()
        return (bisect_right(starts, a + len(text) - len(text.lstrip())), s) if s else None

    while (m := SPECIAL_STATEMENTS.search(sql, i)):
        j, tok = m.start(), m.group(0)
        if tok == ";":
            if (s := emit(start, j)):
                yield s
            i = start = j + 1
        elif tok in "'\"":
            i = quoted_end(sql, j)
        elif (d := DOLLAR.match(sql, j)):
            i = dollar_end(sql, d)
        else:
            i = j + 1
    if (s := emit(start, len(sql))):
        yield s


def outside_dollar(st):
    """The statement without its dollar-quoted bodies (function code). Linear."""
    out, i = [], 0
    while (m := DOLLAR.search(st, i)):
        out.append(st[i:m.start()])
        i = dollar_end(st, m)
    out.append(st[i:])
    return "".join(out)


def balanced(text, pos):
    """Returns the text inside the parenthesis that opens at or after pos, and the index after it."""
    i = text.find("(", pos)
    if i < 0:
        return None, pos
    depth, j = 0, i
    while j < len(text):
        if text[j] == "'":
            j = text.find("'", j + 1)
            if j < 0:
                break
        elif text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[i + 1:j], j + 1
        j += 1
    return text[i + 1:], len(text)


def split_top(text):
    parts, depth, cur, q = [], 0, [], False
    for ch in text:
        if ch == "'":
            q = not q
        elif not q and ch == "(":
            depth += 1
        elif not q and ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def norm(name):
    parts = [p[1:-1] if p.startswith('"') else p.lower() for p in re.findall(r'"[^"]+"|[^."\s]+', name)] or [""]
    return (parts[-2] if len(parts) > 1 else "public"), parts[-1]


def snippet(stmt):
    s = re.sub(r"\s+", " ", stmt).strip()
    return s if len(s) <= 240 else s[:237] + "..."


# auth.role() = 'service_role', also as (select auth.role() as role) = 'service_role'::text
SERVICE_TEST = re.compile(r"\bauth\s*\.\s*role\s*\(\s*\)\s*(?:as\s+\w+\s*)?\)*\s*=\s*\(*\s*'service_role'", re.I)
PLATFORM_SCHEMAS = {"pg_catalog", "auth", "storage", "realtime", "extensions", "net", "vault", "cron"}
ASKS_CALLER = re.compile(r"(?:is|has|can|my|user|current|check|owns|belongs)_", re.I)  # is_staff(), has_access(), can_edit() ...
BUILT_IN = re.compile(r"current_(?:setting|schemas?|database|query|catalog)$|has_\w*privilege$", re.I)  # Postgres's own, same prefixes
INSERT_INTO = re.compile(rf"\binto\s+{NAME}\s*\(", re.I)  # insert into app.log (...) is a table, not a call
SERVER_ROLES = {"service_role", "postgres", "supabase_admin"}
PLAIN_QUOTED = re.compile(r'"([a-z_][a-z0-9_]*)"')


def unquote(expr):
    """pg_dump writes auth.uid() as "auth"."uid"(); drop quotes that change nothing so both spellings read the same."""
    return expr if expr is None else PLAIN_QUOTED.sub(r"\1", expr)


def is_false(expr):
    """No request with the public key or a user's session passes: the rule is false, or requires the service role."""
    if expr is None:
        return False
    return (re.sub(r"[\s()]", "", expr).lower() in ("false", "1=0", "'f'", "false::boolean")
            or bool(SERVICE_TEST.search(expr) and not re.search(r"\b(?:or|not|case|coalesce)\b", expr, re.I)))


def is_true(expr):
    return expr is not None and re.sub(r"[\s()]", "", expr).lower() in ("true", "1=1", "'t'", "true::boolean")


# ---- analysis ----------------------------------------------------------------------------------------------------

FN_CALL = re.compile(r'(?:"?\w+"?\s*\.\s*)?"?(\w+)"?\s*\(')


def fn_calls(expr):
    """Names (lower case, schema dropped) of the functions an expression calls."""
    return {m.group(1).lower() for m in FN_CALL.finditer(expr or "")}


@lru_cache(maxsize=4096)
def fn_body(st):
    """The function body without its comments (a comment that mentions auth.uid() checks nothing): the first dollar-quoted
    block, or the first 'as' string literal; whole statement if neither."""
    if (m := DOLLAR.search(st)) and (e := st.find(m.group(0), m.end())) > 0:
        return strip_comments(st[m.end():e])
    if (m := re.search(r"\bas\s*'((?:[^']|'')*)'", st, re.I)):
        return strip_comments(m.group(1).replace("''", "'"))
    return st


FN_RETURNS = re.compile(r"\breturns\s+(?:setof\s+)?(\w+)", re.I)
FN_CHANGES = re.compile(rf"\b(?:update\s+(?:only\s+)?({NAME})\s+set\b|delete\s+from\s+(?:only\s+)?({NAME}))", re.I)
FN_DYNAMIC = re.compile(r"\bexecute\s+(?!format\s*\(\s*'[^']*'\s*\)\s*;)(?!')", re.I)
SECRET_PARAM = re.compile(r"token|secret|key|nyckel|hash|check|passcode|code|invite|pin\b", re.I)


def fn_params(st):
    """Parameter names of a CREATE FUNCTION statement (lower case)."""
    m = CREATE_FUNCTION.match(st)
    if not m:
        return []
    inside = balanced(st, m.end() - 1)[0] or ""
    names = []
    for part in split_top(inside):
        words = [w for w in re.split(r"\s+", part.strip()) if w and w.lower() not in ("in", "out", "inout", "variadic")]
        if len(words) >= 2:
            names.append(words[0].strip('"').lower())
    return names


FN_DELETES = re.compile(r"\bdelete\s+from\b", re.I)
FN_UPDATE_SET = re.compile(r"\bupdate\s+(?:only\s+)?\S+\s+set\b(.*?)(?:\bwhere\b|\breturning\b|;|$)", re.I | re.S)
COUNTER = re.compile(r"^\s*\"?(\w+)\"?\s*=\s*(?:(?:coalesce\s*\(\s*(?:\w+\.)?\1\s*,\s*0\s*\))|(?:\w+\.)?\1)\s*\+\s*\d+\s*$"
                     r"|^\s*\"?\w+\"?\s*=\s*(?:now\s*\(\s*\)|current_timestamp|coalesce\s*\(\s*\w+\s*,\s*now\s*\(\s*\)\s*\))\s*$", re.I)


def counters_only(body):
    """True when every UPDATE in the body only adds to a counter or stamps a time (views = views + 1, last_seen = now())."""
    sets = FN_UPDATE_SET.findall(body)
    return bool(sets) and all(COUNTER.match(a) for st in sets for a in split_top(st))


FN_INSERTS = re.compile(rf"\binsert\s+into\s+({NAME})", re.I)


def definer_risk(f, personal_tables, personal_cols=None):
    """Severity and reasons for a SECURITY DEFINER function that has no fixed search_path or is granted to anon.
    Granted to anon it runs as its owner and skips RLS for anyone with the public key, so what it does decides the risk:
    changing or deleting rows, or reading a table with personal columns, without checking the caller is high;
    adding rows only (a contact form, a sign-up) or reading other data is medium; a function that checks the caller
    (auth.uid() and friends, or a helper that does) is low; a trigger function cannot be called through the API at all."""
    head = outside_dollar(f["stmt"])
    returns = (FN_RETURNS.search(head) or FN_RETURNS.search(f["stmt"]))
    returns = returns.group(1).lower() if returns else ""
    body = fn_body(f["stmt"])
    why = ["no fixed search_path"] if not f["search_path"] else []
    sev = "medium" if not f["search_path"] else "low"
    if not f["anon"]:
        return sev, why
    if returns in ("trigger", "event_trigger"):
        if f.get("implicit"):
            return sev, why  # callable only through default grants, and a trigger function cannot be called through the API
        return sev, why + ["granted to anon, but a trigger function cannot be called through the API"]
    if f.get("implicit"):
        why = why + ["callable by anon through Supabase's default grants: no migration revokes EXECUTE from anon and public"]
    if f["scoped"] and f.get("implicit"):
        return sev, why[:-1]  # checks the caller; policy helpers need the default grant to work
    if f["scoped"]:
        return sev, why + ["callable by anon, but it checks who the caller is (auth.uid(), a role or membership helper, or request settings)"]
    params = fn_params(f["stmt"])
    if FN_DYNAMIC.search(body) and params:
        return "high", why + ["callable by anon and runs SQL built at run time (EXECUTE), past RLS: check no argument reaches it"]
    secret = sorted(n for n in params if SECRET_PARAM.search(n) and re.search(rf"(?:=|<>|distinct\s+from)\s*(?:\w+\s*\(\s*)*{re.escape(n)}\b|\b{re.escape(n)}\b\s*(?:\)\s*)*(?:=|<>)"
                                                                       rf"|\b[\w.]*(?:check|verify|validate|assert|require)\w*\s*\([^;)]*\b{re.escape(n)}\b", body, re.I))
    changes = sorted({norm(a or b)[1] for a, b in FN_CHANGES.findall(body)})
    inserts = sorted({norm(t)[1] for t in FN_INSERTS.findall(body)})
    reads = sorted(f["reads"] & personal_tables)
    if secret and (changes or reads):
        return "medium", why + [f"callable by anon; it finds rows by a secret the caller passes in ({', '.join(secret)}), the 'anyone with the link' pattern:"
                                " safe only if that value is long, random, never listed and can be turned off"]
    if changes and not FN_DELETES.search(body) and counters_only(body):
        return "medium", why + [f"callable by anon and only bumps counters or timestamps in {', '.join(changes)}: anyone can inflate them"]
    if not params and not reads and (changes or FN_DYNAMIC.search(body)):
        return "medium", why + [f"callable by anon; takes no input and changes rows in {', '.join(changes) or 'tables named at run time'}, like a scheduled clean-up job:"
                                " anyone can run it at will. Call it from pg_cron or the service role and revoke it from anon"]
    if changes:
        return "high", why + [f"callable by anon and changes or deletes rows in {', '.join(changes)} without checking the caller, past RLS"]
    if reads:
        out = returned_personal(f["stmt"], head, body, returns, reads, personal_cols or {})
        if out:
            return "high", why + [f"callable by anon and returns personal fields ({', '.join(out[:4])}) from {', '.join(reads)} without checking the caller, past RLS"]
        return "medium", why + [f"callable by anon and reads {', '.join(reads)} (personal columns) without checking the caller, but returns no personal"
                                " field: it can still tell a stranger whether a record exists"]
    if f.get("implicit") and returns in ("boolean", "bool") and not inserts:
        return "low", why + ["returns only yes/no, so a stranger can only test guesses against it (role checks, 'is this free?');"
                             " if no logged-out page calls it, revoke it from anon"]
    if inserts:
        return "medium", why + [f"callable by anon and adds rows to {', '.join(inserts)}: fine for a public form, but nothing limits who or how often"]
    return "medium", why + ["callable by anon without checking the caller: make sure it only returns data meant to be public"]


def returned_personal(st, head, body, returns, reads, personal_cols):
    """Personal-looking fields the function hands back: columns of RETURNS TABLE(...), every personal column of a
    returned row type, or personal columns of the tables it reads that its body selects (json/record returns)."""
    if returns == "table":
        m = re.search(r"\breturns\s+table\s*\(", head, re.I) or re.search(r"\breturns\s+table\s*\(", st, re.I)
        src = head if re.search(r"\breturns\s+table\s*\(", head, re.I) else st
        cols = [w.split()[0].strip('"').lower() for w in split_top(balanced(src, m.end() - 1)[0] or "") if w.strip()] if m else []
        return [c for c in cols if PERSONAL.search(c)]
    if returns in personal_cols:
        return personal_cols[returns]
    if returns in ("boolean", "bool", "int", "integer", "bigint", "smallint", "numeric", "uuid", "void", "date", "timestamptz"):
        return []
    return sorted({c for t in reads for c in personal_cols.get(t, []) if re.search(rf"\b{re.escape(c)}\b", body, re.I)})


# Postgres passes UPDATE and DELETE on a simple view through to its table, with the view owner's rights. "Simple" is the
# documented rule: one relation in FROM, and none of these at the top level of the query.
NOT_SIMPLE = re.compile(r"\b(?:distinct|group\s+by|having|limit|offset|fetch|union|intersect|except|window|over|join)\b|"
                        r"\b(?:count|sum|avg|min|max|array_agg|string_agg|jsonb?_agg|jsonb?_object_agg|bool_and|bool_or|every|"
                        r"unnest|generate_series|jsonb?_array_elements(?:_text)?|jsonb?_each(?:_text)?|regexp_split_to_table)\s*\(", re.I)
VIEW_WRITES = {"update", "delete"}
# Both run on short statements with single spaces (see squeeze), so matching stays cheap.
ALL_TABLES = re.compile(r"^(grant|revoke) (?:grant option for )?(.+?) on all tables in schema (.+?) (?:to|from) (.*)$", F)
DEFAULT_TABLE_PRIVS = re.compile(r"^alter default privileges\b(.*?) (grant|revoke) (?:grant option for )?(.+?) on tables (?:to|from) (.*)$", F)
INSTEAD_OF = re.compile(rf"^create (?:or replace )?(?:trigger {IDENT} instead of (?:insert|update|delete)(?: or (?:insert|update|delete))* on|"
                        rf"rule {IDENT} as on (?:insert|update|delete) to) ({NAME})", F)


def squeeze(st):
    return " ".join(st.split()) if len(st) <= 4000 else ""


def view_target(body):
    """(base table or view, column names an UPDATE can set) when Postgres would pass writes on this view through, else None.
    Only plain column references are listed, and "*" stands for every column."""
    flat, depth, out, i = body.strip().rstrip(";"), 0, [], 0
    while i < len(flat):  # keep only the top level: subqueries and function arguments don't decide this
        c = flat[i]
        if c == "'":
            i = quoted_end(flat, i)
            out.append("''")
            continue
        if c == '"':
            j = quoted_end(flat, i)
            if depth == 0:
                out.append(flat[i:j])
            i = j
            continue
        if c == "(":
            if depth == 0:
                out.append("(")
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                out.append(")")
        elif depth == 0:
            out.append(c)
        i += 1
    top = " ".join("".join(out).split())
    m = re.match(rf"select (.*?) from (?:only )?({NAME})(.*)$", top, F)
    if not m or NOT_SIMPLE.search(re.sub(r'"[^"]*"', '""', top)):
        return None
    if "," in re.split(r"\bwhere\b|\border\s+by\b", m.group(3), maxsplit=1, flags=re.I)[0]:  # from a, b
        return None
    schema, base = norm(m.group(2))
    if schema != "public":
        return None
    cols = set()
    for item in m.group(1).split(","):
        if re.fullmatch(rf"\s*(?:{IDENT}\s*\.\s*)?\*\s*", item):
            cols.add("*")
        elif (c := re.fullmatch(rf"\s*(?:{IDENT}\s*\.\s*)?({IDENT})(?:\s+(?:as\s+)?{IDENT})?\s*", item, re.I)):
            cols.add(c.group(1).strip('"').lower())
    return base, cols


def table_privs(text):
    """The write privileges (of UPDATE and DELETE) and whether SELECT is named in a GRANT or REVOKE list."""
    if "(" in text:  # column grants: not tracked for views
        return set(), False
    every = bool(re.search(r"\ball\b", text, re.I))
    return {w for w in VIEW_WRITES if every or re.search(rf"\b{w}\b", text, re.I)}, every or bool(re.search(r"\bselect\b", text, re.I))


def apply_view_grant(v, granting, writes, select, roles):
    op = set.__or__ if granting else set.__sub__
    if select:
        v["roles"] = op(v["roles"], roles)
    for w in writes:
        v[w] = op(v[w], roles)


# ---- RLS and policies written inside DO blocks ---------------------------------------------------------------------
# "foreach t in array array['a', 'b'] loop execute format('alter table %I enable row level security', t)" switches RLS on
# just as well as writing it out. do_statements() returns the plain statements such a block runs. A name it cannot work
# out (a query with a condition we do not know) is left out, never guessed.
RLS_IN_DO = re.compile(r"\brow\s+level\s+security\b|\bcreate\s+policy\b|\bdrop\s+policy\b", re.I)
RLS_STATEMENT = re.compile(rf"^(?:alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{NAME}\s+(?:enable|disable)\s+row\s+level\s+security\b|(?:create|drop)\s+policy\b)", re.I)
DO_TOKEN = re.compile(r"\bend\s+loop\b|\bforeach\s+(\w+)\s+in\s+array\b|\bfor\s+([\w\s,]{1,200}?)\s+in\b|\bwhile\b|\bexecute\b|"
                      r"(?:^|\bthen\b|\bbegin\b|\bloop\b|\belse\b)\s*(?=(?:create|drop)\s+policy\b|alter\s+table\b)", re.I)
ASSIGN = re.compile(r"(?:^|\bdeclare\b|\bbegin\b|\bloop\b|\bthen\b)\s*(\w+)\s*(?:(?:constant\s+)?(?:text|varchar|name|regclass)\s*(?:\[\s*\])?)?\s*(?::=|=|\bdefault\b)\s*(.+)$", F)
STRINGS = re.compile(r"'((?:[^']|'')*)'")
FMT = re.compile(r"%(?:(\d+)\$)?-?\d*([sIL%])")
CONDITION = re.compile(r"^(?:\w+\s*\.\s*)?(\w+)(?:\s*::\s*\w+)?\s*(not\s+in|in|=|<>|!=|not\s+like|like)\s*(.+)$", F)
MAX_DO = 3000  # statements taken from one block
SCHEMA_COLS = {"schemaname", "table_schema", "nspname", "relnamespace"}
SCHEMA_NAMES = SCHEMA_COLS | {"schema_name", "schema", "nsp"}  # what a loop's query calls that column
RLS_IS_ON = re.compile(r"(not\s+)?(?:\w+\s*\.\s*)?(?:relrowsecurity|rowsecurity)(?:\s*(?:=|\bis\b)\s*(true|false))?", re.I)
IF_THEN = re.compile(r"(?<!\bend\s)\b(?:if|elsif|elseif)\b((?:(?!\bthen\b).)*)\bthen\b|\bend\s+if\b|\belse\b|\bcontinue\b|\bexit\b", F)
# conditions that only skip a table when it is missing or already has RLS (or its policy)
HARMLESS_IF = re.compile(r"\bto_regclass\b|\b(?:rel)?rowsecurity\b|\bpg_polic(?:y|ies)\b|\bpg_class\b|\bpg_tables\b|\binformation_schema\s*\.\s*tables\b", re.I)
ENABLES_RLS = re.compile(r"\benable\s+row\s+level\s+security\b", re.I)


def strings(text):
    return [s.replace("''", "'") for s in STRINGS.findall(text)]


def name_list(text, said):
    """The strings of array[...], '{a,b}' or a variable that holds one of them; None when it is anything else."""
    text = re.sub(r"\s*::\s*\w+(\s*\[\s*\])?\s*$", "", text.strip())
    text = said.get(text.lower(), text)
    text = re.sub(r"\s*::\s*\w+(\s*\[\s*\])?\s*$", "", text.strip())
    if (m := re.fullmatch(r"array\s*\[(.*)\]", text, F)) and not re.search(r"[^\s,]", STRINGS.sub("", re.sub(r"::\s*\w+", "", m.group(1)))):
        return strings(m.group(1))
    if (m := re.fullmatch(r"'\{([^{}']*)\}'", text)):
        return [x.strip().strip('"') for x in m.group(1).split(",") if x.strip()]
    return None


def catalog_rows(query, tables, said, outer=(), same=None):
    """[{column: value}] of a loop's query over the table list, the policy list or an unnest(); None when any part of it is unknown.
    outer: the variables of the loops around it. A condition such as "tablename = t" on one of them goes into `same`, as
    [(column, expression)], for loop_envs() to apply for each value of that variable."""
    q = " ".join(query.split()).rstrip(") ").lstrip("( ") if query.strip().startswith("(") else " ".join(query.split())
    if (m := re.search(r"\bunnest\s*\(\s*(.+?\]|\w+)\s*(?:::\s*\w+\s*\[\s*\])?\s*\)", q, re.I)) and not re.search(r"\bwhere\b|\bjoin\b", q, re.I):
        got = name_list(m.group(1), said)
        return None if got is None else [{"": x} for x in got]
    if re.fullmatch(r"values\s+\(\s*'[^']*'\s*\)(?:\s*,\s*\(\s*'[^']*'\s*\))*", q, re.I):
        return [{"": x} for x in strings(q)]
    if (m := re.search(r"\(\s*values\s+((?:\(\s*'[^']*'\s*\)\s*,?\s*)+)\)", q, re.I)) and not re.search(r"\bwhere\b|\bjoin\b", q, re.I):
        return [{"": x} for x in strings(m.group(1))]
    m = re.match(r"select\s+(.+?)\s+from\s+(?:pg_catalog\s*\.\s*)?(pg_policies|pg_tables|pg_class|information_schema\s*\.\s*tables)\b(?:\s+(?:as\s+)?(?!where\b|order\b|join\b|inner\b)\w+)?"
                 r"(?:\s+(?:inner\s+)?join\s+(?:pg_catalog\s*\.\s*)?pg_namespace\s+(?:as\s+)?\w+\s+on\s+\(?\s*\w+\s*\.\s*(?:oid|relnamespace)\s*=\s*\w+\s*\.\s*(?:oid|relnamespace)\s*\)?)?\s*(?:where\s+(.+?))?(?:\s+order\s+by\s+[\w\s,.]+)?$", q, re.I)
    if not m:
        return None
    rows = [{"tab": t} for t in tables]
    if m.group(2).lower() == "pg_policies":
        rows = [{"tab": t, "pol": p} for t in tables for p in tables[t]["policies"]]
    in_class = m.group(2).lower() == "pg_class"
    if in_class and not re.search(r"\b(?:nspname|relnamespace)\b", m.group(3) or "", re.I):
        return None
    for cond in re.split(r"\s+and\s+", m.group(3), flags=re.I) if m.group(3) else []:
        cond = re.sub(r"\s+escape\s+'\\'$", "", cond.strip(), flags=re.I)
        if (r := RLS_IS_ON.fullmatch(cond)):
            on = (r.group(2) or "true").lower() == "true"
            rows = [x for x in rows if tables[x["tab"]]["rls"] == (on != bool(r.group(1)))]
            continue
        c = CONDITION.match(cond.strip().strip("()") if cond.count("(") != cond.count(")") or cond.startswith("(") else cond.strip())
        if not c:
            return None
        col, op, value = c.group(1).lower(), " ".join(c.group(2).lower().split()), c.group(3).strip()
        if (a := re.fullmatch(r"any\s*\(\s*(.+?)\s*\)?", value, F)) and op == "=":
            wanted, op = name_list(a.group(1), said), "in"
        elif op in ("in", "not in"):
            wanted = strings(value) if re.fullmatch(r"\(?[\s,]*('[^']*'[\s,]*)+\)?", value) else None
        else:
            wanted = strings(value) if re.fullmatch(r"'[^']*'(?:\s*::\s*\w+)?", value) else None
        if wanted is None:
            var = re.match(r"\w+", value)
            if same is not None and op == "=" and var and var.group(0).lower() in outer and col in ("tablename", "table_name", "relname", "policyname"):
                same.append(("pol" if col == "policyname" else "tab", value))
                continue
            return None
        if col == "relkind" and op in ("=", "in") and "r" in wanted:
            if "p" not in wanted:  # a partitioned table is another kind
                rows = [x for x in rows if not re.search(r"\)\s*partition\s+by\b", tables[x["tab"]]["stmt"], re.I)]
            continue
        if col in SCHEMA_COLS:
            if op not in ("=", "in") or "public" not in wanted:
                return None if op not in ("=", "in") else []
            continue
        if col == "table_type" and wanted == ["BASE TABLE"]:
            continue
        key = {"tablename": "tab", "table_name": "tab", "relname": "tab", "policyname": "pol"}.get(col)
        if not key or key not in (rows[0] if rows else {key}):
            return None
        if "like" in op:
            like = re.compile("".join(".*" if ch == "%" else "." if ch == "_" else re.escape(ch) for ch in wanted[0].replace("\\_", "_")), re.S)
            rows = [r for r in rows if bool(like.fullmatch(r[key])) == (op == "like")]
        else:
            rows = [r for r in rows if (r[key] in wanted) == (op in ("=", "in"))]
    return rows


def loop_envs(envs, var, rows, same, said):
    """The variables inside a loop, once per turn: each of envs with each row that meets the `same` conditions. None when one is unknown."""
    if not same:
        return [{**e, var: r} for e in envs for r in rows][:MAX_DO]
    if rows and any(k not in rows[0] for k, _ in same):
        return None
    by_key, out = {}, []
    for r in rows:
        by_key.setdefault(tuple(r[k] for k, _ in same), []).append(r)
    for e in envs:
        key = tuple(text_value(x, e, said) for _, x in same)
        if None in key:
            return None
        out += [{**e, var: r} for r in by_key.get(key, ())]
        if len(out) > MAX_DO:
            break
    return out[:MAX_DO]


def split_concat(text):
    """The parts of a || b || c, ignoring || inside strings and brackets."""
    out, depth, i, start = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            i = quoted_end(text, i)
            continue
        if ch == "$" and (d := DOLLAR.match(text, i)):
            i = dollar_end(text, d)
            continue
        depth += (ch in "([") - (ch in ")]")
        if ch == "|" and text[i:i + 2] == "||" and not depth:
            out.append(text[start:i])
            i = start = i + 2
            continue
        i += 1
    return out + [text[start:]]


def text_value(expr, env, said, depth=0):
    """The string an expression gives, or None when any part of it is unknown."""
    expr = re.sub(r"\s*::\s*(?:text|name|varchar|regclass)\s*$", "", expr.strip(), flags=re.I)
    if depth > 6 or not expr:
        return None
    if len(parts := split_concat(expr)) > 1:
        got = [text_value(p, env, said, depth + 1) for p in parts]
        return None if None in got else "".join(got)
    if expr[0] == "'":
        return expr[1:-1].replace("''", "'") if quoted_end(expr, 0) == len(expr) else None
    if (d := DOLLAR.match(expr)):
        return expr[d.end():-len(d.group(0))] if dollar_end(expr, d) == len(expr) else None
    if (m := re.match(r"(?:pg_catalog\s*\.\s*)?(format|quote_ident|quote_literal|lower)\s*\(", expr, re.I)):
        inside, end = balanced(expr, m.end() - 1)
        if expr[end:].strip():
            return None
        args = split_top(inside)
        got = [text_value(a, env, said, depth + 1) for a in args]
        if m.group(1).lower() != "format":
            if len(got) != 1 or got[0] is None:
                return None
            return {"quote_ident": as_ident, "quote_literal": as_literal, "lower": str.lower}[m.group(1).lower()](got[0])
        return None if got[0] is None else fill_format(got[0], got[1:])
    if (m := re.fullmatch(r"(\w+)(?:\s*\.\s*(\w+))?", expr)):
        var, col = m.group(1).lower(), (m.group(2) or "").lower()
        if var in env:
            row = env[var]
            if "tab" in row and col in SCHEMA_NAMES:
                return "public"
            return row[""] if "" in row else row.get("pol") if "pol" in row and "pol" in col else row.get("tab")
        if not col and var in said:
            return text_value(said[var], env, said, depth + 1)
    return None


def as_ident(s):
    return s if re.fullmatch(r"[a-z_][a-z0-9_$]*", s) else '"' + s.replace('"', '""') + '"'


def as_literal(s):
    return "'" + s.replace("'", "''") + "'"


def fill_format(text, args):
    out, last, turn = [], 0, 0
    for m in FMT.finditer(text):
        out.append(text[last:m.start()])
        last = m.end()
        if m.group(2) == "%":
            out.append("%")
            continue
        n = int(m.group(1)) - 1 if m.group(1) else turn
        turn = n + 1
        if not 0 <= n < len(args) or args[n] is None:
            return None
        out.append({"s": str, "I": as_ident, "L": as_literal}[m.group(2)](args[n]))
    return "".join(out) + text[last:]


def do_statements(line, st, tables, lost=None):
    """[(line, statement)]: the RLS and policy statements a DO block runs, with loops and format() worked out.
    lost collects the lines of commands that switch RLS on for tables we could not work out."""
    opening = DOLLAR.search(st)
    if not opening or not RLS_IN_DO.search(st):
        return []
    body = st[opening.end():st.find(opening.group(0), opening.end())]
    line += st.count("\n", 0, opening.end()) - 1
    out, loops, said = [], [], {}  # loops: [(variable, is its query known?, the variables inside it, once per turn)], innermost last
    dropped = set()  # policies this block has dropped, so it can create them again
    ifs, skips = [], []  # open IFs: does the test pick tables? skips: loop depths where such a test jumps to the next table

    def emit(at, text):
        text = text.strip().rstrip(";").strip()
        if len(out) < MAX_DO and RLS_STATEMENT.match(text):
            if (m := DROP_POLICY.match(text)):
                dropped.add((norm(m.group(2))[1], m.group(1).strip('"')))
            m = CREATE_POLICY.match(text)
            if m and (t := tables.get(norm(m.group(2))[1])) and m.group(1).strip('"') in t["policies"]:
                if (norm(m.group(2))[1], m.group(1).strip('"')) not in dropped:
                    return  # it exists already, so the block skips it or stops there
            out.append((at, text))

    def tests(text):
        nonlocal ifs
        for c in IF_THEN.finditer(text) if len(text) <= MAX_STATEMENT else ():
            word = c.group(0).split()[0].lower()
            if word == "end":
                ifs = ifs[:-1]
            elif word in ("continue", "exit"):
                when = re.search(r"\bwhen\b(.*)", text[c.end():], F)
                if any(ifs) or when and not HARMLESS_IF.search(when.group(1)):
                    skips.append(len(loops))
            elif word != "else":
                picks = not HARMLESS_IF.search(c.group(1)) and any(v and re.search(rf"\b{re.escape(v)}\b", c.group(1), re.I) for v, _, _ in loops)
                ifs = (ifs if word == "if" else ifs[:-1]) + [picks]

    for at, piece in statements(body):
        at += line
        if (m := ASSIGN.search(piece)) and not RLS_IN_DO.search(piece[:m.start(1)]):
            said[m.group(1).lower()] = m.group(2).strip()
        pos = read = 0  # read: up to where IFs have been read
        while (m := DO_TOKEN.search(piece, pos)):
            tests(piece[read:m.start()] + m.group(0) if m.group(0).strip().lower().startswith("then") else piece[read:m.start()])
            read = m.end()
            word = m.group(0).split()[0].lower() if m.group(0).strip() else ""
            pos = max(m.end(), pos + 1)
            if word == "end":
                loops = loops[:-1]
                skips = [d for d in skips if d <= len(loops)]
            elif word in ("foreach", "for", "while"):
                end = re.compile(r"\bloop\b", re.I).search(piece, pos)
                if not end:
                    break
                source, pos = piece[m.end():end.start()].strip(), end.start()
                rows, same, envs = None, [], loops[-1][2] if loops else [{}]
                if word == "foreach":
                    got = name_list(source, said)
                    rows = None if got is None else [{"": x} for x in got]
                elif word == "for" and not re.search(r"\.\.", source):
                    rows = catalog_rows(source, tables, said, {v for v, known, _ in loops if known}, same)
                var = (m.group(1) or m.group(2) or "").strip().lower()
                inside = loop_envs(envs, var, rows, same, said) if rows is not None and var else None
                loops.append((var, inside is not None, envs if inside is None else inside))
                read = end.end()
            elif word == "execute":
                command, envs = piece[m.end():].strip(), loops[-1][2] if loops else [{}]
                if (f := re.match(r"(?:pg_catalog\s*\.\s*)?format\s*\(", command, re.I)):
                    command = command[:balanced(command, f.end() - 1)[1]]
                for env in envs:
                    text = text_value(command, env, said)
                    some = (any(ifs) or skips) and env  # an IF picks which turns run it
                    if text is not None and some and DROP_POLICY.match(text.strip()):
                        continue  # read as still there: calling a policy gone that may not be would hide a leak
                    if text is not None and not (some and ENABLES_RLS.search(text)):
                        emit(at, text)
                    elif lost is not None and (ENABLES_RLS.search(command) or any(
                            w in said and ENABLES_RLS.search(said[w]) for w in re.findall(r"\w+", STRINGS.sub(" ", command).lower())[:50])):
                        lost.append(at)
                        break
                break
            else:
                if not loops or loops[-1][2]:
                    emit(at, piece[m.end():])
                break
        else:
            tests(piece[read:])
    return list(dict.fromkeys(out))


def with_do_blocks(sql, tables, lost=None):
    """statements(), with the ones a DO block runs after the block itself. Lazy: a loop over pg_tables sees the tables so far."""
    for line, st in statements(sql):
        yield line, st
        if len(st) <= MAX_STATEMENT and re.match(r"do\b", st, re.I):
            yield from do_statements(line, st, tables, lost)


def analyze(files, paid_writes=None):
    """files: [(path, sql)] in migration order. paid_writes: {table: {"cols", "file", "line"}} from
    paidstate.webhook_writes(), for PL-047. Returns (tables, findings)."""
    tables, functions, buckets, findings, views = {}, {}, [], [], {}
    default_exec = {"public": set(DEFAULT_FN_EXEC)}
    default_view = {"roles": set(API_ROLES), "update": set(API_ROLES), "delete": set(API_ROLES)}  # what a new view grants
    fn_defs = {}  # (schema, name) -> function; `functions` keys by bare name, preferring public
    rt_policies = {}  # policies on realtime.messages, which decide who joins private channels and replays stored messages

    def revoke_fn(f, roles):
        f["revoked"] |= roles
        f["exec"] -= roles

    def find(fid, severity, table, path, line, stmt, detail=None, subject=None):
        findings.append({"id": fid, "title": TITLES[fid], "table": table, "file": path, "line": line, "severity": severity,
                         "snippet": snippet(stmt), **({"detail": detail} if detail else {}),
                         **({"subject": subject} if subject else {})})

    def mark(lost, path):
        """A loop switched RLS on for tables we could not work out: any table that exists by now may be one of them."""
        if lost:
            for t in tables.values():
                t["maybe_rls"] = (path, lost[-1])
            lost.clear()

    lost = []
    for path, sql in files:
        for line, st in with_do_blocks(sql, tables, lost):
            mark(lost, path)
            if len(st) > MAX_STATEMENT:  # no real migration statement is this big; skipping keeps the scan cheap
                continue
            select_grants(st, tables)
            if (m := INSTEAD_OF.match(squeeze(st))) and norm(m.group(1))[1] in views:
                views[norm(m.group(1))[1]]["target"] = None  # its own trigger or rule decides what a write does
            if (m := ALL_TABLES.match(squeeze(st))) and "public" in {x.strip().strip('"').lower() for x in m.group(3).split(",")}:
                for v in views.values():  # "all tables" includes views
                    apply_view_grant(v, m.group(1).lower() == "grant", *table_privs(m.group(2)), grant_roles(m.group(4)))
            elif (m := DEFAULT_TABLE_PRIVS.match(squeeze(st))) and re.search(r"\bin schema \"?public\b", m.group(1), re.I) \
                    and not re.search(r"\bfor (?:role|user) (?!\"?postgres\b)", m.group(1), re.I):  # migrations run as postgres
                apply_view_grant(default_view, m.group(2).lower() == "grant", *table_privs(m.group(3)), grant_roles(m.group(4)))
            if (m := CREATE_TABLE.match(st)):
                schema, t = norm(m.group(1))
                if schema != "public" or (t in tables and re.search(r"\bif\s+not\s+exists\b", st[:m.end()], re.I)):
                    continue  # IF NOT EXISTS on an existing table is a no-op in Postgres
                body, _ = balanced(st, m.end() - 1)
                cols = [re.match(rf"\s*({IDENT})", p).group(1).strip('"').lower() for p in split_top(body or "")
                        if re.match(rf"\s*{IDENT}", p) and not re.match(r"\s*(constraint|primary|unique|foreign|check|exclude|like)\b", p, re.I)]
                vec = any(VECTOR_TYPE.match(p) for p in split_top(body or ""))
                types = {mm.group(1).strip('"').lower(): mm.group(2).lower() for p in split_top(body or "")
                         if (mm := COL_TYPE.match(p))}
                tables[t] = {"name": t, "rls": False, "policies": {}, "columns": cols, "vector": vec, "file": path, "line": line, "stmt": st,
                             "guard": set(), "triggers": [], "types": types, "col_lines": {c: (path, line, st) for c in cols},
                             "select": set(API_ROLES), "select_cols": {r: set() for r in API_ROLES}}
            elif (m := ALTER_TABLE.match(st)):
                schema, t = norm(m.group(1))
                if schema != "public" or t not in tables:
                    continue
                action = m.group(2)
                if re.search(r"\benable\s+row\s+level\s+security\b", action, re.I):
                    tables[t]["rls"] = True
                if re.search(r"\bdisable\s+row\s+level\s+security\b", action, re.I):
                    tables[t]["rls"] = False
                    tables[t].pop("maybe_rls", None)
                for col, typ in re.findall(rf"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?({IDENT})(?:\s+((?:\w+\s*\.\s*)?\w+))?", action, re.I):
                    if col.lower() not in ("constraint", "primary", "unique", "foreign", "check", "exclude"):
                        c = col.strip('"').lower()
                        tables[t]["columns"].append(c)
                        tables[t]["types"][c] = (typ or "").lower()
                        tables[t]["col_lines"][c] = (path, line, st)
                for col in re.findall(rf"\bdrop\s+column\s+(?:if\s+exists\s+)?({IDENT})", action, re.I):
                    c = col.strip('"').lower()
                    tables[t]["columns"] = [x for x in tables[t]["columns"] if x != c]
                    tables[t]["col_lines"].pop(c, None)
                if re.search(rf"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?{IDENT}\s+(?:\w+\s*\.\s*)?(?:vector|halfvec|sparsevec)\b", action, re.I):
                    tables[t]["vector"] = True
            elif (m := DROP_TABLE.match(st)):
                for nm in TRAILING_DROP.sub("", st[m.end():].rstrip()).split(","):
                    if len(nm.strip()) <= MAX_NAME:
                        tables.pop(norm(nm.strip())[1], None)
            elif (m := CREATE_POLICY.match(st)):
                schema, t = norm(m.group(2))
                if (schema, t) == ("realtime", "messages"):
                    rest = m.group(3)
                    cmd = (re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I) or [None, "all"])[1].lower()
                    roles_m = re.search(r"\bto\s+(.*?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
                    roles = {r.strip().strip('"').lower() for r in roles_m.group(1).split(",")} if roles_m else {"public"}
                    u = re.search(r"\busing\b", rest, re.I)
                    wc = re.search(r"\bwith\s+check\b", rest, re.I)
                    rt_policies[m.group(1).strip('"')] = {"cmd": cmd, "roles": roles,
                                                         "using": unquote(balanced(rest, u.end())[0]) if u else None,
                                                         "check": unquote(balanced(rest, wc.end())[0]) if wc else None,
                                                         "file": path, "line": line, "stmt": st}
                    continue
                if schema != "public" or t not in tables:
                    continue
                rest = m.group(3)
                cmd = (re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I) or [None, "all"])[1].lower()
                roles_m = re.search(r"\bto\s+(.*?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
                roles = {r.strip().strip('"').lower() for r in roles_m.group(1).split(",")} if roles_m else {"public"}
                using = balanced(rest, re.search(r"\busing\b", rest, re.I).end())[0] if re.search(r"\busing\b", rest, re.I) else None
                wc = re.search(r"\bwith\s+check\b", rest, re.I)
                check = balanced(rest, wc.end())[0] if wc else None
                tables[t]["policies"][m.group(1).strip('"')] = {"cmd": cmd, "roles": roles, "using": unquote(using), "check": unquote(check),
                                                                "file": path, "line": line, "stmt": st}
            elif (m := DROP_POLICY.match(st)):
                schema, t = norm(m.group(2))
                if (schema, t) == ("realtime", "messages"):
                    rt_policies.pop(m.group(1).strip('"'), None)
                elif schema == "public" and t in tables:
                    tables[t]["policies"].pop(m.group(1).strip('"'), None)
            elif (m := CREATE_FUNCTION.match(st)):
                schema, fn = norm(m.group(1))
                outside = outside_dollar(st)
                prev = fn_defs.get((schema, fn))  # CREATE OR REPLACE keeps the function's existing grants
                fdef = {"exec": set(prev["exec"]) if prev else set(default_exec.get(schema, set())),
                                 "granted": bool(prev and prev["granted"]),
                                 "unknown_acl": bool(prev and prev.get("unknown_acl")), "definer": bool(re.search(r"\bsecurity\s+definer\b", outside, re.I)),
                                 "search_path": bool(re.search(r"\bset\s+search_path\b", outside, re.I)), "anon": False,
                                 "file": path, "line": line, "stmt": st, "schema": schema, "revoked": set(),
                                 "reads": {norm(b)[1] for b in FROM_REL.findall(fn_body(st)) if norm(b)[0] == "public"},
                                 "scoped": bool(USER_SCOPED.search(fn_body(st))),
                                 "param_default": bool(USER_SCOPED.search(st[:m.end()] + (balanced(st, m.end() - 1)[0] or "")))}
                fn_defs[(schema, fn)] = fdef
                if fn not in functions or schema == "public" or functions[fn]["schema"] != "public":
                    functions[fn] = fdef
            elif (m := REVOKE_FUNCTION.match(st)):
                gone = {r.strip().strip('"').lower() for r in re.sub(r"\b(cascade|restrict)\b", "", m.group(3), flags=re.I).split(",")}
                if m.group(2):
                    schemas = {x.strip().strip('"').lower() for x in m.group(2).split(",")}
                    targets = [f for f in fn_defs.values() if f["schema"] in schemas]
                else:
                    targets = [fn_defs.get(norm(nm.group(0))) for item in split_top(m.group(1))
                               if (nm := re.match(NAME, item.strip()))]
                for f in targets:
                    if f:
                        revoke_fn(f, gone)
            elif re.match(r"do\b", st, re.I) and DO_PRIV.search(st):
                # privileges changed in a loop: apply them to the names listed in ARRAY[...]; when the names come
                # from a query we cannot read, a revoke from anon means the author locked functions down by hand
                names = [q.split("(")[0].strip().strip('"').lower() for arr in re.findall(r"\barray\s*\[([^\]]*)\]", st, re.I)
                         for q in re.findall(r"'([^']+)'", arr)]
                for m in DO_PRIV.finditer(st):
                    roles = {r.strip().lower() for r in m.group(3).split(",")}
                    sch = (m.group(2) or "public").lower()
                    if names:
                        for q in names:
                            sc, _, nm = q.rpartition(".")
                            if (f := fn_defs.get((sc or sch, nm))):
                                if m.group(1).lower() == "revoke":
                                    revoke_fn(f, roles)
                                else:
                                    f["exec"] |= roles
                                    if roles & {"anon", "public"}:
                                        f["anon"] = f["granted"] = True
                    elif m.group(1).lower() == "revoke" and "anon" in roles:
                        for f in fn_defs.values():
                            if f["schema"] == sch and not f["granted"]:
                                f["unknown_acl"] = True
            elif (m := DEFAULT_FN_PRIVS.match(st)):
                sch = re.search(r"\bin\s+schema\s+(\w+)", m.group(1), re.I)
                roles = {r.strip().strip('"').lower() for r in re.sub(r"\b(with\s+grant\s+option|cascade|restrict)\b", "", m.group(3), flags=re.I).split(",")}
                for sc in ([sch.group(1).lower()] if sch else list(default_exec)):
                    cur = default_exec.setdefault(sc, set())
                    default_exec[sc] = (cur | roles) if m.group(2).lower() == "grant" else (cur - roles)
            elif (m := GRANT_FUNCTION.match(st)):
                to = {r.strip().strip('"').lower() for r in re.sub(r"\bwith\s+grant\s+option\b", "", m.group(3), flags=re.I).split(",")}
                if m.group(1):
                    targets = [fn_defs[norm(m.group(1))]] if norm(m.group(1)) in fn_defs else []
                else:
                    targets = [f for f in fn_defs.values() if f["schema"] == m.group(2).lower()]
                for f in targets:
                    f["exec"] |= to
                    if to & {"anon", "public"}:
                        f["anon"] = f["granted"] = True
            elif (m := CREATE_VIEW.match(st)):
                schema, v = norm(m.group(2))
                if schema != "public":
                    continue
                rest = m.group(3)
                asm = re.search(r"\bas\b", rest, re.I)
                head, body = (rest[:asm.start()], rest[asm.end():]) if asm else (rest, "")
                opts = re.search(r"\bwith\s*\(([^)]*)\)", head, re.I)
                # "or replace" on an existing view keeps its grants; a new view starts from the defaults
                grants = views[v] if v in views and re.match(r"create\s+or\s+replace\b", st, re.I) else default_view
                views[v] = {"mat": bool(m.group(1)), "invoker": bool(opts and INVOKER_ON.search(opts.group(1))),
                            "target": None if m.group(1) else view_target(body), "body": body,
                            **{k: set(grants[k]) for k in ("roles", "update", "delete")}, "bases": {norm(b)[1] for b in FROM_REL.findall(body) if norm(b)[0] == "public"},
                            "file": path, "line": line, "stmt": st}
            elif (m := ALTER_VIEW.match(st)):
                v = norm(m.group(2))[1]
                if v not in views:
                    continue
                action = m.group(3)
                if (rn := re.match(rf"rename\s+to\s+({IDENT})\s*$", action, re.I)):
                    views[norm(rn.group(1))[1]] = views.pop(v)
                elif re.match(r"set\s*\(", action, re.I):
                    if INVOKER_ON.search(action):
                        views[v]["invoker"] = True
                    elif INVOKER_OFF.search(action):
                        views[v]["invoker"] = False
                elif re.match(r"reset\s*\(", action, re.I) and re.search(r"\bsecurity_invoker\b", action, re.I):
                    views[v]["invoker"] = False
            elif (m := DROP_VIEW.match(st)):
                for nm in TRAILING_DROP.sub("", st[m.end():].rstrip()).split(","):
                    if len(nm.strip()) <= MAX_NAME:
                        views.pop(norm(nm.strip())[1], None)
            elif (m := CREATE_TRIGGER.match(st)):
                schema, t = norm(m.group(2))
                fnm = re.search(rf"\bexecute\s+(?:function|procedure)\s+({NAME})\s*\(", st, re.I)
                if schema == "public" and t in tables and re.search(r"\b(insert|update)\b", m.group(1), re.I) and fnm:
                    tables[t]["triggers"].append((norm(fnm.group(1))[1], {e.lower() for e in re.findall(r"\b(?:insert|update)\b", m.group(1), re.I)}))
            elif (m := GRANT_TABLE.match(st)):
                writes = {"insert", "update", "delete"} if re.search(r"\ball\b", m.group(2), re.I) else \
                    {w.lower() for w in re.findall(r"\b(?:insert|update|delete)\b", m.group(2), re.I)}
                if writes and "authenticated" in grant_roles(m.group(4)):  # a revoke from anon alone leaves signed-in users writing
                    for nm in re.findall(NAME, m.group(3)):
                        sc, t = norm(nm)
                        if sc == "public" and t in tables:
                            if m.group(1).lower() == "revoke":
                                tables[t]["guard"] |= writes
                            else:
                                tables[t]["guard"] -= writes
                roles = {r.strip().strip('"').lower() for r in re.sub(r"\b(with\s+grant\s+option|cascade|restrict)\b", "", m.group(4),
                                                                       flags=re.I).split(",")} & API_ROLES
                for nm in re.findall(NAME, m.group(3)):
                    v = norm(nm)[1]
                    if v in views:
                        apply_view_grant(views[v], m.group(1).lower() == "grant", *table_privs(m.group(2)), roles)
            elif (m := BUCKET_INSERT.match(st)):
                cols = [x.strip().strip('"').lower() for x in m.group(1).split(",")]
                if "public" in cols:
                    rest, pos = m.group(2), 0
                    while True:
                        tup, pos = balanced(rest, pos)
                        if tup is None:
                            break
                        vals = split_top(tup)
                        idx = cols.index("public")
                        if idx < len(vals) and vals[idx].strip().lower() in ("true", "'true'", "'t'"):
                            name = vals[cols.index("id")].strip("' ") if "id" in cols and cols.index("id") < len(vals) else None
                            buckets.append((name, path, line, st))
                        if not NEXT_TUPLE.match(rest, pos):
                            break
            elif (m := BUCKET_UPDATE.match(st)):
                bid = re.search(r"\bid\s*=\s*'([^']*)'", m.group(2), re.I)
                buckets.append((bid.group(1) if bid else None, path, line, st))
        mark(lost, path)  # the block was the file's last statement

    def missing(expr, seen=None):
        """The app's own functions a rule calls, directly or through a helper, that no file here defines (made in the
        dashboard, or in SQL kept elsewhere). We can't tell what they check, so a policy using one is not reported as
        open to everyone; the result names them instead."""
        seen, out = set() if seen is None else seen, set()
        for sc, n in FN_REF.findall(INSERT_INTO.sub(" ", expr or "")):
            sc, n = sc.lower(), n.lower()
            f = fn_defs.get((sc, n)) if sc else functions.get(n)
            if f is None:
                if (sc not in PLATFORM_SCHEMAS and n not in tables) if sc else (ASKS_CALLER.match(n) and not BUILT_IN.match(n)):
                    out.add(n if sc in ("", "public") else f"{sc}.{n}")
            elif id(f) not in seen:
                seen.add(id(f))
                out |= missing(fn_body(f["stmt"]), seen)
        return out

    def unseen_in(t):
        """{"functions": what we couldn't find, "read": the API roles whose reading depends on one}, or None."""
        names, read = set(), set()
        for p in t["policies"].values():
            if p["roles"] <= SERVER_ROLES:
                continue
            using = missing(p["using"])
            names |= using | missing(p["check"])
            if using and p["cmd"] in ("select", "all"):
                read |= {"anon", "authenticated"} if "public" in p["roles"] else p["roles"] & {"anon", "authenticated"}
        return {"functions": sorted(names), "read": sorted(read)} if names and t["rls"] else None

    def refs_scoped(expr):
        return any((fn_defs.get((sc.lower(), n.lower())) if sc else functions.get(n.lower()) or {}).get("scoped")
                   for sc, n in FN_REF.findall(expr or "") if not sc or (sc.lower(), n.lower()) in fn_defs)

    # a helper function counts as scoping a policy when its body (or a helper it calls) checks the caller
    changed = True
    while changed:
        changed = False
        for f in fn_defs.values():
            if not f["scoped"] and refs_scoped(fn_body(f["stmt"])):
                f["scoped"] = changed = True

    def user_scoped(expr):
        return bool(USER_SCOPED.search(expr) or refs_scoped(expr) or missing(expr))

    out_tables = []
    for t in tables.values():
        personal = [c for c in t["columns"] if PERSONAL.search(c)]
        out_tables.append({"name": t["name"], "rls_enabled": t["rls"], "policies": len(t["policies"]), "personal_columns": personal,
                           "policy_names": sorted(t["policies"]),
                           "unseen": unseen_in(t), "file": t["file"], "line": t["line"]})
        if not t["rls"]:
            find("PL-008", "critical" if personal or t["vector"] else "high", t["name"], t["file"], t["line"], t["stmt"],
                 "Anyone with the public key can read and change every row through the Supabase API." +
                 (" It stores embeddings for AI search: every user's text is readable, and anyone can add a chunk that your"
                  " AI then reads as context." if t["vector"] else "") +
                 (" Check this one: a loop in {} (line {}) switches row level security on, but we could not tell for which tables. If it covers"
                  " this table, ignore this finding. In the Supabase SQL editor, run: select relrowsecurity from pg_class where oid ="
                  " 'public.{}'::regclass; true means it is on.".format(*t["maybe_rls"], as_ident(t["name"])) if t.get("maybe_rls") else ""))
            continue
        if not t["policies"]:
            find("PL-003", "low", t["name"], t["file"], t["line"], t["stmt"], "Nobody can read or write it through the API; the app may be broken.")
        always_true = set()  # policies reported as PL-005
        for pname, p in t["policies"].items():
            if p["roles"] <= SERVER_ROLES or RESTRICTIVE.search(p["stmt"]):
                continue  # server roles skip row level security anyway; a restrictive policy only narrows access, it never grants it
            anon = bool(p["roles"] & {"anon", "public"})
            reads = p["cmd"] in ("select", "all")
            flagged = False
            if reads and p["using"] is not None and not is_false(p["using"]):
                signed_in = bool(SIGNED_IN_ONLY.search(p["using"]))
                wide = signed_in or not user_scoped(p["using"])
                if wide and anon and not signed_in and personal:
                    find("PL-001", "critical", t["name"], p["file"], p["line"], p["stmt"], "Personal columns: " + ", ".join(personal), subject=pname)
                    flagged = True
                elif wide and (signed_in or "authenticated" in p["roles"]):
                    find("PL-002", "high" if personal else "medium", t["name"], p["file"], p["line"], p["stmt"], subject=pname)
                    flagged = True
            if not flagged and (is_true(p["using"]) or is_true(p["check"])):
                writes = p["cmd"] != "select"
                always_true.add(pname)
                find("PL-005", "high" if writes and anon else "medium" if writes else "low", t["name"], p["file"], p["line"], p["stmt"],
                     "Anyone it applies to can " + ("change rows." if writes else "read every row."), subject=pname)
            if p["cmd"] == "update" and p["check"] is None and not is_false(p["using"]):
                find("PL-004", "medium", t["name"], p["file"], p["line"], p["stmt"],
                     "Without WITH CHECK the USING rule decides what a row may be changed into.", subject=pname)
        open_writes(t, find, user_scoped, always_true)
    for pname, p in rt_policies.items():
        rt_policy_finding(p, pname, find)
    personal_cols = {n: [c for c in t["columns"] if PERSONAL.search(c)] for n, t in tables.items()}
    personal_cols = {n: c for n, c in personal_cols.items() if c}
    personal_tables = set(personal_cols)
    for f in fn_defs.values():
        f["anon"] = bool(f["exec"] & {"anon", "public"}) and f["schema"] == "public"
        f["implicit"] = f["anon"] and not f["granted"]
        if f["implicit"] and f.get("unknown_acl"):
            f["anon"] = f["implicit"] = False
    for (_, name), f in fn_defs.items():
        if f["definer"] and (not f["search_path"] or f["anon"]):
            sev, why = definer_risk(f, personal_tables, personal_cols)
            if not why:
                continue
            find("PL-006", sev, None, f["file"], f["line"], f["stmt"], f"Function {name}: " + "; ".join(why), subject=name)
    def per_user(t):  # rows belong to someone: an owner/tenant column, or a policy that scopes rows to the caller
        return (any(MEMBER_USER_COL.match(c) or TENANT_COL.match(c) or OWNER_COL.match(c) for c in t["columns"])
                or any(USER_SCOPED.search(" ".join(e for e in (p["using"], p["check"]) if e)) for p in t["policies"].values()))
    vector_tables = {n for n, t in tables.items() if t["vector"] and per_user(t)}  # shared knowledge bases are public on purpose
    for name, f in functions.items():
        hit = sorted(f["reads"] & vector_tables)
        if not f["definer"] or not hit or f["scoped"] or not VECTOR_OP.search(fn_body(f["stmt"])):
            continue
        callers = sorted({"anon", "authenticated"} - f["revoked"])
        if not callers:
            continue  # only the service role can call it
        how = ("uses auth.uid() only as a parameter default, which the caller can replace with another user's id"
               if f["param_default"] else "never checks auth.uid()")
        detail = (f"Function {name} runs as its owner and searches {', '.join(hit)} (embeddings) but {how}, "
                  f"so {' and '.join(callers)} callers can get other users' chunks; what the caller sends is the only scope")
        find("PL-041", "critical" if "anon" in callers else "high", hit[0], f["file"], f["line"], f["stmt"], detail + ".", subject=name)
    def writable(v, seen=()):
        """(table, columns, roles that can update, roles that can delete) for writes that pass through v as its owner."""
        if not v["target"] or v["invoker"] or v["mat"] or user_scoped(v["body"]):
            return None
        base, cols = v["target"]
        if base in tables:
            known = set(tables[base]["columns"])
            cols = known if "*" in cols else cols & known
            return base, cols, (v["update"] & v["roles"]) if cols else set(), v["delete"] & v["roles"]
        if base in views and base not in seen:  # a view on a simple owner-rights view passes writes down too
            inner = writable(views[base], (*seen, base))
            return inner and (inner[0], cols, (v["update"] & v["roles"]) if cols and inner[1] else set(), v["delete"] & v["roles"])
        return None

    for name, v in views.items():
        if (v["invoker"] and not v["mat"]) or not v["roles"]:
            continue
        bases = [tables[b] for b in sorted(v["bases"]) if b in tables]
        personal = sorted({c for b in bases for c in b["columns"] if PERSONAL.search(c)})
        guarded = [b["name"] for b in bases if b["rls"]]
        who = " and ".join(sorted(v["roles"]))
        kind = "Materialized view" if v["mat"] else "View"
        why = ("stores its rows and cannot use row level security" if v["mat"] else "runs as its owner, without security_invoker")
        sev = "critical" if personal and "anon" in v["roles"] else "high" if personal or guarded else "medium"
        detail = f"{kind} {name} {why}, and {who} can select from it"
        if guarded:
            detail += "; it skips the policies on " + ", ".join(guarded)
        if personal:
            detail += "; personal columns: " + ", ".join(personal)
        if (w := writable(v)) and (w[2] or w[3]):
            base, _, upd, dele = w
            can = [(verb, roles) for verb, roles in (("change", upd), ("delete", dele)) if roles]
            if upd == dele:
                can = [("change and delete", upd)]
            detail += ". It is also writable: " + " and ".join(f"{' and '.join(sorted(r))} can {verb}" for verb, r in can) + \
                      f" rows of {base} through it"
            if tables[base]["rls"]:
                detail += ", whatever its policies say"
                if "anon" in upd | dele:
                    sev = "critical"
            detail += (". Granting only select doesn't stop this, because Supabase's long-standing defaults already gave them the rest; "
                       f"if the view is public on purpose, run: revoke insert, update, delete on public.{name} from anon, authenticated")
        find("PL-014", sev, name, v["file"], v["line"], v["stmt"], detail + ".")
    team_joins(tables, functions, find)
    stored_keys(tables, files, find, user_scoped)
    if paid_writes:
        paid_state(tables, paid_writes, find, functions)
    for name, path, line, st in buckets:
        find("PL-007", "medium", None, path, line, st, f"Bucket {name or '(unnamed)'} serves its files to anyone with the link.", subject=name)
    findings.sort(key=lambda x: (RANK[x["severity"]], x["id"], x["file"], x["line"]))
    return out_tables, findings


def open_writes(t, find, user_scoped, reported):
    """PL-012: an UPDATE, DELETE or ALL policy that every signed-in account passes, on a table whose rows belong to
    someone. Only rules we can read in full count: one that calls another function or runs a subquery is left alone."""
    owned = AUTH_USERS_REF.search(t["stmt"]) or any(MEMBER_USER_COL.match(c) or TENANT_COL.match(c) or OWNER_COL.match(c) for c in t["columns"])
    if not owned:
        return

    def anyone_signed_in(expr):
        if expr is None or is_false(expr):
            return False
        rest = SIGNED_IN_TEST.sub(" ", expr)
        return not (user_scoped(rest) or re.search(r"\bselect\b|service_role", rest, re.I)
                    or any(re.sub(r"\s", "", c).lower() not in HARMLESS_CALLS for c in CALL.findall(rest)))

    def for_signed_in(p):
        return bool(p["roles"] & {"authenticated", "public"})
    limits = {p["cmd"] for p in t["policies"].values() if RESTRICTIVE.search(p["stmt"]) and for_signed_in(p)}
    readable = any(p["cmd"] in ("select", "all") and for_signed_in(p) and anyone_signed_in(p["using"])
                   and not RESTRICTIVE.search(p["stmt"]) for p in t["policies"].values()) and not limits & {"select", "all"}
    for pname, p in t["policies"].items():
        if RESTRICTIVE.search(p["stmt"]) or not for_signed_in(p) or not anyone_signed_in(p["using"]):
            continue
        if pname in reported:
            continue  # always true: PL-005 already says anyone it applies to can change rows
        can = [w for w in ("update", "delete") if p["cmd"] in (w, "all") and w not in t["guard"] and not limits & {w, "all"}]
        if not can:
            continue
        verb = " and ".join({"update": "change", "delete": "delete"}[w] for w in can)
        note = ("Signed-in users can also read those rows, so a request can pick any of them." if readable else
                "Postgres applies the SELECT policies too when a request filters rows, so today this reaches rows the caller can also read; "
                "it opens fully as soon as reading is widened.")
        find("PL-012", "high" if readable else "medium", t["name"], p["file"], p["line"], p["stmt"],
             f"Every signed-in account can {verb} other people's rows: the rule never compares the row with the caller. {note}", subject=pname)


COL_TYPE = re.compile(rf"\s*({IDENT})\s+((?:\w+\s*\.\s*)?\w+)", re.I)
GRANT_ANY = re.compile(rf"^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(.+?)\s+on\s+(?:(all\s+tables\s+in\s+schema\s+(?:\w+|\"\w+\"))|"
                       rf"(?:table\s+)?((?:{NAME})(?:\s*,\s*{NAME})*))\s+(?:to|from)\s+(.*)$", F)
SELECT_PRIV = re.compile(r"^(?:select|all)(?:\s+privileges)?\s*(?:\((.*)\))?$", F)


def grant_roles(text):
    """The API roles named in the TO/FROM list of a GRANT or REVOKE."""
    text = re.sub(r"\b(with\s+grant\s+option|granted\s+by\s+\S+|cascade|restrict)\b", "", text, flags=re.I)
    return {r.strip().strip('"').lower() for r in text.split(",")} & API_ROLES


def select_grants(st, tables):
    """Track who may SELECT what. Supabase grants SELECT on the whole table to anon and authenticated, and Postgres
    ignores a column REVOKE while that table grant stands: only revoking the table's SELECT, then granting the safe
    columns back, hides a column."""
    if not re.match(r"(?:grant|revoke)\b", st, re.I):
        return
    m = GRANT_ANY.match(" ".join(st.split()))  # single spaces, or a long run of them backtracks for minutes
    if not m:
        return
    roles, giving = grant_roles(m.group(5)), m.group(1).lower() == "grant"
    if m.group(3):
        hit = list(tables.values()) if re.search(r"\bpublic\b", m.group(3), re.I) else []
    else:
        hit = [tables[t] for sc, t in map(norm, re.findall(NAME, m.group(4))) if sc == "public" and t in tables]
    for item in split_top(m.group(2)):
        p = SELECT_PRIV.match(item.strip())
        if not p:
            continue
        cols = None if p.group(1) is None else {c.strip().strip('"').lower() for c in p.group(1).split(",")}
        for t in hit:
            for r in roles:
                if cols is None:
                    (t["select"].add if giving else t["select"].discard)(r)
                    if not giving:
                        t["select_cols"][r].clear()  # revoking the table privilege also drops its column grants
                elif giving:
                    t["select_cols"][r] |= cols
                else:
                    t["select_cols"][r] -= cols
PROVIDERS = (r"openai|open_ai|anthropic|claude|gemini|google_ai|googleai|google|groq|mistral|cohere|deepseek|openrouter|perplexity|xai|grok|"
             r"together|fireworks|replicate|huggingface|hugging_face|hf|elevenlabs|eleven_labs|assemblyai|deepgram|stability|runway|fal|"
             r"stripe|paddle|lemonsqueezy|polar|github|gitlab|bitbucket|vercel|netlify|slack|discord|telegram|twilio|sendgrid|resend|"
             r"mailgun|postmark|brevo|mailchimp|notion|airtable|shopify|hubspot|zapier|make|aws|azure|cloudflare|firecrawl|apify|serp|"
             r"serpapi|tavily|exa|pinecone|qdrant|linear|jira|clickup|asana|calendly|zoom|whatsapp|meta|facebook|instagram|tiktok|"
             r"twitter|linkedin|youtube|spotify|dropbox|trello|pipedrive|salesforce|freshdesk|intercom|byok")
KEY_COL = re.compile(rf"^(?:\w+_)?(?:api_?key|apikey|api_secret|secret_key|client_secret|access_token|refresh_token|"
                     rf"auth_token|bot_token|personal_access_token|private_key|app_password)s?$|"
                     rf"^(?:{PROVIDERS})_(?:key|token|secret|pat)s?$", re.I)
NOT_KEY_COL = re.compile(r"^(?:encrypted|enc|hashed|masked|cipher|vault)_|_(?:encrypted|enc|hash|hashed|masked|ciphertext|iv|id|ids|last4|"
                         r"prefix|hint|preview|suffix)$", re.I)
GENERIC_KEY_COL = re.compile(r"^(?:api_?key|apikey|secret_key|access_token|refresh_token|auth_token|private_key)s?$", re.I)
OWN_TOKEN_TABLE = re.compile(r"share|link|invite|invitation|session|sessoes|magic|verification|verify|reset|otp|download|guest|"
                             r"public|password|api_?keys?$|^keys$|^tokens$", re.I)
TEXTISH = re.compile(r"^(?:text|varchar|character|char|citext|json|jsonb|string)$", re.I)
ENCRYPTED = re.compile(r"pgsodium|vault\s*\.\s*(?:create_secret|decrypted_secrets|secrets)|pgp_sym_encrypt|encrypt(?:ed)?_?\w*\s*\(|"
                       r"crypt\s*\(|digest\s*\(|encrypt_iv", re.I)


def stored_keys(tables, files, find, user_scoped):
    """PL-049: a public table keeps a key that spends money or acts for the customer (their own OpenAI or Stripe key,
    an OAuth refresh token) as readable text. Severity follows who can read the column through the Supabase API."""
    sql = "\n".join(s for _, s in files)
    for t in tables.values():
        hits = [c for c in t["columns"] if KEY_COL.match(c) and not NOT_KEY_COL.search(c)
                and TEXTISH.match(t["types"].get(c, "text") or "text")
                and not (GENERIC_KEY_COL.match(c) and OWN_TOKEN_TABLE.search(t["name"]))]
        if not hits:
            continue
        hits = [c for c in hits if not re.search(rf"\b{re.escape(c)}\b[^;]{{0,200}}?(?:{ENCRYPTED.pattern})|(?:{ENCRYPTED.pattern})[^;]{{0,200}}?\b{re.escape(c)}\b",
                                                 sql, re.I)]
        if not hits:
            continue
        can = {r for r in API_ROLES if r in t["select"] or t["select_cols"][r] & set(hits)}
        hidden = not can
        readers = []
        if not t["rls"]:
            readers = ["anon" if "anon" in can else "authenticated"]
        else:
            for p in t["policies"].values():
                if p["cmd"] not in ("select", "all") or p["using"] is None or is_false(p["using"]):
                    continue
                expr = p["using"].replace('"', "")
                wide = bool(SIGNED_IN_ONLY.search(expr)) or not user_scoped(expr)
                if wide and "anon" in can and p["roles"] & {"anon", "public"} and not SIGNED_IN_ONLY.search(expr):
                    readers.append("anon")
                elif "authenticated" not in can:
                    continue
                elif wide and p["roles"] & {"authenticated", "public"}:
                    readers.append("authenticated")
                elif not wide:
                    readers.append("owner")
        if hidden:
            sev, who = "low", "The API can't read the column, but the keys sit in the database as plain text (backups, logs, the dashboard, any service-role code)"
        elif "anon" in readers:
            sev, who = "critical", "Anyone with the public key can read every customer's key through the Supabase API"
        elif "authenticated" in readers:
            sev, who = "high", "Any signed-in user can read every customer's key through the Supabase API"
        elif "owner" in readers:
            sev, who = "medium", ("Each user's key is readable from the browser with their session, and every key sits in the database "
                                  "as plain text: one policy mistake, leaked backup or service-role bug exposes all of them")
        else:
            sev, who = "low", "No policy reads the table today, but the keys sit in the database as plain text"
        path, line, st = t["col_lines"].get(hits[0], (t["file"], t["line"], t["stmt"]))
        find("PL-049", sev, t["name"], path, line, st,
             f"Table {t['name']} keeps {', '.join(hits)} as plain text. {who}.", subject=",".join(hits))


def join_guarded(expr):
    """True when a membership write rule checks more than 'the row is mine' (an invite, a role, a subquery or a helper)."""
    if expr is None or is_true(expr):
        return False
    if JOIN_GUARD.search(expr):
        return True
    calls = {re.sub(r"\s+", "", c).lower() for c in CALL.findall(expr)}
    return bool(calls - HARMLESS_CALLS)


def team_joins(tables, functions, find):
    """PL-038: a membership table other tables trust for access, where a signed-in user can write their own row.

    Inserting (my id, your team id) or updating my row's team id puts me in your team, and every policy that asks
    'is the caller a member of this row's team' then says yes."""
    helpers = {fn: f["stmt"] for fn, f in functions.items()}
    trusted = {}
    for t in tables.values():
        for p in t["policies"].values():
            text = " ".join(e for e in (p["using"], p["check"]) if e)
            refs = {norm(r)[1] for r in FROM_REL.findall(text)}
            for c in CALL.findall(text):
                fn = norm(c)[1]
                if fn in helpers:
                    refs |= {norm(r)[1] for r in FROM_REL.findall(helpers[fn])}
            for m in refs - {t["name"]}:
                trusted.setdefault(m, set()).add(t["name"])
    for mname, users in sorted(trusted.items()):
        m = tables.get(mname)
        if not m or not m["rls"]:
            continue  # PL-008 already covers a membership table without RLS
        tenant = [c for c in m["columns"] if TENANT_COL.match(c)]
        if not tenant or not any(MEMBER_USER_COL.match(c) for c in m["columns"]):
            continue
        for p in m["policies"].values():
            if not p["roles"] & {"authenticated", "public"} or p["cmd"] not in ("insert", "update", "all"):
                continue
            rule = p["check"] if p["check"] is not None else p["using"]
            if rule is None or join_guarded(rule) or (p["cmd"] == "all" and join_guarded(p["using"])):
                continue
            if not is_true(rule) and not USER_SCOPED.search(rule):
                continue
            personal = sorted({c for u in users if u in tables for c in tables[u]["columns"] if PERSONAL.search(c)})
            verb = {"insert": "insert a row", "update": "change the " + tenant[0] + " on their own row", "all": "insert or change a row"}[p["cmd"]]
            detail = (f"Membership table {mname} decides access to {', '.join(sorted(users))}; any signed-in user can {verb} "
                      f"with another team's {tenant[0]} and then passes those policies")
            if personal:
                detail += "; personal columns behind it: " + ", ".join(personal)
            find("PL-038", "critical" if personal else "high", mname, p["file"], p["line"], p["stmt"], detail + ".")


RT_TOPIC = re.compile(r"realtime\s*\.\s*topic\s*\(|\btopic\b", re.I)
RT_KEYWORDS = {"in", "and", "or", "not", "select", "exists", "coalesce", "any", "array", "lower", "upper", "nullif", "cast",
               "split_part", "starts_with", "left", "right", "substring", "position", "length"}


def rt_open(expr):
    """True when a realtime.messages policy condition lets a user into every channel: no topic check, no subquery and no
    helper function (either may check the channel; we can't tell, so we stay quiet)."""
    if expr is None or is_false(expr) or RT_TOPIC.search(expr) or re.search(r"\bfrom\b", expr, re.I):
        return False
    for sc, name in FN_REF.findall(expr):
        if (sc or "").lower() != "auth" and name.lower() not in RT_KEYWORDS:
            return False
    return True


def rt_policy_finding(p, pname, find):
    """PL-045: a policy on realtime.messages with no channel (topic) check. Since Realtime Replay went GA (11 Dec 2026),
    a client can store broadcasts for up to 72 hours, and anyone the SELECT policy lets in replays them on join."""
    anon = bool(p["roles"] & {"anon", "public"})
    who = ("anyone with your public key" if anon else "any signed-in user (anonymous sign-ins count)")
    reads, writes = p["cmd"] in ("select", "all"), p["cmd"] in ("insert", "all")
    if reads and rt_open(p["using"]) and not re.search(r"\bextension\b(?![^)]*broadcast)", p["using"] or "", re.I):
        find("PL-045", "high" if anon else "medium", "realtime.messages", p["file"], p["line"], p["stmt"],
             f"No channel check: {who} can join every private channel and receive its broadcasts, and with Realtime Replay "
             "replay up to 100 stored messages per channel from the last 72 hours, including rows sent by realtime.send() "
             "or broadcast_changes() triggers", subject=pname)
        return
    rule = p["check"] if p["check"] is not None else p["using"]
    if writes and rt_open(rule) and not re.search(r"\bextension\b(?![^)]*persistence)", rule or "", re.I):
        find("PL-045", "medium" if anon else "low", "realtime.messages", p["file"], p["line"], p["stmt"],
             f"No channel check: {who} can send and store messages in every private channel, and everyone who joins "
             "that channel later replays them as history", subject=pname)


PROOF = "Found by reading the migration SQL; not tested against a live database."


SERVICE_ONLY = re.compile(r"service_role", re.I)
PLATFORM_ADMIN = re.compile(r"admin|has_role|is_staff|staff|moderator|superuser", re.I)
TENANT_ROLE = re.compile(r"principal|owner|manager|teacher|coach|seller|vendor|member|landlord", re.I)
PAID_PIN = re.compile(r"=\s*'[^']*'|\bis\s+(?:not\s+)?(?:null|true|false)\b|=\s*(?:true|false)\b|\bselect\b|\bnot\s+in\b|<>|!=", re.I)


def paid_state(tables, paid_writes, find, functions):
    """PL-047: a table the payment webhook writes paid state to also has an INSERT/UPDATE policy for users, with no
    trigger, revoke or column grant guarding it and no WITH CHECK that pins the paid columns."""
    from .paidstate import paid_columns
    for tname, w in sorted(paid_writes.items()):
        t = tables.get(tname)
        if not t or not t["rls"] or {"insert", "update"} <= t["guard"]:
            continue  # no RLS is PL-008's finding; a trigger, revoke or column grant is a guard we do not second-guess
        cols = sorted(paid_columns(tname, w["cols"], t["columns"]) & (set(t["columns"]) | set(w["cols"])))
        if not cols:
            continue
        by_trigger = set()  # the commands a before trigger covers: looks at the paid columns or the caller's role (updated_at does not count)
        for f, events in t["triggers"]:
            b = fn_body(functions[f]["stmt"]) if f in functions else ""
            if (re.search(r"service_role|auth\s*\.\s*role\s*\(|current_user|session_user|request\.jwt", b, re.I)
                    or any(re.search(rf"\b(?:new|old)\s*\.\s*{re.escape(c)}\b", b, re.I) for c in cols)):
                by_trigger |= events
        if "update" in by_trigger and "insert" not in by_trigger:
            # an update-only trigger leaves inserts open, unless sign-up already made the row and users can't delete it
            seeded = any(re.search(r"\breturns\s+trigger\b", fn["stmt"], re.I)
                         and re.search(rf"\binsert\s+into\s+(?:public\s*\.\s*)?\"?{re.escape(tname)}\b", fn["stmt"], re.I) for fn in functions.values())
            can_delete = any(q["cmd"] in ("delete", "all") and not q["roles"] <= {"service_role", "postgres", "supabase_admin"}
                             for q in t["policies"].values())
            if seeded and not can_delete:
                by_trigger.add("insert")
        covered = t["guard"] | by_trigger
        if {"insert", "update"} <= covered:
            continue
        for pname, p in sorted(t["policies"].items()):
            if p["cmd"] not in ("insert", "update", "all") or p["roles"] <= {"service_role", "postgres", "supabase_admin"}:
                continue
            cmds = ({"insert", "update"} if p["cmd"] == "all" else {p["cmd"]}) - covered
            if not cmds:
                continue
            check = p["check"] if p["check"] is not None else p["using"]
            if check is None or is_false(check):
                continue
            both = " ".join(e for e in (p["using"], p["check"]) if e)
            if SERVICE_ONLY.search(both):
                continue  # 'service role can manage' policies written for public that check the caller's role
            if PLATFORM_ADMIN.search(both) and not TENANT_ROLE.search(both):
                continue  # staff of the app itself setting paid state is how admin dashboards work
            pinned = [c for c in cols if re.search(rf"\b{re.escape(c)}\b[^,)]*?(?:{PAID_PIN.pattern})", check, re.I)
                      or re.search(rf"(?:{PAID_PIN.pattern})[^,(]*?\b{re.escape(c)}\b", check, re.I)]
            if pinned:
                continue
            anon = bool(p["roles"] & {"anon", "public"}) and not SIGNED_IN_ONLY.search(check or "")
            verb = " and ".join(sorted(cmds))
            who = "anyone with the public key" if anon else "a signed-in user"
            detail = (f"The payment webhook ({w['file']}) writes {', '.join(cols)} on {tname} with the service role, and policy "
                      f"\"{pname}\" lets {who} {verb} rows there with nothing pinning those columns, so a free user can mark "
                      f"themselves paid with one request to the Supabase API")
            find("PL-047", "critical" if anon else "high", tname, p["file"], p["line"], p["stmt"], detail + ".", subject=pname)


def to_findings(raw):
    """Turns analyze() findings into the finding shape the code scanner uses."""
    out = []
    for f in raw:
        ev = f"{f['detail'].rstrip('.')}. {f['snippet']}" if f.get("detail") else f["snippet"]
        out.append({"id": f["id"], "line": "code", "severity": f["severity"], "title": f["title"],
                    "object": f["table"] or f["file"], "file": f["file"], "line_no": f["line"],
                    "evidence": redact(ev), "proven": False, "proof": PROOF, "fix": FIXES[f["id"]],
                    "fixed_in_lab": False, "source": "rls"})
    return out
