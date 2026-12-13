"""PL-047: users can set their own paid status.

A payment webhook (Lovable Payments' payments-webhook, or any Stripe / Paddle / Polar / Lemon Squeezy webhook in
supabase/functions) writes paid state with the service role: a subscription row, an order's payment_status, a plan or
tier column. If the migrations also give signed-in users an INSERT or UPDATE policy on that same table, with no trigger,
column grant or WITH CHECK that pins the paid columns, a free user can unlock the paid plan with one request to the
Supabase API. This module reads the webhook code for the tables and columns it writes; rls.analyze() then checks the
policies on those tables. Static read only: nothing is run or contacted.
"""
import os
import re

from .codescan.common import MAX_FILE, SKIP_DIRS

WEBHOOK_DIR = re.compile(r"webhook|payment|stripe|paddle|polar|lemon|billing|checkout|subscription|purchase", re.I)
SERVICE_ROLE = re.compile(r"SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE|supabaseAdmin|service_role|SUPABASE_SECRET_KEY|sb_secret_", re.I)
PAYMENT_CODE = re.compile(r"stripe|paddle|polar|lemonsqueezy|lemon_squeezy|checkout\.session|subscription|invoice|transaction\.completed", re.I)
WRITE = re.compile(r"""\.from\(\s*["'`]([\w.]+)["'`]\s*\)\s*\.\s*(upsert|insert|update)\s*\(\s*(\{|\[)?""", re.S)
KEY = re.compile(r"""(?:^|[{,\s])["']?([A-Za-z_]\w*)["']?\s*:""")
SHORTHAND = re.compile(r"(?:^|[{,])\s*([A-Za-z_]\w*)\s*(?=[,}])")
# A column that decides what someone has paid for or may use.
# A column that decides what someone has paid for or may use. STRONG counts on any table; WEAK (status, active ...)
# only on a payment-like table, since every other table has a status column too.
PAID_COL = re.compile(r"^(?:\w+_)?(?:plan|plan_id|plan_type|plan_status|plan_level|tier|subscription_(?:status|tier|plan|level|type|active|"
                      r"expiry|expires_at|ends_at|end|until)|subscribed|is_subscribed|is_subscriber|paid|paid_at|premium|is_pro|"
                      r"is_paid|is_premium|credits|credit_balance|payment_status|expires_at|period_end|current_period_end|"
                      r"trial_ends?_at|valid_until|entitlements?|membership_(?:status|tier|level|type)|quota)$", re.I)
WEAK_COL = re.compile(r"^(?:status|state|is_active|active|amount|amount_paid|paid_amount|total|access|seats?|price_id|stripe_price_id)$", re.I)
PAID_TABLE = re.compile(r"^(?:\w*_)?(?:subscriptions?|payments?|orders?|purchases?|invoices?|bookings?|credits?|entitlements?|"
                        r"memberships?|licen[cs]es?|transactions?)$", re.I)
MAX_FN_FILES = 40  # per function folder


def _body(code, start, opener):
    """The object literal (or array) passed to insert/update/upsert, as text, up to its matching bracket."""
    if not opener:
        return ""
    close = "}" if opener == "{" else "]"
    depth, i = 0, start
    while i < len(code) and i - start < 4000:
        c = code[i]
        if c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
            if depth == 0:
                return code[start:i + 1]
        i += 1
    return code[start:start + 4000] if close else ""


def webhook_writes(root, project=""):
    """{table: {"cols": set, "file": path}} for tables a payment webhook writes with the service role.

    root is the repository folder; project is the sqlfiles project key (the folder holding supabase/)."""
    base = os.path.join(root, project, "supabase", "functions") if project else os.path.join(root, "supabase", "functions")
    out = {}
    if not os.path.isdir(base) or os.path.islink(base):
        return out
    for name in sorted(os.listdir(base)):
        d = os.path.join(base, name)
        if not os.path.isdir(d) or os.path.islink(d) or name in SKIP_DIRS or name.startswith("_"):
            continue
        code_parts, seen = [], 0
        for dp, dn, fs in os.walk(d, followlinks=False):
            dn[:] = [x for x in dn if x not in SKIP_DIRS]
            for f in sorted(fs):
                if not f.endswith((".ts", ".js", ".mjs", ".tsx")):
                    continue
                p = os.path.join(dp, f)
                seen += 1
                if seen > MAX_FN_FILES or os.path.islink(p) or os.path.getsize(p) > MAX_FILE:
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    code_parts.append((os.path.relpath(p, root).replace(os.sep, "/"), fh.read()))
        code = "\n".join(c for _, c in code_parts)
        if not code or not SERVICE_ROLE.search(code):
            continue
        if not (WEBHOOK_DIR.search(name) and PAYMENT_CODE.search(code)):
            continue
        for rel, text in code_parts:
            for m in WRITE.finditer(text):
                table = m.group(1).split(".")[-1].lower()
                body = _body(text, m.end() - 1, m.group(3)) if m.group(3) else ""
                cols = {k.lower() for k in KEY.findall(body)} | {k.lower() for k in SHORTHAND.findall(body)}
                entry = out.setdefault(table, {"cols": set(), "file": rel, "line": text.count("\n", 0, m.start()) + 1})
                entry["cols"] |= cols
    return out


def paid_columns(table, written, table_columns):
    """Columns of this table that carry paid state and that the webhook writes: strong paid columns on any table,
    plus status/active/amount on a payment-like table (subscriptions, orders, payments ...)."""
    cols = {c for c in written if PAID_COL.match(c)}
    if PAID_TABLE.match(table):
        cols |= {c for c in written if WEAK_COL.match(c)}
        if not written:  # webhook body not parsed: fall back to the table's own paid-looking columns
            cols |= {c for c in table_columns if PAID_COL.match(c) or WEAK_COL.match(c)}
    return cols
