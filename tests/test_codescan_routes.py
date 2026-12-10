"""PL-043: API routes that read or change a record by id with no sign-in check (9 Dec 2026)."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from patchlabs_cli.codescan.common import Repo
from patchlabs_cli.codescan.routes import check_routes


def scan(files):
    d = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(text)
    return [(f["file"], f["severity"]) for f in check_routes(Repo(d, 1e18))]


NEXT_BAD = """import { prisma } from "@/lib/db";
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const order = await prisma.order.findUnique({ where: { id: params.id } });
  return Response.json(order);
}
"""
NEXT_OK = """import { prisma } from "@/lib/db";
import { auth } from "@/auth";
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response("no", { status: 401 });
  const order = await prisma.order.findFirst({ where: { id: params.id, userId: session.user.id } });
  return Response.json(order);
}
"""
EXPRESS = """const router = require("express").Router();
router.get("/invoices/:id", async (req, res) => {
  const inv = await db.query("select * from invoices where id = $1", [req.params.id]);
  res.json(inv.rows[0]);
});
router.delete("/invoices/:id", requireAuth, async (req, res) => {
  await db.query("delete from invoices where id = $1", [req.params.id]);
  res.sendStatus(204);
});
"""
FASTAPI = """from fastapi import APIRouter, Depends
router = APIRouter()

@router.get("/users/{user_id}")
def read_user(user_id: int, db = Depends(get_db)):
    return db.query(User).get(user_id)

@router.get("/me/{item_id}")
def read_item(item_id: int, user = Depends(get_current_user), db = Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id, Item.owner_id == user.id).first()
"""


class T(unittest.TestCase):
    def test_next_app_router(self):
        self.assertEqual(scan({"app/api/orders/[id]/route.ts": NEXT_BAD}), [("app/api/orders/[id]/route.ts", "high")])
        self.assertEqual(scan({"app/api/orders/[id]/route.ts": NEXT_OK}), [])

    def test_next_middleware_covers(self):
        self.assertEqual(scan({"app/api/orders/[id]/route.ts": NEXT_BAD,
                               "middleware.ts": "export { auth as middleware } from '@/auth';"}), [])

    def test_express(self):
        self.assertEqual(scan({"server/routes/invoices.js": EXPRESS}), [("server/routes/invoices.js", "high")])

    def test_fastapi(self):
        self.assertEqual(scan({"app/routes.py": FASTAPI}), [("app/routes.py", "high")])

    def test_express_controller_in_other_file(self):
        files = {"server.js": "const ctl = require('./ctl');\napp.get('/api/items/:id', ctl.getItem());\napp.get('/api/mine/:id', requireAuth, ctl.getMine);\n",
                 "ctl.js": "exports.getItem = () => (req, res) => {\n  Item.findAll({ where: { id: req.params.id } }).then(r => res.send(r));\n};\nexports.getMine = (req, res) => Mine.findByPk(req.params.id).then(r => res.send(r));\n"}
        self.assertEqual(scan(files), [("ctl.js", "high")])

    def test_fastapi_admin_dependency(self):
        # found on 10 Dec in a sample of public Emergent repos: `_admin=Depends(require_admin)` was flagged
        src = ('from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n@router.delete("/events/{id}")\n'
               'async def delete_event(id: str, _admin=Depends(require_admin)):\n    return await db.events.delete_one({"id": id})\n')
        self.assertEqual(scan({"backend/routes.py": src}), [])
        guarded = FASTAPI.replace("router = APIRouter()", "router = APIRouter(prefix='/x', dependencies=[Depends(verify_api_key)])")
        self.assertEqual(scan({"app/routes.py": guarded}), [])
        unguarded = FASTAPI.replace("router = APIRouter()", "router = APIRouter(dependencies=[Depends(get_db)])")
        self.assertEqual(scan({"app/routes.py": unguarded}), [("app/routes.py", "high")])

    def test_webhook_and_public_paths_skipped(self):
        self.assertEqual(scan({"app/api/webhooks/[id]/route.ts": NEXT_BAD}), [])
        self.assertEqual(scan({"app/.well-known/thing/[id]/route.ts": NEXT_BAD}), [])


if __name__ == "__main__":
    unittest.main()
