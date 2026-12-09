"""PL-044: GitHub Actions workflows that can hand secrets to a stranger (9 Dec 2026)."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from patchlabs_cli.codescan.common import Repo
from patchlabs_cli.codescan.workflows import check_workflows
from patchlabs_cli.codescan import scan as full_scan


def write(files):
    d = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(text)
    return d


def scan(files):
    return [(f["severity"], f["line_no"]) for f in check_workflows(Repo(write(files), 1e18))]


PWN = """name: test
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
"""
PRT_SAFE = """on: pull_request_target
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@v5
"""
PR_HEAD_SAFE = """on: pull_request
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
INJECT = """on: issues
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: echo title
        run: |
          echo "New issue"
          echo "${{ github.event.issue.title }}" >> notes.txt
      - name: safe
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
"""
SCRIPT_INJECT = """on: issue_comment
jobs:
  c:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
            const body = `${{ github.event.comment.body }}`
"""
LEAKY = """on: push
permissions: write-all
jobs:
  d:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/deploy-action@main
      - uses: actions/setup-node@main
      - uses: someone/pinned@3f1e2d4c5b6a79881726354433221100aabbccdd
      - run: echo '${{ toJSON(secrets) }}'
      - run: echo "${{ secrets.DEPLOY_KEY }}" | base64
      # - run: echo ${{ github.event.issue.title }}
"""


WR_ENV_ONLY = """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: org/repo/.github/workflows/shared.yml@main
      - run: ./notify.sh
        env:
          SHA: ${{ github.event.workflow_run.head_sha }}
"""
GIT_FETCH = """on: pull_request_target
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: git fetch origin refs/pull/${{ github.event.number }}/head && git checkout FETCH_HEAD
"""


class T(unittest.TestCase):
    def test_head_sha_in_env_is_not_checkout(self):
        self.assertEqual(scan({".github/workflows/w.yml": WR_ENV_ONLY}), [])

    def test_git_fetch_pr_head(self):
        self.assertEqual(scan({".github/workflows/g.yml": GIT_FETCH}), [("critical", 6)])

    def test_pwn_request(self):
        self.assertEqual(scan({".github/workflows/t.yml": PWN}), [("critical", 11)])

    def test_prt_without_head_checkout(self):
        self.assertEqual(scan({".github/workflows/l.yml": PRT_SAFE}), [])

    def test_plain_pr_head_checkout_is_fine(self):
        self.assertEqual(scan({".github/workflows/p.yaml": PR_HEAD_SAFE}), [])

    def test_injection_run_block_only(self):
        self.assertEqual(scan({".github/workflows/i.yml": INJECT}), [("high", 9)])

    def test_injection_github_script(self):
        self.assertEqual(scan({".github/workflows/s.yml": SCRIPT_INJECT}), [("high", 9)])

    def test_leaky(self):
        got = sorted(scan({".github/workflows/d.yml": LEAKY}))
        self.assertEqual(got, [("high", 10), ("high", 11), ("low", 7), ("medium", 2)])

    def test_outside_workflows_ignored(self):
        self.assertEqual(scan({"docs/example.yml": PWN}), [])

    def test_full_scan_wires_it(self):
        r = full_scan(write({".github/workflows/t.yml": PWN}), offline=True)
        self.assertEqual([f["id"] for f in r["findings"]], ["PL-044"])
        self.assertIn("PL-044", r["stats"]["by_check"])


if __name__ == "__main__":
    unittest.main()
