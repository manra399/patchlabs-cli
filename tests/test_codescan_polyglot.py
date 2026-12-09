"""Non-JavaScript dependency parsing (9 Dec 2026)."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from patchlabs_cli.codescan import polyglot, lockfiles
from patchlabs_cli.codescan.common import Repo


class T(unittest.TestCase):
    def test_requirements(self):
        r = polyglot.parse("requirements-dev.txt", "Django==3.2.0\nrequests>=2\n# c\nflask_cors==3.0.9 ; python_version>'3'\n-e .\n")
        self.assertEqual(r, [("django", "3.2.0", True), ("flask-cors", "3.0.9", True)])

    def test_poetry_uv_cargo(self):
        t = '[[package]]\nname = "Jinja2"\nversion = "2.10"\n\n[package.dependencies]\nx = "1"\n\n[[package]]\nname = "serde"\nversion = "1.0.1"\n'
        self.assertEqual(polyglot.parse("poetry.lock", t), [("jinja2", "2.10", False), ("serde", "1.0.1", False)])
        self.assertEqual(polyglot.parse("Cargo.lock", t)[1], ("serde", "1.0.1", False))

    def test_pipfile(self):
        t = '{"default": {"urllib3": {"version": "==1.24.1"}}, "develop": {"pytest": {"version": "==6.0.0"}}}'
        self.assertEqual(polyglot.parse("Pipfile.lock", t), [("urllib3", "1.24.1", True), ("pytest", "6.0.0", False)])

    def test_gemfile(self):
        t = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n    nokogiri (1.10.4-x86_64-linux)\n\nPLATFORMS\n  ruby\n"
        self.assertEqual(polyglot.parse("Gemfile.lock", t), [("rails", "6.0.0", False), ("nokogiri", "1.10.4", False)])

    def test_go_mod(self):
        t = "module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgolang.org/x/net v0.0.1 // indirect\n)\nrequire github.com/a/b v1.0.0\n"
        self.assertEqual([n for n, _, _ in polyglot.parse("go.mod", t)], ["github.com/gin-gonic/gin", "golang.org/x/net", "github.com/a/b"])

    def test_composer_gradle_pom(self):
        self.assertEqual(polyglot.parse("composer.lock", '{"packages":[{"name":"laravel/framework","version":"v8.0.0"}],"packages-dev":[]}'),
                         [("laravel/framework", "8.0.0", True)])
        self.assertEqual(polyglot.parse("gradle.lockfile", "org.yaml:snakeyaml:1.26=runtimeClasspath\nempty=\n"), [("org.yaml:snakeyaml", "1.26", False)])
        pom = "<dependency><groupId>log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.0</version></dependency><dependency><groupId>a</groupId><artifactId>b</artifactId><version>${v}</version></dependency>"
        self.assertEqual(polyglot.parse("pom.xml", pom), [("log4j:log4j-core", "2.14.0", True)])

    def test_repo_walk_and_collect(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "requirements.txt"), "w").write("django==3.2.0\n")
            open(os.path.join(d, "Gemfile.lock"), "w").write("GEM\n  specs:\n    rails (6.0.0)\n")
            repo = Repo(d, 1e18)
            self.assertEqual(sorted(repo.lockfiles), ["Gemfile.lock", "requirements.txt"])
            pkgs, sources, errors = lockfiles.collect(repo.lockfiles, {})
            self.assertEqual(sorted((p.ecosystem, p.name) for p in pkgs), [("PyPI", "django"), ("RubyGems", "rails")])
            self.assertFalse(errors)


if __name__ == "__main__":
    unittest.main()
