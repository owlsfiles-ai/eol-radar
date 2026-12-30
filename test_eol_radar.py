import json, unittest
from datetime import date
from pathlib import Path
from eol_radar import (load_data, classify, parse_requirements, parse_package_json,
                       parse_composer_json, parse_gemfile, parse_gemfile_lock,
                       parse_dockerfile, parse_compose, parse_pyproject,
                       parse_file, scan, report, summary, recommended_target, main)

DATA = load_data()
TODAY = date(2026, 12, 25)
SAMPLES = Path(__file__).parent / "samples"

class TestClassify(unittest.TestCase):
    def test_past_eol_is_no_fix_coming(self):
        r = classify("django", "3.2.25", DATA, TODAY)
        self.assertEqual((r["status"], r["eol"]), ("NO_FIX_COMING", "2024-04-01"))
        self.assertEqual(r["target_branch"], "5.2")  # longest runway (LTS)

    def test_window_closing(self):
        self.assertEqual(classify("node", "22.11.0", DATA, TODAY)["status"], "WINDOW_CLOSING")
        self.assertEqual(classify("php", "8.2.30", DATA, TODAY)["status"], "WINDOW_CLOSING")  # EOL 2026-12-31

    def test_supported_current_branches_not_unknown(self):
        # v1 said UNKNOWN for these current branches — a trust-killer
        for prod, ver in [("python", "3.13.1"), ("python", "3.14.0"), ("node", "26.1.0"),
                          ("django", "6.1.0"), ("php", "8.4.2"), ("laravel", "13.0"),
                          ("postgresql", "17.2"), ("rails", "8.1.0")]:
            self.assertEqual(classify(prod, ver, DATA, TODAY)["status"], "SUPPORTED", (prod, ver))

    def test_odd_node_and_non_lts_django_now_known(self):
        self.assertEqual(classify("node", "25.0.0", DATA, TODAY)["status"], "NO_FIX_COMING")
        self.assertEqual(classify("django", "5.1.4", DATA, TODAY)["status"], "NO_FIX_COMING")

    def test_ruby_undated_branch_supported_without_invented_date(self):
        r = classify("ruby", "3.4.1", DATA, TODAY)
        self.assertEqual(r["status"], "SUPPORTED")
        self.assertIsNone(r["eol"])

    def test_unknown_branch_not_safe(self):
        self.assertEqual(classify("python", "3.7.9", DATA, TODAY)["status"], "UNKNOWN")
        self.assertEqual(classify("python", "latest", DATA, TODAY, spec="wildcard")["status"], "UNKNOWN")

    def test_range_is_provisional(self):
        r = classify("python", "3.10", DATA, TODAY, spec="range")
        self.assertTrue(r["provisional"])
        self.assertEqual(r["status"], "NO_FIX_COMING")  # lower bound, flagged

    def test_month_precision_end_of_month(self):
        r = classify("django", "6.0.1", DATA, date(2027, 4, 15))
        self.assertEqual(r["status"], "WINDOW_CLOSING")  # not yet past Apr 2027

    def test_every_product_has_official_source(self):
        self.assertEqual(len(DATA["products"]), 8)
        for name, prod in DATA["products"].items():
            self.assertTrue(prod["source"], name)
            self.assertTrue(prod["source_url"], name)

    def test_target_is_supported(self):
        for prod in DATA["products"]:
            tgt = recommended_target(prod, DATA, TODAY)
            self.assertIsNotNone(tgt, prod)
            self.assertEqual(classify(prod, tgt[0], DATA, TODAY)["status"], "SUPPORTED", prod)

class TestParsing(unittest.TestCase):
    def test_requirements_specs(self):
        deps = parse_requirements("Django==3.2.25\n# c\nrequests>=2.31\n-r other.txt\nflask\n")
        by = {d["name"]: d for d in deps}
        self.assertEqual(by["django"]["spec"], "pinned")
        self.assertEqual(by["requests"]["spec"], "range")
        self.assertEqual(by["flask"]["spec"], "wildcard")

    def test_package_json_engines_and_volta(self):
        deps = parse_package_json('{"engines":{"node":">=18"},"volta":{"node":"20.11.0"},'
                                  '"dependencies":{"express":"^4.18.2"}}')
        nodes = [d for d in deps if d["name"] == "node"]
        self.assertEqual({d["spec"] for d in nodes}, {"range", "pinned"})

    def test_composer(self):
        deps = parse_composer_json((SAMPLES / "laravel-app/composer.json").read_text())
        by = {d["name"]: d for d in deps}
        self.assertEqual(by["laravel/framework"]["version"], "10.0")
        self.assertEqual(by["php"]["version"], "8.1.27")  # platform pin wins as its own entry

    def test_gemfile_and_lock(self):
        g = parse_gemfile((SAMPLES / "rails-app/Gemfile").read_text())
        self.assertIn(("rails", "7.1.0", "range"),
                      [(d["name"], d["version"], d["spec"]) for d in g])
        lock = parse_gemfile_lock((SAMPLES / "rails-app/Gemfile.lock").read_text())
        self.assertIn(("rails", "7.1.3", "pinned"),
                      [(d["name"], d["version"], d["spec"]) for d in lock])
        self.assertIn("3.2.2", [d["version"] for d in lock if d["name"] == "ruby"])

    def test_dockerfile_and_compose(self):
        d = parse_dockerfile((SAMPLES / "laravel-app/Dockerfile").read_text())
        self.assertEqual({(x["name"], x["version"]) for x in d},
                         {("php", "8.1"), ("node", "18")})
        c = parse_compose((SAMPLES / "laravel-app/docker-compose.yml").read_text())
        self.assertEqual([(x["name"], x["version"]) for x in c], [("postgres", "14")])

    def test_untagged_or_digest_only_image_is_unknown_not_dropped(self):
        # Docker semantics: no tag = implicit :latest; digest-only pins an
        # image but names no version. Both must surface as UNKNOWN (the
        # tool's "unknowns are never silently dropped" rule), exactly like
        # an explicit :latest already does -- not vanish from coverage.
        d = parse_dockerfile("FROM python\nFROM node@sha256:abc123\nFROM base\n")
        self.assertEqual({(x["name"], x["version"], x["spec"]) for x in d},
                         {("python", "latest", "wildcard"),
                          ("node", "*", "wildcard")})
        c = parse_compose("services:\n  db:\n    image: postgres\n")
        self.assertEqual([(x["name"], x["version"], x["spec"]) for x in c],
                         [("postgres", "latest", "wildcard")])
        res = scan(d + c, DATA, TODAY)
        self.assertEqual(len(res), 3)
        self.assertTrue(all(r["status"] == "UNKNOWN" for r in res))
        # tagged + digest still resolves the tag, digest is not a version
        t = parse_dockerfile("FROM python:3.11-slim@sha256:abc123\n")
        self.assertEqual([(x["name"], x["version"], x["spec"]) for x in t],
                         [("python", "3.11", "pinned")])

    def test_pyproject(self):
        deps = parse_pyproject((SAMPLES / "django-app/pyproject.toml").read_text())
        by = {d["name"]: d for d in deps}
        self.assertEqual(by["python"]["spec"], "range")       # >=3.10 is a floor, not installed
        self.assertEqual(by["django"]["spec"], "range")

    def test_parse_file_autodetect_and_reject(self):
        self.assertTrue(parse_file(SAMPLES / "django-app/.python-version"))
        with self.assertRaises(ValueError):
            parse_file(Path(__file__).parent / "README.md")

class TestScanReportCli(unittest.TestCase):
    def test_realistic_laravel_stack(self):
        deps = []
        for f in ("composer.json", "Dockerfile", "docker-compose.yml"):
            deps += parse_file(SAMPLES / "laravel-app" / f)
        res = scan(deps, DATA, TODAY)
        by = {(r["product"], r["version"]): r["status"] for r in res}
        self.assertEqual(by[("laravel", "10.0")], "NO_FIX_COMING")
        self.assertEqual(by[("php", "8.1.27")], "NO_FIX_COMING")
        self.assertEqual(by[("node", "18")], "NO_FIX_COMING")
        self.assertEqual(by[("postgresql", "14")], "NO_FIX_COMING")
        self.assertEqual(by[("guzzlehttp/guzzle", "7.2")], "UNKNOWN")
        s = summary(res)
        self.assertEqual(s["known"] + s["counts"]["UNKNOWN"], s["total"])

    def test_dedupe_same_origin(self):
        res = scan([("node", "18"), ("node", "18")], DATA, TODAY)
        self.assertEqual(len(res), 1)

    def test_report_coverage_target_and_limits(self):
        res = scan([("django", "3.2.25"), ("requests", "2.31.0")], DATA, TODAY)
        txt = report(res, TODAY, DATA)
        for needle in ("الخلاصة", "الهدف المقترح", "5.2", "حدود ومسؤولية",
                       "غير معروف", "Phased upgrade plan", "نسخة احتياطية"):
            self.assertIn(needle, txt)

    def test_stale_data_warning(self):
        res = scan([("node", "22")], DATA, date(2028, 1, 1))
        self.assertIn("البيانات قديمة", report(res, date(2028, 1, 1), DATA))

    def test_cli_json_and_fail_on(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["--runtime", "php=8.1", "--today", "2026-12-25",
                         "--format", "json", "--fail-on", "eol"])
        self.assertEqual(code, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["results"][0]["status"], "NO_FIX_COMING")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--runtime", "php=8.4", "--today", "2026-12-25",
                                   "--fail-on", "eol"]), 0)

    def test_cli_no_input_is_error_not_silence(self):
        import io, contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([]), 2)

class TestMalformedInput(unittest.TestCase):
    # Valid JSON, wrong structure must be a clean input error (exit 2),
    # never an AttributeError/TypeError traceback (exit 1, which CI
    # would read as --fail-on's "EOL found").
    def test_package_json_wrong_structure_raises_value_error(self):
        for bad in ("[]", '"hello"', "null",
                    '{"dependencies": ["django"]}',
                    '{"devDependencies": "django"}',
                    '{"engines": ["node"]}',
                    '{"volta": "20.11.0"}',
                    '{"dependencies": {"django": {"version": "3.2"}}}',
                    '{"dependencies": {"django": null}}'):
            with self.assertRaises(ValueError, msg=bad):
                parse_package_json(bad)

    def test_composer_json_wrong_structure_raises_value_error(self):
        for bad in ("[]", '{"require": ["php"]}', '{"config": "x"}',
                    '{"config": {"platform": []}}',
                    '{"require": {"php": ["8.1"]}}'):
            with self.assertRaises(ValueError, msg=bad):
                parse_composer_json(bad)

    def test_cli_malformed_package_json_exit_2_no_traceback(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "package.json"
            p.write_text("[]")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["--file", str(p), "--today", "2026-12-25"])
        self.assertEqual(code, 2)
        self.assertIn("input error", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    # Same bug class in pyproject.toml: valid TOML, wrong structure
    # crashed with AttributeError/TypeError (exit 1 = --fail-on's
    # "EOL found"), or was silently swallowed char-by-char
    # (dependencies = "django==3.2" -> deps named d, j, a, ...).
    def test_pyproject_wrong_structure_raises_value_error(self):
        for bad in ('project = "x"',
                    'project = 123',
                    'tool = "x"',
                    '[tool]\npoetry = "x"',
                    '[tool.poetry]\ndependencies = ["django"]',
                    '[tool.poetry]\ndependencies = "django"',
                    '[project]\ndependencies = "django==3.2"',
                    '[project]\ndependencies = 123',
                    '[project]\ndependencies = {django = "3.2"}',
                    '[project]\ndependencies = [123]',
                    '[project]\ndependencies = [true]',
                    '[project]\ndependencies = [["django==3.2"]]',
                    '[project]\nrequires-python = 3.11',
                    '[project]\nrequires-python = [">=3.10"]',
                    '[tool.poetry.dependencies]\ndjango = 3',
                    '[tool.poetry.dependencies]\ndjango = {version = 3}',
                    '[tool.poetry.dependencies]\ndjango = ["^3.2"]',
                    '[project\nrequires-python = ">=3.10"'):  # syntax error
            with self.assertRaises(ValueError, msg=bad):
                parse_pyproject(bad)

    def test_pyproject_error_names_file_section_and_type(self):
        with self.assertRaises(ValueError) as cm:
            parse_pyproject('project = "x"')
        msg = str(cm.exception)
        for needle in ("pyproject.toml", "project", "str"):
            self.assertIn(needle, msg)

    def test_pyproject_valid_shapes_unchanged(self):
        deps = parse_pyproject('[project]\nrequires-python = ">=3.10"\n'
                               'dependencies = ["Django>=4.2,<5.0", "requests==2.31.0"]\n')
        self.assertEqual([(d["name"], d["version"], d["spec"]) for d in deps],
                         [("python", "3.10", "range"), ("django", "4.2", "range"),
                          ("requests", "2.31.0", "pinned")])
        deps = parse_pyproject('[tool.poetry.dependencies]\npython = "^3.10"\n'
                               'django = {version = "^4.2", extras = ["argon2"]}\n'
                               'requests = "^2.31"\n'
                               'local = {path = "../local"}\n')  # no version -> *
        self.assertEqual([(d["name"], d["version"], d["spec"]) for d in deps],
                         [("python", "3.10", "range"), ("django", "4.2", "range"),
                          ("requests", "2.31", "range"), ("local", "*", "wildcard")])
        # poetry multiple-constraints: list of tables, each surfaced
        deps = parse_pyproject('[tool.poetry.dependencies]\n'
                               'django = [{version = "^3.2"}, {version = "^4.2"}]\n')
        self.assertEqual([(d["name"], d["version"], d["spec"]) for d in deps],
                         [("django", "3.2", "range"), ("django", "4.2", "range")])
        self.assertEqual(parse_pyproject(""), [])
        self.assertEqual(parse_pyproject('[build-system]\nrequires = ["setuptools"]\n'), [])

    def test_cli_malformed_pyproject_exit_2_no_traceback(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pyproject.toml"
            p.write_text('[project]\ndependencies = "django==3.2"\n')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["--file", str(p), "--today", "2026-12-25",
                             "--fail-on", "eol"])
        self.assertEqual(code, 2)
        self.assertIn("input error", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_cli_bad_today_exit_2_no_traceback(self):
        import io, contextlib
        for bad in ("2026-13-40", "2026-2-5", "20261225", "not-a-date", ""):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["--runtime", "python=3.13", "--today", bad])
            self.assertEqual(code, 2, bad)
            self.assertNotIn("Traceback", err.getvalue(), bad)

if __name__ == "__main__":
    unittest.main()

class TestPyprojectGroups(unittest.TestCase):
    # Silent-coverage defect: an EOL dependency declared only in
    # optional-dependencies / dependency-groups / poetry or uv groups
    # was dropped entirely, so a scan could pass clean (exit 0 under
    # --fail-on eol) while e.g. Django 3.2 sat in the file.
    SECTIONS = (
        '[project]\nname = "x"\n[project.optional-dependencies]\nlegacy = ["django==3.2.25"]\n',
        '[project]\nname = "x"\n[dependency-groups]\ndev = ["django==3.2.25"]\n',
        '[tool.poetry.group.dev.dependencies]\ndjango = "^3.2"\n',
        '[tool.poetry.dev-dependencies]\ndjango = "^3.2"\n',
        '[tool.uv]\ndev-dependencies = ["django==3.2.25"]\n',
        '[tool.uv]\noverride-dependencies = ["django==3.2.25"]\n',
        '[tool.pdm.dev-dependencies]\ndev = ["django==3.2.25"]\n',
    )

    def test_group_sections_are_not_silently_dropped(self):
        for text in self.SECTIONS:
            deps = parse_pyproject(text)
            self.assertEqual([d["name"] for d in deps], ["django"], text)
            res = scan(deps, DATA, TODAY)
            self.assertEqual(res[0]["status"], "NO_FIX_COMING", text)

    def test_dependency_groups_include_group_entry(self):
        deps = parse_pyproject('[dependency-groups]\n'
                               'test = ["django==3.2.25"]\n'
                               'dev = [{include-group = "test"}, "requests==2.31.0"]\n')
        self.assertEqual(sorted(d["name"] for d in deps), ["django", "requests"])

    def test_group_sections_wrong_structure_raises_value_error(self):
        for bad in ('[project]\noptional-dependencies = ["django==3.2"]',
                    '[project.optional-dependencies]\nlegacy = "django==3.2"',
                    '[project.optional-dependencies]\nlegacy = [123]',
                    'dependency-groups = ["django==3.2"]',
                    '[dependency-groups]\ndev = "django==3.2"',
                    '[dependency-groups]\ndev = [123]',
                    '[dependency-groups]\ndev = [{include-group = 3}]',
                    '[tool.poetry]\ngroup = "x"',
                    '[tool.poetry.group.dev]\ndependencies = ["django"]',
                    '[tool.poetry.dev-dependencies]\ndjango = 3',
                    '[tool.uv]\ndev-dependencies = "django==3.2"',
                    '[tool.uv]\ndev-dependencies = [123]',
                    '[tool.pdm.dev-dependencies]\ndev = "django==3.2"'):
            with self.assertRaises(ValueError, msg=bad):
                parse_pyproject(bad)

    def test_cli_fail_on_eol_sees_optional_dependencies(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pyproject.toml"
            p.write_text('[project]\nname = "x"\ndependencies = ["requests==2.31.0"]\n'
                         '[project.optional-dependencies]\nlegacy = ["django==3.2.25"]\n')
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(["--file", str(p), "--today", "2026-12-25",
                             "--fail-on", "eol"])
        self.assertEqual(code, 1)


class TestPackageJsonPeerOptional(unittest.TestCase):
    def test_peer_and_optional_dependencies_are_read(self):
        deps = parse_package_json(
            '{"peerDependencies": {"django": "3.2.25"},'
            ' "optionalDependencies": {"react": "17.0.2"}}')
        by = {d["name"]: d for d in deps}
        self.assertEqual(by["django"]["origin"],
                         "package.json:peerDependencies")
        self.assertEqual(by["react"]["origin"],
                         "package.json:optionalDependencies")

    def test_malformed_peer_section_is_input_error(self):
        for bad in ('{"peerDependencies": ["django"]}',
                    '{"optionalDependencies": {"django": {"v": 1}}}'):
            with self.assertRaises(ValueError, msg=bad):
                parse_package_json(bad)

    def test_cli_fail_on_eol_sees_peer_dependencies(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "package.json"
            p.write_text('{"name": "x", "peerDependencies": '
                         '{"django": "3.2.25"}}')
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(["--file", str(p), "--today", "2026-12-25",
                             "--fail-on", "eol"])
        self.assertEqual(code, 1)

class TestOverridesAndPeerRange(unittest.TestCase):
    def test_overrides_resolutions_pnpm_read_recursively(self):
        deps = parse_package_json(
            '{"overrides": {"django@<4": "3.2.25",'
            '              "a": {"react": "17.0.2"},'
            '              "express": "$express"},'
            ' "resolutions": {"node": "18.0.0"},'
            ' "pnpm": {"overrides": {"@scope/pkg@2": "1.0.0"}}}')
        by = {d["name"]: d for d in deps}
        self.assertEqual(by["django"]["origin"], "package.json:overrides")
        self.assertIn("react", by)
        self.assertNotIn("express", by)      # $ref already counted
        self.assertEqual(by["node"]["origin"], "package.json:resolutions")
        self.assertIn("@scope/pkg", by)

    def test_cli_fail_on_eol_sees_overrides(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "package.json"
            p.write_text('{"dependencies": {"react": "18.2.0"},'
                         ' "overrides": {"django": "3.2.25"}}')
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(["--file", str(p), "--today", "2026-12-25",
                             "--fail-on", "eol"])
        self.assertEqual(code, 1)

    def test_peer_wide_range_does_not_fail_ci_but_pinned_peer_does(self):
        import io, contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "package.json"
            p.write_text('{"peerDependencies": {"django": ">=3.2 <6"}}')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--file", str(p),
                                       "--today", "2026-12-25",
                                       "--fail-on", "eol"]), 0)
            p.write_text('{"peerDependencies": {"django": "3.2.25"}}')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--file", str(p),
                                       "--today", "2026-12-25",
                                       "--fail-on", "eol"]), 1)

    def test_same_dep_in_three_sections_is_one_finding(self):
        deps = parse_package_json(
            '{"devDependencies": {"django": "3.2.25"},'
            ' "peerDependencies": {"django": "3.2.25"},'
            ' "optionalDependencies": {"django": "3.2.25"}}')
        results = scan(deps, DATA, TODAY)
        self.assertEqual(len(results), 1)
        self.assertIn("peerDependencies", results[0]["origin"])
        self.assertFalse(results[0]["peer"])   # also a real dev dep
