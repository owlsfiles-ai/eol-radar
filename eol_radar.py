#!/usr/bin/env python3
"""EOL Radar v2 (local only, stdlib only, no network).

Answers one question per dependency/runtime: will a security fix still
arrive for this branch, and if not, what do I do next and by when?

Statuses:
  NO_FIX_COMING   branch past end-of-life; upgrading is the only remedy.
  WINDOW_CLOSING  supported today, EOL within --warn-days.
  SUPPORTED       fixes arrive if a vulnerability is found.
  UNKNOWN         not in embedded data. Never read as safe.

Honesty rules baked in (expert review 2026-12-25):
  * A version *range* (>=3.9, ^4.2, ~> 7.1) is not an installed version:
    the result is marked provisional and the plan says verify first.
  * Wildcards / "latest" / "lts/*" are UNKNOWN, not guessed.
  * Where the project publishes no EOL date, eol=null (SUPPORTED, no date).
  * Coverage is reported (known/total); unknowns are never silently dropped.
  * Data age is reported; stale data (>180 days) raises a warning.
"""
import argparse, calendar, json, re, sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).parent
STALE_DAYS = 180

def load_data(path=HERE / "eol_data.json"):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def parse_eol(s):
    parts = s.split("-")
    if len(parts) == 2:  # month precision -> end of that month, flagged approx
        y, m = int(parts[0]), int(parts[1])
        return date(y, m, calendar.monthrange(y, m)[1])
    return date.fromisoformat(s)

def branch_of(product, version, data):
    v = re.sub(r"^[^\d]*", "", str(version).strip())
    nums = [n for n in re.split(r"[.\-+_]", v) if n.isdigit()]
    if not nums:
        return v
    key = data["products"].get(product, {}).get("branch_key", "minor")
    if key == "major":
        return nums[0]
    return ".".join(nums[:2]) if len(nums) >= 2 else nums[0]

def _ver_tuple(branch):
    return tuple(int(n) for n in branch.split(".") if n.isdigit())

def recommended_target(product, data, today):
    """Supported branch with the longest remaining runway (EOL latest).
    Branches with no announced EOL count as supported but rank below dated
    ones, since their runway is unverifiable. Returns (branch, eol) or None."""
    prod = data["products"].get(product)
    if not prod:
        return None
    dated, undated = [], []
    for br, entry in prod["versions"].items():
        if entry.get("eol"):
            if parse_eol(entry["eol"]) >= today:
                dated.append((parse_eol(entry["eol"]), _ver_tuple(br), br, entry["eol"]))
        else:
            undated.append((_ver_tuple(br), br))
    if undated:
        # newest normal-maintenance branch; recommending a dated branch that
        # closes in weeks (Ruby 3.3) over it would waste the user's upgrade
        undated.sort()
        return undated[-1][1], None
    if dated:
        dated.sort()
        return dated[-1][2], dated[-1][3]
    return None

def classify(product, version, data, today, warn_days=180, spec="pinned", origin=""):
    base = {"product": product, "version": str(version), "spec": spec,
            "origin": origin, "provisional": spec != "pinned"}
    prod = data["products"].get(product)
    if not prod or spec == "wildcard" or not re.search(r"\d", str(version)):
        return {**base, "status": "UNKNOWN", "eol": None, "source": None,
                "note": "no embedded data / unresolvable spec"}
    br = branch_of(product, version, data)
    entry = prod["versions"].get(br)
    if not entry:
        return {**base, "branch": br, "status": "UNKNOWN", "eol": None,
                "source": prod["source"], "source_url": prod.get("source_url"),
                "note": "branch not in embedded data"}
    src = {"source": prod["source"], "source_url": prod.get("source_url")}
    if not entry.get("eol"):
        return {**base, "branch": br, "status": "SUPPORTED", "eol": None,
                "precision": entry.get("precision"), "days_to_eol": None,
                "note": entry.get("note", "EOL date not announced"), **src}
    eol = parse_eol(entry["eol"])
    days = (eol - today).days
    status = ("NO_FIX_COMING" if days < 0 else
              "WINDOW_CLOSING" if days <= warn_days else "SUPPORTED")
    out = {**base, "branch": br, "status": status, "eol": entry["eol"],
           "precision": entry.get("precision"), "days_to_eol": days, **src}
    if status != "SUPPORTED":
        tgt = recommended_target(product, data, today)
        if tgt:
            out["target_branch"], out["target_eol"] = tgt
    return out

# ---------- dependency file parsers ----------
# Each returns list of dicts: {name, version, spec, origin}
# spec: pinned | range | wildcard

def _spec_of(raw):
    raw = str(raw).strip()
    if re.search(r"(^|\s)(git\+|npm:|file:|https?://|workspace:|link:|portal:)", raw) or "!=" in raw:
        return raw, "wildcard"  # unresolvable scheme/exclusion: UNKNOWN, never pinned
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:\.(?:x|\*))?", raw, re.I)
    if m:
        return m.group(1), "pinned"  # 18.x / 10.* determine their branch
    if raw in ("", "*", "latest") or "x" in raw.lower().split(".")[-1:] and not re.search(r"\d+\.\d+", raw):
        return raw, "wildcard"
    if re.search(r"(>=|<=|>|<|~=|\^|~|\|\||\s-\s|,)", raw):
        m = re.search(r"\d+(?:\.\d+)*", raw)
        return (m.group(0) if m else raw), "range"
    m = re.search(r"\d+(?:\.\d+)*", raw)
    return (m.group(0) if m else raw), "pinned"

def _dep(name, raw, origin):
    ver, spec = _spec_of(raw)
    return {"name": name.strip().lower(), "version": ver, "spec": spec, "origin": origin}

def parse_requirements(text, origin="requirements.txt"):
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if line.startswith(("-r ", "-c ", "--requirement", "--constraint")):
            out.append({"name": line.split()[-1], "version": "*", "spec": "wildcard", "origin": origin + " (include not followed)"}); continue
        if not line or line.startswith("-"):
            continue
        if " @ " in line or "://" in line:
            nm = re.match(r"([A-Za-z0-9_.\-]+)", line)
            out.append({"name": (nm.group(1) if nm else line).lower(), "version": "*", "spec": "wildcard", "origin": origin + " (direct reference)"}); continue
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(.*)$", line)
        if m:
            out.append(_dep(m.group(1), m.group(2) or "*", origin))
    return out

# Structurally wrong JSON (valid syntax, wrong shape: top-level list,
# "dependencies" as a list, a version as an object...) is an input error,
# not a crash: raise ValueError, which main() already maps to exit 2.
# Only these shape checks are added -- no broad except, so real bugs
# still surface as tracebacks.
def _json_obj(text, origin):
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError(f"{origin}: بنية JSON غير صالحة / invalid JSON structure: "
                         f"expected an object at top level, got {type(obj).__name__}")
    return obj

def _json_section(obj, key, origin):
    sec = obj.get(key)
    if sec is None:  # absent or explicit null section = no entries
        return {}
    if not isinstance(sec, dict):
        raise ValueError(f"{origin}: بنية JSON غير صالحة / invalid JSON structure: "
                         f"'{key}' must be an object, got {type(sec).__name__}")
    return sec

def _json_dep(name, ver, origin, where):
    if isinstance(ver, bool) or not isinstance(ver, (str, int, float)):
        raise ValueError(f"{origin}: بنية JSON غير صالحة / invalid JSON structure: "
                         f"version of '{name}' in '{where}' must be a string, "
                         f"got {type(ver).__name__}")
    return _dep(name, ver, origin)

def _override_name(key):
    # "django@<4" -> django; "@scope/pkg@2" -> @scope/pkg; plain stays
    if key.startswith("@"):
        parts = key.split("@")
        return "@" + parts[1] if len(parts) > 1 else key
    return key.split("@")[0]


def _json_overrides(table, origin, section):
    out = []
    for key, ver in table.items():
        if isinstance(ver, dict):
            out += _json_overrides(ver, origin, section)
        elif isinstance(ver, str) and ver.startswith("$"):
            continue            # reference to a declared dependency
        else:
            out.append(_json_dep(_override_name(key), ver,
                                 f"{origin}:{section}", section))
    return out


def parse_package_json(text, origin="package.json"):
    obj = _json_obj(text, origin)
    out = []
    # peer/optional are real declarations too: a library pinning an EOL
    # peer range, or an optional native dep stuck on an EOL branch, was
    # silently skipped, so --fail-on eol exited 0 over it. Their origin
    # names the section, like the pyproject group origins do.
    for section in ("dependencies", "devDependencies",
                    "peerDependencies", "optionalDependencies"):
        dep_origin = origin if section in ("dependencies",
                                           "devDependencies") \
            else f"{origin}:{section}"
        for name, ver in _json_section(obj, section, origin).items():
            dep = _json_dep(name, ver, dep_origin, section)
            if section == "peerDependencies":
                dep["peer"] = True
            out.append(dep)
    # overrides/resolutions pin transitive versions — exactly how an
    # EOL branch gets forced into a tree while dependencies look
    # clean. Values may nest ({"a": {"b": "1.0"}}) and keys may carry
    # a range ("django@<4", "@scope/pkg@2"). "$name" references point
    # at dependencies already counted, so they are not double-read.
    for section in ("overrides", "resolutions"):
        out += _json_overrides(_json_section(obj, section, origin),
                               origin, section)
    pnpm = _json_section(obj, "pnpm", origin)
    if "overrides" in pnpm:
        if not isinstance(pnpm["overrides"], dict):
            raise ValueError(f"{origin}: بنية JSON غير صالحة / invalid "
                             "JSON structure: 'pnpm.overrides' must be "
                             "an object, got "
                             f"{type(pnpm['overrides']).__name__}")
        out += _json_overrides(pnpm["overrides"], origin,
                               "pnpm.overrides")
    engines = _json_section(obj, "engines", origin)
    if "node" in engines:
        out.append(_json_dep("node", engines["node"], origin + ":engines", "engines"))
    volta = _json_section(obj, "volta", origin)
    if "node" in volta:
        out.append(_json_dep("node", volta["node"], origin + ":volta", "volta"))
    return out

# Same structural rule as the JSON parsers above: valid TOML with the
# wrong shape (project = "x", dependencies = "django==3.2" iterated
# char-by-char into garbage deps, ...) is an input error (ValueError
# -> exit 2), never an AttributeError traceback (exit 1, which CI
# reads as --fail-on's "EOL found") and never silently swallowed.
def _toml_err(origin, where, want, got):
    return ValueError(f"{origin}: بنية TOML غير صالحة / invalid TOML structure: "
                      f"'{where}' must be {want}, got {type(got).__name__}")

def _toml_table(obj, key, origin, where):
    sec = obj.get(key)
    if sec is None:  # absent section = no entries (TOML has no null)
        return {}
    if not isinstance(sec, dict):
        raise _toml_err(origin, where, "a table", sec)
    return sec

def _req_array(value, origin, where, dep_origin, allow_include=False):
    """PEP 508 requirement strings array -> deps. dependency-groups
    (PEP 735) also allows {include-group = "x"} entries: the referenced
    group is parsed in its own right, so the entry itself adds nothing."""
    if not isinstance(value, list):
        raise _toml_err(origin, where, "an array of strings", value)
    out = []
    for req in value:
        if isinstance(req, dict) and allow_include:
            inc = req.get("include-group")
            if not isinstance(inc, str) or set(req) != {"include-group"}:
                raise _toml_err(origin, where + "[]",
                                'a string or {include-group = "..."}', req)
            continue
        if not isinstance(req, str):
            raise _toml_err(origin, where + "[]", "a string", req)
        out += parse_requirements(req, dep_origin)
    return out

def _req_groups(table, origin, where, allow_include=False):
    """Table of group-name -> requirement array (optional-dependencies,
    dependency-groups, pdm dev-dependencies)."""
    out = []
    for group, reqs in table.items():
        out += _req_array(reqs, origin, f"{where}.{group}",
                          f"{origin}:{where}[{group}]", allow_include)
    return out

def _poetry_deps(table, origin, where, dep_origin):
    out = []
    for name, ver in table.items():
        # str | {version=...} | [{version=...}, ...] (multiple constraints;
        # list entries must be tables, a bare string there is invalid)
        for entry in ver if isinstance(ver, list) else [ver]:
            if isinstance(entry, dict):
                entry = entry.get("version", "*")  # git/path dep: no version
            elif isinstance(ver, list):
                raise _toml_err(origin, f"{where}.{name}[]", "a table", entry)
            if not isinstance(entry, str):
                raise _toml_err(origin, f"{where}.{name}",
                                "a string or table", entry)
            out.append(_dep("python" if name.lower() == "python" else name,
                            entry, dep_origin))
    return out

def parse_pyproject(text, origin="pyproject.toml"):
    out = []
    try:
        import tomllib
    except ImportError:  # Python < 3.11: regex fallback, requires-python only
        for m in re.finditer(r'requires-python\s*=\s*"([^"]+)"', text):
            out.append(_dep("python", m.group(1), origin))
        return out
    try:
        obj = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"{origin}: TOML غير صالح / invalid TOML: {e}") from e
    proj = _toml_table(obj, "project", origin, "project")
    req_py = proj.get("requires-python")
    if req_py is not None:
        if not isinstance(req_py, str):
            raise _toml_err(origin, "project.requires-python", "a string", req_py)
        if req_py:
            out.append(_dep("python", req_py, origin + ":requires-python"))
    deps = proj.get("dependencies")
    if deps is not None:
        out += _req_array(deps, origin, "project.dependencies", origin)
    # Group sections are real dependencies too: an EOL package declared
    # only here must not pass silently (coverage honesty rule).
    out += _req_groups(_toml_table(proj, "optional-dependencies", origin,
                                   "project.optional-dependencies"),
                       origin, "project.optional-dependencies")
    out += _req_groups(_toml_table(obj, "dependency-groups", origin,
                                   "dependency-groups"),
                       origin, "dependency-groups", allow_include=True)
    tool = _toml_table(obj, "tool", origin, "tool")
    poetry_tbl = _toml_table(tool, "poetry", origin, "tool.poetry")
    out += _poetry_deps(_toml_table(poetry_tbl, "dependencies", origin,
                                    "tool.poetry.dependencies"),
                        origin, "tool.poetry.dependencies", origin + ":poetry")
    out += _poetry_deps(_toml_table(poetry_tbl, "dev-dependencies", origin,
                                    "tool.poetry.dev-dependencies"),
                        origin, "tool.poetry.dev-dependencies",
                        origin + ":poetry[dev-dependencies]")
    for group, gtbl in _toml_table(poetry_tbl, "group", origin,
                                   "tool.poetry.group").items():
        if not isinstance(gtbl, dict):
            raise _toml_err(origin, f"tool.poetry.group.{group}", "a table", gtbl)
        out += _poetry_deps(
            _toml_table(gtbl, "dependencies", origin,
                        f"tool.poetry.group.{group}.dependencies"),
            origin, f"tool.poetry.group.{group}.dependencies",
            f"{origin}:poetry[group.{group}]")
    uv = _toml_table(tool, "uv", origin, "tool.uv")
    for key in ("dev-dependencies", "constraint-dependencies",
                "override-dependencies"):
        if uv.get(key) is not None:
            out += _req_array(uv[key], origin, f"tool.uv.{key}",
                              f"{origin}:uv[{key}]")
    pdm = _toml_table(tool, "pdm", origin, "tool.pdm")
    out += _req_groups(_toml_table(pdm, "dev-dependencies", origin,
                                   "tool.pdm.dev-dependencies"),
                       origin, "tool.pdm.dev-dependencies")
    return out

def parse_composer_json(text, origin="composer.json"):
    obj = _json_obj(text, origin)
    out = []
    for section in ("require", "require-dev"):
        for name, ver in _json_section(obj, section, origin).items():
            out.append(_json_dep(name, ver, origin, section))
    platform = _json_section(_json_section(obj, "config", origin), "platform", origin)
    if "php" in platform:
        out.append(_json_dep("php", platform["php"], origin + ":platform", "config.platform"))
    return out

def parse_gemfile(text, origin="Gemfile"):
    out = []
    m = re.search(r'^\s*ruby\s+["\']([^"\']+)["\']', text, re.M)
    if m:
        out.append(_dep("ruby", m.group(1), origin))
    for m in re.finditer(r'^\s*gem\s+["\']([^"\']+)["\']\s*(?:,\s*["\']([^"\']+)["\'])?', text, re.M):
        out.append(_dep(m.group(1), m.group(2) or "*", origin))
    return out

def parse_gemfile_lock(text, origin="Gemfile.lock"):
    out = []
    m = re.search(r"RUBY VERSION\s*\n\s*ruby\s+([\d.]+)", text)
    if m:
        out.append(_dep("ruby", m.group(1), origin))
    for m in re.finditer(r"^    ([A-Za-z0-9_\-]+) \(([\d.]+)\)", text, re.M):
        out.append(_dep(m.group(1), m.group(2), origin))
    return out

_IMAGE_PRODUCTS = {"python", "node", "php", "ruby", "postgres", "postgresql"}

def _image_dep(image, origin):
    image = image.strip().strip('"\'')
    name_tag = image.split("/")[-1]
    name = re.split(r"[:@]", name_tag)[0]
    if name.lower() not in _IMAGE_PRODUCTS:
        return None
    ref = name_tag.split("@", 1)[0]  # a digest pins an image, not a version
    if ":" not in ref:
        # No tag: Docker means implicit :latest (digest-only: version
        # unnamed). Surface as UNKNOWN like explicit :latest, never drop
        # a known product from coverage silently.
        return _dep(name, "*" if "@" in name_tag else "latest", origin)
    return _dep(name, ref.split(":", 1)[1] or "latest", origin)

def parse_dockerfile(text, origin="Dockerfile"):
    out = []
    for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", text, re.M | re.I):
        d = _image_dep(m.group(1), origin)
        if d:
            out.append(d)
    return out

def parse_compose(text, origin="docker-compose.yml"):
    out = []
    for m in re.finditer(r"^\s*image:\s*(\S+)", text, re.M):
        d = _image_dep(m.group(1), origin)
        if d:
            out.append(d)
    return out

def parse_version_file(text, product, origin):
    first = text.strip().splitlines()[0].strip() if text.strip() else ""
    return [_dep(product, first, origin)] if first else []

PARSERS_BY_NAME = {
    "requirements.txt": parse_requirements,
    "package.json": parse_package_json,
    "pyproject.toml": parse_pyproject,
    "composer.json": parse_composer_json,
    "gemfile": parse_gemfile,
    "gemfile.lock": parse_gemfile_lock,
    "dockerfile": parse_dockerfile,
    "docker-compose.yml": parse_compose,
    "docker-compose.yaml": parse_compose,
    "compose.yml": parse_compose,
    "compose.yaml": parse_compose,
}
VERSION_FILES = {".nvmrc": "node", ".node-version": "node",
                 ".python-version": "python", ".ruby-version": "ruby",
                 "runtime.txt": "python"}

def parse_file(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    name = p.name.lower()
    if name in VERSION_FILES:
        return parse_version_file(text, VERSION_FILES[name], p.name)
    if name.startswith("dockerfile"):
        return parse_dockerfile(text, p.name)
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements(text, p.name)
    parser = PARSERS_BY_NAME.get(name)
    if not parser:
        raise ValueError(f"صيغة غير مدعومة / unsupported file: {p.name} "
                         f"(supported: {', '.join(sorted(PARSERS_BY_NAME))}, "
                         f"{', '.join(sorted(VERSION_FILES))})")
    return parser(text, p.name)

def scan(deps, data, today, warn_days=180):
    aliases = data.get("package_aliases", {})
    seen, results = {}, []
    for d in deps:
        if isinstance(d, tuple):  # backward compat (name, version)
            d = {"name": d[0], "version": d[1], "spec": "pinned", "origin": ""}
        product = aliases.get(d["name"], d["name"])
        # Same package+version+spec in several sections (dev+peer+
        # optional is common) is one finding with several origins,
        # not three EOL packages in the summary.
        key = (product, d["version"], d["spec"])
        if key in seen:
            prev = seen[key]
            origin = d.get("origin", "")
            if origin and origin not in prev["origin"].split("; "):
                prev["origin"] = (prev["origin"] + "; " + origin).strip("; ")
            prev["peer"] = prev.get("peer", False) and bool(d.get("peer"))
            continue
        if product in data["products"]:
            result = classify(product, d["version"], data, today,
                              warn_days, d["spec"], d.get("origin", ""))
        else:
            result = {"product": d["name"], "version": d["version"],
                      "spec": d["spec"], "origin": d.get("origin", ""),
                      "provisional": d["spec"] != "pinned",
                      "status": "UNKNOWN", "eol": None, "source": None}
        result["peer"] = bool(d.get("peer"))
        seen[key] = result
        results.append(result)
    order = {"NO_FIX_COMING": 0, "WINDOW_CLOSING": 1, "SUPPORTED": 2, "UNKNOWN": 3}
    return sorted(results, key=lambda r: (order[r["status"]],
                                          r.get("days_to_eol") if r.get("days_to_eol") is not None else 10**9,
                                          r["product"]))

# ---------- report ----------

LABELS = {
    "NO_FIX_COMING": ("منتهي الدعم — لا إصلاح قادم لهذا الفرع",
                      "Past EOL — no fix is coming for this branch"),
    "WINDOW_CLOSING": ("الدعم ينتهي قريبًا — الإصلاحات ما تزال تصل",
                       "EOL approaching — fixes still arrive for now"),
    "SUPPORTED": ("مدعوم — الإصلاح يصل عند وجود ثغرة",
                  "Supported — a fix would arrive if a vuln is found"),
    "UNKNOWN": ("غير معروف — لا بيانات مضمنة (ليس «آمنًا»)",
                "Unknown — no embedded data (NOT 'safe')"),
}

def summary(results):
    counts = {k: 0 for k in LABELS}
    for r in results:
        counts[r["status"]] += 1
    known = len(results) - counts["UNKNOWN"]
    return {"total": len(results), "known": known, "counts": counts}

def _line(r):
    ar, en = LABELS[r["status"]]
    bits = [f"- **{r['product']} {r['version']}**"]
    if r.get("origin"):
        bits.append(f"({r['origin']})")
    bits.append(f"— {ar} / {en}")
    if r.get("eol"):
        approx = "≈" if r.get("precision") == "month" else ""
        bits.append(f"| EOL: {approx}{r['eol']}")
    d = r.get("days_to_eol")
    if d is not None:
        bits.append(f"| {'انتهى منذ ' + str(-d) + ' يومًا' if d < 0 else 'متبقٍّ ' + str(d) + ' يومًا'}"
                    f" / {'ended ' + str(-d) + 'd ago' if d < 0 else str(d) + 'd left'}")
    if r.get("target_branch"):
        bits.append(f"| الهدف المقترح/Target: {r['product']} {r['target_branch']}"
                    + (f" (EOL {r['target_eol']})" if r.get("target_eol") else ""))
    if r.get("provisional"):
        bits.append("| ⚠️ نطاق نسخ لا نسخة مثبّتة — تحقق من المثبّت فعليًا (ملف القفل) قبل الحكم"
                    " / version range, not installed version — verify the lockfile first")
    if r.get("note") and r["status"] == "SUPPORTED" and not r.get("eol"):
        bits.append(f"| {r['note']}")
    line = " ".join(bits)
    if r.get("source"):
        line += f"\n  المصدر/Source: {r['source']}" + (f" — {r['source_url']}" if r.get("source_url") else "")
    return line

def report(results, today, data=None, unknown_cap=15):
    s = summary(results)
    L = [f"# رادار نهاية الدعم / EOL Radar — {today.isoformat()}", ""]
    if data:
        compiled = data.get("_meta", {}).get("compiled")
        if compiled:
            age = (today - date.fromisoformat(compiled)).days
            L.append(f"بيانات EOL جُمعت {compiled} (عمرها {age} يومًا) من صفحات الدعم الرسمية لكل منتج."
                     f" / EOL data compiled {compiled} ({age}d old) from each product's official support page.")
            if age > STALE_DAYS:
                L.append("⚠️ **البيانات قديمة** — التواريخ قد تكون تغيرت؛ أعد التحقق من المصادر الرسمية قبل الاعتماد."
                         " / **Stale data** — re-verify against official sources before relying on this.")
            L.append("")
    L += [f"**الخلاصة:** فُحص {s['total']} عنصرًا؛ معروف الحكم {s['known']}، "
          f"منتهي الدعم {s['counts']['NO_FIX_COMING']}، ينتهي قريبًا {s['counts']['WINDOW_CLOSING']}، "
          f"مدعوم {s['counts']['SUPPORTED']}، غير معروف {s['counts']['UNKNOWN']} (غير المعروف ليس آمنًا).",
          f"**Summary:** {s['total']} checked, {s['known']} with a verdict, "
          f"{s['counts']['NO_FIX_COMING']} past EOL, {s['counts']['WINDOW_CLOSING']} closing, "
          f"{s['counts']['SUPPORTED']} supported, {s['counts']['UNKNOWN']} unknown (unknown ≠ safe).", ""]
    known = [r for r in results if r["status"] != "UNKNOWN"]
    unknown = [r for r in results if r["status"] == "UNKNOWN"]
    for r in known:
        L.append(_line(r))
    if unknown:
        L += ["", f"## غير معروف الحكم ({len(unknown)}) / Unknown ({len(unknown)})",
              "لا بيانات مضمنة لهذه العناصر؛ لا يعني ذلك أنها آمنة ولا أنها خطرة — يعني أن الأداة لا تعرف. "
              "تحقق يدويًا من سياسة دعم كل مشروع مهم منها. / No embedded data: neither safe nor "
              "dangerous, just unknown. Check each important one's support policy manually.", ""]
        for r in unknown[:unknown_cap]:
            L.append(_line(r))
        if len(unknown) > unknown_cap:
            L.append(f"- … و{len(unknown) - unknown_cap} عنصرًا آخر (القائمة الكاملة في مخرجات JSON) "
                     f"/ and {len(unknown) - unknown_cap} more (full list in JSON output)")
    def names(status):
        return ", ".join(f"{r['product']} {r['version']}" for r in results if r["status"] == status) or "—"
    L += ["", "## خطة ترقية مرحلية / Phased upgrade plan",
          "### المرحلة 1 — فوري / Phase 1 — immediate",
          names("NO_FIX_COMING"),
          "1) تحقق أولًا من النسخة المثبّتة فعليًا إن كان الإدخال نطاقًا. 2) رقِّ الفرع نفسه إلى الهدف المقترح؛ "
          "لا تنتظر إصلاحًا لن يأتي، ولا تقفز عدة إصدارات كبرى دفعة واحدة في الأطر — خطوة فرعًا فرعًا مع إصلاح تحذيرات الإهمال. "
          "3) قبل الترقية: نسخة احتياطية/لقطة (حاسمة لقواعد البيانات)، وتشغيل الاختبارات، وخطة رجوع مكتوبة. "
          "4) إن تعذرت الترقية الآن: قلّل التعرض (لا وصول عام مباشر، عزل شبكي) وسجّل قرار قبول المخاطرة بتاريخ مراجعة.",
          "1) Verify the actually-installed version if the input was a range. 2) Upgrade the branch itself to the "
          "suggested target; do not wait for a fix that will not come, and do not jump several majors at once in "
          "frameworks — step branch by branch, fixing deprecations. 3) Before upgrading: backup/snapshot (critical "
          "for databases), run tests, write a rollback plan. 4) If you cannot upgrade now: reduce exposure (no "
          "direct public access, network isolation) and record a risk-acceptance decision with a review date.", "",
          "### المرحلة 2 — خلال دورة التخطيط / Phase 2 — this planning cycle",
          names("WINDOW_CLOSING"),
          "جدول الترقية قبل تاريخ الانتهاء بهامش اختبار، وفضّل هدفًا بعيد الانتهاء حتى لا تكرر العمل بعد أشهر. "
          "/ Schedule the upgrade before the EOL date with testing margin; prefer a long-runway target so you "
          "do not repeat this in a few months.", "",
          "### المرحلة 3 — مراقبة واستكمال بيانات / Phase 3 — monitor & fill gaps",
          names("SUPPORTED") + " | غير معروف/unknown: " + str(len(unknown)),
          "المدعوم: أعد الفحص دوريًا وثبّت إصلاحات الفرع نفسه. غير المعروف: تحقق يدويًا من سياسة دعم المشروع قبل أي اطمئنان. "
          "/ Supported: re-scan periodically and actually install the branch's fixes. Unknown: check the project's "
          "support policy manually before trusting it.", "",
          "⚠️ حدود ومسؤولية: أداة محلية ببيانات مضمنة محدودة (8 منتجات) بلا تحديث آلي وبلا بيانات ثغرات؛ "
          "تنبيه فائت ممكن ومتوقع خارج التغطية. «مدعوم» لا يعني خاليًا من الثغرات، و«منتهي الدعم» لا يعني مخترقًا. "
          "لا يُعتمد عليها وحدها لقرار أمني، وأعد التحقق من المصدر الرسمي المذكور بجانب كل سطر قبل ترقية ملزمة.",
          "⚠️ Limits & liability: local tool, small embedded dataset (8 products), no auto-refresh, no vulnerability "
          "data; a missed alert is possible and expected outside coverage. 'Supported' ≠ vulnerability-free; "
          "'past EOL' ≠ compromised. Do not rely on it alone for a security decision; re-verify each line's official "
          "source before a binding upgrade."]
    return "\n".join(L)

def main(argv=None):
    ap = argparse.ArgumentParser(description="EOL Radar — local, stdlib only, no network")
    ap.add_argument("--file", action="append", default=[],
                    help="dependency file, format auto-detected by name (repeatable): "
                         "requirements.txt, package.json, pyproject.toml, composer.json, "
                         "Gemfile, Gemfile.lock, Dockerfile, docker-compose.yml, .nvmrc, .python-version ...")
    ap.add_argument("--requirements"); ap.add_argument("--package-json")
    ap.add_argument("--runtime", action="append", default=[], help="e.g. python=3.9 node=18 php=8.1 postgres=14")
    ap.add_argument("--today", default=None, help="YYYY-MM-DD (testing)")
    ap.add_argument("--warn-days", type=int, default=180)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--fail-on", choices=("eol", "window", "unknown", "never"), default="never",
                    help="exit 1 if any NO_FIX_COMING (eol) or also WINDOW_CLOSING (window); for CI")
    a = ap.parse_args(argv)
    deps = []
    try:
        for f in a.file:
            deps += parse_file(f)
        if a.requirements:
            deps += parse_requirements(Path(a.requirements).read_text(encoding="utf-8"), Path(a.requirements).name)
        if a.package_json:
            deps += parse_package_json(Path(a.package_json).read_text(encoding="utf-8"), Path(a.package_json).name)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"خطأ في قراءة الإدخال / input error: {e}", file=sys.stderr)
        return 2
    for rt in a.runtime:
        name, _, ver = rt.partition("=")
        deps.append(_dep(name, ver, "--runtime"))
    if not deps:
        print("لا مدخلات: مرّر --file و/أو --runtime / no inputs: pass --file and/or --runtime", file=sys.stderr)
        return 2
    if a.today is None:
        today = date.today()
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.today):
        try:
            today = date.fromisoformat(a.today)
        except ValueError:
            print(f"خطأ في قراءة الإدخال / input error: --today '{a.today}' "
                  f"is not a real calendar date (expected YYYY-MM-DD)", file=sys.stderr)
            return 2
    else:
        print(f"خطأ في قراءة الإدخال / input error: --today '{a.today}' "
              f"must be YYYY-MM-DD", file=sys.stderr)
        return 2
    try:
        data = load_data()
    except (OSError, ValueError, KeyError) as e:
        print(f"خطأ في قراءة الإدخال / input error: embedded data unreadable: {e}", file=sys.stderr); return 2
    results = scan(deps, data, today, a.warn_days)
    if a.format == "json":
        print(json.dumps({"date": today.isoformat(), "data_compiled": data["_meta"]["compiled"],
                          "summary": summary(results), "results": results},
                         ensure_ascii=False, indent=2))
    else:
        print(report(results, today, data))
    if a.fail_on != "never":
        bad = {"NO_FIX_COMING"} | ({"WINDOW_CLOSING"} if a.fail_on in ("window",) else set()) | ({"UNKNOWN"} if a.fail_on == "unknown" else set())
        # A peer *range* is a compatibility declaration, not an
        # installed version: it must not redden CI when it also
        # allows supported branches. A peer pinned to EOL still fails.
        if any(r["status"] in bad
               and r["spec"] != "range"
               for r in results):
            return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
