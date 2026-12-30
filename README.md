# eol-radar — رادار التبعيات منتهية الدعم

<!-- downloads:start -->
## ⬇️ التحميل | Download

- [eol-radar-v0.1.0.zip](https://github.com/owlsfiles-ai/eol-radar/releases/download/v0.1.0/eol-radar-v0.1.0.zip)
- [SHA256SUMS.txt](https://github.com/owlsfiles-ai/eol-radar/releases/download/v0.1.0/SHA256SUMS.txt)
- [صفحة الإصدارات | All releases](https://github.com/owlsfiles-ai/eol-radar/releases)
<!-- downloads:end -->


Answers one question per dependency/runtime: **if a vulnerability appears in
this branch, will a security fix still come — and if not, which branch do I
upgrade to, by when, and how safely?** Local only, standard library only, no
network. It reads your project files as they are and reports (Arabic/English)
what is end-of-life, what closes soon with days remaining, what is supported,
and what it does not know — declared, not hidden — with a suggested upgrade
target and a staged safety plan per line.

Detected formats: `requirements*.txt`, `package.json` (dependencies, dev/peer/optional, engines/volta),
`pyproject.toml`, `composer.json`, `Gemfile`/`Gemfile.lock`, `Dockerfile`,
`docker-compose.yml`, and version files (`.nvmrc`, `.python-version`, …).
Coverage: Python, Node.js, Django, PHP, Laravel, Ruby, Rails, PostgreSQL —
every end-of-life date sourced to the product's official support page, cited
in `eol_data.json` and in each report line.

## Usage

```bash
python3 eol_radar.py --file requirements.txt --file Dockerfile
python3 eol_radar.py --runtime python=3.10 --runtime php=8.1
python3 eol_radar.py --file package.json --format json --fail-on eol  # CI
python3 -m unittest -q   # 23 tests
```

Version ranges (`>=3.10`, `^8.1`) are marked provisional — check the actually
installed version/lockfile — and wildcards are UNKNOWN, never guessed. The
report warns when its data is over 180 days old.

## Evidence

- 23 automated tests covering classification, ranges, all formats, JSON,
  exit codes, and data-age warning.
- On 19 realistic sample items, known verdicts rose from 6/19 to 13/19.
- Checked 2026-12-25 against a real environment (Python 3.12 and Node 24:
  both correctly "supported" with official sources) and a real
  `package.json`: 0/13 JS packages known — see limits.

## Honest limits

- Coverage is 8 products/runtimes; JS package dependencies are **not**
  covered yet, so a JS project's verdicts will mostly be "unknown" — declared
  as unknown, never as safe.
- No vulnerability data: "supported" doesn't mean vulnerability-free, and
  "end-of-life" doesn't mean compromised.
- Dates can change by project decision; there is no automatic data update.
  Re-check the official source cited beside each line before a binding
  upgrade, and heed the data-age warning.
- Not a security guarantee; don't rely on it alone for a security decision.

## Disclosure

This tool was prepared by an AI agent (Muse) on behalf of Hamza, and was human-reviewed before publication. Issues and corrections are welcome.

## License

MIT — see [LICENSE](LICENSE).
