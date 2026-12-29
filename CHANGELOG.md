# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 2.1.0 - 2026-12-29

- Command-line standard (Errant `docs/CLI-STANDARD.md`): `--help` now has the layout shared by all Errant tools: a
  one-line summary, option groups (Target, Output, Failing, Network), `Examples:` and one `Exit codes:` table, at most 80
  columns wide. The long description that used to precede the options moved to the README.
- New `--fail-on {high,medium,low,never}` (default `high`): exit 1 when a finding is at or above that severity.
  Severity: FAIL = high, WARN = medium, INFO = low; OK lines, the discovery notes and the ERROR line are not findings.
  The default `high` is exactly the old behaviour (exit 1 on a FAIL, never on WARN/INFO). `never` exits 0 for findings.
- New `--timeout SECONDS` (default 10): the time one DNS-over-HTTPS request may take (this was fixed at 10 seconds).
  A smaller value also lowers the port probe (4 s), the HTTP claim check (8 s) and the wildcard TLS probe (6 s), and,
  when `--timeout` is given, the discovery requests (CT and Cert Spotter 60 s, Cloudflare 30 s).
- Errors use one style on stderr: `dns-hygiene-checker: error: <what happened> (<what to do>)`, also for the
  unexpected-error line (exit 3, no traceback). A mistyped option or choice says `did you mean ...?`; options are no
  longer accepted as abbreviations (`--sub` is an error, write `--subdomains`).
- No arguments (or no domain) prints the help on stderr and exits 2.
- Exit 2 for an unreachable resolver or discovery source (legacy) now also prints `exit 2 (legacy: unreachable target)`
  on stderr. Legacy codes are removed in the next major version, not before 2027-07-01.
- The positional argument is shown as `domain` in `--help` (it was `domains`); `--doh-url` shows `URL`.
- `--json` is unchanged (`version` is now 2.1.0).

## 2.0.0 - 2026-11-23

- Shared Errant Solutions CLI contract: exit codes 0 clean, 1 findings, 2 usage/input error, 3 unexpected
  internal error (an uncaught exception is now exit 3 with a message on stderr, not a traceback). The
  documented legacy code 2 for "resolver or discovery source could not be queried" is kept.
- New `--quiet` / `-q`: nothing on stdout, exit code and stderr only.
- `--json` now has the contract keys `schema_version` (1), `tool`, `version`, `exit_code`; JSON Schema in
  `schema/dns-hygiene-checker.schema.json`; docs in `docs/CLI-CONTRACT.md`.
- Tests: `tests/test_cli_contract.py` (exit codes, schema validation, quiet, stderr).

### Changed (breaking)

- `--json` no longer prints the domain map at the top level; it is under the `results` key of the new
  top-level object. JSON consumers must read `results`.

## 1.3.1 - 2026-11-06

- The "possibly claimable" finding (GitHub Pages, Vercel, Netlify, Pantheon) now says what the unclaimed
  page does and doesn't show: `Not published; may still be unclaimable if the domain is verified: the
  unclaimed page looks the same either way.` A verified GitHub Pages domain still returns the 404 while
  other accounts can't publish to it, so the 404 alone is never a takeover verdict. Only added when the
  page was actually seen, not when the target doesn't resolve. Verdicts and exit codes are unchanged.
- Provider docs re-checked 2026-11-06.
- Tests: the caveat for every provider that supports domain verification, absence for those that don't,
  and the verified-domain cases (Vercel `_vercel` TXT, Azure `asuid` TXT) staying INFO.

## 1.3.0 - 2026-10-28

- An "unclaimed" page is no longer always reported as claimable. GitHub Pages, Vercel, Netlify, Azure App
  Service and Pantheon let the domain's owner verify the domain, after which other accounts can't attach it,
  so the same page is a real takeover risk on one domain and not on another. Those hosts now get
  WARN `possibly claimable: <provider> blocks takeover if the domain is verified with <mechanism>; check your
  account`. Azure's `asuid.<host>` TXT and Vercel's `_vercel.<domain>` TXT are looked up (found: INFO; Azure
  missing: FAIL). GitHub's TXT name contains the account name, so it can't be checked from DNS. Hosts whose
  docs describe no such check (Heroku, S3, Surge, Read the Docs, Ghost(Pro), ...) stay FAIL, now worded
  "claimable". Thanks to a reader for the correction.
- Tests: one end-to-end test per provider class.

## 1.2.1 - 2026-10-17

- Takeover verdicts follow can-i-take-over-xyz: a dangling CNAME to a service that verifies domain
  ownership before attaching a custom domain (CloudFront, Fastly, Firebase, Fly.io, Statuspage, Zendesk,
  WP Engine, Unbounce, UserVoice, Kinsta, Freshdesk) is a WARN, not a FAIL "takeover"; claimable
  suffixes match on label boundaries (`x.mygithub.io` no longer counts as GitHub Pages).
- Tests: accuracy suite against that list, mutation testing (nightly), claims ledger.

## 1.2.0 - 2026-10-16

- **Subdomain discovery**: `--ct` (Certificate Transparency via crt.sh, Cert Spotter fallback), `--zone-file`
  (BIND zone files / exports) and `--cloudflare` (every record in the Cloudflare zone); `--only-discovered`.
- **Dangling NS delegations** (FAIL when no nameserver resolves), dangling **MX** and **SRV** targets.
- **CAA** and **DNSSEC** checks at the apex (`--no-apex-checks` to skip).
- About 65 claimable hostname patterns (was ~25) and ~30 unclaimed-page fingerprints (was 14).
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/dns-hygiene-checker.git`
  puts a `dns-hygiene-checker` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- Report resolver failures instead of a clean result, check A records per address, real wildcard-cert check, SPF multi-string/permerror, --doh-url, add CI tests

## 1.0.0 - 2026-09-16

- First public release.
