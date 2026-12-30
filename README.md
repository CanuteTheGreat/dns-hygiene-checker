# dns-hygiene-checker

Find dangling DNS records before an attacker does. Checks common subdomains for the
classic subdomain-takeover precondition (a CNAME pointing at a deprovisioned/unclaimed
cloud resource — S3, GitHub Pages, Heroku, Azure, Netlify, Fastly, etc.), plus a few
other everyday DNS-hygiene issues: stale A records that no longer answer, dangling SPF
`include:` domains, and wildcard DNS without a certificate that covers it.

Goes beyond a DNS-only check: for claimable-service hostnames that *do* resolve at the
DNS layer (many do, generically), it also does an HTTP-layer fingerprint check, because
platforms like Heroku and GitHub Pages resolve fine but return a distinctive "no such
app" / "there isn't a GitHub Pages site here" page when the hostname isn't actually
claimed. That is a strong signal, but not always a takeover: some hosts (GitHub Pages,
Vercel, Azure App Service, Pantheon) let the domain's owner verify the domain, after which
other accounts can't attach it. For those the tool says "possibly claimable" and tells you
to check your account, instead of calling it claimable. The "unclaimed" page only means nothing
is published there; it looks the same on a verified domain that nobody else can claim, and the
finding says so.

Zero dependencies beyond the Python standard library. Uses Cloudflare's free
DNS-over-HTTPS resolver (no local `dig`/`host` binary needed, no API key, no signup).

## Install

```sh
pipx install dns-hygiene-checker                                                              # from PyPI; puts `dns-hygiene-checker` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/dns-hygiene-checker.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/dns-hygiene-checker.git@v2.1.0  # a pinned release
brew install canutethegreat/errant-tools/dns-hygiene-checker   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/dns-hygiene-checker                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.7+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/dns-hygiene-checker.py && python3 dns-hygiene-checker.py --help`.
Every [release](https://git.canutethegreat.com/CanuteTheGreat/dns-hygiene-checker/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```
dns-hygiene-checker example.com
dns-hygiene-checker example.com --subdomains www,mail,staging,old-blog
dns-hygiene-checker example.com --ct                        # + every name seen in Certificate Transparency
dns-hygiene-checker example.com --zone-file example.com.zone # + every name in a BIND zone file / export
CLOUDFLARE_API_TOKEN=... dns-hygiene-checker example.com --cloudflare --only-discovered
dns-hygiene-checker example.com --json
dns-hygiene-checker example.com --quiet                     # exit code only
dns-hygiene-checker example.com --doh-url https://dns.google/resolve
dns-hygiene-checker example.com --fail-on medium --timeout 5 # also fail on WARN; give up on a DoH request after 5 s
```

**Which names get checked:** the built-in list of ~33 common names (or `--subdomains`),
plus anything discovered: `--ct` reads Certificate Transparency logs through crt.sh and
falls back to Cert Spotter when crt.sh is down; `--zone-file` reads owner names from a
zone file; `--cloudflare` lists every record in the domain's Cloudflare zone (token with
Zone:DNS:Read in `CLOUDFLARE_API_TOKEN`). `--only-discovered` drops the built-in list.

`--doh-url` picks any DNS-over-HTTPS endpoint that speaks the JSON API (default:
Cloudflare's). `--quiet` (`-q`) prints nothing on stdout. Python 3.7+.

`--timeout SECONDS` (default 10) is the time one DNS-over-HTTPS request may take. A smaller value also lowers
the other limits: the port probe on 80/443 (4 s), the HTTP claim check (8 s) and the wildcard TLS probe (6 s) are
never longer than `--timeout`. The discovery requests (Certificate Transparency and Cert Spotter 60 s, Cloudflare
30 s) keep their limits unless you give `--timeout`, which then caps them too.

What the tool does: it queries DNS only through DNS-over-HTTPS (Cloudflare's free resolver by default: no API key,
no signup, no local `dig`/`host` needed; only the Python standard library, `socket` and `ssl`, is used), and checks
the names listed above for the precondition of subdomain takeover, a CNAME pointing at a cloud resource that has
since been deprovisioned or was never claimed, plus the everyday DNS-hygiene problems listed next.

What it flags:
- CNAME whose target doesn't resolve (WARN; FAIL when the target is one of 60 claimable
  cloud hostname patterns (services rated takeover-able by
  [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz); ones that verify
  domain ownership, e.g. CloudFront or Fastly, stay WARN)), or that resolves to a platform page saying the hostname is
  unclaimed (FAIL; ~30 HTTP fingerprints)
- **Providers that let the owner verify the domain** (GitHub Pages, Vercel, Netlify, Azure App
  Service, Pantheon): an "unclaimed" page there is WARN `possibly claimable: <provider> blocks
  takeover if the domain is verified with <mechanism>; check your account`, not FAIL, followed by
  `Not published; may still be unclaimable if the domain is verified`. Where the
  proof is visible in DNS it is looked up: Azure's `asuid.<host>` TXT (found: INFO; missing: FAIL,
  claimable) and Vercel's `_vercel.<domain>` TXT (found: INFO). GitHub's TXT name contains your
  account name, so it can't be checked from outside. Hosts with no such check in their docs
  (Heroku, S3 website endpoints, Surge, Read the Docs, Ghost(Pro) and others) stay FAIL, claimable
- **NS delegations** whose nameserver hostnames don't resolve (FAIL when none do: whoever
  registers that nameserver's domain controls the subdomain)
- **MX** (apex and every checked name) and common **SRV** records pointing at names that
  don't resolve (WARN)
- A records where some or all addresses no longer answer on 80/443 (WARN)
- SPF `include:` domains that don't exist, or exist without an SPF record (WARN)
- wildcard DNS: checks the TLS certificate actually served for a made-up subdomain
  (OK if it covers it, WARN if browsers would get a certificate error)
- **CAA**: none at the apex means any CA may issue certificates for the domain (WARN)
- **DNSSEC**: no DS record at the parent (WARN); signed and validated (OK)

`--no-apex-checks` skips the MX/SRV/CAA/DNSSEC checks.

## Exit codes, --fail-on and JSON output

The tool follows the Errant Solutions CLI contract ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)):

| Code | Meaning |
|------|---------|
| 0 | No finding at or above `--fail-on` (default: no FAIL finding, clean). |
| 1 | At least one finding at or above `--fail-on` (default: a FAIL finding, a takeover risk). |
| 2 | Usage or input error (no arguments prints the help and exits 2). Also, legacy: the resolver or a discovery source (CT, zone file, Cloudflare) couldn't be queried, so the report is incomplete (only when no finding made it 1; findings win). Prints `exit 2 (legacy: unreachable target)` on stderr. |
| 3 | Unexpected error (one `dns-hygiene-checker: error: ...` line on stderr, never a traceback). |

`--fail-on {high,medium,low,never}` (default `high`) sets the severity at which the tool exits 1. Severity of a
finding: `FAIL` = high (takeover risk), `WARN` = medium, `INFO` = low. `OK` lines, the discovery notes
("CT: 12 subdomain name(s) discovered") and the `ERROR` line of an incomplete report are not findings. The default
`high` is exactly the behaviour before 2.1.0: exit 1 on a FAIL, never on WARN or INFO. `--fail-on medium` also fails
on WARN, `--fail-on low` on any finding, `--fail-on never` always exits 0 for findings (an unreachable resolver is
still the legacy exit 2: the report is incomplete, which is not a finding). There are no older `--fail-on` values
to map: the option is new.

Legacy codes are removed in the next major version, not before 2027-07-01. Until then exit 2 for an unreachable
resolver or discovery source stays; the standard code for it is 3.

`--json` prints exactly one JSON object: `schema_version` (1), `tool`, `version`, `exit_code` and
`results` (domain -> list of findings with `name`, `level`, `message`). Before 2.0.0 the top level was
the domain map itself; it is now under `results` (breaking change, hence 2.0.0). The JSON Schema is
[schema/dns-hygiene-checker.schema.json](schema/dns-hygiene-checker.schema.json).
`--quiet` (`-q`) prints nothing on stdout (no report, no JSON); the exit code and errors on stderr remain.

## Example output

```
=== example.com ===
  [FAIL ] forgotten.example.com: CNAME -> forgotten-app.herokuapp.com resolves at DNS but
          HTTP 404 with unclaimed-resource fingerprint ("no such app") on
          forgotten-app.herokuapp.com — claimable: this IS an active subdomain-takeover
          opportunity, the cloud platform itself is telling you nobody has claimed this
          hostname. Remove the CNAME or claim it now.
  [WARN ] docs.example.com: CNAME -> old-docs.github.io resolves at DNS but HTTP 404 with
          unclaimed-resource fingerprint ("there isn't a github pages site here") on
          old-docs.github.io — possibly claimable: GitHub Pages blocks takeover if the domain
          is verified with a TXT record at _github-pages-challenge-<owner>.<domain>; check
          your account. Not published; may still be unclaimable if the domain is verified: the
          unclaimed page looks the same either way. Remove the CNAME if nothing is published there.
  [OK   ] www.example.com: A -> 93.184.216.34 (responsive on 80/443)
```

Part of the Errant Solutions free/pay-what-you-want toolset — see
https://errant.solutions for the rest (sshd-hardening-auditor, tls-cert-watchdog,
mail-security-auditor, aws-waste-finder, docker-baseline-auditor,
nginx-config-auditor, cert-transparency-watcher, security-txt-auditor).

Pay what you want (including $0) if it's useful: https://errant.solutions

## License

MIT — see LICENSE.
