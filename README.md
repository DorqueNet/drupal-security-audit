# Drupal Security Audit CLI

*A DorqueNet tool.*

A small, read-only Python utility for turning Composer security advisories into a Drupal-specific update plan and a plain-text report. Version 0.1.3 (branded terminal layout and ordered remediation).

## Requirements

- Python 3.9+ (standard library only; no pip, virtual environment, or global Python package installation needed).
- A trusted Composer-managed Drupal project with `composer.json` and `composer.lock` at its root.
- Existing Composer 2.8+ on the host, a project-local `composer.phar` with PHP, or DDEV with Composer. DDEV must be available and its project running.
- Internet access to configured Composer advisory repositories and, optionally, `api.osv.dev` and `api.github.com`.

The tool does not install Composer, PHP, Python, DDEV, or Drupal. It reuses the project's existing toolchain. No global configuration changes are needed. Run against projects you trust: Composer/DDEV and their configuration are still executed, although Composer plugins and scripts are disabled for the audit.

## Quick start

Clone or unpack this repository, then run:

```sh
cd drupal-security-audit
python3 drupal_security_audit.py
```

Enter the directory containing the project's Composer files (not necessarily its web root). Enter `.` to use the working directory.

Or pass the project directly:

```sh
python3 drupal_security_audit.py /path/to/drupal-project
python3 drupal_security_audit.py /path/to/drupal-project --runner ddev
python3 drupal_security_audit.py /path/to/drupal-project -v
python3 drupal_security_audit.py /path/to/drupal-project --color never
python3 drupal_security_audit.py /path/to/drupal-project --runner composer --no-details
python3 drupal_security_audit.py /path/to/drupal-project --output ./security-report.txt
```

Auto mode prefers DDEV when `.ddev/config.yaml` exists and DDEV is on PATH. Otherwise it uses a local `composer.phar` (if PHP is available) or host Composer. Explicit output paths are relative to your invoking directory. Default reports are timestamped `.txt` files in the project root. Existing files are never overwritten. To see all options, run `python3 drupal_security_audit.py --help`.

## Optional DDEV project command

From this tool's checkout, substitute the actual project directory below:

```sh
PROJECT=/path/to/drupal-project
mkdir -p "$PROJECT/.ddev/commands/host" "$PROJECT/.ddev/security-audit"
cp -n drupal_security_audit.py "$PROJECT/.ddev/security-audit/"
cp -n ddev/security-audit "$PROJECT/.ddev/commands/host/"
chmod +x "$PROJECT/.ddev/commands/host/security-audit"
cd "$PROJECT"
ddev security-audit
ddev security-audit -v
```

The wrapper uses host Python and the project's containerized Composer. It does not install Python in a container or create a global DDEV command. Review existing files before installing; `cp -n` avoids replacing them. The wrapper and Python file can be committed to the Drupal project or kept local. To upgrade the copied utility, review and replace both files intentionally. Remove the two copied files to uninstall. You may also just run the CLI with `--runner ddev` from the utility checkout.

## Example output (synthetic, shortened)

```text
============================================================
DRUPAL SECURITY AUDIT
============================================================
Report generated: 12/16/26 17:33 PST
By Drupal Security Audit v0.1.3 — a DorqueNet tool
Project: /path/to/project

ADVISORIES
------------------------------------------------------------
CORE (1)
  • Drupal core — SA-CORE-2099-001 — Critical
    https://www.drupal.org/sa-core-2099-001
    Installed version: 11.1.0

CONTRIB (0)
  ✓ No security advisories returned.

SYMFONY (1)
  1 security advisory
  • symfony/cache (1) — core-recommended

OTHER PACKAGES (0)
  ✓ No security advisories returned.

ABANDONED PACKAGES (0)
  ✓ No abandoned packages returned.

REMEDIATION
------------------------------------------------------------
Run commands from the project root, in the order below.
Append --dry-run to preview changes. Re-audit after each update; skip resolved findings.

01 — Drupal core
Update core and its associated dependencies first.
+==========================================================+
ddev composer update drupal/core drupal/core-recommended --with-all-dependencies
+==========================================================+
Re-audit before proceeding to the remaining updates:
ddev composer audit --locked

02 — Symfony
Run if Symfony advisories remain. Core constraints may require a core update.
+==========================================================+
ddev composer update 'symfony/*' --with-all-dependencies
+==========================================================+

VALIDATION
...
REPORT
...
Please review README.md to align usage and expectations.
============================================================
```

The terminal summary has four advisory groups: core and contrib counts are advisory records, while Symfony and other package counts are distinct affected packages with their advisory totals underneath. Abandoned packages are listed separately. Real coverage warnings, policy findings, and unexpected Composer diagnostics remain visible. The remediation steps are numbered dynamically: core, contrib, Symfony, other packages, then abandoned-package investigation, omitting empty groups. Each affected contrib project gets a targeted command. Other third-party direct dependencies receive individual commands; remaining third-party dependencies are grouped. The Symfony wildcard is quoted to prevent shell expansion and may update unaffected Symfony packages too. The commands are suggestions, not a solved upgrade plan. Rerun the audit after each update and use the newly generated recommendations rather than blindly executing the original list.

The report is always plain text and includes individual advisory records, package versions, identifiable upstream fixed boundaries, parent dependencies, and lookup warnings after the summary. Use `-v` or `--verbose` to show details in the terminal; `--no-details` skips network enrichment, not the report. Terminal colors are automatic on a TTY, respect `NO_COLOR` and `TERM=dumb`, and can be overridden with `--color always` or `--color never`. No third-party styling library is required.

## How it works

1. Read the manifest and lock file, including dev dependencies; verify `drupal/core` is locked.
2. Invoke `composer audit --locked --format=json` (with plugins, scripts, interaction, and cache disabled). Composer handles repository lookup and version constraints. Audit nonzero exit codes may be normal findings; the JSON is validated.
3. Include ignored advisories when Composer returns them, deduplicate by package/advisory identity, and associate findings with locked versions.
4. When a Drupal, GHSA, or CVE advisory ID is identifiable, retrieve its OSV record from `https://api.osv.dev/v1/vulns/<ID>` for descriptions and fixed-version boundaries. Enrichment is optional and best-effort, with a per-request timeout and an in-memory cache. If a GHSA lookup fails, try its CVE in OSV when available, then the public GitHub advisory API. GitHub fallback provides description and publication date only, not a fixed-version guarantee. Failed enrichment does not hide a finding.
5. Generate ordered candidate update and dependency investigation commands, print a terminal summary, and write a report. Never execute updates, database commands, or install packages.

## Important limitations

- The scan is of Composer's **lock file**, not deployed or enabled code. It includes disabled modules and dev dependencies; manually installed code, custom code, and site configuration are not audited. A module may have several submodules but is identified by its Composer project name.
- Advisory coverage depends on configured repositories, availability, Composer policy, and upstream data. The tool warns when Drupal's repository is not explicitly listed, when known audit diagnostics indicate incomplete coverage, or when Composer returns ignored advisories. It cannot detect every missing repository or policy suppression. No findings does not mean the project is secure. End-of-life versions, PSAs, custom vulnerabilities, and unsupported-project notices without a matching Composer advisory may require separate review.
- Generated commands are candidates, not proof of remediation. Composer may be constrained to a vulnerable release; some advisories require removal, configuration changes, or a major upgrade. Read the upstream solution, preview, review the lock diff, run normal database updates and tests, then audit again. `--with-all-dependencies` can update additional dependencies.
- Core-managed packages may remain constrained by `drupal/core-recommended` or another parent even if the grouped Symfony or targeted third-party command is valid. If updates cannot resolve a finding, inspect parent constraints with `composer why <package>` and, for a known fixed release, `composer why-not <package> <version>` (use the appropriate DDEV or local runner). A core update or a deliberate constraint change may be needed even when core has no advisory of its own. Abandoned-package `why` commands are diagnostic only; do not remove a required package without reviewing its parents. The tool never relaxes Composer security policy.
- OSV may lag behind Drupal, omit older records, or publish multiple branches. The tool displays a fixed boundary only for an unambiguous matching numeric stable version range for the same Packagist package. This is per advisory, not a Composer-resolved upgrade target or a guarantee of fixing all advisories. Prereleases, complex ranges, missing OSV records, and some third-party advisories may have no established target or full description. No HTML scraping or RSS time window is used.
- Composer may transmit package names/versions to configured repositories during the audit; OSV and GitHub lookups send advisory IDs. Reports contain project paths and dependency details and may include Composer diagnostics; inspect before sharing and avoid committing them unintentionally.
- The current tests use synthetic/mocked Composer and OSV responses. Live Composer/DDEV and live network integration have not been verified in the development environment. An external Beargoyles test of v0.1.1 successfully returned advisory data, but many OSV lookups returned 404. The first external test encountered non-JSON DDEV startup output; ensure DDEV is running before auditing. Version 0.1.3 does not change startup handling. The redesigned output and command generation are tested with synthetic fixtures; live validation of v0.1.3 is still pending. GitHub fallback is subject to rate limits and may also return unavailable records. Dependency labels reflect explicit manifest and lock-file require edges, not a full Composer solver or remediation prediction. Test on a disposable project before using in CI.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No matching findings and no detected coverage errors |
| 1 | Advisory or other Composer policy finding, including ignored advisories returned by Composer |
| 2 | Operational failure or detected incomplete coverage; a report is written for coverage warnings when usable JSON exists |
| 130 | Interrupted by user |

## Tests

```sh
python3 -m unittest discover -s tests -v
```

No testing dependencies required. The CI workflow runs the tests on multiple Python versions.

## Upstream references

- [Drupal: programmatic advisory sources](https://www.drupal.org/docs/administering-a-drupal-site/security-in-drupal/fetch-drupal-security-advisories-programmatically)
- [Drupal advisory database](https://github.com/DrupalSecurityTeam/drupal-advisory-database)
- [Composer audit command](https://getcomposer.org/doc/03-cli.md#audit)
- [Updating Drupal core with Composer](https://www.drupal.org/docs/updating-drupal/updating-drupal-core-via-composer)
- [Updating modules and themes with Composer](https://www.drupal.org/docs/updating-drupal/updating-modules-and-themes-using-composer)
- [DDEV custom commands](https://docs.ddev.com/en/stable/users/extend/custom-commands/)

## License

MIT (proposed for this initial distribution; repository owner may select another license before publishing).
