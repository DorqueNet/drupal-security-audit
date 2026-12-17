# Drupal Security Audit CLI

*A DorqueNet tool.*

A small, read-only Python utility for turning Composer security advisories into a Drupal-specific update plan, a detailed plain-text report, and a printable, self-contained HTML report for management and QA. Version 0.1.9 (streamlined terminal and technical reports, optional Composer constraint previews, gitignored report directory, DDEV readiness check, optional Composer minimum-version bump, version-specific remediation, For the Boss report, and clipboard summary).

## See it in action

The CLI groups security advisories and suggests version-specific remediation commands. A separate, printable HTML report gives management and QA a readable overview, recommended versions and validation targets.

| Terminal summary and remediation | HTML report for management and QA |
| --- | --- |
| [![Color-coded terminal audit summary and core update command](docs/screenshots/terminal.png)](docs/screenshots/terminal.png) | [![HTML security advisory report with counts, distribution and version targets](docs/screenshots/management.png)](docs/screenshots/management.png) |

*Rendered excerpts from v0.1.6 using fictional advisory records and an example project. These are not live security findings or actual update recommendations. Click either image to enlarge.*

## Requirements

- Python 3.9+ (standard library only; no pip, virtual environment, or global Python package installation needed).
- A trusted Composer-managed Drupal project with `composer.json` and `composer.lock` at its root.
- Existing Composer 2.8+ on the host, a project-local `composer.phar` with PHP, or DDEV with Composer. DDEV must be available and its project running.
- Internet access to configured Composer advisory repositories and, optionally, `api.osv.dev` and `api.github.com`.

The tool does not install Composer, PHP, Python, DDEV, or Drupal. It reuses the project's existing toolchain. No global configuration changes are needed. Run against projects you trust: Composer/DDEV and their configuration are still executed, although Composer plugins and scripts are disabled for the audit.

## Quick start

Clone this repository and run:

```sh
git clone https://github.com/DorqueNet/drupal-security-audit.git
cd drupal-security-audit
python3 drupal_security_audit.py
```

If you downloaded a ZIP instead, unpack it and run the same Python command from the extracted directory.

Enter the directory containing the project's Composer files (not necessarily its web root). Enter `.` to use the working directory.

Or pass the project directly:

```sh
python3 drupal_security_audit.py /path/to/drupal-project
python3 drupal_security_audit.py /path/to/drupal-project --runner ddev
python3 drupal_security_audit.py /path/to/drupal-project -v
python3 drupal_security_audit.py /path/to/drupal-project --copy
python3 drupal_security_audit.py /path/to/drupal-project --bump
python3 drupal_security_audit.py /path/to/drupal-project --color never
python3 drupal_security_audit.py /path/to/drupal-project --runner composer --no-details
python3 drupal_security_audit.py /path/to/drupal-project --output ./security-report.txt
```

Auto mode prefers DDEV when `.ddev/config.yaml` exists and DDEV is on PATH. Otherwise it uses a local `composer.phar` (if PHP is available) or host Composer. Explicit output paths are relative to your invoking directory. Both reports are generated for each successful audit response, including scans with findings. The default destination is `security-audit/` inside the project root: a timestamped `.txt` file and `<Project Name> Detailed advisory report for the boss - YYYY-MM-DD.html`. The HTML uses the simple DDEV `name:` setting when available, or the project directory name. Same-day HTML reports get a numeric suffix instead of overwriting prior reports. `--output` sets the TXT path; HTML is saved alongside it. Existing reports are never overwritten. The default directory is created after a successful Composer audit, with its own `.gitignore` containing `*` so new files are ignored, without editing the project's root `.gitignore`. If the directory already has a `.gitignore`, it is preserved; a final `*` rule is required or the tool exits with instructions. Explicit `--output` paths bypass this protection; choose an existing destination and check its ignore rules yourself. Git ignore rules do not hide already tracked files or prevent force-adding reports. Keep the directory outside the public web root and review reports before sharing. Existing reports at the project root are not moved automatically. To see all options, run `python3 drupal_security_audit.py --help`.

## Start DDEV before auditing

If you use DDEV, start the selected Drupal project first:

```sh
cd /path/to/drupal-project
ddev start
```

Wait for startup to finish, then run the audit from the utility checkout (or use the project-level command below). With the DDEV runner, the utility checks `ddev describe -j` before invoking Composer. If the project is stopped, paused, starting, unhealthy, or its status cannot be verified, the audit exits with code 2 and instructions to start or check the project. No reports are created for that failed preflight. The utility does not request `ddev start` itself or switch to host Composer when this check fails. The status check is a point-in-time check, not a guarantee that the project remains running; DDEV may also run configured describe hooks or prepare its own configuration. Host Composer and local `composer.phar` do not need DDEV running.

## Optional DDEV project command

From this tool's checkout, install the command locally in a Drupal project that is also the Git repository root:

```sh
PROJECT=/path/to/drupal-project
bash ddev/install-local "$PROJECT"
cd "$PROJECT"
ddev start
ddev security-audit
ddev security-audit -v
ddev security-audit --copy
ddev security-audit --bump
ddev security-audit --check-constraints
```

The installer adds the following repository-local ignore rules to Git's `info/exclude` file before copying the utility:

```gitignore
/.ddev/security-audit/
/.ddev/commands/host/security-audit
/security-audit/
```

This keeps the local installation and default reports out of team commits without modifying the project's tracked `.gitignore`. The installer refuses to proceed if those paths already contain tracked files or existing ignore rules override the exclusions. It does not overwrite existing installed files. Git worktrees may share the local exclusions. For a nested Composer project, add equivalent paths relative to the Git root to your local exclude file manually before copying the files. Git ignore rules cannot protect already tracked files or prevent a deliberate force-add.

The wrapper uses host Python and the project's containerized Composer. It does not install Python in a container or create a global DDEV command. To upgrade an existing local installation, run the installer to establish exclusions, then review and intentionally replace **both** copied files from the utility checkout:

```sh
PROJECT=/path/to/drupal-project
bash ddev/install-local "$PROJECT"
# After reviewing the existing local copies:
cp drupal_security_audit.py "$PROJECT/.ddev/security-audit/"
cp ddev/security-audit "$PROJECT/.ddev/commands/host/"
chmod +x "$PROJECT/.ddev/commands/host/security-audit"
```

Remove the two copied files to uninstall; the local exclude rules may be left in place or removed manually. You may also run the CLI directly with `--runner ddev` from the utility checkout.

By default, the DDEV wrapper returns exit 0 for a completed audit with findings and prints an explicit completion message. This avoids DDEV's misleading generic command-failure message. Operational errors and incomplete coverage remain nonzero. Use `ddev security-audit --strict-exit-code` for CI or other automation that must fail on findings; DDEV may then print its generic nonzero-exit message.

## Example output (synthetic, shortened)

```text
============================================================
DRUPAL SECURITY AUDIT
============================================================
Report generated: 12/16/26 17:33 PST
By Drupal Security Audit v0.1.6 — a DorqueNet tool
Project: /path/to/project

ADVISORIES
------------------------------------------------------------
CORE (1)
  • Drupal core — SA-CORE-2099-001 — Critical
    https://www.drupal.org/sa-core-2099-001
    Current: 11.1.0 → Recommended: 11.1.1

CONTRIB (0)
  ✓ No security advisories returned.

SYMFONY (1)
  1 security advisory
  • symfony/cache (1) — core-recommended
    Current: 7.2.0 → Recommended: 7.2.1

OTHER PACKAGES (0)
  ✓ No security advisories returned.

ABANDONED PACKAGES (0)
  ✓ No abandoned packages returned.

REMEDIATION
------------------------------------------------------------
Run commands from the project root, in the order below.
Append --dry-run to preview changes. Re-audit after each update; skip resolved findings.

01 — Drupal core
Update core and its associated dependencies to 11.1.1.
  drupal/core: 11.1.0 → 11.1.1
+==========================================================+
ddev composer update drupal/core:11.1.1 drupal/core-recommended:11.1.1 --with-all-dependencies
+==========================================================+
Re-audit before proceeding to the remaining updates:
ddev composer audit --locked

02 — Symfony
Run if Symfony advisories remain. Core constraints may require a core update.
  symfony/cache: 7.2.0 → 7.2.1
+==========================================================+
ddev composer update symfony/cache:7.2.1 --with-all-dependencies
+==========================================================+

REPORT
...
Please review the README to align usage and expectations:
https://github.com/DorqueNet/drupal-security-audit/blob/main/README.md
Tip: Use --copy to copy the advisory summary to your clipboard.
============================================================
```

The terminal summary has four advisory groups: core and contrib counts are advisory records, while Symfony and other package counts are distinct affected packages with their advisory totals underneath. Abandoned packages are listed separately. Real coverage warnings, policy findings, and unexpected Composer diagnostics remain visible. The remediation steps are numbered dynamically: core, contrib, Symfony, other packages, then abandoned-package investigation, omitting empty groups. Each affected contrib project with a known target gets a targeted command. Symfony components with known targets are grouped into one explicit version-specific command; other third-party packages receive individual commands, with direct dependencies first. Unknown targets remain visible and are omitted from update commands. No wildcard updates are generated. Core companion packages are synchronized only when they are already on the same numeric release as core and the reported core-package targets agree. If they disagree, investigate rather than forcing a group update. The commands are suggestions, not a solved upgrade plan. Rerun the audit after each update and use the newly generated recommendations rather than blindly executing the original list.

The technical report is always plain text and includes individual advisory records, current versions, per-advisory published fixes, combined package targets, parent dependencies, and lookup warnings after the summary. Use `-v` or `--verbose` to show details in the terminal; `--no-details` skips network enrichment, not either report. Without enrichment, exact version targets generally cannot be established. Terminal colors are automatic on a TTY, respect `NO_COLOR` and `TERM=dumb`, and can be overridden with `--color always` or `--color never`. No third-party styling library is required.

## Raise minimum dependency versions (optional)

Use `--bump` when you want the suggested update commands to raise eligible minimum requirements in `composer.json` as well as update `composer.lock`:

```sh
python3 drupal_security_audit.py /path/to/drupal-project --bump
# Or, with the optional project-level DDEV command:
ddev security-audit --bump
```

For example, a generated command might be:

```sh
ddev composer update drupal/core:11.1.1 drupal/core-recommended:11.1.1 --with-all-dependencies --bump-after-update
```

This uses Composer 2.8+'s native `--bump-after-update` option. After a successful update, Composer runs `bump`, which raises eligible lower bounds of root requirements to the installed versions. For example, an eligible constraint of `^11.1.0` may become `^11.1.1`. It does not add root requirements for transitive packages or rewrite all constraints to exact pins. The actual changes depend on Composer's constraint handling and the project's resolved versions.

`--bump` is opt-in and changes **recommendations only**: the audit still never executes updates, changes the manifest, or rewrites the lock file. The default recommendations omit this flag; Composer's own configuration may independently enable bumping. Version targets and update order are unchanged. Diagnostic `why` and `audit` commands are not modified. The flag can be combined with `--copy`, `-v`, and other audit options.

Bumping can also raise minimums for unrelated root requirements, including `require-dev`, not just the packages named in the update command. Review both `composer.json` and `composer.lock` after running a recommended command, then rerun the audit. To preview the update, append `--dry-run`. To preview eligible constraint changes for the currently installed packages separately, use `ddev composer bump --dry-run` (or the corresponding local Composer runner). Avoid indiscriminate bumping for reusable libraries, where narrowing supported dependency ranges may affect consumers. See [Composer bump](https://getcomposer.org/doc/03-cli.md#bump) and [Composer update](https://getcomposer.org/doc/03-cli.md#update-u-upgrade).

## Check dependency constraints before updating

Use `--check-constraints` to ask Composer to preview each generated update group, including the coordinated Drupal core packages:

```sh
python3 drupal_security_audit.py /path/to/drupal-project --check-constraints
ddev security-audit --check-constraints
```

The default remains a fast audit without solver previews. The optional mode uses Composer's exact-version partial update with `--dry-run --no-install --no-audit`, disables plugins, scripts, interaction and cache, and omits bumping. It does not intentionally modify the manifest, lock file or installed packages, or disable security blocking. It may contact package repositories and take up to `--timeout` seconds per group. Each group is simulated independently against the current lock file, not as a sequence of applied updates. Re-audit after actual changes.

A failed or unavailable preview suppresses the corresponding executable update recommendation while retaining the published security-fix candidate, root constraints where available, Composer diagnostics in the terminal and technical report, and suggested `composer why-not <package> <version> --locked` commands. The management report and QA matrix distinguish failed or unavailable previews from successful ones. A failure may reflect dependency constraints, security policy, platform requirements, network access or another operational error. A successful preview is not proof of a successful deployment. Composer plugins are disabled in previews, so real updates may behave differently. Reports can contain sensitive diagnostic data; review before sharing.

## HTML report for the boss

Open the generated HTML in any modern browser. It includes an overview, advisory counts and distribution, the same four advisory groups, every affected package and its current/recommended version, advisory names, severity and upstream links, ordered remediation, and a QA target-version matrix. It deliberately excludes the abandoned-package maintenance section and technical Composer commands. It uses inline CSS, a print stylesheet, escaped text and validated HTTP(S) links; no JavaScript, external assets, fonts, or packages are required. Print from your browser to save a PDF if desired. Reports contain potentially sensitive dependency details; review before sharing.

## Clipboard summary

`--copy` copies the plain-text portion after the main title and before `REMEDIATION` (metadata, advisories and any coverage/policy warnings). It excludes commands, report paths and detailed records. It still prints the terminal output and saves both reports. On macOS it uses `pbcopy`; on Linux it tries available `wl-copy`, `xclip`, or `xsel`; on Windows/WSL it can use `clip.exe`. The DDEV custom command runs on the host. Clipboard programs are optional and not installed by this tool. Failure to copy is nonfatal and does not change the audit exit status. Existing clipboard contents are replaced when requested.

## How it works

1. Read the manifest and lock file, including dev dependencies; verify `drupal/core` is locked.
2. If using DDEV, verify the project is running using `ddev describe -j`. Invoke `composer audit --locked --format=json` (with plugins, scripts, interaction, and cache disabled). Composer handles repository lookup and version constraints. Audit nonzero exit codes may be normal findings; the JSON is validated.
3. Include ignored advisories when Composer returns them, deduplicate by package/advisory identity, and associate findings with locked versions.
4. When a Drupal, GHSA, or CVE advisory ID is identifiable, retrieve its OSV record from `https://api.osv.dev/v1/vulns/<ID>` for descriptions and fixed-version boundaries. Enrichment is optional and best-effort, with a per-request timeout and an in-memory cache. If a GHSA lookup fails, try its CVE in OSV when available, then the public GitHub advisory API. Reviewed GitHub fallback can additionally supply explicit first-patched versions and numeric comparison ranges for the matching Composer package. Failed enrichment does not hide a finding.
5. For each package, match applicable published fixed versions to the installed stable numeric version. Combine all returned advisories, select the lowest published same-major candidate at or above the applicable fixes that is outside every interpreted affected range, and preserve per-advisory boundaries in the detailed report. Missing, conflicting, unsupported or cross-major targets are marked for review. Never infer a fixed release solely from the upper bound of Composer's affected-version constraint.
6. Generate ordered exact-version candidate update and dependency investigation commands, print a terminal summary, and write both reports. Optionally copy the summary to the host clipboard. Never apply updates, run database commands, or install packages. Optional constraint checks run simulated updates only.

## Important limitations

- Development and prerelease versions: findings depend on the versions and advisory ranges Composer matches. The utility does not discard returned advisories for development versions, but does not calculate exact fix targets for them. If an expected advisory is absent, compare `ddev composer --no-interaction --no-plugins --no-scripts --no-cache audit --locked --format=json` against the report and review the upstream advisory's affected versions and locked source reference.
- The scan is of Composer's **lock file**, not deployed or enabled code. It includes disabled modules and dev dependencies; manually installed code, custom code, and site configuration are not audited. A module may have several submodules but is identified by its Composer project name.
- Advisory coverage depends on configured repositories, availability, Composer policy, and upstream data. The tool warns when Drupal's repository is not explicitly listed, when known audit diagnostics indicate incomplete coverage, or when Composer returns ignored advisories. It cannot detect every missing repository or policy suppression. No findings does not mean the project is secure. End-of-life versions, PSAs, custom vulnerabilities, and unsupported-project notices without a matching Composer advisory may require separate review.
- Generated commands are candidates, not proof of remediation. Composer may be constrained to a vulnerable release; some advisories require removal, configuration changes, or a major upgrade. Read the upstream solution, preview, review the lock diff, run normal database updates and tests, then audit again. `--with-all-dependencies` can update additional dependencies.
- Core-managed packages may remain constrained by `drupal/core-recommended` or another parent even if the explicit Symfony or targeted third-party command is valid. If updates cannot resolve a finding, inspect parent constraints with `composer why <package>` and, for a known fixed release, `composer why-not <package> <version>` (use the appropriate DDEV or local runner). A core update or a deliberate constraint change may be needed even when core has no advisory of its own. Abandoned-package `why` commands are diagnostic only; do not remove a required package without reviewing its parents. The tool never relaxes Composer security policy.
- OSV may lag behind Drupal, omit records, or publish multiple branches. Version matching handles simple numeric stable releases (`major.minor.patch`), OSV ecosystem/semver events and reviewed GitHub explicit numeric comparisons, not general Composer constraint syntax. The combined target is a candidate covering the returned, interpretable advisories, not a solver result or guarantee of fixing all vulnerabilities. No automatic major-version changes, inferred fixed versions, or wildcard commands are suggested. Prereleases, unsupported ranges, missing records and incompatible published fixes may have no established target. The detailed report still lists each advisory and any known fix. No HTML scraping or RSS time window is used.
- Composer may transmit package names/versions to configured repositories during the audit; OSV and GitHub lookups send advisory IDs. Reports contain project paths and dependency details and may include Composer diagnostics; inspect before sharing and avoid committing them unintentionally.
- The current tests use synthetic/mocked Composer and OSV responses. Live Composer/DDEV and live network integration have not been verified in the development environment. An external test of v0.1.1 against a Drupal project successfully returned advisory data, but many OSV lookups returned 404. The first external test encountered non-JSON DDEV startup output. Version 0.1.6 adds a readiness check tested with mocked DDEV responses; live preflight behavior still needs verification. Version 0.1.4 report generation, version selection and clipboard integration are tested with synthetic fixtures and mocked subprocesses; live validation of the new targets and native clipboard behavior is still pending. GitHub fallback is subject to rate limits and may also return unavailable records. The v0.1.5 bump option is covered by command-generation and mocked CLI regression tests; actual Composer bump execution is not tested by this utility. Dependency labels reflect explicit manifest and lock-file require edges, not a full Composer solver or remediation prediction. Test on a disposable project before using in CI.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No matching findings and no detected coverage errors |
| 1 | Advisory or other Composer policy finding, including ignored advisories returned by Composer |
| 2 | Operational failure or detected incomplete coverage; a report is written for coverage warnings when usable JSON exists |
| 130 | Interrupted by user |

Direct Python invocation defaults to strict exit codes, as listed above. The DDEV custom command defaults to `--findings-ok`, which changes only the completed-findings exit code from 1 to 0. Use `--strict-exit-code` to restore the table behavior. Coverage or operational failures are never converted to success by this option. The flag does not change the audit results or report content.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

No testing dependencies required. The CI workflow runs the tests on multiple Python versions.

## Upstream references

- [Drupal: programmatic advisory sources](https://www.drupal.org/docs/administering-a-drupal-site/security-in-drupal/fetch-drupal-security-advisories-programmatically)
- [Drupal advisory database](https://github.com/DrupalSecurityTeam/drupal-advisory-database)
- [OSV schema](https://ossf.github.io/osv-schema/)
- [GitHub global advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories)
- [Composer audit command](https://getcomposer.org/doc/03-cli.md#audit)
- [Updating Drupal core with Composer](https://www.drupal.org/docs/updating-drupal/updating-drupal-core-via-composer)
- [Updating modules and themes with Composer](https://www.drupal.org/docs/updating-drupal/updating-modules-and-themes-using-composer)
- [DDEV command reference](https://docs.ddev.com/en/stable/users/usage/commands/)
- [DDEV custom commands](https://docs.ddev.com/en/stable/users/extend/custom-commands/)

## Development provenance

This project was developed through context-informed delegation and iterative human–AI collaboration. See [development provenance](docs/provenance/README.md) for the local record-keeping convention.

## License

Released under the [MIT License](LICENSE).
