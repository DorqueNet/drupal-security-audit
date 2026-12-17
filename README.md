# Drupal Security Audit CLI

*A DorqueNet tool.*

A read-only security auditing utility for Composer-managed Drupal projects. Generates targeted remediation commands, detailed advisory reports, and printable management reports. **Version 0.1.9.**

| Terminal summary and remediation | HTML report for management and QA |
| --- | --- |
| [![Color-coded terminal audit summary and core update command](docs/screenshots/terminal.png)](docs/screenshots/terminal.png) | [![HTML security advisory report with counts, distribution and version targets](docs/screenshots/management.png)](docs/screenshots/management.png) |
*Rendered excerpts from v0.1.6 using fictional advisory records and an example project. These are not live security findings or actual update recommendations. Click either image to enlarge.*

## Requirements

- Python 3.9+ (standard library only; no pip or virtual environment).
- Composer 2.8+ on the host, local `composer.phar` with PHP, or DDEV with Composer.
- A trusted Drupal project containing `composer.json` and `composer.lock`.
- Internet access to advisory repositories; OSV and GitHub for optional enrichment.

## Quick start

```sh
git clone https://github.com/DorqueNet/drupal-security-audit.git
cd drupal-security-audit
python3 drupal_security_audit.py
```

Enter the Composer project root when prompted, or pass it as an argument:

```sh
python3 drupal_security_audit.py /path/to/project
```

DDEV is detected automatically when available; start the project before auditing.

## Optional DDEV command

From the utility checkout, install into a Drupal project that is also its Git repository root:

```sh
bash ddev/install-local /path/to/project
cd /path/to/project
ddev start
ddev security-audit
```

The installer keeps the utility and reports local through Git exclusions without editing the team's tracked `.gitignore`. See [upgrades and installation details](docs/usage.md#optional-ddev-project-command) for existing or nested projects.

## Options

| Flag | Purpose |
| --- | --- |
| `--bump` | Add Composer minimum-version bumps to suggested commands |
| `--check-constraints` | Preview update groups and report blockers |
| `--copy` | Copy the advisory summary to the clipboard |
| `-v`, `--verbose` | Show detailed advisories in the terminal |
| `--no-details` | Skip network enrichment; exact fix targets may be unavailable |
| `--output PATH` | Set the TXT destination; HTML is saved alongside |
| `--runner` | Select auto, composer or ddev |
| `--strict-exit-code` | Return 1 for findings (default for direct CLI; opt-in for DDEV) |
| `--help` | Show all options |

Options can be combined. See [usage and configuration](docs/usage.md) for details.

## Reports

Both TXT and printable HTML reports are saved in the project's `security-audit/` directory, ignored by Git by default. Existing reports are never overwritten. Custom `--output` paths bypass automatic ignore protection.

## Important considerations

- The audit reads locked dependencies, including dev dependencies, not deployed code or site configuration. No findings does not guarantee security.
- Advisory coverage depends on Composer repositories and upstream data. Development versions and missing enrichment may limit recommendations.
- The utility never applies updates or bumps. Optional constraint checks are dry runs; generated commands are candidates. Review, preview and re-audit after actual updates. Bumping can affect unrelated root requirements.
- Composer and DDEV execute trusted project tooling; reports may contain sensitive paths, dependency details and diagnostics. Keep reports outside the public web root and review before sharing.

## Documentation

- [Usage and configuration](docs/usage.md) — installation, upgrades, advanced options, output and exit codes.
- [Architecture and limitations](docs/architecture.md) — advisory sources, version matching, privacy and coverage.
- [Development and testing](docs/development.md) — tests, validation history and upstream references.

## Development provenance

This project was developed through context-informed delegation and iterative human–AI collaboration. See [development provenance](docs/provenance/README.md) for the local record-keeping convention.

## License

Released under the [MIT License](LICENSE).
