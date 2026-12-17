# Development and testing

[Back to README](../README.md) · [Architecture and limitations](architecture.md)

## Tests

```sh
python3 -m unittest discover -s tests -v
```

No testing dependencies required. The CI workflow runs the tests on multiple Python versions.

## Validation coverage

The current tests use synthetic/mocked Composer and OSV responses. Live Composer/DDEV and live network integration have not been verified in the development environment. An external test of v0.1.1 against a Drupal project successfully returned advisory data, but many OSV lookups returned 404. The first external test encountered non-JSON DDEV startup output. Version 0.1.6 adds a readiness check tested with mocked DDEV responses; live preflight behavior still needs verification. Version 0.1.4 report generation, version selection and clipboard integration are tested with synthetic fixtures and mocked subprocesses; live validation of the new targets and native clipboard behavior is still pending. GitHub fallback is subject to rate limits and may also return unavailable records. The v0.1.5 bump option is covered by command-generation and mocked CLI regression tests; actual Composer bump execution is not tested by this utility. Dependency labels reflect explicit manifest and lock-file require edges, not a full Composer solver or remediation prediction. Test on a disposable project before using in CI.

The v0.1.8 changes also include mocked constraint-preview and exit-code tests and a local installer regression test using a temporary Git repository. The tool has been exercised in external Drupal projects, but live coverage is not comprehensive. A reported missing core advisory on a development release remains unresolved; do not treat a clean audit as conclusive.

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

This project was developed through context-informed delegation and iterative human–AI collaboration. See [development provenance](provenance/README.md) for the local record-keeping convention.
