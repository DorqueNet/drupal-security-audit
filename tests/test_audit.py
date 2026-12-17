import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import drupal_security_audit as audit


PACKAGES = {
    'drupal/core': {'version': '11.1.0', 'type': 'drupal-core', 'dev': False},
    'drupal/core-recommended': {'version': '11.1.0', 'dev': False},
    'drupal/core-composer-scaffold': {'version': '11.1.0', 'dev': False},
    'drupal/core-dev': {'version': '11.1.0', 'dev': True},
    'drupal/example': {'version': '1.0.0', 'type': 'drupal-module', 'dev': False},
    'vendor/library': {'version': '2.0.0', 'dev': False},
}
# Synthetic data: no claim that these versions have actual vulnerabilities.
CORE = {'advisoryId': 'TEST-CORE', 'title': 'Example core issue',
        'link': 'https://www.drupal.org/sa-core-2099-001', 'affectedVersions': '<11.1.1'}
CONTRIB = {'advisoryId': 'TEST-CONTRIB', 'title': 'Example module issue',
           'link': 'https://www.drupal.org/sa-contrib-2099-0001', 'affectedVersions': '<1.0.1'}
DATA = {'advisories': {'drupal/core': [CORE], 'drupal/example': [CONTRIB, CONTRIB]},
        'ignored-advisories': {'vendor/library': [{'advisoryId': 'TEST-LIB'}]}, 'abandoned': []}
MANIFEST = {'repositories': [{'type': 'composer', 'url': 'https://packages.drupal.org/8'}]}


class AuditTests(unittest.TestCase):
    def test_matches_deduplicate_and_include_ignored(self):
        rows = audit.findings(DATA, PACKAGES)
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[-1]['ignored'])
        self.assertEqual(rows[0]['package'], 'drupal/core')

    def test_empty_php_array(self):
        self.assertEqual(audit.findings({'advisories': []}, PACKAGES), [])
        self.assertEqual(audit.findings({'advisories': {}}, PACKAGES), [])

    def test_unrecognized_package_rejected(self):
        with self.assertRaises(audit.AuditError):
            audit.findings({'advisories': {'bad/package': [CORE]}}, PACKAGES)

    def test_commands_group_locked_core_and_include_third_party(self):
        plans = audit.commands(audit.findings(DATA, PACKAGES), PACKAGES, ['ddev', 'composer'])
        self.assertEqual(len(plans), 3)
        self.assertIn('drupal/core-dev', plans[0][1])
        self.assertNotIn('drupal/core-project-message', plans[0][1])
        self.assertTrue(plans[0][1].endswith('--dry-run'))
        self.assertEqual(plans[1][2], 'ddev composer update drupal/example --with-all-dependencies')
        self.assertEqual(plans[2][2], 'ddev composer update vendor/library --with-all-dependencies')

    def test_osv_id_preserves_padding(self):
        self.assertEqual(audit.drupal_id(CONTRIB), 'DRUPAL-CONTRIB-2099-0001')
        self.assertIsNone(audit.drupal_id({'advisoryId': 'PKSA-abc'}))

    @patch.object(audit, 'fetch_details')
    def test_enrichment_failure_preserves_findings(self, fetch):
        fetch.side_effect = OSError('network error')
        rows = audit.findings(DATA, PACKAGES)
        self.assertEqual(len(audit.enrich(rows, 1)), 2)
        self.assertEqual(len(rows), 3)

    @patch.object(audit, 'fetch_details')
    def test_enrichment_cached(self, fetch):
        fetch.return_value = {'details': 'Synthetic description'}
        rows = [dict(CONTRIB), dict(CONTRIB)]
        self.assertEqual(audit.enrich(rows, 1), [])
        fetch.assert_called_once()

    @patch.object(audit.subprocess, 'run')
    def test_nonzero_with_advisories_is_valid(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, json.dumps(DATA), '')
        data, code, _, cmd = audit.run_audit(Path('.'), ['composer'], 10)
        self.assertEqual(code, 1)
        self.assertEqual(data, DATA)
        self.assertIn('--locked', cmd)
        self.assertIn('--no-plugins', cmd)
        self.assertIn('--no-scripts', cmd)

    @patch.object(audit.subprocess, 'run')
    def test_no_json_or_disabled_audit_rejected(self, run):
        for stdout in ('not JSON', '{"abandoned": []}'):
            run.return_value = subprocess.CompletedProcess([], 1, stdout, 'failed')
            with self.assertRaises(audit.AuditError):
                audit.run_audit(Path('.'), ['composer'], 10)

    def test_coverage_warnings(self):
        warnings = audit.scope_warnings({}, {'unreachable-repositories': ['example']}, 0, '', [])
        self.assertEqual(len(warnings), 2)

    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['composer'])
    def test_cli_writes_report_without_changing_lock(self, runner, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            lock = json.dumps({'packages': [dict(v, name=k) for k, v in PACKAGES.items()]})
            (root / 'composer.lock').write_text(lock)
            output = root / 'report.txt'
            run.return_value = (DATA, 1, '', ['composer', 'audit'])
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                status = audit.main([str(root), '--no-details', '--output', str(output)])
                self.assertEqual(status, 1)
                self.assertEqual(audit.main([str(root), '--no-details', '--output', str(output)]), 2)
            self.assertIn('SA-CONTRIB-2099-0001', output.read_text())
            self.assertEqual((root / 'composer.lock').read_text(), lock)

    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['composer'])
    def test_cli_clean_and_incomplete_exit(self, runner, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            (root / 'composer.lock').write_text(json.dumps({'packages': [{'name': 'drupal/core', 'version': '11.1.0'}]}))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                run.return_value = ({'advisories': []}, 0, '', ['composer', 'audit'])
                self.assertEqual(audit.main([str(root), '--no-details']), 0)
                run.return_value = ({'advisories': [], 'unreachable-repositories': ['example']}, 0, '', ['composer', 'audit'])
                self.assertEqual(audit.main([str(root), '--no-details']), 2)

    def test_wrong_project(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(audit.AuditError):
                audit.load_project(Path(temp))

    def test_control_characters_removed(self):
        self.assertEqual(audit.clean('a\x1b[2J\x00b'), 'ab')

    def test_drupal_summary_prefers_native_risk_and_title(self):
        row = dict(CONTRIB, package='drupal/example', severity='high',
                   title='Example Module - Moderately critical - Access bypass - SA-CONTRIB-2099-0001')
        self.assertEqual(audit.advisory_label(row)[:3],
                         ('Example Module', 'SA-CONTRIB-2099-0001', 'Moderately critical'))
        row['title'] = 'Example issue'
        self.assertIn('Composer rating', audit.advisory_label(row)[2])
        row.pop('severity')
        self.assertEqual(audit.advisory_label(row)[2], 'Not provided')

    def test_fixed_version_matches_package_and_branch(self):
        def ranges(low, high):
            return {'type': 'ECOSYSTEM', 'events': [{'introduced': low}, {'fixed': high}]}
        row = dict(CORE, package='drupal/core', osv={'affected': [
            {'package': {'name': 'drupal/core', 'ecosystem': 'Packagist'},
             'ranges': [ranges('10.0.0', '10.6.24'), ranges('11.0.0', '11.4.15'), ranges('11.5.0', '11.5.1')]},
            {'package': {'name': 'vendor/other', 'ecosystem': 'Packagist'},
             'ranges': [ranges('0', '99.0.0')]}]})
        self.assertEqual(audit.fixed_version(row, '11.4.14'), '11.4.15')
        self.assertEqual(audit.fixed_version(row, '10.6.23'), '10.6.24')
        self.assertIsNone(audit.fixed_version(row, '11.4.15'))
        self.assertIsNone(audit.fixed_version(row, '11.4.0-rc1'))
        self.assertIsNone(audit.fixed_version(row, 'dev-main'))
        row['package'] = 'drupal/unrelated'
        self.assertIsNone(audit.fixed_version(row, '11.4.14'))

    def test_missing_fixed_version_does_not_guess_from_constraint(self):
        row = dict(CORE, package='drupal/core')
        self.assertIsNone(audit.fixed_version(row, '11.1.0'))

    def test_third_party_osv_id(self):
        self.assertEqual(audit.osv_id({'link': 'https://github.com/advisories/GHSA-abcd-efgh-ijkl', 'cve': 'CVE-2099-1234'}), 'GHSA-abcd-efgh-ijkl')
        self.assertEqual(audit.osv_id({'cve': 'CVE-2099-1234'}), 'CVE-2099-1234')

    def test_report_section_order_and_single_timestamp(self):
        rows = audit.findings(DATA, PACKAGES)
        audit.enrich(rows, 1, False)
        plans = audit.commands(rows, PACKAGES, ['composer'])
        text = audit.report(Path('.'), PACKAGES, rows, plans, dict(DATA, abandoned={'vendor/old': None}),
                            ['composer', 'audit'], 1, '\x1b[31mexample\x1b[0m', [], [], False, ['composer'])
        headings = ['ADVISORIES\n', 'CORE (1)', 'CONTRIB (1)', 'SYMFONY (0)', 'OTHER PACKAGES (1)',
                    'ABANDONED PACKAGES (1)', 'COMPOSER DIAGNOSTICS', 'REMEDIATION', 'VALIDATION', 'REPORT\n', 'DETAILED ADVISORIES']
        offsets = [text.index(h) for h in headings]
        self.assertEqual(offsets, sorted(offsets))
        self.assertEqual(text.count('Report generated:'), 1)
        self.assertIn('CORE (1)', text)
        self.assertIn('CONTRIB (1)', text)
        self.assertIn('Third-party dependency: yes', text)
        self.assertNotIn('[31m', text)

    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['composer'])
    def test_verbose_controls_terminal_not_file(self, runner, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            (root / 'composer.lock').write_text(json.dumps({'packages': [dict(v, name=k) for k, v in PACKAGES.items()]}))
            run.return_value = (DATA, 1, '', ['composer', 'audit'])
            for i, flag in enumerate(([], ['-v'], ['--verbose'])):
                output = root / f'report-{i}.txt'
                with contextlib.redirect_stdout(io.StringIO()) as stdout, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(audit.main([str(root), '--no-details', '--output', str(output)] + flag), 1)
                self.assertEqual('DETAILED ADVISORIES' in stdout.getvalue(), bool(flag))
                self.assertIn('DETAILED ADVISORIES', output.read_text())
                self.assertIn('ADVISORIES', stdout.getvalue())


    def test_remediation_block_and_grouped_summary(self):
        rows = audit.findings(DATA, PACKAGES)
        rows.append({'package': 'vendor/library', 'advisoryId': 'TEST-OTHER', 'severity': 'high'})
        plans = audit.commands(rows, PACKAGES, ['ddev', 'composer'])
        summary, detailed = audit.report_sections(Path('.'), PACKAGES, rows, plans, DATA,
            ['ddev', 'composer', 'audit'], 1, '', [], ['Synthetic lookup failed'], True, ['ddev', 'composer'])
        block = summary.split('REMEDIATION\n')[1].split('VALIDATION\n')[0]
        for _, preview, update in plans:
            self.assertNotIn(preview, summary)
            self.assertIn(update + '\n', block)
        self.assertIn('Append --dry-run', block)
        self.assertNotIn('ACTION ITEM', summary)
        self.assertIn('2 security advisories', summary)
        self.assertIn('vendor/library (2; 1 ignored by Composer)', summary)
        self.assertNotIn('TEST-OTHER', summary)
        self.assertIn('TEST-OTHER', detailed)
        self.assertNotIn('Synthetic lookup failed', summary)
        self.assertIn('Synthetic lookup failed', detailed)
        self.assertIn('1 description lookup warning(s)', summary)

    def test_remediation_without_drupal_updates(self):
        rows = [{'package': 'vendor/library', 'advisoryId': 'TEST-LIB'}]
        summary, _ = audit.report_sections(Path('.'), PACKAGES, rows, audit.commands(rows, PACKAGES, ['composer']), DATA,
            ['composer', 'audit'], 1, '', [], [], False, ['composer'])
        self.assertIn('01 — Other packages', summary)
        self.assertIn('composer update vendor/library', summary)

    def test_expected_ddev_diagnostic_only_is_suppressed(self):
        cmd = ['ddev', 'composer', '--no-interaction', 'audit', '--locked', '--format=json']
        wrapper = 'Composer [--no-interaction audit --locked --format=json] failed, composer command failed: exit status 1. stderr='
        rows = audit.findings(DATA, PACKAGES)
        self.assertEqual(audit.audit_diagnostics(wrapper, cmd, 1, rows, DATA), '')
        self.assertEqual(audit.audit_diagnostics('Repository unreachable\n' + wrapper, cmd, 1, rows, DATA), 'Repository unreachable')
        self.assertEqual(audit.audit_diagnostics(wrapper + 'real failure', cmd, 1, rows, DATA), wrapper + 'real failure')
        self.assertEqual(audit.audit_diagnostics(wrapper, cmd, 1, [], {}), wrapper)

    @patch.object(audit, 'fetch_github_details')
    @patch.object(audit, 'fetch_details')
    def test_description_fallback_and_cache(self, osv, github):
        osv.side_effect = OSError('not found')
        github.return_value = {'details': 'GitHub description'}
        row = {'package': 'vendor/library', 'link': 'https://github.com/advisories/GHSA-abcd-efgh-ijkl', 'cve': 'CVE-2099-1234'}
        rows = [dict(row), dict(row)]
        self.assertEqual(audit.enrich(rows, 1), [])
        self.assertEqual(osv.call_count, 2)
        github.assert_called_once_with('GHSA-abcd-efgh-ijkl', 1)
        self.assertEqual(rows[0]['osv']['details'], 'GitHub description')
        self.assertIsNone(audit.fixed_version(rows[0], '1.0.0'))

    @patch.object(audit, 'fetch_github_details')
    @patch.object(audit, 'fetch_details')
    def test_all_fallbacks_fail_preserves_finding(self, osv, github):
        osv.side_effect = OSError('404')
        github.side_effect = OSError('403')
        row = {'package': 'vendor/library', 'link': 'https://github.com/advisories/GHSA-abcd-efgh-ijkl'}
        warnings = audit.enrich([row], 1)
        self.assertEqual(len(warnings), 1)
        self.assertIn('GitHub', warnings[0])
        self.assertEqual(row['osv'], {})

    def test_dependency_relationships(self):
        packages = dict(PACKAGES, **{'drupal/core-recommended': {'require': {'vendor/library': '~2.0.0'}}})
        label, parents = audit.dependency_relationships({}, packages, 'vendor/library')
        self.assertEqual(label, 'core-recommended constrained, transitive')
        self.assertEqual(parents, ['drupal/core-recommended'])
        label, _ = audit.dependency_relationships({'require-dev': {'vendor/library': '^2'}}, packages, 'vendor/library')
        self.assertEqual(label, 'direct, core-recommended constrained')
        self.assertEqual(audit.dependency_relationships({}, PACKAGES, 'vendor/library')[0], 'relationship not established')


    def test_ordered_all_package_groups_and_abandoned(self):
        packages = dict(PACKAGES, **{'symfony/cache': {'version': '1.0.0'},
                    'vendor/direct': {'version': '2.0.0'}})
        rows = audit.findings(DATA, packages) + [
            {'package': 'symfony/cache'}, {'package': 'vendor/direct'}]
        manifest = {'require': {'vendor/direct': '^2'}}
        runner = ['ddev', 'composer']
        plans = audit.commands(rows, packages, runner, manifest)
        self.assertEqual([p[0] for p in plans], ['Drupal core', 'drupal/example', 'Symfony', 'Other packages', 'Other packages'])
        self.assertEqual(plans[2][2], "ddev composer update 'symfony/*' --with-all-dependencies")
        self.assertIn('vendor/direct', plans[3][2])
        summary, _ = audit.report_sections(Path('.'), packages, rows, plans,
            dict(DATA, abandoned={'vendor/old': None}), runner, 1, '', [], [], False, runner, manifest)
        headings = ['01 — Drupal core', '02 — Drupal contrib', '03 — Symfony', '04 — Other packages', '05 — Abandoned packages']
        self.assertEqual(sorted(summary.index(h) for h in headings), [summary.index(h) for h in headings])
        self.assertIn('ddev composer why vendor/old', summary)
        for _, _, command in plans:
            self.assertEqual(summary.count(command), 1)
        self.assertIn('SYMFONY (1)\n  1 security advisory', summary)
        self.assertIn('OTHER PACKAGES (2)', summary)

    def test_clean_scan_no_remediation_commands(self):
        runner = ['composer']
        summary, _ = audit.report_sections(Path('.'), PACKAGES, [], [], {'advisories': []}, runner, 0, '', [], [], False, runner)
        self.assertIn('No update or investigation commands generated.', summary)
        self.assertNotIn('composer update', summary)
        self.assertIn(audit.README_NOTICE, summary)

    def test_abandoned_only_and_invalid_name(self):
        runner = ['php', 'composer.phar']
        summary, detailed = audit.report_sections(Path('.'), PACKAGES, [], [],
            {'abandoned': {'vendor/old': 'vendor/new', 'bad; command': None}}, runner, 1, '', [], [], False, runner)
        self.assertIn('01 — Abandoned packages', summary)
        self.assertIn('php composer.phar why vendor/old', summary)
        self.assertIn('suggested replacement: vendor/new', summary)
        self.assertNotIn('bad; command', summary)
        self.assertIn('bad; command', detailed)

    def test_color_boundary_and_no_color(self):
        plain = 'ADVISORIES\n  • Drupal core — SA-CORE-2099-001 — Critical\n' + audit.COMMAND_BORDER + '\ncomposer update vendor/lib\n' + audit.COMMAND_BORDER + '\n'
        colored = audit.terminal_color(plain, 'always')
        self.assertIn('\x1b[31;1mCritical', colored)
        self.assertIn('\x1b[32mcomposer update', colored)
        self.assertEqual(audit.clean(colored), plain)
        self.assertEqual(audit.terminal_color(plain, 'never'), plain)
        self.assertEqual(audit.terminal_color(plain, 'auto', io.StringIO()), plain)
        with patch.dict(os.environ, {'NO_COLOR': '1'}):
            self.assertEqual(audit.terminal_color(plain, 'auto'), plain)

    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['composer'])
    def test_branding_and_report_path_with_forced_color(self, runner, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            (root / 'composer.lock').write_text(json.dumps({'packages': [dict(v, name=k) for k, v in PACKAGES.items()]}))
            output = root / 'report.txt'
            run.return_value = (DATA, 1, '', ['composer', 'audit'])
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(audit.main([str(root), '--no-details', '--color', 'always', '--output', str(output)]), 1)
            text = output.read_text()
            self.assertIn('By Drupal Security Audit v0.1.3 — a DorqueNet tool', text)
            self.assertIn(str(output), text)
            self.assertIn(audit.README_NOTICE, text)
            self.assertNotIn('\x1b', text)
            self.assertIn('\x1b[35;1m', stdout.getvalue())
            self.assertNotIn('DETAILED ADVISORIES', stdout.getvalue())


if __name__ == '__main__':
    unittest.main()
