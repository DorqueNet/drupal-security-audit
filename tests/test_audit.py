import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import shutil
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


def with_fix(row, fixed, introduced='0'):
    return dict(row, osv={'affected': [{'package': {'name': row['package'], 'ecosystem': 'Packagist'},
        'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': introduced}, {'fixed': fixed}]}]}]})


def known_rows(rows, packages):
    return [with_fix(r, '.'.join(map(str, (*audit.stable_version(packages[r['package']]['version'])[:2], audit.stable_version(packages[r['package']]['version'])[2]+1)))) for r in rows]


class AuditTests(unittest.TestCase):
    def test_matches_deduplicate_and_include_ignored(self):
        rows = audit.findings(DATA, PACKAGES)
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[-1]['ignored'])
        self.assertEqual(rows[0]['package'], 'drupal/core')

    def test_development_core_advisory_is_not_filtered(self):
        packages = dict(PACKAGES, **{'drupal/core': {'version': '11.4.14-dev'}})
        rows = audit.findings({'advisories': {'drupal/core': [CORE]}}, packages)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['package'], 'drupal/core')
        self.assertIsNone(audit.fixed_version(with_fix(rows[0], '11.4.15'), '11.4.14-dev'))

    def test_default_report_directory_preserves_existing_ignore(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / '.gitignore').write_text('vendor/\n')
            directory = audit.default_report_directory(root)
            self.assertEqual(directory, root / 'security-audit')
            marker = directory / '.gitignore'
            original = marker.read_bytes()
            self.assertEqual(audit.default_report_directory(root), directory)
            self.assertEqual(marker.read_bytes(), original)
            self.assertEqual((root / '.gitignore').read_text(), 'vendor/\n')
            marker.write_text('*.txt\n')
            with self.assertRaises(audit.AuditError):
                audit.default_report_directory(root)
            self.assertEqual(marker.read_text(), '*.txt\n')

    @patch.object(audit.subprocess, 'run')
    def test_constraint_previews_group_core_and_keep_only_successes(self, run):
        rows = known_rows(audit.findings(DATA, PACKAGES), PACKAGES)
        plans = audit.commands(rows, PACKAGES, ['ddev', 'composer'], bump=True)
        run.side_effect = [
            subprocess.CompletedProcess([], 2, '', 'Root composer.json requires core ~11.0.0'),
            subprocess.CompletedProcess([], 0, '', 'Lock file operations'),
            subprocess.TimeoutExpired('composer', 10),
        ]
        with contextlib.redirect_stdout(io.StringIO()):
            accepted, checks = audit.check_update_plans(Path('.'), ['ddev', 'composer'], plans, 10)
        self.assertEqual(accepted, [plans[1]])
        self.assertEqual(checks['drupal/core'][0], 'Preview failed')
        self.assertEqual(checks['drupal/core-recommended'][0], 'Preview failed')
        self.assertEqual(checks['vendor/library'][0], 'Preview unavailable')
        self.assertIn('Root composer.json', checks['drupal/core'][2])
        for call in run.call_args_list:
            args = call.args[0]
            self.assertIn('--dry-run', args)
            self.assertIn('--no-install', args)
            self.assertIn('--no-plugins', args)
            self.assertIn('--no-scripts', args)
            self.assertNotIn('--bump-after-update', args)
        self.assertIn('drupal/core-recommended:11.1.1', run.call_args_list[0].args[0])
        targets = audit.combined_targets(rows, PACKAGES)
        summary, _ = audit.report_sections(Path('.'), PACKAGES, rows, accepted, DATA,
            ['ddev', 'composer', 'audit'], 1, '', [], [], True, ['ddev', 'composer'],
            targets=targets, checks=checks)
        self.assertIn('published fix; preview failed', summary)
        self.assertIn('why-not drupal/core 11.1.1 --locked', summary)
        self.assertIn('Root composer.json', summary)
        self.assertNotIn(plans[0][2] + '\n', summary)
        html = audit.html_report('Demo', datetime.now(), PACKAGES, rows, targets, [], checks=checks)
        self.assertIn('published fix; preview failed', html)
        self.assertIn('dependency investigation', html)

    def test_empty_php_array(self):
        self.assertEqual(audit.findings({'advisories': []}, PACKAGES), [])
        self.assertEqual(audit.findings({'advisories': {}}, PACKAGES), [])

    def test_unrecognized_package_rejected(self):
        with self.assertRaises(audit.AuditError):
            audit.findings({'advisories': {'bad/package': [CORE]}}, PACKAGES)

    def test_commands_group_locked_core_and_include_third_party(self):
        plans = audit.commands(known_rows(audit.findings(DATA, PACKAGES), PACKAGES), PACKAGES, ['ddev', 'composer'])
        self.assertEqual(len(plans), 3)
        self.assertIn('drupal/core-dev', plans[0][1])
        self.assertNotIn('drupal/core-project-message', plans[0][1])
        self.assertTrue(plans[0][1].endswith('--dry-run'))
        self.assertEqual(plans[1][2], 'ddev composer update drupal/example:1.0.1 --with-all-dependencies')
        self.assertEqual(plans[2][2], 'ddev composer update vendor/library:2.0.1 --with-all-dependencies')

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
            self.assertFalse((root / 'security-audit').exists())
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

    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['ddev', 'composer'])
    def test_findings_ok_only_changes_completed_findings(self, runner, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            (root / 'composer.lock').write_text(json.dumps({'packages': [
                dict(v, name=k) for k, v in PACKAGES.items()]}))
            args = [str(root), '--no-details', '--findings-ok']
            run.return_value = (DATA, 1, '', ['ddev', 'composer', 'audit'])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(audit.main(args), 0)
            self.assertIn('findings detected', out.getvalue())
            self.assertIn('Exit 0 in findings-ok mode', out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main(args + ['--strict-exit-code']), 1)
                run.return_value = ({'advisories': [], 'unreachable-repositories': ['example']},
                                    0, '', ['ddev', 'composer', 'audit'])
                self.assertEqual(audit.main(args), 2)
            run.side_effect = audit.AuditError('mock failure')
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(args), 2)

    @unittest.skipUnless(shutil.which('git') and shutil.which('bash'), 'Git and Bash required')
    def test_local_ddev_install_excludes_files_without_changing_project_ignore(self):
        installer = Path(audit.__file__).resolve().parent / 'ddev/install-local'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            (root / '.ddev').mkdir()
            (root / '.ddev/config.yaml').write_text('name: example\n')
            (root / 'composer.json').write_text('{}')
            (root / 'composer.lock').write_text('{}')
            (root / '.gitignore').write_text('vendor/\n')
            command = ['bash', str(installer), str(root)]
            subprocess.run(command, check=True, capture_output=True, text=True)
            script = root / '.ddev/security-audit/drupal_security_audit.py'
            wrapper = root / '.ddev/commands/host/security-audit'
            self.assertTrue(script.is_file())
            self.assertIn('--findings-ok', wrapper.read_text())
            self.assertEqual((root / '.gitignore').read_text(), 'vendor/\n')
            for path in (script, wrapper, root / 'security-audit/report.txt'):
                subprocess.run(['git', '-C', str(root), 'check-ignore', '-q', str(path)], check=True)
            script.write_text('local copy')
            before = (root / '.git/info/exclude').read_bytes()
            subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(script.read_text(), 'local copy')
            self.assertEqual((root / '.git/info/exclude').read_bytes(), before)
            subprocess.run(['git', '-C', str(root), 'add', '-f', str(script)], check=True)
            failed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(failed.returncode, 2)
            self.assertIn('Already tracked', failed.stderr)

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
                    'ABANDONED PACKAGES (1)', 'COMPOSER DIAGNOSTICS', 'REMEDIATION', 'REPORT\n', 'DETAILED ADVISORIES']
        offsets = [text.index(h) for h in headings]
        self.assertEqual(offsets, sorted(offsets))
        self.assertNotIn('\nVALIDATION\n', text)
        self.assertNotIn('  [ ] Run project tests.', text)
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
        rows = known_rows(rows, PACKAGES)
        plans = audit.commands(rows, PACKAGES, ['ddev', 'composer'])
        summary, detailed = audit.report_sections(Path('.'), PACKAGES, rows, plans, DATA,
            ['ddev', 'composer', 'audit'], 1, '', [], ['Synthetic lookup failed'], True, ['ddev', 'composer'])
        block = summary.split('REMEDIATION\n')[1].split('REPORT\n')[0]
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
        rows = [with_fix({'package': 'vendor/library', 'advisoryId': 'TEST-LIB'}, '2.0.1')]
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
        rows = known_rows(rows, packages)
        plans = audit.commands(rows, packages, runner, manifest)
        self.assertEqual([p[0] for p in plans], ['Drupal core', 'drupal/example', 'Symfony', 'Other packages', 'Other packages'])
        self.assertEqual(plans[2][2], "ddev composer update symfony/cache:1.0.1 --with-all-dependencies")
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
            self.assertIn(f'By Drupal Security Audit v{audit.VERSION} — a DorqueNet tool', text)
            self.assertIn(str(output), text)
            self.assertIn(audit.README_NOTICE, text)
            self.assertNotIn('\x1b', text)
            self.assertIn('\x1b[35;1m', stdout.getvalue())
            self.assertNotIn('DETAILED ADVISORIES', stdout.getvalue())


    def test_combined_fixes_skip_later_affected_interval(self):
        name = 'vendor/library'
        a = with_fix({'package': name}, '2.0.2')
        a['osv']['affected'][0]['ranges'].append({'type': 'ECOSYSTEM', 'events': [{'introduced':'2.0.3'}, {'fixed':'2.0.5'}]})
        b = with_fix({'package': name}, '2.0.3')
        self.assertEqual(audit.combined_targets([a,b], PACKAGES), {name:'2.0.5'})
        self.assertEqual(audit.combined_targets([a,b,{'package':name}], PACKAGES), {name:None})
        self.assertEqual(audit.commands([a,b,{'package':name}], PACKAGES, ['composer']), [])

    def test_cross_major_and_unfixed_targets_not_suggested(self):
        row = with_fix({'package':'vendor/library'}, '3.0.0')
        self.assertEqual(audit.combined_targets([row], PACKAGES), {'vendor/library':None})
        row['osv']['affected'][0]['ranges'][0]['events'] = [{'introduced':'0'}]
        self.assertIsNone(audit.fixed_version(row,'2.0.0'))

    def test_github_reviewed_range_support_and_wrong_package(self):
        row = {'package':'vendor/library', 'osv':{'github_vulnerabilities': [
            {'package':{'ecosystem':'composer','name':'vendor/library'},'vulnerable_version_range':'>= 2.0.0, < 2.0.4','first_patched_version':'2.0.4'},
            {'package':{'ecosystem':'composer','name':'vendor/library'},'vulnerable_version_range':'>= 3.0.0, < 3.0.1','first_patched_version':'3.0.1'}]}}
        self.assertEqual(audit.fixed_version(row,'2.0.0'),'2.0.4')
        self.assertEqual(audit.combined_targets([row],PACKAGES),{'vendor/library':'2.0.4'})
        row['osv']['github_vulnerabilities'][0]['vulnerable_version_range']='^2.0'
        self.assertIsNone(audit.fixed_version(row,'2.0.0'))
        row['package']='vendor/unrelated'
        self.assertIsNone(audit.fixed_version(row,'2.0.0'))

    def test_core_commands_synchronize_only_same_release(self):
        packages = dict(PACKAGES, **{'drupal/core-dev':{'version':'11.0.0'}})
        row = with_fix({'package':'drupal/core'}, '11.1.2')
        plan = audit.commands([row], packages, ['ddev','composer'])[0][2]
        self.assertIn('drupal/core:11.1.2', plan)
        self.assertIn('drupal/core-recommended:11.1.2', plan)
        self.assertNotIn('drupal/core-dev', plan)
        self.assertNotIn('*',plan)

    def test_html_content_safe_and_complete(self):
        rows = known_rows(audit.findings(DATA, PACKAGES), PACKAGES)
        rows[-1]['title'] = '<script>alert(1)</script>'
        rows[-1]['link'] = 'javascript:alert(1)'
        targets = audit.combined_targets(rows, PACKAGES)
        rendered = audit.html_report('<Bear & friends>', datetime(2026,12,16,tzinfo=timezone.utc), PACKAGES, rows, targets, [])
        self.assertIn('<h1>Security Advisory Report</h1><h2>&lt;Bear &amp; friends&gt;</h2>',rendered)
        self.assertIn('Target versions for QA',rendered)
        self.assertIn('11.1.1',rendered)
        self.assertIn('SA-CORE-2099-001',rendered)
        self.assertIn('https://www.drupal.org/sa-core-2099-001',rendered)
        self.assertNotIn('<script>',rendered)
        self.assertNotIn('href="javascript:',rendered)
        self.assertIn('@media print',rendered)
        self.assertIn('border-bottom:2px solid var(--purple)',rendered)
        self.assertNotIn('Report version 1',rendered)
        self.assertIn('Generated by Drupal Security Audit v'+audit.VERSION+' — a DorqueNet tool',rendered)
        self.assertIn('<br><a href="'+audit.DOC_URL+'">'+audit.DOC_URL+'</a>',rendered)
        self.assertNotIn('Abandoned packages',rendered)
        self.assertIn(audit.DOC_URL,rendered)

    def test_project_name_and_collision(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'.ddev').mkdir()
            (root/'.ddev/config.yaml').write_text('name: "Beargoyles" # example\n')
            self.assertEqual(audit.project_name(root),'Beargoyles')
            date = datetime(2026,12,16,tzinfo=timezone.utc)
            first = audit.boss_path(root,'Beargoyles',date)
            self.assertEqual(first.name,'Beargoyles Detailed advisory report for the boss - 2026-12-16.html')
            first.touch()
            self.assertTrue(audit.boss_path(root,'Beargoyles',date).name.endswith(' (2).html'))

    @patch.object(audit, 'copy_to_clipboard', return_value=True)
    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['composer'])
    def test_cli_html_copy_and_text_footer(self, runner, run, copy):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'composer.json').write_text(json.dumps(MANIFEST))
            (root/'composer.lock').write_text(json.dumps({'packages':[dict(v,name=k) for k,v in PACKAGES.items()]}))
            run.return_value=(DATA,1,'',['composer','audit'])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(audit.main([str(root),'--no-details','--copy','--color','always']),1)
            html_files=list((root / 'security-audit').glob('*.html'))
            self.assertEqual(len(html_files),1)
            self.assertEqual(list(root.glob('*.html')), [])
            self.assertEqual(list(root.glob('*.txt')), [])
            self.assertEqual((root / 'security-audit' / '.gitignore').read_text().splitlines()[-1], '*')
            self.assertFalse((root / '.gitignore').exists())
            text=next((root / 'security-audit').glob('*.txt')).read_text()
            self.assertIn(str(html_files[0]),text)
            self.assertTrue(text.endswith(audit.DOC_URL+'\n'+audit.FRAME+'\n'))
            copied=copy.call_args.args[0]
            self.assertTrue(copied.startswith('Report generated:'))
            self.assertIn('ABANDONED PACKAGES',copied)
            self.assertNotIn('REMEDIATION',copied)
            self.assertNotIn('DETAILED ADVISORIES',copied)
            self.assertNotIn('\x1b',copied)
            self.assertIn('Advisory summary copied',out.getvalue())

    @patch.object(audit.subprocess, 'run')
    @patch.object(audit.shutil, 'which', return_value='/usr/bin/pbcopy')
    def test_native_clipboard_and_failure(self, which, run):
        with patch.object(audit.sys,'platform','darwin'):
            run.return_value=subprocess.CompletedProcess([],0,'','')
            self.assertTrue(audit.copy_to_clipboard('hello'))
            self.assertEqual(run.call_args.args[0],['pbcopy'])
            self.assertEqual(run.call_args.kwargs['input'],'hello')
            run.return_value=subprocess.CompletedProcess([],1,'','')
            self.assertFalse(audit.copy_to_clipboard('hello'))


    def test_bump_opt_in_for_all_update_groups_and_runners(self):
        packages = dict(PACKAGES, **{'symfony/cache': {'version': '7.2.0'}})
        rows = known_rows(audit.findings(DATA, packages), packages)
        rows.append(with_fix({'package': 'symfony/cache'}, '7.2.1'))
        for runner in (['ddev', 'composer'], ['composer'], ['php', 'composer.phar']):
            with self.subTest(runner=runner):
                default = audit.commands(rows, packages, runner)
                bumped = audit.commands(rows, packages, runner, bump=True)
                self.assertEqual(len(default), 4)
                self.assertEqual(len(bumped), len(default))
                for (label, preview, update), (new_label, new_preview, new_update) in zip(default, bumped):
                    self.assertEqual(label, new_label)
                    self.assertNotIn('--bump-after-update', update)
                    self.assertEqual(new_update, update + ' --bump-after-update')
                    self.assertEqual(new_preview, new_update + ' --dry-run')

    def test_bump_does_not_generate_commands_for_unknown_targets(self):
        rows = [{'package': 'drupal/core'}, {'package': 'vendor/library'}]
        self.assertEqual(audit.commands(rows, PACKAGES, ['composer'], bump=True), [])
        self.assertEqual(audit.commands([], PACKAGES, ['composer'], bump=True), [])

    @patch.object(audit, 'copy_to_clipboard', return_value=True)
    @patch.object(audit, 'enrich')
    @patch.object(audit, 'run_audit')
    @patch.object(audit, 'select_runner', return_value=['ddev', 'composer'])
    def test_bump_cli_reports_read_only_and_copy(self, runner, run, enrich, copy):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / 'composer.json'
            lock = root / 'composer.lock'
            manifest.write_text(json.dumps(MANIFEST))
            lock.write_text(json.dumps({'packages': [dict(v, name=k) for k,v in PACKAGES.items()]}))
            before = (manifest.read_bytes(), lock.read_bytes())
            run.return_value = (dict(DATA, abandoned={'vendor/old': None}), 1, '', ['ddev', 'composer', 'audit'])
            def enrich_rows(rows, timeout, enabled):
                rows[:] = known_rows(rows, PACKAGES)
                return []
            enrich.side_effect = enrich_rows
            with contextlib.redirect_stdout(io.StringIO()) as out:
                result = audit.main([str(root), '--bump', '--copy', '--color', 'never'])
            self.assertEqual(result, 1)
            run.assert_called_once()
            self.assertEqual((manifest.read_bytes(), lock.read_bytes()), before)
            text = next((root / 'security-audit').glob('*.txt')).read_text()
            boss = next((root / 'security-audit').glob('*.html')).read_text()
            for report in (text, out.getvalue()):
                self.assertIn('Bump enabled:', report)
                self.assertNotIn('\nVALIDATION\n', report)
                self.assertNotIn('  [ ] Review composer.json and composer.lock changes.', report)
                updates = [line for line in report.splitlines() if line.startswith('ddev composer update ')]
                self.assertEqual(len(updates), 3)
                self.assertTrue(all(line.endswith('--bump-after-update') for line in updates))
                self.assertIn('ddev composer why vendor/old\n', report)
                self.assertIn('ddev composer audit --locked\n', report)
            self.assertIn('raise eligible minimum software version requirements', boss)
            self.assertNotIn('--bump-after-update', boss)
            self.assertNotIn('--bump-after-update', copy.call_args.args[0])

    def test_bump_abandoned_only_report_has_no_update_notice(self):
        runner = ['composer']
        summary, _ = audit.report_sections(Path('.'), PACKAGES, [], [],
            {'abandoned': {'vendor/old': None}}, runner, 1, '', [], [], False, runner, bump=True)
        self.assertIn('composer why vendor/old', summary)
        self.assertNotIn('Bump enabled', summary)
        self.assertNotIn('--bump-after-update', summary)


class DdevPreflightTests(unittest.TestCase):
    @patch.object(audit.subprocess, 'run')
    def test_running_project_proceeds_to_composer(self, run):
        root = Path('/tmp/example project')
        run.side_effect = [
            subprocess.CompletedProcess([], 0, json.dumps({'raw': {'status': 'running'}}), ''),
            subprocess.CompletedProcess([], 1, json.dumps(DATA), '')]
        data, code, _, cmd = audit.run_audit(root, ['ddev', 'composer'], 180)
        self.assertEqual(data, DATA)
        self.assertEqual(code, 1)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0], ['ddev', 'describe', '-j'])
        self.assertEqual(run.call_args_list[0].kwargs['cwd'], root)
        self.assertEqual(run.call_args_list[0].kwargs['timeout'], 30)
        self.assertEqual(run.call_args_list[1].args[0], cmd)

    @patch.object(audit.subprocess, 'run')
    def test_nonrunning_projects_never_invoke_composer(self, run):
        for status in ('stopped', 'paused', 'starting', 'unhealthy', 'unexpected'):
            with self.subTest(status=status):
                run.reset_mock()
                run.return_value = subprocess.CompletedProcess([], 0, json.dumps({'raw': {'status': status}}), '')
                with self.assertRaisesRegex(audit.AuditError, 'ddev start') as err:
                    audit.run_audit(Path('/tmp/example project'), ['ddev', 'composer'], 10)
                self.assertIn(status, str(err.exception))
                self.assertIn("cd '/tmp/example project'", str(err.exception))
                run.assert_called_once()

    @patch.object(audit.subprocess, 'run')
    def test_invalid_status_fails_closed(self, run):
        for stdout in ('not JSON', '[]', '{}', '{"raw": []}', '{"raw": {"status": null}}'):
            with self.subTest(stdout=stdout):
                run.reset_mock()
                run.return_value = subprocess.CompletedProcess([], 0, stdout, '')
                with self.assertRaisesRegex(audit.AuditError, 'Could not read DDEV project status'):
                    audit.run_audit(Path('.'), ['ddev', 'composer'], 10)
                run.assert_called_once()

    @patch.object(audit.subprocess, 'run')
    def test_status_command_failure_and_timeout(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, '', 'Docker not running')
        with self.assertRaisesRegex(audit.AuditError, 'Ensure Docker is running'):
            audit.run_audit(Path('.'), ['ddev', 'composer'], 10)
        run.assert_called_once()
        for exc in (OSError('missing'), subprocess.TimeoutExpired('ddev', 10)):
            run.reset_mock()
            run.side_effect = exc
            with self.assertRaisesRegex(audit.AuditError, 'Could not check DDEV status'):
                audit.run_audit(Path('.'), ['ddev', 'composer'], 10)
            run.assert_called_once()

    @patch.object(audit.subprocess, 'run')
    @patch.object(audit.shutil, 'which', return_value='/usr/bin/ddev')
    def test_stopped_ddev_cli_no_reports(self, which, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / '.ddev').mkdir()
            (root / '.ddev/config.yaml').write_text('name: example\n')
            (root / 'composer.json').write_text(json.dumps(MANIFEST))
            (root / 'composer.lock').write_text(json.dumps({'packages': [{'name': 'drupal/core', 'version': '11.1.0'}]}))
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps({'raw': {'status': 'stopped'}}), '')
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(audit.main([str(root), '--no-details']), 2)
            self.assertIn('ddev start', err.getvalue())
            self.assertIn(audit.DOC_URL, err.getvalue())
            self.assertEqual(list((root / 'security-audit').glob('*.txt')), [])
            self.assertEqual(list((root / 'security-audit').glob('*.html')), [])
            self.assertFalse((root / 'security-audit').exists())
            run.assert_called_once()

    @patch.object(audit.subprocess, 'run')
    def test_local_composer_skips_preflight(self, run):
        for runner in (['composer'], ['php', 'composer.phar']):
            run.reset_mock()
            run.return_value = subprocess.CompletedProcess([], 0, '{"advisories": []}', '')
            audit.run_audit(Path('.'), runner, 10)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:len(runner)], runner)


if __name__ == '__main__':
    unittest.main()
