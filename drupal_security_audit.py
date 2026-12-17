#!/usr/bin/env python3
"""Read-only Drupal security advisory report for Composer-managed projects."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import html
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import urllib.parse

VERSION = "0.1.8"
DOC_URL = "https://github.com/DorqueNet/drupal-security-audit/blob/main/README.md"
COPY_TIP = "Tip: Use --copy to copy the advisory summary to your clipboard."
UNKNOWN = "Not established; review advisory"
RULE = "-" * 60
FRAME = "=" * 60
COMMAND_BORDER = "+" + "=" * 58 + "+"
README_NOTICE = "Please review the README to align usage and expectations:\n" + DOC_URL
SA = re.compile(r"\b(?:SA|DRUPAL)-(CORE|CONTRIB)-(\d{4})-(\d+)\b", re.I)
PACKAGE = re.compile(r"[a-z0-9_.-]+/[a-z0-9_.-]+", re.ASCII)
CORE = {"drupal/core", "drupal/core-recommended", "drupal/core-composer-scaffold",
        "drupal/core-project-message", "drupal/core-dev", "drupal/core-vendor-hardening",
        "drupal/core-strict"}


class AuditError(Exception):
    pass


def clean(value):
    """Remove terminal control characters from external text."""
    value = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', str(value))
    return ''.join(c for c in str(value) if c in '\n\t' or (c.isprintable() and c != '\x1b'))


def read_json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data
    except (OSError, ValueError) as exc:
        raise AuditError(f"Cannot read {path}: {exc}") from exc


def load_project(root):
    manifest = read_json(root / "composer.json")
    lock = read_json(root / "composer.lock")
    packages = {}
    for section in ("packages", "packages-dev"):
        rows = lock.get(section, [])
        if not isinstance(rows, list):
            raise AuditError(f"Invalid composer.lock section: {section}")
        for item in rows:
            if not isinstance(item, dict) or not PACKAGE.fullmatch(str(item.get("name", ""))) or not isinstance(item.get("version"), str):
                raise AuditError("Invalid locked package entry")
            packages[item["name"]] = dict(item, dev=section == "packages-dev")
    if "drupal/core" not in packages:
        raise AuditError("No drupal/core package in composer.lock; select a Composer-managed Drupal project root.")
    return manifest, packages


def select_runner(root, choice):
    if choice == "auto":
        choice = "ddev" if (root / ".ddev/config.yaml").is_file() and shutil.which("ddev") else "composer"
    if choice == "ddev":
        if not shutil.which("ddev"):
            raise AuditError("DDEV not found on PATH.")
        return ["ddev", "composer"]
    if (root / "composer.phar").is_file() and shutil.which("php"):
        return ["php", "composer.phar"]
    if shutil.which("composer"):
        return ["composer"]
    raise AuditError("Composer not found. Use --runner ddev or provide an existing Composer executable/local composer.phar.")


def check_ddev_running(root, timeout):
    """Check the selected project without requesting container startup."""
    instructions = (f"From the project root, run:\n  cd {shlex.quote(str(root))}\n"
                    "  ddev start\nThen rerun Drupal Security Audit.")
    try:
        proc = subprocess.run(["ddev", "describe", "-j"], cwd=root,
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError("Could not check DDEV status. Ensure Docker and DDEV are available.\n"
                         + instructions) from exc
    if proc.returncode != 0:
        raise AuditError("Could not check DDEV status. Ensure Docker is running and check `ddev describe`.\n"
                         + instructions)
    try:
        data = json.loads(proc.stdout)
        raw = data.get("raw") if isinstance(data, dict) else None
        status = raw.get("status") if isinstance(raw, dict) else None
        if not isinstance(status, str) or not status.strip():
            raise ValueError("missing project status")
    except ValueError as exc:
        raise AuditError("Could not read DDEV project status. Check `ddev describe`.\n"
                         + instructions) from exc
    if status.strip().lower() != "running":
        raise AuditError(f"DDEV project is not ready (status: {clean(status)}).\n" + instructions)


def run_audit(root, runner, timeout):
    if runner == ["ddev", "composer"]:
        check_ddev_running(root, min(timeout, 30))
    cmd = runner + ["--no-interaction", "--no-plugins", "--no-scripts", "--no-cache",
                    "audit", "--locked", "--format=json"]
    try:
        proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError(f"Could not execute Composer audit: {exc}") from exc
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise AuditError(f"Composer did not return valid JSON (exit {proc.returncode}).\n{clean(proc.stderr)[-4000:]}") from exc
    if not isinstance(data, dict) or "advisories" not in data:
        raise AuditError("Composer did not return an advisories field. Audit may be disabled or incomplete.")
    if proc.returncode not in (0, 1, 2, 3):
        raise AuditError(f"Unexpected Composer exit {proc.returncode}: {clean(proc.stderr)[-4000:]}")
    return data, proc.returncode, clean(proc.stderr).strip(), cmd


def findings(data, packages):
    result = {}
    for field in ("advisories", "ignored-advisories"):
        group = data.get(field, [])
        if group == []:
            continue
        if not isinstance(group, dict):
            raise AuditError(f"Unexpected Composer JSON schema: {field}")
        for package, entries in group.items():
            if package not in packages or not isinstance(entries, list) or not entries:
                raise AuditError(f"Unexpected audit entry: {package}")
            for item in entries:
                if not isinstance(item, dict):
                    raise AuditError(f"Invalid advisory for {package}")
                identity = item.get("advisoryId") or item.get("link") or item.get("cve")
                if not identity:
                    identity = json.dumps(item, sort_keys=True)
                key = (package, str(identity))
                if key not in result:
                    result[key] = dict(item, package=package, ignored=field == "ignored-advisories")
    return sorted(result.values(), key=lambda x: (x['package'] not in CORE, x['package'], str(x.get('advisoryId', ''))))


def drupal_id(item):
    # Prefer canonical link/title; Drupal advisories may also appear in sources.
    for field in ("link", "title", "advisoryId", "sources"):
        match = SA.search(str(item.get(field, "")))
        if match:
            return "DRUPAL-" + "-".join(match.groups()).upper()
    return None


def osv_id(item):
    ident = drupal_id(item)
    if ident:
        return ident
    # Prefer GitHub's curated advisory over a bare CVE record.
    fields = ' '.join(str(item.get(k, '')) for k in ('link', 'advisoryId', 'sources', 'cve'))
    match = re.search(r'\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b', fields, re.I)
    if match:
        return 'GHSA-' + match.group()[5:].lower()
    match = re.search(r'\bCVE-\d{4}-\d{4,}\b', fields, re.I)
    return match.group().upper() if match else None


def fetch_details(advisory_id, timeout):
    # Only query a fixed public host and a validated ID, never arbitrary links.
    if not re.fullmatch(r"(?:DRUPAL-(?:CORE|CONTRIB)-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,})", advisory_id):
        raise ValueError("Invalid OSV advisory ID")
    url = "https://api.osv.dev/v1/vulns/" + advisory_id
    req = urllib.request.Request(url, headers={"User-Agent": f"drupal-security-audit/{VERSION}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read(2_000_001))
    if not isinstance(data, dict) or data.get("id") != advisory_id or data.get("withdrawn"):
        raise ValueError("Unexpected or withdrawn OSV record")
    return data


def fetch_github_details(advisory_id, timeout):
    """Public GitHub advisory fallback; no token or arbitrary URLs required."""
    if not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", advisory_id):
        raise ValueError("Invalid GitHub advisory ID")
    req = urllib.request.Request("https://api.github.com/advisories/" + advisory_id,
        headers={"User-Agent": f"drupal-security-audit/{VERSION}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read(2_000_001))
    if not isinstance(data, dict) or data.get('ghsa_id') != advisory_id or data.get('withdrawn_at'):
        raise ValueError("Unexpected or withdrawn GitHub record")
    return {'id': advisory_id, 'details': data.get('description'),
            'summary': data.get('summary'), 'published': data.get('published_at'),
            'github_vulnerabilities': data.get('vulnerabilities', []) if data.get('type') == 'reviewed' else []}


def enrich(rows, timeout, enabled=True):
    cache = {}
    failures = {}
    warnings = []

    def lookup(source, ident):
        key = (source, ident)
        if key not in cache:
            try:
                fetch = fetch_details if source == 'OSV' else fetch_github_details
                cache[key] = fetch(ident, timeout)
            except (OSError, ValueError) as exc:
                cache[key] = {}
                failures[key] = str(exc)
        return cache[key]

    for item in rows:
        item['drupal_id'] = drupal_id(item)
        ident = osv_id(item)
        if not enabled or not ident:
            continue
        attempts = [('OSV', ident)]
        if ident.startswith('GHSA-'):
            cve = re.search(r'\bCVE-\d{4}-\d{4,}\b', str(item.get('cve') or ''), re.I)
            if cve:
                attempts.append(('OSV', cve.group().upper()))
            attempts.append(('GitHub', ident))
        errors = []
        for source, candidate in attempts:
            record = lookup(source, candidate)
            if record:
                item['osv'] = record
                break
            errors.append(f'{source} {candidate}: {failures.get((source, candidate), "No record")}')
        else:
            item['osv'] = {}
            warnings.append(f"Description lookup failed for {ident}: {'; '.join(errors)}")
    return list(dict.fromkeys(warnings))


def dependency_relationships(manifest, packages, name):
    direct = any(name in (manifest.get(field) or {}) for field in ('require', 'require-dev'))
    parents = sorted(parent for parent, pkg in packages.items() if name in (pkg.get('require') or {}))
    labels = []
    if direct:
        labels.append('direct')
    if 'drupal/core-recommended' in parents:
        labels.append('core-recommended constrained')
    elif 'drupal/core' in parents:
        labels.append('required by Drupal core')
    if not direct and parents:
        labels.append('transitive')
    return ', '.join(labels) or 'relationship not established', parents


def audit_diagnostics(stderr, cmd, code, rows, data):
    """Suppress only DDEV's exact empty-stderr wrapper for recognized findings."""
    stderr = clean(stderr)
    if cmd[:2] != ['ddev', 'composer'] or code not in (1, 2, 3):
        return stderr.strip()
    if not rows and not any(data.get(k) for k in ('abandoned', 'filter', 'cooldown', 'malware')):
        return stderr.strip()
    expected = (f"Composer [{' '.join(cmd[2:])}] failed, composer command failed: "
                f"exit status {code}. stderr=")
    return '\n'.join(line for line in stderr.splitlines() if line.strip() != expected).strip()


def package_group(name):
    if name in CORE:
        return 'Drupal core'
    if name.startswith('drupal/'):
        return 'Drupal contrib'
    if name.startswith('symfony/'):
        return 'Symfony'
    return 'Other packages'


def commands(rows, packages, runner, manifest=None, targets=None, bump=False):
    """Generate exact-version candidates only when all reported fixes are known."""
    targets = combined_targets(rows, packages) if targets is None else targets
    names = set(targets)
    groups = []
    core_names = names & CORE
    if core_names:
        # Only synchronize companion packages already on the same core release.
        core = stable_version(packages['drupal/core']['version'])
        fixes = {targets[n] for n in core_names}
        companions = sorted(n for n in CORE & packages.keys()
                            if stable_version(packages[n]['version']) == core)
        if core and None not in fixes and len(fixes) == 1 and core_names <= set(companions):
            target = fixes.pop()
            groups.append(('Drupal core', [f'{n}:{target}' for n in companions]))
    for name in sorted(names - CORE):
        if name.startswith('drupal/') and targets[name]:
            groups.append((name, [f'{name}:{targets[name]}']))
    symfony = [f'{n}:{targets[n]}' for n in sorted(names) if n.startswith('symfony/') and targets[n]]
    if symfony:
        groups.append(('Symfony', symfony))
    # Individual commands make it easy to skip findings resolved by core updates.
    other = [n for n in names if not n.startswith(('drupal/', 'symfony/')) and targets[n]]
    for name in sorted(other, key=lambda n: ('direct' not in dependency_relationships(manifest or {}, packages, n)[0].split(', '), n)):
        groups.append(('Other packages', [f'{name}:{targets[name]}']))
    result = []
    for label, specs in groups:
        base = runner + ['update', *specs, '--with-all-dependencies']
        if bump:
            base.append('--bump-after-update')
        result.append((label, shlex.join(base + ['--dry-run']), shlex.join(base)))
    return result


def abandoned_names(data):
    """Only valid Composer names become suggested shell arguments."""
    abandoned = data.get('abandoned') or {}
    if not isinstance(abandoned, dict):
        return []
    return sorted(name for name in abandoned if PACKAGE.fullmatch(name))


def short_relationship(manifest, packages, name):
    label, _ = dependency_relationships(manifest, packages, name)
    return (label.replace('core-recommended constrained', 'core-recommended')
                 .replace('required by Drupal core', 'core dependency')
                 .replace('core-recommended, transitive', 'core-recommended')
                 .replace('core dependency, transitive', 'core dependency'))


def scope_warnings(manifest, data, code, stderr, rows):
    warnings = []
    if "packages.drupal.org" not in json.dumps(manifest.get("repositories", [])):
        warnings.append("Drupal's Composer repository is not explicitly listed in composer.json. Verify that packages.drupal.org or an equivalent advisory source is configured; coverage may be incomplete.")
    if data.get("unreachable-repositories"):
        warnings.append("Composer reports unreachable repositories; coverage is incomplete.")
    if re.search(r"unreachable|could not (?:be downloaded|resolve)|failed to (?:download|fetch)|using cached|loaded from (?:the )?(?:local )?cache|audit.*(?:disabled|skipped)|does not support security advisories", stderr, re.I):
        warnings.append("Composer diagnostics suggest incomplete advisory coverage; review stderr.")
    if code and not rows and not any(data.get(k) for k in ("abandoned", "filter", "cooldown", "malware")):
        warnings.append("Composer returned nonzero without recognized findings; audit completeness is uncertain.")
    if any(r.get('ignored') for r in rows):
        warnings.append("Includes advisories ignored by Composer policy; these are still reported as findings.")
    return warnings


# Drupal uses its own risk terminology, which is not equivalent to CVSS.
DRUPAL_RISK = re.compile(r"\s+-\s+(highly critical|moderately critical|less critical|not critical|critical)(?=\s+-\s+|$)", re.I)


def advisory_label(item):
    name = item['package']
    ident = item.get('drupal_id') or drupal_id(item)
    title = str(item.get('title') or item.get('osv', {}).get('summary') or '')
    match = DRUPAL_RISK.search(title) if ident else None
    if name in CORE:
        label = 'Drupal core'
    elif name.startswith('drupal/'):
        label = title[:match.start()].strip() if match else name.split('/', 1)[1].replace('_', ' ').replace('-', ' ').title()
    else:
        label = name
    severity = match.group(1).capitalize() if match else str(item.get('severity') or 'Not provided').capitalize()
    if ident and not match and item.get('severity'):
        severity += ' (Composer rating)'
    aid = ident.replace('DRUPAL-', 'SA-', 1) if ident else str(item.get('advisoryId') or item.get('cve') or 'Not provided')
    url = 'https://www.drupal.org/' + aid.lower() if ident else item.get('link')
    return label, aid, severity, url


def summary_line(item):
    label, aid, severity, url = advisory_label(item)
    # Plain text rather than Slack markup; URLs remain copyable/clickable.
    return f"- {label} - {aid} - {severity}" + (' [ignored by Composer]' if item.get('ignored') else '') + (f' - {url}' if url else '')


def check_update_plans(root, runner, plans, timeout):
    """Preview each exact group using Composer; never apply or bump an update."""
    accepted, checks = [], {}
    for plan in plans:
        label, _, update = plan
        specs = [part for part in shlex.split(update)[len(runner) + 1:]
                 if not part.startswith('--')]
        command = runner + ['--no-interaction', '--no-plugins', '--no-scripts', '--no-cache',
                            'update', *specs, '--with-all-dependencies', '--dry-run',
                            '--no-install', '--no-audit']
        print(f'Checking Composer constraints: {label} ({", ".join(specs)}) ...', flush=True)
        try:
            proc = subprocess.run(command, cwd=root, capture_output=True, text=True,
                                  encoding='utf-8', errors='replace', timeout=timeout, check=False)
            status = 'Preview passed' if proc.returncode == 0 else 'Preview failed'
            diagnostic = clean('\n'.join(part for part in (proc.stdout, proc.stderr) if part)).strip()
            diagnostic = diagnostic[-12000:]
            if proc.returncode == 0:
                accepted.append(plan)
        except (OSError, subprocess.TimeoutExpired) as exc:
            status, diagnostic = 'Preview unavailable', clean(str(exc))
        for spec in specs:
            name, target = spec.split(':', 1)
            checks[name] = (status, target, diagnostic, shlex.join(command))
    return accepted, checks


def checked_target(target, check):
    if not target:
        return target_label(target)
    if check and check[0] != 'Preview passed':
        return f'{target} (published fix; {check[0].lower()}, review required)'
    if check:
        return f'{target} (preview passed)'
    return target_label(target)


def stable_version(value):
    """Only compare simple numeric releases, not Composer constraints or dev versions."""
    match = re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)', str(value), re.I)
    return tuple(map(int, match.groups())) if match else None


def advisory_ranges(item):
    """Return numeric stable predicates and published fixes, or None on ambiguity.

    This is deliberately not a general Composer constraint parser.
    """
    record = item.get('osv', {})
    ranges, versions = [], set()
    matched = False
    for affected in record.get('affected', []):
        if affected.get('package', {}).get('name') != item['package'] or affected.get('package', {}).get('ecosystem') != 'Packagist':
            continue
        matched = True
        for value in affected.get('versions', []):
            version = stable_version(value)
            if version is not None:
                versions.add(version)
        for entry in affected.get('ranges', []):
            if entry.get('type') == 'GIT':
                continue
            if entry.get('type') not in ('ECOSYSTEM', 'SEMVER'):
                return None
            events = entry.get('events', [])
            if not events:
                return None
            # An open range has no known fix; still check its applicability.
            index = 0
            while index < len(events):
                event = events[index]
                if set(event) != {'introduced'}:
                    return None
                lower = (0, 0, 0) if event['introduced'] == '0' else stable_version(event['introduced'])
                if lower is None:
                    return None
                index += 1
                if index == len(events):
                    ranges.append((lambda v, lo=lower: v >= lo, None))
                    break
                event = events[index]
                if set(event) not in ({'fixed'}, {'last_affected'}, {'limit'}):
                    return None
                kind, raw = next(iter(event.items()))
                upper = stable_version(raw)
                if upper is None or upper < lower or (upper == lower and kind != 'last_affected'):
                    return None
                ranges.append((lambda v, lo=lower, hi=upper, inclusive=kind == 'last_affected': lo <= v and (v <= hi if inclusive else v < hi), upper if kind == 'fixed' else None))
                index += 1
    if not matched:
        # Reviewed GitHub fallback: only explicit numeric comparison clauses.
        for affected in record.get('github_vulnerabilities', []):
            package = affected.get('package', {})
            if package.get('name') != item['package'] or package.get('ecosystem') != 'composer':
                continue
            matched = True
            clauses = []
            for part in str(affected.get('vulnerable_version_range') or '').split(','):
                match = re.fullmatch(r'\s*(<=|>=|<|>|=|==)?\s*(v?\d+\.\d+\.\d+)\s*', part)
                if not match:
                    return None
                op, raw = match.groups()
                clauses.append((op or '=', stable_version(raw)))
            def predicate(v, terms=clauses):
                return all({'<': v < b, '<=': v <= b, '>': v > b, '>=': v >= b, '=': v == b, '==': v == b}[op] for op, b in terms)
            fix = stable_version(affected.get('first_patched_version'))
            if fix and predicate(fix):
                return None
            ranges.append((predicate, fix))
    if not matched or not ranges:
        return None
    return ranges, versions


def affected_at(parsed, version):
    ranges, versions = parsed
    return version in versions or any(predicate(version) for predicate, _ in ranges)


def fixed_version(item, current):
    """Published fixed release for this exact advisory and installed branch."""
    version = stable_version(current)
    parsed = advisory_ranges(item)
    if version is None or parsed is None:
        return None
    candidates = {fix for predicate, fix in parsed[0] if fix and predicate(version)}
    candidates = {fix for fix in candidates if fix > version and not affected_at(parsed, fix)}
    if len(candidates) == 1:
        return '.'.join(map(str, candidates.pop()))
    return None


def combined_targets(rows, packages):
    """Select the lowest published same-major fix outside every known affected range.

    All reported advisories must have interpretable matching ranges and an
    applicable published fix. Never assume a missing record is safe.
    """
    result = {}
    for name in sorted({r['package'] for r in rows}):
        current = stable_version(packages[name]['version'])
        records = [r for r in rows if r['package'] == name]
        parsed = [advisory_ranges(r) for r in records]
        fixes = [stable_version(fixed_version(r, packages[name]['version'])) for r in records]
        result[name] = None
        if current is None or any(p is None for p in parsed) or any(f is None for f in fixes):
            continue
        # A later fix from one record may fall into a later vulnerable interval
        # from another. Consider every published boundary, but never cross major.
        candidates = sorted({f for p in parsed for _, f in p[0] if f and f >= max(fixes) and f[0] == current[0]})
        for candidate in candidates:
            if all(not affected_at(p, candidate) for p in parsed):
                result[name] = '.'.join(map(str, candidate))
                break
    return result


def target_label(target):
    return target or UNKNOWN


def advisory_name(item):
    title = item.get('title') or item.get('osv', {}).get('summary')
    if title and (item.get('drupal_id') or drupal_id(item)):
        match = DRUPAL_RISK.search(str(title))
        if match:
            title = str(title)[match.end():].strip(' -')
            title = re.sub(r'\s+-\s+SA-(?:CORE|CONTRIB)-\d{4}-\d+\s*$', '', title, flags=re.I)
    return str(title or 'Advisory title unavailable')


def report_sections(root, packages, rows, plans, data, cmd, code, stderr, coverage, details, enabled, runner, manifest=None, output=None, boss_output=None, targets=None, generated=None, bump=False, checks=None):
    manifest = manifest or {}
    checks = checks or {}
    targets = combined_targets(rows, packages) if targets is None else targets
    generated = generated or datetime.now().astimezone()
    stderr = audit_diagnostics(stderr, cmd, code, rows, data)
    lines = [FRAME, "DRUPAL SECURITY AUDIT", FRAME,
             f"Report generated: {generated.strftime('%m/%d/%y %H:%M %Z')}",
             f"By Drupal Security Audit v{VERSION} — a DorqueNet tool", f"Project: {root}",
             "", "ADVISORIES", RULE]
    core = [r for r in rows if r['package'] in CORE]
    contrib = [r for r in rows if r['package'].startswith('drupal/') and r['package'] not in CORE]
    symfony = [r for r in rows if r['package'].startswith('symfony/')]
    other = [r for r in rows if not r['package'].startswith(('drupal/', 'symfony/'))]
    for label, group in [('CORE', core), ('CONTRIB', contrib)]:
        lines.append(f"{label} ({len(group)})")
        if not group:
            lines.append('  ✓ No security advisories returned.')
        for item in group:
            name, aid, severity, url = advisory_label(item)
            ignored = ' [ignored by Composer]' if item.get('ignored') else ''
            lines.append(f'  • {name} — {aid} — {severity}{ignored}')
            if url:
                lines.append(f'    {url}')
            lines.append(f"    Current: {packages[item['package']]['version']} → Recommended: {checked_target(targets.get(item['package']), checks.get(item['package']))}")
        lines.append('')
    for label, group in [('SYMFONY', symfony), ('OTHER PACKAGES', other)]:
        counts = Counter(r['package'] for r in group)
        ignored = Counter(r['package'] for r in group if r.get('ignored'))
        lines.append(f'{label} ({len(counts)})')
        if group:
            lines.append(f"  {len(group)} security {'advisory' if len(group) == 1 else 'advisories'}")
            for name, count in sorted(counts.items()):
                note = f'; {ignored[name]} ignored by Composer' if ignored[name] else ''
                lines.append(f'  • {name} ({count}{note}) — {short_relationship(manifest, packages, name)}')
                lines.append(f"    Current: {packages[name]['version']} → Recommended: {checked_target(targets.get(name), checks.get(name))}")
        else:
            lines.append('  ✓ No security advisories returned.')
        lines.append('')
    abandoned = abandoned_names(data)
    lines.append(f'ABANDONED PACKAGES ({len(abandoned)})')
    if abandoned:
        for name in abandoned:
            replacement = data['abandoned'][name]
            lines.append(f'  • {name}' + (f' — suggested replacement: {replacement}' if replacement else ''))
    elif data.get('abandoned'):
        lines.append('  Unrecognized abandoned-package data; see report.')
    else:
        lines.append('  ✓ No abandoned packages returned.')
    for field in ('filter', 'cooldown', 'malware'):
        if data.get(field):
            lines += ['', f'OTHER COMPOSER FINDINGS: {field}', json.dumps(data[field], indent=2, ensure_ascii=False)]
    # Coverage and genuine diagnostics are results, not generic disclaimers.
    if coverage:
        lines += ['', 'COVERAGE / POLICY WARNINGS', *coverage]
    if stderr:
        lines += ['', 'COMPOSER DIAGNOSTICS', stderr]
    lines += ['', 'REMEDIATION', RULE, 'Run commands from the project root, in the order below.',
              'Append --dry-run to preview changes. Re-audit after each update; skip resolved findings.']
    if checks:
        lines.append('Composer previews use the current lock and manifest; each group is checked independently.')
    else:
        lines.append('Candidate commands are not solver-validated. Use --check-constraints to preview them.')
    if bump and plans:
        lines.append('Bump enabled: updates also raise eligible minimum requirements in composer.json.')
    grouped = {}
    for label, _, update in plans:
        heading = 'Drupal contrib' if label.startswith('drupal/') else label
        grouped.setdefault(heading, []).append(update)
    step = 0
    instructions = {
        'Drupal core': 'Update core and its associated dependencies first.',
        'Drupal contrib': 'Update contrib packages that remain affected.',
        'Symfony': 'Run if Symfony advisories remain. Core constraints may require a core update.',
        'Other packages': 'Update packages that remain affected.',
    }
    audit_command = shlex.join(runner + ['audit', '--locked'])
    for heading in instructions:
        group_names = sorted(n for n in targets if package_group(n) == heading)
        if not group_names:
            continue
        step += 1
        updates = grouped.get(heading, [])
        instruction = instructions[heading]
        if heading == 'Drupal core' and updates:
            version = next((targets[n] for n in group_names if targets[n]), None)
            instruction = f'Update core and its associated dependencies to {version}.'
        lines += ['', f'{step:02d} — {heading}', instruction]
        for name in group_names:
            lines.append(f"  {name}: {packages[name]['version']} → {checked_target(targets[name], checks.get(name))}")
        seen_previews = set()
        for name in sorted(n for n in checks if package_group(n) == heading):
            status, target, diagnostic, preview = checks[name]
            for field in ('require', 'require-dev'):
                if name in (manifest.get(field) or {}):
                    lines.append(f"  Declared {field}: {name} {manifest[field][name]}")
            if status != 'Preview passed':
                lines.append(f"  {status}: {name} {target}; investigate before updating.")
                lines.append(shlex.join(runner + ['why-not', name, target, '--locked']))
                if preview not in seen_previews:
                    lines += ['Composer preview command:', preview,
                              'Composer preview diagnostics:', diagnostic or 'No diagnostic output returned.']
                    seen_previews.add(preview)
        if updates:
            lines += [COMMAND_BORDER, *updates, COMMAND_BORDER]
        if not updates or any(targets[n] is None for n in group_names):
            lines.append('Review upstream fixes for packages without a version-specific command.')
        if heading == 'Drupal core' and updates:
            lines += ['Re-audit before proceeding to the remaining updates:', audit_command]
    if abandoned:
        step += 1
        lines += ['', f'{step:02d} — Abandoned packages', 'Investigate dependencies for replacement or removal.',
                  *[shlex.join(runner + ['why', name]) for name in abandoned]]
    if not step:
        lines += ['', 'No update or investigation commands generated.']
    lines += ['', 'VALIDATION', RULE,
              ('  [ ] Review composer.json and composer.lock changes.' if bump and plans
               else '  [ ] Review composer.lock changes.'),
              '  [ ] Run database updates and rebuild caches as needed.',
              '  [ ] Run project tests.',
              '  [ ] Verify remaining security advisories:',
              '      ' + audit_command,
              '  [ ] Rerun Drupal Security Audit.',
              '', 'REPORT', RULE]
    if output is not None:
        lines += ['Detailed advisory report saved to:', str(output)]
    else:
        lines.append('Detailed advisory records follow in the full report.')
    if boss_output is not None:
        lines += ['Detailed advisory report for the boss:', str(boss_output)]
    if details:
        lines += ['', f'! {len(details)} description lookup warning(s). See report.']
    lines += ['', README_NOTICE, COPY_TIP, FRAME]
    detailed = ["DETAILED ADVISORIES", f"Tool version: {VERSION} | Composer exit: {code}", f"Audit command: {shlex.join(cmd)}", ""]
    if data.get("abandoned"):
        detailed += ["ABANDONED PACKAGE DATA", json.dumps(data["abandoned"], indent=2, ensure_ascii=False), ""]
    if details:
        detailed += ["DESCRIPTION WARNINGS", *details, ""]
    if not rows:
        detailed += ["No advisory details to display.", ""]
    for item in rows:
        name = item['package']
        pkg = packages[name]
        osv = item.get('osv', {})
        label, aid, severity, url = advisory_label(item)
        description = osv.get('details') or item.get('description') or osv.get('summary') or item.get('title')
        fixed = fixed_version(item, pkg['version'])
        ident = item.get('drupal_id') or drupal_id(item)
        detailed += ["-" * 72, label + (f" ({name})" if label != name else ''),
                     "Description: " + str(description or 'Unavailable; follow advisory link.'),
                     f"Date published: {osv.get('published') or item.get('reportedAt') or 'Not provided'}",
                     f"Advisory ID: {aid}", f"Advisory type: {'Drupal' if ident else 'Composer'}",
                     f"Severity: {severity}",
                     f"Affected project version: {pkg['version']} (locked; reported affected)",
                     f"Update to: {fixed + ' (published fix for this advisory; verify constraints and other findings)' if fixed else 'Not established; review upstream remediation'}",
                     f"Recommended package target: {checked_target(targets.get(name), checks.get(name))}",
                     f"Third-party dependency: {'no' if name.startswith('drupal/') else 'yes'}"]
        if not name.startswith('drupal/'):
            relationship, parents = dependency_relationships(manifest, packages, name)
            detailed += [f"Dependency relationship: {relationship}",
                         "Locked parent packages: " + (', '.join(parents) if parents else 'None identified')]
        if item.get('ignored'):
            detailed += ["Ignored by Composer policy: yes"]
        if pkg.get('dev'):
            detailed += ["Dev dependency: yes"]
        if item.get('cve'):
            detailed += [f"CVE: {item['cve']}"]
        if ident and item.get('advisoryId'):
            detailed += [f"Composer advisory ID: {item['advisoryId']}"]
        if url:
            detailed += [f"Source: {url}"]
        detailed.append("")
    detailed += [FRAME, 'DorqueNet | Drupal Security Audit', '', 'For quick installation and usage instructions, view the README:', DOC_URL, FRAME]
    return clean('\n'.join(lines)).rstrip() + '\n', clean('\n'.join(detailed)).rstrip() + '\n'


def report(root, packages, rows, plans, data, cmd, code, stderr, coverage, details, enabled, runner, manifest=None, bump=False):
    summary, detailed = report_sections(root, packages, rows, plans, data, cmd, code, stderr, coverage, details, enabled, runner, manifest, bump=bump)
    return summary + '\n' + detailed


def terminal_color(text, mode='auto', stream=None):
    """Apply ANSI only at the stdout boundary, never to stored reports."""
    stream = sys.stdout if stream is None else stream
    if mode == 'never' or (mode == 'auto' and ('NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb' or not stream.isatty())):
        return text
    def paint(line, code):
        return f'\x1b[{code}m{line}\x1b[0m'
    result = []
    in_commands = False
    for line in text.splitlines(keepends=True):
        body = line.rstrip('\n')
        end = line[len(body):]
        if body == COMMAND_BORDER:
            in_commands = not in_commands
            body = paint(body, '32')
        elif in_commands or body.lstrip().startswith(('ddev composer audit ', 'composer audit ', 'php composer.phar audit ', '  ✓')):
            body = paint(body, '32')
        elif body in (FRAME, RULE, 'DRUPAL SECURITY AUDIT', 'ADVISORIES', 'REMEDIATION', 'VALIDATION', 'REPORT', 'DETAILED ADVISORIES'):
            body = paint(body, '35;1')
        elif re.match(r'^(CORE|CONTRIB|SYMFONY|OTHER PACKAGES|ABANDONED PACKAGES) \(\d+\)$|^\d+ — ', body):
            body = paint(body, '1')
        elif re.fullmatch(r'  [1-9]\d* security advisor(?:y|ies)', body) or body.startswith(('!', 'COVERAGE / POLICY WARNINGS', 'COMPOSER DIAGNOSTICS', 'OTHER COMPOSER FINDINGS')) or ' composer why ' in ' ' + body or body.startswith('php composer.phar why '):
            body = paint(body, '33')
        elif body.startswith(('Report generated:', 'By Drupal Security Audit', 'Project:', '    https://', '    Installed version:', '    Current:', 'Please review the README', DOC_URL, 'Tip: Use --copy')):
            body = paint(body, '2')
        elif body.startswith('  • '):
            body = re.sub(r'(?<= — )(Highly critical|Critical)(?=\s*(?:\[|$))', lambda m: paint(m.group(), '31;1'), body)
        result.append(body + end)
    return ''.join(result)


def project_name(root):
    """Use a simple DDEV name scalar when available, otherwise the directory."""
    try:
        config = (root / '.ddev/config.yaml').read_text(encoding='utf-8')
        match = re.search(r'^name:\s*[\'"]?([A-Za-z0-9][A-Za-z0-9_.-]*)[\'"]?\s*(?:#.*)?$', config, re.M)
        if match:
            return match.group(1)
    except OSError:
        pass
    return root.name or 'Drupal project'


def boss_path(directory, name, generated):
    safe = re.sub(r'[^\w .-]', '_', name).strip(' .')[:100] or 'Drupal project'
    base = f'{safe} Detailed advisory report for the boss - {generated:%Y-%m-%d}'
    path = directory / (base + '.html')
    index = 2
    while path.exists():
        path = directory / f'{base} ({index}).html'
        index += 1
    return path


def html_report(name, generated, packages, rows, targets, coverage, data=None, bump=False, checks=None):
    """Self-contained, printable management report; all upstream text is escaped."""
    checks = checks or {}

    def display_target(package):
        return checked_target(targets[package], checks.get(package)) if targets[package] else "Review required"

    def target_class(package):
        return "target" if targets[package] and (package not in checks or checks[package][0] == "Preview passed") else "unknown"
    def e(value):
        return html.escape(clean(value), quote=True)

    def link(url, text):
        try:
            parsed = urllib.parse.urlsplit(str(url or ''))
            if parsed.scheme in ('http', 'https') and parsed.hostname and not parsed.username and not parsed.password:
                return f'<a href="{e(url)}">{e(text)}</a>'
        except ValueError:
            pass
        return e(text)

    groups = ['Drupal core', 'Drupal contrib', 'Symfony', 'Other packages']
    grouped = {group: [r for r in rows if package_group(r['package']) == group] for group in groups}
    critical = sum(advisory_label(r)[2].lower().split(' (')[0] in ('critical', 'highly critical') for r in rows)
    status = ('Review required' if coverage else 'Action recommended' if rows else 'No advisory findings returned')
    intro = ('Known security advisories were returned for recorded software versions. Updates or further investigation are recommended.' if rows else 'No matching security advisories were returned by this audit.')
    if coverage:
        intro += ' Advisory coverage or policy needs review; see the technical report.'
    if data and any(data.get(k) for k in ('abandoned', 'filter', 'cooldown', 'malware')):
        intro += ' Additional Composer findings are documented in the technical report.'
    if rows and not all(targets.values()):
        intro += ' Some update targets require upstream review.'
    if any(check[0] != 'Preview passed' for check in checks.values()):
        intro += ' Some Composer previews failed or could not run; those security fixes require dependency investigation.'
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
             f'<title>Security Advisory Report — {e(name)}</title>', '''<style>
:root{color-scheme:light;--purple:#634395;--ink:#242139;--muted:#625e70;--line:#e4e0ea;--red:#a5263d;--green:#18734c;--amber:#875719}
*{box-sizing:border-box}body{margin:0;background:#f2eff6;color:var(--ink);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:960px;margin:36px auto;background:white;border:1px solid var(--line);border-radius:16px;overflow:hidden}header{margin:0 40px;padding:32px 0 20px;background:white;color:var(--purple);border-bottom:2px solid var(--purple)}h1{font-size:32px;margin:0 0 4px;line-height:1.15}header h2{color:var(--ink);font-size:24px;margin:6px 0}header p{margin:8px 0 0;color:var(--muted)}.content{padding:24px 40px 34px}h2{font-size:23px;color:var(--purple);margin:28px 0 10px}h3{font-size:18px;margin:22px 0 8px}h4{font-size:16px;margin:0 0 10px}p{margin:8px 0}.muted,small{color:var(--muted)}.status{font-weight:700}.stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:18px 0}.stat{border:1px solid var(--line);border-radius:9px;padding:16px}.num{font-size:29px;line-height:1.2;font-weight:750;color:var(--purple)}.critical{color:var(--red)}.target{color:var(--green);font-weight:700}.unknown{color:var(--amber)}.barrow{display:grid;grid-template-columns:minmax(140px,1fr) 2fr 38px;gap:12px;align-items:center;margin:8px 0}.track{height:10px;background:#eeeaf2;border-radius:8px;overflow:hidden}.bar{height:100%;background:var(--purple)}.package{border:1px solid var(--line);border-radius:9px;padding:16px;margin:10px 0;overflow-wrap:anywhere}.versions{display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:12px;background:#f8f6fa;border-radius:6px}.versions strong{display:block;font-size:18px}.advisory{border-top:1px solid var(--line);padding-top:10px;margin-top:12px}.severity{font-size:13px;font-weight:700}.high{color:#a04522}.medium,.moderate{color:var(--amber)}a{color:#58358e;text-decoration:underline;text-underline-offset:2px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}th{background:#f3eff7}ol{padding-left:24px}li{margin:8px 0}footer{border-top:3px solid var(--purple);padding:18px 40px;display:flex;justify-content:space-between;color:var(--purple);font-weight:650}.about{overflow-wrap:anywhere;border-top:1px solid var(--line);margin-top:26px;padding-top:14px;font-size:13px;color:var(--muted)}
@media(max-width:600px){main{margin:0;border:0;border-radius:0}header{margin:0 20px;padding:24px 0 16px}.content,footer{padding:20px}.barrow{grid-template-columns:1fr 1fr 28px}.versions{grid-template-columns:1fr}h1{font-size:26px}table{font-size:12px}}
@media print{body{background:white}main{margin:0;border:0;border-radius:0;max-width:none}header,.content,footer{padding:18px 0}header{margin:0;background:white;color:var(--purple);border-bottom:2px solid var(--purple)}header h2{color:var(--ink)}header p{color:var(--muted)}.package,.stat,.advisory,tr{break-inside:avoid}h2,h3,h4{break-after:avoid}thead{display:table-header-group}.track,.bar,.versions{print-color-adjust:exact;-webkit-print-color-adjust:exact}a{color:#34205c} @page{margin:15mm}}
</style></head><body><main>''',
             f'<header><h1>Security Advisory Report</h1><h2>{e(name)}</h2><p>{e(generated.strftime("%B %d, %Y · %H:%M %Z"))}</p></header>',
             '<div class="content">', f'<small>Generated by Drupal Security Audit v{VERSION} — a DorqueNet tool</small>',
             f'<h2>Security overview</h2><p class="status">{e(status)}</p><p>{e(intro)}</p>',
             f'<div class="stats"><div class="stat"><div class="num critical">{critical}</div>Critical findings<br><small>Published critical severity</small></div><div class="stat"><div class="num">{len(rows)}</div>Total advisory findings<br><small>Across {len(targets)} affected packages</small></div></div>',
             '<h2>Advisory distribution</h2>']
    for group in groups:
        count = len(grouped[group])
        percent = 100 * count / max(1, len(rows))
        parts.append(f'<div class="barrow"><span>{e(group)}</span><div class="track" aria-hidden="true"><div class="bar" style="width:{percent:.2f}%"></div></div><strong>{count}</strong></div>')
    parts.append('<small>Multiple advisory findings may be addressed by a single update.</small><h2>Key findings</h2>')
    for group in groups:
        entries = grouped[group]
        parts.append(f'<h3>{e(group)} · {len(entries)} {"advisory" if len(entries)==1 else "advisories"}</h3>')
        if not entries:
            parts.append('<p class="muted">No matching advisories returned.</p>')
        for package in sorted({r['package'] for r in entries}):
            records = [r for r in entries if r['package'] == package]
            label = advisory_label(records[0])[0]
            target = targets[package]
            parts.append(f'<section class="package"><h4>{e(label)}</h4><div class="versions"><div><small>Current version</small><strong class="critical">{e(packages[package]["version"])}</strong></div><div><small>Recommended version</small><strong class="{target_class(package)}">{e(display_target(package))}</strong></div></div>')
            for item in records:
                _, aid, severity, url = advisory_label(item)
                risk = severity.lower().split(' (')[0]
                cls = 'critical' if risk in ('critical','highly critical') else 'high' if risk == 'high' else 'medium' if risk in ('medium','moderately critical') else ''
                fix = fixed_version(item, packages[package]['version'])
                parts.append(f'<div class="advisory"><strong>{e(advisory_name(item))}</strong><br><span class="severity {cls}">{e(severity)}</span> · {e(aid)}' + (' · Ignored by Composer policy' if item.get('ignored') else '') + f'<br><small>Published fix for this advisory: {e(fix or "Not established")}</small><br>{link(url,"Read security advisory")}</div>')
            parts.append('</section>')
    parts.append('<h2>Remediation</h2>')
    if bump:
        parts.append('<p>Recommended updates also raise eligible minimum software version requirements. Review these changes during validation.</p>')
    parts.append('<ol>')
    for group in groups:
        names = sorted(n for n in targets if package_group(n) == group)
        if not names:
            continue
        instruction = {'Drupal core':'Update the Drupal platform first, including associated dependencies.', 'Drupal contrib':'Address affected Drupal extensions after rechecking core updates.', 'Symfony':'Address remaining affected Symfony components.', 'Other packages':'Address remaining affected supporting packages.'}[group]
        versions = '; '.join(f'{n} → {display_target(n)}' for n in names)
        parts.append(f'<li><strong>{e(group)}</strong><br>{e(instruction)}<br><small>{e(versions)}</small></li>')
    parts.append('<li><strong>Validation</strong><br>Confirm target versions, test application functionality, and perform a follow-up security audit.</li></ol>')
    parts.append('<h2>Target versions for QA</h2><p class="muted">Published security-fix candidates. A preview pass reflects only the current project and independently simulated group; failed or unavailable previews require review.</p><table><thead><tr><th>Package</th><th>Current</th><th>Recommended</th></tr></thead><tbody>')
    for group in groups:
        for package in sorted(n for n in targets if package_group(n) == group):
            target = targets[package]
            parts.append(f'<tr><td>{e(package)}</td><td>{e(packages[package]["version"])}</td><td class="{target_class(package)}">{e(display_target(package))}</td></tr>')
    if not targets:
        parts.append('<tr><td colspan="3">No target versions identified.</td></tr>')
    parts.append('</tbody></table><div class="about"><strong>About this report</strong><p>Findings concern recorded software versions, including development dependencies. They do not establish that the application has been compromised. Recommended versions are candidate fixes, not proof of dependency compatibility or completed remediation.</p><p>Technical details and commands are available in the accompanying developer report. For usage instructions and expectations, review the README:<br>'+link(DOC_URL,DOC_URL)+'</p></div></div><footer><span>DorqueNet</span><span>Drupal Security Audit</span></footer></main></body></html>')
    return '\n'.join(parts) + '\n'


def clipboard_summary(summary):
    """Copy only metadata and findings, without framing or terminal colors."""
    lines = clean(summary).splitlines()
    start = lines.index('DRUPAL SECURITY AUDIT') + 1
    if lines[start] == FRAME:
        start += 1
    end = lines.index('REMEDIATION', start)
    return '\n'.join(lines[start:end]).strip() + '\n'


def copy_to_clipboard(text):
    """Use the host clipboard if available. No dependency installation."""
    if sys.platform == 'darwin':
        choices = [['pbcopy']]
    elif sys.platform == 'win32':
        choices = [['clip.exe']]
    else:
        choices = ([['wl-copy']] if os.environ.get('WAYLAND_DISPLAY') else []) + [['xclip', '-selection', 'clipboard'], ['xsel', '--clipboard', '--input']]
        if os.environ.get('WSL_DISTRO_NAME'):
            choices.append(['clip.exe'])
    for command in choices:
        if not shutil.which(command[0]):
            continue
        try:
            proc = subprocess.run(command, input=text, text=True, encoding='utf-8', capture_output=True, timeout=10, check=False)
            if proc.returncode == 0:
                return True
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False


def default_report_directory(root):
    """Keep generated reports local without editing the project's root .gitignore."""
    directory = root / 'security-audit'
    if directory.is_symlink():
        raise AuditError(f"Default report directory is a symlink: {directory}; choose --output explicitly.")
    directory.mkdir(exist_ok=True)
    marker = directory / '.gitignore'
    if marker.is_symlink():
        raise AuditError(f"Report ignore file is a symlink: {marker}; choose --output explicitly.")
    try:
        with marker.open('x', encoding='utf-8') as stream:
            stream.write('# Local security audit reports may contain sensitive project details.\n*\n')
    except FileExistsError:
        # Preserve an existing file. Require a final catch-all rule rather than
        # silently placing sensitive reports in a directory with unknown rules.
        rules = [line for line in marker.read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.startswith('#')]
        if not rules or rules[-1] != '*':
            raise AuditError(f"Review {marker} and add a final '*' rule to ignore reports, "
                             "or choose --output explicitly.")
    return directory


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', nargs='?', type=Path, help='Composer project root (prompted if omitted)')
    parser.add_argument('--runner', choices=('auto', 'composer', 'ddev'), default='auto')
    parser.add_argument('--output', type=Path, help='Report destination (default: timestamped .txt in project security-audit/)')
    parser.add_argument('--no-details', action='store_true', help='Skip optional OSV enrichment requests (report still includes available details)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Show detailed advisories in terminal as well as the report')
    parser.add_argument('--timeout', type=int, default=180, help='Composer timeout in seconds (DDEV preflight capped at 30 seconds)')
    parser.add_argument('--details-timeout', type=int, default=10, help='Per-OSV-request timeout in seconds')
    parser.add_argument('--color', choices=('auto', 'always', 'never'), default='auto', help='Terminal colors (default: auto; respects NO_COLOR)')
    parser.add_argument('--bump', action='store_true', help='Include Composer --bump-after-update in suggested update commands; never execute them')
    parser.add_argument('--check-constraints', action='store_true', help='Run read-only Composer dry-run previews of suggested groups; suppress failed or unavailable update commands')
    parser.add_argument('--copy', action='store_true', help='Copy the advisory summary to the host clipboard')
    parser.add_argument('--findings-ok', dest='findings_ok', action='store_true',
                        help='Return 0 for completed audits with findings (default for DDEV wrapper)')
    parser.add_argument('--strict-exit-code', dest='findings_ok', action='store_false',
                        help='Return 1 for findings, including when using the DDEV wrapper')
    parser.set_defaults(findings_ok=False)
    parser.add_argument('--version', action='version', version=VERSION)
    args = parser.parse_args(argv)
    if min(args.timeout, args.details_timeout) <= 0:
        parser.error('Timeouts must be positive.')
    try:
        root = args.project
        if root is None:
            root = Path(input('Drupal project directory [.]: ').strip() or '.')
        root = root.expanduser().resolve()
        manifest, packages = load_project(root)
        runner = select_runner(root, args.runner)
        print(f'Auditing {root} with {shlex.join(runner)} ...', flush=True)
        data, code, stderr, cmd = run_audit(root, runner, args.timeout)
        rows = findings(data, packages)
        coverage = scope_warnings(manifest, data, code, stderr, rows)
        details = enrich(rows, args.details_timeout, not args.no_details)
        targets = combined_targets(rows, packages)
        plans = commands(rows, packages, runner, manifest, targets, bump=args.bump)
        checks = {}
        if args.check_constraints:
            plans, checks = check_update_plans(root, runner, plans, args.timeout)
        generated = datetime.now().astimezone()
        output = args.output.expanduser().resolve() if args.output else default_report_directory(root) / ('drupal-security-audit-' + generated.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.txt')
        name = project_name(root)
        boss_output = boss_path(output.parent, name, generated)
        summary, detailed = report_sections(root, packages, rows, plans, data, cmd, code, stderr, coverage, details, not args.no_details, runner, manifest, output, boss_output, targets, generated, bump=args.bump, checks=checks)
        text = summary + "\n" + detailed
        boss_text = html_report(name, generated, packages, rows, targets, coverage, data, bump=args.bump and bool(plans), checks=checks)
        # Exclusive creation; remove our partial outputs if either write fails.
        created = []
        try:
            for path, content in ((output, text), (boss_output, boss_text)):
                with path.open('x', encoding='utf-8') as stream:
                    created.append(path)
                    stream.write(content)
        except OSError:
            for path in created:
                try:
                    path.unlink()
                except OSError:
                    pass
            raise
        print('\n' + terminal_color((text if args.verbose else summary).rstrip(), args.color))
        if args.copy:
            if copy_to_clipboard(clipboard_summary(summary)):
                print('Advisory summary copied to clipboard.')
            else:
                print('Clipboard unavailable; both reports were saved.', file=sys.stderr)
        if any('coverage' in w.lower() or 'completeness' in w.lower() for w in coverage):
            return 2
        if rows or code or any(data.get(k) for k in ('abandoned', 'filter', 'cooldown', 'malware')):
            if args.findings_ok:
                print('Audit completed — findings detected. Both reports saved. '
                      'Exit 0 in findings-ok mode; use --strict-exit-code for automation.')
                return 0
            print('Audit completed — findings detected. Exit 1 indicates findings, not an operational failure.')
            return 1
        return 0
    except (AuditError, OSError, EOFError, ValueError) as exc:
        print('ERROR: ' + clean(exc) + '\n' + README_NOTICE, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('\nCancelled. ' + README_NOTICE, file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
