"""Exercise the real CLI in fresh processes against synthetic input only."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.resource_diagnostics import emit,capture


class ResourceBudgetTests(unittest.TestCase):
    def test_slow_tab_mount_still_exercises_the_selected_record(self):
        from faultlens.textual_app import FaultlensApp
        from scripts.benchmark import worker

        activate = FaultlensApp.on_tabbed_content_tab_activated
        opened = []
        original_open = FaultlensApp.action_open

        async def delayed(app, event):
            if event.pane.id in {'page-1', 'page-5'}:
                await asyncio.sleep(0.06)
            await activate(app, event)

        def record_open(app):
            opened.append((app.page, app.selected().kind))
            original_open(app)

        with patch.object(FaultlensApp, 'on_tabbed_content_tab_activated', delayed), \
                patch.object(FaultlensApp, 'action_open', record_open), patch.object(sys, 'path', sys.path.copy()):
            worker('tui-health')
            worker('tui-diagnostic')
        self.assertEqual([(1, 'failed_services'), (5, 'finding')], opened)

    def test_installed_failures_include_safe_measurements_or_worker_identity(self):
        from faultlens.commands import Result
        from scripts import installed_package_check as check

        report = {'commands': {'tui-health': {'within_regression_budget': False,
                    'cpu_max_seconds': 1.02, 'startup_wall_max_seconds': 1.3, 'peak_rss_max_mib': 54,
                    'original': 'synthetic-secret'}, 'synthetic-secret': {}}}
        for result, expected in (
            (Result('completed', json.dumps(report), 1, 'synthetic-secret'),
             'Resource check: tui-health cpu=1.02 wall=1.3 rss=54'),
            (Result('completed', '', 1, "Command ['--worker', 'phase3-security'] synthetic-secret"),
             'Resource worker failed: phase3-security'),
            (Result('timeout'), 'benchmark timeout'),
        ):
            original = sys.path.copy()
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as home, \
                    patch.object(check, 'HOME', Path(home)), self.assertRaises(ValueError) as failure:
                check.resource_checks(lambda *args, **kwargs: result)
            self.assertIn(expected, str(failure.exception))
            self.assertNotIn('synthetic-secret', str(failure.exception))
            self.assertEqual(original, sys.path)

    def test_synthetic_cli_stays_within_foundation_budget(self):
        script = Path(__file__).resolve().parents[1] / 'scripts/benchmark.py'
        result = capture([sys.executable, '-I', str(script), '--iterations', '2', '--json'],
            capture_output=True, text=True, check=False, timeout=55)
        emit(result)
        self.assertEqual(0,result.returncode,'Synthetic resource command failed; see bounded resource metadata above.')
        report = json.loads(result.stdout)
        self.assertTrue(report['synthetic'])
        self.assertEqual('private_checked_hash',report['runtime']['bytecode_cache'])
        self.assertGreater(report['runtime']['preparation_wall_seconds'],0)
        self.assertEqual({'status','health', 'check', 'history', 'diagnose', 'diagnose-atop', 'check-history', 'diagnose-pstore', 'diagnose-pstore-archive', 'diagnose-stalls', 'diagnose-clock', 'diagnose-system', 'diagnose-events', 'diagnose-review', 'diagnose-overlay', 'diagnose-journal-loss', 'incidents', 'diagnose-integrated', 'diagnose-extended', 'network', 'security', 'diagnose-ssh', 'diagnose-firewall', 'network-sockets', 'phase3-security', 'ssh-statistics', 'tui-ssh', 'firewall-state', 'tui-firewall', 'ports', 'tui-ports', 'tui-status', 'tui-diagnostic','tui-health'}, set(report['commands']))
        for command, measurements in report['commands'].items():
            with self.subTest(command=command):
                self.assertTrue(measurements['within_regression_budget'])
                self.assertLess(measurements['peak_rss_max_mib'],80 if command.startswith('tui-') else 50)
