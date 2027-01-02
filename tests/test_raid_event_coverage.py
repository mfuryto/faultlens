"""Show only the RAID evidence gaps relevant to an individual event."""
import io
import unittest
from unittest.mock import patch

from textual.widgets import DataTable

from faultlens.raid_history import detail
from faultlens.textual_app import DetailDialog, FaultlensApp, SourceDialog
from faultlens.tui_model import Settings
from faultlens.workflows import collect, render
from faultlens.workspace import workflow_entries
from tests.test_problem_workflows import B, START
from tests.test_raid_history import RaidRunner, disabled, error, operation
from tests.test_raid_identity import OLD_WWN, registered, smart_record, wwn_fields
from tests.test_raid_identity_archive import saved


def report(journal, samples=(), *, start=0, end=4000, archive_state='available', query_unavailable=False):
    runner = RaidRunner(tail=journal if query_unavailable else (), raid=journal)
    if query_unavailable:
        runner.fail.add('raid_events')
    archive = {'state': archive_state, 'reason': 'Simulated archive coverage'}
    with patch('faultlens.raid_history.load_archive', return_value=(samples, archive)):
        return collect(runner, mode='period', since_us=START + start * 1_000_000,
                       until_us=START + end * 1_000_000)


def archive_notices(event):
    return [gap for gap in event['coverage_gaps'] if gap['source'] == 'identity_archive']


class RaidEventCoverageTests(unittest.TestCase):
    def test_only_the_affected_member_and_boot_qualify_for_recording_coverage(self):
        observations = [saved(second=20), saved(second=800, member='sdc1'),
                        saved(second=1400, boot=B), saved(second=2300)]
        data = report([disabled(1500)], observations)
        event, = data['raid_history']['events']
        gap, = archive_notices(event)
        self.assertEqual([START + 20_000_000, START + 2_300_000_000], gap['nearby_saves_us'])
        self.assertIn('Recording coverage limits identification', str(detail(event)['Data coverage']))
        output = io.StringIO()
        render(data, output)
        self.assertIn('Data coverage | Identity recording', output.getvalue())
        self.assertEqual('Unknown', event['historical_identity']['status'])

    def test_event_notes_ignore_other_members_gaps_and_gaps_after_the_event(self):
        observations = [saved(second=10), saved(second=15, member='sdc1'), saved(second=905),
                        saved(second=1810, member='sdc1'), saved(second=3700)]
        data = report([disabled(910)], observations)
        self.assertGreater(data['raid_history']['identity_recording']['gap_count'], 0)
        event, = data['raid_history']['events']
        self.assertEqual([], archive_notices(event))
        self.assertNotIn('Data coverage', detail(event))

    def test_missing_archive_does_not_weaken_identity_established_by_the_journal(self):
        data = report([disabled(20, **wwn_fields('sdb1', OLD_WWN))], archive_state='unavailable')
        event, = data['raid_history']['events']
        self.assertEqual('Identified', event['historical_identity']['status'])
        self.assertEqual([], archive_notices(event))
        resync, = report([operation(action='resync')], archive_state='unavailable')['raid_history']['events']
        self.assertEqual([], resync['coverage_gaps'])

    def test_rebuild_checks_recording_at_earlier_member_disable(self):
        rows = [disabled(650), operation(1250)]
        recorded = [saved(second=10)]
        loss, rebuild = report(rows, recorded)['raid_history']['events']
        self.assertEqual('Possible', loss['archived_identity']['status'])
        self.assertEqual('Possible', rebuild['archived_identity']['status'])
        self.assertEqual([], archive_notices(loss))
        self.assertEqual([], archive_notices(rebuild))

    def test_event_can_explain_gap_older_than_overview_limit(self):
        recorded = [saved(second=100 + index * 1800) for index in range(16)]
        raid = report([disabled(1400)], recorded, end=28000)['raid_history']
        self.assertGreater(raid['identity_recording']['gap_count'], len(raid['identity_recording']['gaps']))
        self.assertGreater(raid['identity_recording']['gaps'][0]['since_realtime_us'], START + 1_400_000_000)
        event, = raid['events']
        self.assertEqual(1, len(archive_notices(event)))

    def test_journal_gap_explains_unanswered_checks_and_skips_observed_links(self):
        missing, = report([disabled(40)], start=20, query_unavailable=True)['raid_history']['events']
        journal = [gap for gap in missing['coverage_gaps'] if gap['source'] == 'journal']
        self.assertEqual(2, len(journal))
        self.assertIn('block I/O errors', journal[0]['effect'])
        self.assertIn('SMART/NVMe reports', journal[1]['effect'])
        strong = [registered(22), smart_record('ATA error count increased from 2 to 3', 24), error(26), disabled(40)]
        event, = report(strong, start=20, query_unavailable=True)['raid_history']['events']
        self.assertEqual('Supported', event['historical_health']['status'])
        self.assertEqual([], event['coverage_gaps'])


class RaidCoverageUITests(unittest.IsolatedAsyncioTestCase):
    async def test_coverage_is_a_separate_view_inside_raid_history_and_locally_on_event(self):
        data = report([disabled()])
        entry = next(row for row in workflow_entries(data, Settings(), expanded=True) if row.kind == 'raid_history')
        app = FaultlensApp(initial_collect=False)
        async with app.run_test(size=(118, 38)) as pilot:
            app.open_entry(entry, data)
            await pilot.pause()
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertIn('Coverage gap', app.screen.entries[0].cells[-1])
            await pilot.click('#raid-data-coverage')
            await pilot.pause()
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertIn('Data coverage', app.screen.entry.cells[0])
            self.assertIn('User timer now', app.screen.entry.detail)
            self.assertIn('Recording gaps', app.screen.entry.detail)
            await pilot.press('escape')
            app.screen.query_one(DataTable).focus()
            await pilot.press('enter')
            self.assertIn('No identity was saved for this member', str(app.screen.entry.detail['Data coverage']))
            self.assertNotIn('User timer now', app.screen.entry.detail)
