"""Storage and Investigate share navigation while keeping their evidence separate."""
import unittest
from unittest.mock import AsyncMock

from faultlens.raid_navigation import current_candidates, followup_settings, related_history, relationship
from faultlens.textual_app import DetailDialog, FaultlensApp, SourceDialog
from faultlens.tui_model import Settings
from faultlens.workspace import STORAGE, Entry, source_table, workflow_entries
from tests.test_textual_workspace import status_report
from tests.test_problem_workflows import A, B, START
from tests.test_raid_history import RaidRunner, collect_period, disabled, operation
from tests.test_raid_identity import NEW_WWN, OLD_WWN, wwn_fields
from tests.test_raid_redundancy import array_report


def array(name, member='sdb1', number=None):
    return {'name': name, 'members': [{'name': member,
            'disk_link': {'wwid': 'naa.' + number[2:]} if number else None}]}


def historical(name='md23', *, number=None, seconds=20, boot=A):
    fields = wwn_fields('sdb1', number) if number else {}
    report = collect_period(RaidRunner(raid=[disabled(seconds, array=name, boot=boot, **fields)]))
    return report['raid_history']['events'][0]


def current_snapshot(name='md23'):
    raid = array_report('raid1', 2)
    at = '2026-01-02T12:00:00+00:00'
    raid['arrays'][0]['name'] = name
    return {'command': 'status', 'collected_at': at, 'filesystems': {'raid': raid, 'finished_at': at}}


class RaidNavigationTests(unittest.TestCase):
    def test_forward_view_filters_by_array_or_historical_wwn(self):
        current = array('md23', number=OLD_WWN)
        same_name = historical(seconds=10)
        renamed = historical('md7', number=OLD_WWN)
        unrelated = historical('md8', number=NEW_WWN, seconds=30)
        source = {'events': [same_name, renamed, unrelated], 'gaps': ['Journal cap']}
        view = related_history(current, source)
        self.assertEqual([same_name, renamed], view['events'])
        self.assertEqual(['Possible | name match', 'Related disk only'],
                         [link['state'] for link in view['associations']])
        self.assertEqual([same_name, renamed, unrelated], source['events'])
        self.assertEqual(['Journal cap'], view['gaps'])

    def test_matching_wwn_supports_the_disk_link_and_conflicting_wwn_is_uncertain(self):
        old = historical(number=OLD_WWN)
        link = relationship(array('md23', number=OLD_WWN), old)
        self.assertEqual('Name and member WWN match', link['state'])
        self.assertIn('array continuity remains unverified', link['reason'])
        conflict = relationship(array('md23', number=NEW_WWN), old)
        self.assertIn('Uncertain', conflict['state'])
        self.assertIn('different WWN', conflict['reason'])

    def test_archived_possible_identity_cannot_match_an_unrelated_array_name(self):
        event = historical(number=OLD_WWN)
        event['historical_identity']['status'] = 'Uncertain'
        event['archived_identity']['event_observation'] = {'identifiers': {'wwn': OLD_WWN}}
        self.assertIsNone(relationship(array('md8', number=OLD_WWN), event))

    def test_current_discovery_uses_name_and_wwn_without_choosing_among_matches(self):
        event = historical(number=OLD_WWN)
        snapshot = {'filesystems': {'raid': {'state': 'partial', 'arrays': [
            array('md8', number=OLD_WWN), array('md9', number=NEW_WWN), array('md23', number=NEW_WWN)]}}}
        result = current_candidates(event, snapshot)
        self.assertEqual(['md23', 'md8'], [candidate['array']['name'] for candidate in result['candidates']])
        self.assertIn('coverage gaps', result['message'])
        self.assertEqual([], current_candidates(event, {})['candidates'])

    def test_temporary_inquiry_keeps_selected_period_boot_and_journal_scope(self):
        settings = Settings(investigation_mode='period', boot_selector=B, system_journal=True,
                            since_us=str(START), until_us=str(START + 60_000_000))
        selected = followup_settings(settings, START + 800_000_000)
        self.assertEqual(('period', B, True, settings.since_us, settings.until_us),
                         (selected.investigation_mode, selected.boot_selector, selected.system_journal,
                          selected.since_us, selected.until_us))
        self.assertTrue(selected.search_events)
        self.assertFalse(settings.search_events)
        default = followup_settings(Settings.administrator_defaults(), START)
        self.assertEqual(86_400_000_000, int(default.until_us) - int(default.since_us))


class RaidNavigationUITests(unittest.IsolatedAsyncioTestCase):
    async def test_storage_to_retained_history_and_back_to_fresh_current_array(self):
        retained = collect_period(RaidRunner(raid=[disabled(), operation(30, array='md8')]), boot_id=A)
        fresh = current_snapshot()
        collector = AsyncMock(return_value=fresh)
        app = FaultlensApp(collector=collector, initial_collect=False)
        app.snapshots[5] = retained
        original = status_report()
        original['filesystems']['raid'] = current_snapshot()['filesystems']['raid']
        app.snapshots[0] = original
        async with app.run_test(size=(125, 38)) as pilot:
            app.select_page(STORAGE)
            await pilot.pause()
            await pilot.press('enter', 'enter')
            self.assertEqual('md23', app.screen.entry.original['name'])
            await pilot.click('#investigate-raid-array')
            await pilot.pause()
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertIn('Investigate | RAID history for md23', app.screen.heading)
            self.assertIn(A, app.screen.entry.detail['Investigation scope'])
            self.assertEqual(['md23'], [entry.original['array'] for entry in app.screen.entries])
            collector.assert_not_awaited()
            await pilot.press('enter')
            self.assertEqual('raid_history_event', app.screen.entry.kind)
            historical_detail = app.screen
            await pilot.click('#current-raid-array')
            await pilot.pause()
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertEqual(0, collector.await_args.args[0])
            self.assertIn('Current RAID array', app.screen.entry.cells[0])
            detail = app.screen.entry.detail
            self.assertEqual(fresh['collected_at'], detail['Current storage sampled at'])
            self.assertEqual('Possible | name match', detail['Relationship to historical event'])
            self.assertNotIn('RAID report', detail)
            await pilot.press('escape')
            self.assertIs(historical_detail, app.screen)
            self.assertIn('RAID report', historical_detail.entry.detail)
            self.assertIs(retained, app.snapshots[5])
            await pilot.press('escape', 'escape', 'escape', 'escape')
            self.assertEqual(STORAGE, app.page)
            self.assertIs(original, app.data())

    async def test_storage_starts_a_temporary_inquiry_when_history_has_not_been_read(self):
        retained = collect_period(RaidRunner(raid=[disabled()]))
        collector = AsyncMock(return_value=retained)
        app = FaultlensApp(collector=collector, initial_collect=False)
        settings = app.session.settings
        async with app.run_test(size=(110, 35)) as pilot:
            app.open_entry(Entry(('Starting array',), array('md23'), {}, 'raid_array'), {})
            await pilot.pause()
            await pilot.click('#investigate-raid-array')
            await pilot.pause()
            page, options = collector.await_args.args
            self.assertEqual(5, page)
            self.assertEqual('period', options.investigation_mode)
            self.assertTrue(options.search_events)
            self.assertIs(settings, app.session.settings)
            self.assertIsInstance(app.screen, SourceDialog)

    async def test_missing_current_array_shows_the_gap_and_keeps_historical_event(self):
        retained = collect_period(RaidRunner(raid=[disabled()]))
        listing = next(item for item in workflow_entries(retained, Settings()) if item.kind == 'raid_history')
        event, = source_table(listing, retained)[2]
        collector = AsyncMock(return_value=current_snapshot('md99'))
        app = FaultlensApp(collector=collector, initial_collect=False)
        async with app.run_test(size=(110, 35)) as pilot:
            app.open_entry(event, retained)
            await pilot.pause()
            await pilot.click('#current-raid-array')
            await pilot.pause()
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertFalse(app.screen.entries)
            self.assertIn('No related array', app.screen.entry.detail['What it means'])
            await pilot.press('escape')
            self.assertIs(event, app.screen.entry)
