"""Synthetic network evidence navigation through the actual terminal frontend."""
import asyncio
import unittest
from textual.widgets import DataTable,Static
from faultlens.textual_app import FaultlensApp,SourceDialog,DetailDialog,RecordsDialog,RawDialog,ServiceDialog
from faultlens.network_sampling import practical
from faultlens.workspace import Entry
from faultlens.incidents import diagnose
from tests.support import SyntheticNetworkSources,SyntheticSocketRunner
from tests.test_service import service_report
from tests.test_firewall import FirewallRunner,TCP
from tests.test_incidents import record
from faultlens.commands import Command,Result
from tests.support import SyntheticRunner


class NetworkInvestigationWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):asyncio.get_running_loop().slow_callback_duration=2

    def app(self):
        async def service_collector(unit):return service_report(unit)
        app=FaultlensApp(initial_collect=False,service_collector=service_collector)
        app.snapshots[2]=practical(SyntheticNetworkSources(),SyntheticSocketRunner(),sample_seconds=.05,sockets=True)
        return app

    async def source(self,app,pilot,kind):
        app.select_page(2);await pilot.pause(.01)
        app.query_one('#grid-2',DataTable).move_cursor(row=next(i for i,row in enumerate(app.entries[2]) if row.kind==kind))
        await pilot.press('enter');self.assertIsInstance(app.screen,SourceDialog)
        return app.screen

    async def test_peer_card_opens_actual_sockets_owners_and_shared_service_reader(self):
        app=self.app()
        async with app.run_test(size=(110,36)) as pilot:
            screen=await self.source(app,pilot,'network_issues')
            screen.query_one(DataTable).move_cursor(row=next(i for i,row in enumerate(screen.entries) if row.original.get('reported_peer')))
            await pilot.press('enter');self.assertIsInstance(app.screen,DetailDialog)
            self.assertIn('198.51.100.1',app.screen.entry.detail['Observed'])
            self.assertIn('Alternative explanations',app.screen.entry.detail)
            await pilot.click('#network-sockets');self.assertIsInstance(app.screen,SourceDialog)
            self.assertEqual(512,len(app.screen.entries));await pilot.press('enter')
            self.assertIsInstance(app.screen,DetailDialog);await pilot.click('#socket-owners')
            self.assertIsInstance(app.screen,SourceDialog);await pilot.press('enter')
            self.assertIsInstance(app.screen,ServiceDialog)
            async with asyncio.timeout(4):
                while app.screen.report is None:await pilot.pause(.01)
            self.assertEqual('example-worker.service',app.screen.report['unit'])
            await pilot.press('escape','escape','escape');await pilot.resize_terminal(40,10);await pilot.pause(.01)
            self.assertIsInstance(app.screen,SourceDialog);self.assertGreater(app.screen.query_one(DataTable).row_count,0)

    async def test_dual_stack_context_intervals_and_originals_remain_readable(self):
        app=self.app()
        async with app.run_test(size=(100,32)) as pilot:
            screen=await self.source(app,pilot,'network_context')
            await pilot.press('enter');self.assertIsInstance(app.screen,SourceDialog)
            self.assertEqual(128,len(app.screen.entries));self.assertIn('2001:db8::1',' '.join(app.screen.entries[0].cells))
            await pilot.press('enter','e');self.assertIsInstance(app.screen,RawDialog)
            self.assertEqual('net0',app.screen.value['ifname'])
            await pilot.press('escape','escape','escape','escape')
            screen=await self.source(app,pilot,'network_samples')
            self.assertEqual(3,len(screen.entries));await pilot.press('enter')
            self.assertIn('Measurements',app.screen.entry.detail)
            self.assertIn('packets/s',str(app.screen.entry.detail['Measurements']))

    async def test_conntrack_capacity_opens_timestamped_reads_and_first_check(self):
        from tests.test_network_investigation import ConntrackSources

        sources = ConntrackSources(['0\n', '90\n', '100\n'], ['100\n'] * 6)
        app = FaultlensApp(initial_collect=False)
        app.snapshots[2] = practical(sources, SyntheticRunner(), sample_seconds=.05)
        async with app.run_test(size=(110, 36)) as pilot:
            app.select_page(2)
            await pilot.pause(.01)
            rows = app.entries[2]
            position = next(i for i, row in enumerate(rows) if row.kind == 'conntrack_capacity')
            self.assertEqual('100 / 100 entries (100%)', rows[position].cells[1])
            app.query_one('#grid-2', DataTable).move_cursor(row=position)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertEqual(3, len(app.screen.entry.detail['Recent reads']))
            self.assertIn('table-full messages', app.screen.entry.detail['What you can do'][0])

    async def test_unavailable_owner_source_explains_parser_failure_without_marking_routes_partial(self):
        runner=SyntheticRunner();runner.results[Command.SOCKETS]=Result('completed','',0)
        runner.results[Command.SOCKET_OWNERS]=Result('completed','unsupported',0)
        app=FaultlensApp(initial_collect=False)
        app.snapshots[2]=practical(SyntheticNetworkSources(),runner,sample_seconds=.05,sockets=True)
        async with app.run_test(size=(110,36)) as pilot:
            screen=await self.source(app,pilot,'network_context')
            self.assertEqual('Measured',next(row for row in app.entries[2] if row.kind=='network_context').cells[2])
            index=next(i for i,row in enumerate(screen.entries) if row.cells[0]=='Reported socket owners')
            self.assertIn('completed successfully',screen.entries[index].cells[3])
            screen.query_one(DataTable).move_cursor(row=index);await pilot.press('enter')
            self.assertIsInstance(app.screen,SourceDialog)
            self.assertIn('not evidence of denied access',str(app.screen.query_one('#source-empty',Static).render()))
            await pilot.press('s');self.assertIsInstance(app.screen,DetailDialog)
            self.assertIn('parser limits',app.screen.entry.detail['What it means'])
            await pilot.press('e');self.assertIsInstance(app.screen,RawDialog)
            self.assertEqual('unsupported_or_over_limit_output',app.screen.value['reason'])

    async def test_historical_card_opens_referenced_records_and_bounded_log_followup(self):
        rows=[record(TCP.replace('DPT=22','DPT='+str(2000+i)),monotonic=i,__CURSOR='i='+str(i)) for i in range(10)]
        data=diagnose(FirewallRunner(rows),search_firewall=True)
        app=self.app();app.session.settings.boot_selector='b'*32
        async with app.run_test(size=(110,36)) as pilot:
            await pilot.pause(.01)
            app.open_entry(Entry(('Network observations',),data['network_review'],kind='network_issues'),data)
            await pilot.press('enter');self.assertIsInstance(app.screen,DetailDialog)
            self.assertIn('2000',app.screen.entry.detail['Observed'])
            await pilot.click('#network-records');self.assertIsInstance(app.screen,RecordsDialog)
            self.assertEqual(10,len(app.screen.records));self.assertIn('DPT=2000',app.screen.records[0]['message'])
            await pilot.press('e');self.assertIsInstance(app.screen,RawDialog)
            await pilot.press('escape','escape');await pilot.click('#network-logs');await pilot.pause(.01)
            self.assertEqual('period',app.session.settings.investigation_mode)
            self.assertEqual('',app.session.settings.boot_selector)
            self.assertTrue(app.session.settings.search_ssh);self.assertTrue(app.session.settings.search_firewall)
            self.assertEqual(5,app.page);self.assertIn('not peer-filtered',app.notice)
            self.assertLess(int(app.session.settings.since_us),int(app.session.settings.until_us))
