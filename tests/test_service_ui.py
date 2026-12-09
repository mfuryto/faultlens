"""Synthetic failed-service navigation and cancellable unit reads in the real frontend."""
import asyncio
import unittest
from textual.widgets import Button,DataTable,Static

from faultlens.health import collect
from faultlens.textual_app import FaultlensApp,SourceDialog,ServiceDialog,RecordsDialog,RawDialog,DetailDialog
from faultlens.commands import Command,Result
from tests.support import SyntheticSources,SyntheticRunner
from tests.test_service import ServiceRunner,service_report,PARSER_ERROR


class ServiceWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self): asyncio.get_running_loop().slow_callback_duration=2

    async def ready(self,pilot,condition):
        async with asyncio.timeout(4):
            while not condition(): await pilot.pause(0.01)

    def app(self,collector,unit="apparmor.service"):
        runner=SyntheticRunner()
        runner.results[Command.FAILED_SERVICES]=Result('completed',unit+' loaded failed failed Synthetic service\n',0)
        app=FaultlensApp(initial_collect=False,service_collector=collector)
        app.snapshots[1]=collect(SyntheticSources(),runner,sample_seconds=0.05)
        return app

    async def open_service(self,app,pilot):
        app.select_page(1);await self.ready(pilot,lambda:app.page==1)
        table=app.query_one('#grid-1',DataTable)
        table.move_cursor(row=next(i for i,row in enumerate(app.entries[1]) if row.kind=='failed_services'))
        await pilot.press('enter');self.assertIsInstance(app.screen,SourceDialog)
        await pilot.press('enter');self.assertIsInstance(app.screen,ServiceDialog)
        return app.screen

    async def test_enter_loads_explains_and_opens_all_messages_and_original_fields(self):
        calls=[]
        async def collector(unit): calls.append(unit);return service_report(unit)
        app=self.app(collector)
        async with app.run_test(size=(105,32)) as pilot:
            screen=await self.open_service(app,pilot)
            await self.ready(pilot,lambda:screen.report is not None)
            self.assertEqual(['apparmor.service'],calls)
            self.assertFalse(list(screen.query('#service-http-check')))
            self.assertIn('could not open',str(screen.query_one('#service-explanation',Static).render()))
            self.assertIn('line 17',str(screen.query_one('#service-explanation',Static).render()))
            await pilot.press('enter');self.assertIsInstance(app.screen,SourceDialog)
            await pilot.press('enter');self.assertIsInstance(app.screen,DetailDialog)
            self.assertIn(PARSER_ERROR,app.screen.entry.detail['Recorded message'])
            await pilot.click('#service-context');self.assertIsInstance(app.screen,RecordsDialog)
            self.assertEqual(PARSER_ERROR,app.screen.records[0]['message'])
            self.assertEqual(3,len(app.screen.records))
            await pilot.press('e');self.assertIsInstance(app.screen,RawDialog)
            await pilot.press('escape','escape','escape','escape','r');await self.ready(pilot,lambda:len(calls)==2 and screen.collection_task is None)
            await pilot.resize_terminal(45,12);await pilot.pause(0.01)
            self.assertTrue(screen.query_one('#service-logs',Button).is_mounted)
            await pilot.press('escape','escape');self.assertEqual(1,len(app.screen_stack))

    async def test_check_after_fix_offers_local_http_when_replies_are_missing(self):
        from unittest.mock import AsyncMock, patch
        from faultlens.textual_app import LocalHttpDialog
        from faultlens.workspace import Entry
        from tests.test_application_health import ApplicationRunner, NEW, US, normalized
        from tests.test_service_resources import UNIT

        runner = ApplicationRunner(signals=[(150, {})])
        start = next(row for row in runner.rows if row.get('INVOCATION_ID') == NEW)
        response = next(row for row in runner.rows if row.get('HTTP_ROLE') == 'server')
        period = dict(since_us=runner.anchor * US, until_us=runner.until * US)
        entry = Entry((UNIT,), {'unit': UNIT}, navigation={
            'period': period, 'verification': {'component': UNIT, 'boot_id': start['_BOOT_ID'],
                                               'realtime_us': (runner.anchor - 15) * US}})

        with_response = False

        async def collector(unit, **scope):
            report = service_report(unit)
            report['journal_scope'].update(scope)
            report['journal_records'] = [normalized(start)]
            if with_response:
                report['journal_records'].append(normalized(response))
            return report

        app = self.app(collector)
        with patch('faultlens.local_http.check', new_callable=AsyncMock) as check:
            async with app.run_test(size=(105, 32)) as pilot:
                screen = ServiceDialog(entry, None)
                await app.push_screen(screen)
                await self.ready(pilot, lambda: screen.report is not None)
                button = screen.query_one('#service-http-check', Button)
                self.assertFalse(button.disabled)
                await pilot.pause()
                self.assertIs(app.screen, screen)
                self.assertTrue(await pilot.click('#service-http-check'))
                self.assertIsInstance(app.screen, LocalHttpDialog)
                self.assertEqual({'unit': UNIT, 'invocation_id': NEW, 'boot_id': start['_BOOT_ID']}, app.screen.target)
                await pilot.press('escape')
                check.assert_not_awaited()

                with_response = True
                await pilot.press('r')
                self.assertTrue(button.disabled)
                self.assertIn('HTTP 200', str(screen.query_one('#service-explanation', Static).render()))
                check.assert_not_awaited()

    async def test_service_dialog_uses_selected_investigate_period_on_open_and_refresh(self):
        calls=[]
        async def collector(unit,**period):
            from faultlens.service import collect
            calls.append(period)
            return collect(unit,ServiceRunner(),**period)
        app=self.app(collector)
        start=1767225600000000
        end=start+2
        async with app.run_test(size=(105,32)) as pilot:
            app.start_investigation('period',start=start,end=end)
            await self.ready(pilot,lambda:app.page==5)
            screen=await self.open_service(app,pilot)
            await self.ready(pilot,lambda:screen.report is not None)
            self.assertIn('(inclusive)',str(screen.query_one('#service-explanation',Static).render()))
            await pilot.press('r')
            await self.ready(pilot,lambda:len(calls)==2 and screen.report is not None)
            self.assertEqual([dict(since_us=start,until_us=end)]*2,calls)

    async def test_service_follows_origin_scope_and_refuses_an_unresolved_boot(self):
        from dataclasses import replace
        from faultlens.workspace import Entry

        calls=[]
        async def collector(unit,**scope):
            calls.append(scope)
            return service_report(unit)
        app=self.app(collector)
        boot='b'*32
        start=1767225600000000
        entry=Entry(('apparmor.service',),{'unit':'apparmor.service'})
        origin={'inquiry_context':{'mode':'period','requested_boot_filter':-1,
            'resolved_boot_filter':boot,'requested_window':{
                'since_realtime_us':start,'until_realtime_us':start+2}}}
        async with app.run_test(size=(105,32)) as pilot:
            app.session.settings=replace(app.session.settings,boot_selector='a'*32)
            screen=ServiceDialog(entry,origin)
            await app.push_screen(screen)
            await self.ready(pilot,lambda:screen.report is not None)
            await pilot.press('r')
            await self.ready(pilot,lambda:len(calls)==2 and screen.collection_task is None)
            self.assertEqual([dict(since_us=start,until_us=start+2,boot_id=boot)]*2,calls)
            await pilot.press('escape')

            context=origin['inquiry_context']
            context.update(mode='before-restart',
                           requested_window=dict(since_realtime_us=None,until_realtime_us=None))
            previous=ServiceDialog(entry,origin)
            await app.push_screen(previous)
            await self.ready(pilot,lambda:previous.report is not None)
            self.assertEqual(dict(boot_id=boot),calls[-1])
            await pilot.press('escape')

            context['resolved_boot_filter']=None
            unresolved=ServiceDialog(entry,origin)
            await app.push_screen(unresolved)
            await pilot.press('r')
            self.assertIn('unresolved',str(unresolved.query_one('#service-explanation',Static).render()))
            self.assertEqual(3,len(calls))

    async def test_loading_cancellation_releases_worker_and_preserves_parent(self):
        started=asyncio.Event();cancelled=asyncio.Event()
        async def collector(unit):
            started.set()
            try:await asyncio.Event().wait()
            finally:cancelled.set()
        app=self.app(collector)
        async with app.run_test(size=(100,30)) as pilot:
            screen=await self.open_service(app,pilot);await started.wait()
            self.assertTrue(screen.query_one('#service-logs',Button).disabled)
            await pilot.press('escape');await asyncio.wait_for(cancelled.wait(),3)
            self.assertIsInstance(app.screen,SourceDialog)
            self.assertIsNone(screen.collection_task)

    async def test_failed_and_unavailable_reads_are_explained_and_can_retry(self):
        calls=[]
        async def collector(unit):
            calls.append(unit)
            if len(calls)==1:raise ValueError('Synthetic worker error')
            runner=ServiceRunner();runner.journal_result=Result('timeout')
            from faultlens.service import collect
            return collect(unit,runner)
        app=self.app(collector)
        async with app.run_test(size=(100,30)) as pilot:
            screen=await self.open_service(app,pilot)
            await self.ready(pilot,lambda:screen.collection_task is None)
            self.assertIsNone(screen.report)
            self.assertIn('collection options or report could not be validated',str(screen.query_one('#service-explanation',Static).render()))
            await pilot.press('r');await self.ready(pilot,lambda:screen.report is not None)
            self.assertIn('source query timed out',str(screen.query_one('#service-explanation',Static).render()))
            self.assertTrue(screen.query_one('#service-logs',Button).disabled)
            self.assertFalse(screen.query_one('#service-original',Button).disabled)

    async def test_arbitrary_service_unknown_message_can_open_context_and_period(self):
        from faultlens.service import collect
        from faultlens.service_diagnostics import followup_window
        for unit in ('example-web.service','example-mail.service','example-worker@one.service'):
            async def collector(selected):return collect(selected,ServiceRunner(['Synthetic unfamiliar failure']))
            app=self.app(collector,unit)
            async with app.run_test(size=(110,34)) as pilot:
                screen=await self.open_service(app,pilot)
                await self.ready(pilot,lambda:screen.report is not None)
                self.assertEqual(unit,screen.report['unit'])
                await pilot.press('enter','enter');self.assertIsInstance(app.screen,DetailDialog)
                record=app.screen.entry.original
                self.assertIn('No supported specific',app.screen.entry.detail['What it means'])
                await pilot.click('#service-period')
                await self.ready(pilot,lambda:app.page==5 and len(app.screen_stack)==1)
                self.assertEqual('period',app.session.settings.investigation_mode)
                self.assertEqual('',app.session.settings.boot_selector)
                start,end=followup_window(record)
                self.assertEqual((str(start),str(end)),(app.session.settings.since_us,app.session.settings.until_us))
                self.assertIsNone(app.job)

    async def test_common_network_error_can_open_current_network_from_message(self):
        from faultlens.service import collect
        async def collector(unit):return collect(unit,ServiceRunner(['Synthetic bind: Address already in use']))
        app=self.app(collector,'example-web.service')
        async with app.run_test(size=(110,34)) as pilot:
            screen=await self.open_service(app,pilot);await self.ready(pilot,lambda:screen.report is not None)
            await pilot.press('enter','enter');self.assertIsInstance(app.screen,DetailDialog)
            self.assertEqual(2,app.screen.entry.navigation['current_page'])
            await pilot.click('#service-current')
            await self.ready(pilot,lambda:app.page==2 and len(app.screen_stack)==1)
            self.assertIn('earlier service error',app.notice)

    async def test_controlled_child_cli_uses_literal_unit_and_cancellation_contract(self):
        from unittest.mock import patch
        from faultlens import ui_collection
        expected=['service','--unit','apparmor.service','--json']
        async def child(args):self.assertEqual(expected,args);return service_report()
        with patch('faultlens.ui_collection.collect_arguments',side_effect=child):
            self.assertEqual('service',(await ui_collection.collect_service('apparmor.service'))['command'])
            with self.assertRaises(ValueError):await ui_collection.collect_service('apparmor*.service')


class VerificationWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_later_check_keeps_original_inquiry_and_reports_a_recurrence(self):
        import json
        from textual.widgets import Input
        from faultlens.journal import UNIT_FAILURE_RESULT, UNIT_STARTED
        from faultlens.service import collect
        from faultlens.time_window import display
        from faultlens.workspace import Entry
        from tests.test_problem_workflows import START, A
        from tests.test_service_recovery import lifecycle

        unit = 'worker.service'
        baseline = {'component': unit, 'boot_id': A, 'realtime_us': START + 1_000_000}
        calls = []
        async def collector(name, **period):
            calls.append((name, period))
            runner = ServiceRunner()
            runner.journal_result = Result('completed', '\n'.join(json.dumps(row) for row in (
                lifecycle(UNIT_STARTED, 5, unit=unit, job='done'),
                lifecycle(UNIT_FAILURE_RESULT, 7, unit=unit))), 0)
            return collect(name, runner, **period)

        app = FaultlensApp(initial_collect=False, service_collector=collector)
        origin = {'command': 'investigate'}
        async with app.run_test(size=(110, 34)) as pilot:
            entry = Entry(('First check',), {}, {'Next check': 'Look at the original report.'},
                          'root_cause_hypothesis', navigation={'case': baseline})
            previous = DetailDialog(entry, origin)
            await app.push_screen(previous)
            await pilot.pause()
            previous.query_one('#check-after-fix', Button).focus()
            await pilot.press('enter')
            await pilot.pause()
            start = START + 4_000_000
            end = START + 8_000_000
            app.screen.query_one('#period-start', Input).value = display(str(start))
            app.screen.query_one('#period-end', Input).value = display(str(end))
            app.screen.query_one('#period-apply', Button).focus()
            await pilot.press('enter')
            async with asyncio.timeout(4):
                while not isinstance(app.screen, ServiceDialog) or app.screen.report is None:
                    await pilot.pause(0.01)
            self.assertEqual([(unit, {'since_us': start, 'until_us': end})], calls)
            verification = app.screen.report['verification']
            self.assertIn('1 failure event', verification['Later journal evidence'])
            self.assertIn('successful start', verification['Start outcome'])
            self.assertIn('Unverified', verification['Functional verification'])
            await pilot.press('escape')
            self.assertIs(previous, app.screen)
