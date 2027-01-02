"""UserDock-style tabs, domain tables and dialogs for read-only diagnostics."""
import asyncio
import argparse
from dataclasses import asdict,replace
import json
import os

# Environment-driven developer endpoints and logs are outside this local-only UI.
for _key in list(os.environ):
    if _key.startswith('TEXTUAL'): os.environ.pop(_key,None)

from rich.text import Text
from textual.app import App,ComposeResult
from textual.binding import Binding
from textual.containers import Vertical,VerticalScroll,Horizontal,Grid
from textual.screen import ModalScreen
from textual.widgets import Header,Footer,Static,DataTable,TabbedContent,TabPane,Button,Input,Collapsible
from textual import constants

constants.LOG_FILE=None
constants.DRIVER=None

from . import __version__
from .tui_model import Session,Settings,escaped,brief
from .workspace import (STORAGE, TABS, TAB_ORDER, snapshot_page, storage_coverage,
                        page_table, source_table, detail_text, collection_entry, Entry)
from .presentation import guide
from .evidence_links import resolve
from . import ui_collection


def literal(value):
    styles={'critical':'bold red','warning':'yellow','unavailable':'dim','partial':'yellow',
            'Allowed':'green','Blocked':'bold red','Source dependent':'yellow','Address/interface dependent':'yellow','Unresolved':'yellow','No INPUT chains':'cyan',
            'Interface dependent':'yellow','Source/interface dependent':'yellow',
            'Worsening':'bold red','Earlier rise':'yellow','Wear':'cyan',
            'available':'green','normal':'green','Critical':'bold red','Review':'yellow','Gap':'yellow','Partial':'yellow','Measured':'cyan','Warning':'bold red','Uncertain':'yellow','Degraded':'yellow','Inactive':'yellow','Broken':'bold red','Confirmed':'cyan','Possible':'yellow','Unknown':'dim'}
    return Text(json.dumps(str(value),ensure_ascii=True)[1:-1],style=styles.get(str(value),''))


class WorkspaceFooter(Footer):
    """Keep the mounted shortcuts when focus changes without changing their actions."""

    _shown = None

    async def recompose(self):
        if not self.is_attached or self.screen is not self.app.screen:
            return
        shown = tuple((binding, enabled, tooltip)
                      for _, binding, enabled, tooltip in self.screen.active_bindings.values() if binding.show)
        if shown != self._shown:
            self._shown = shown
            await super().recompose()


class WorkspaceTabs(TabbedContent):
    """Keep explicit tab selection ahead of stale focus and activation messages."""
    def on_tabs_tab_activated(self,event):
        if event.tabs.parent is self and event.tab.id!=event.tabs.active:
            event.prevent_default()
            event.stop()

    def on_tab_pane_focused(self,event):
        if event.tab_pane.id!=self.active:
            event.prevent_default()
            event.stop()


class ActionBar(Grid):
    """Aligned buttons in one row when space permits, wrapping in narrow terminals."""
    def on_mount(self):self.fit_buttons()
    def on_resize(self,event):self.fit_buttons()
    def fit_buttons(self):
        buttons=list(self.query(Button))
        if not buttons:return
        width=max(8,max(len(str(button.label))+2 for button in buttons))
        columns=max(1,min(len(buttons),(self.size.width+1)//(width+1)))
        self.styles.grid_size_columns=columns
        self.styles.height=(len(buttons)+columns-1)//columns


class StorageActions(ActionBar):
    """Keep room for storage evidence when several actions wrap on a small console."""
    labels = {'device-health': ('Health', 'Read device health'),
              'raid-metadata': ('Metadata', 'Read RAID metadata'),
              'raid-progress': ('Progress', 'Watch progress'),
              'investigate-raid-array': ('History', 'Investigate RAID events')}

    def fit_buttons(self):
        for button in self.query(Button):
            if button.id in self.labels:
                short, full = self.labels[button.id]
                button.label = short if self.size.width < 60 else full
        super().fit_buttons()


class RawDialog(ModalScreen):
    """Secondary raw evidence browser; source values remain referenced, not copied."""
    BINDINGS=[Binding('escape','back','Back'),Binding('q','dismiss','Close')]

    def __init__(self,value,title='Original evidence'):
        super().__init__(); self.value=value; self.title_text=title; self.history=[]; self.children_values=[]

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static(literal(self.title_text),classes='dialog-title')
            yield DataTable(id='raw-table',cursor_type='row',zebra_stripes=True)
            with VerticalScroll(id='raw-scalar'):
                yield Static('',id='scalar-value',markup=False)
            yield Static('Enter opens | Esc returns | q closes | Original values use lossless JSON escaping',classes='hint')

    def on_mount(self): self.populate()

    def populate(self):
        table=self.query_one('#raw-table',DataTable); table.clear(columns=True)
        container=self.query_one('#raw-scalar'); structured=isinstance(self.value,(dict,list))
        table.display=bool(structured); container.display=not structured
        if structured:
            table.add_columns('Field / index','Retained value')
            items=list(self.value.items()) if isinstance(self.value,dict) else list(enumerate(self.value))
            self.children_values=[value for key,value in items]
            for index,(key,value) in enumerate(items):
                table.add_row(literal(key),Text(brief(value)),key=str(index))
            table.focus()
        else:
            self.query_one('#scalar-value',Static).update(Text(escaped(self.value)))
            container.focus()

    def on_data_table_row_selected(self,event):
        event.stop()
        if len(self.history)>=64: return
        index=int(event.row_key.value)
        self.history.append(self.value); self.value=self.children_values[index]; self.populate()

    def action_back(self):
        if self.history: self.value=self.history.pop(); self.populate()
        else: self.dismiss()


class DetailDialog(ModalScreen):
    BINDINGS=[Binding('escape','dismiss','Close'),Binding('e','original','Original evidence'),Binding('v','evidence','Evidence'),
              Binding('p','position','Timeline position')]

    def __init__(self,entry,data):
        super().__init__(); self.entry=entry; self.data=data

    def compose(self):
        actions = StorageActions if self.entry.kind in {'raid_array', 'disk'} else ActionBar
        title = self.entry.cells[0]
        detail = self.entry.detail or {}
        if self.entry.kind == 'raid_array' and detail.get('Array') == title and detail.get('Condition'):
            title += ' | ' + detail['Condition']
            detail = {key: value for key, value in detail.items() if key not in {'Array', 'Condition'}}
        with Vertical(classes='dialog'):
            yield Static(literal(title),classes='dialog-title')
            with VerticalScroll(): yield Static(Text(detail_text(detail)),id='detail-body',markup=False)
            with actions(classes='buttons'):
                yield Button('Original',id='original')
                if self.entry.kind in {'finding','root_cause_hypothesis','system_change_record'}: yield Button('Records',id='references')
                if (self.entry.navigation or {}).get('baseline_records'):
                    yield Button('Records', id='baseline-records')
                if 'local_http_check' in (self.entry.navigation or {}):
                    yield Button('Local HTTP check', id='local-http-check')
                if self.entry.kind == 'dns_case':
                    yield Button('Current resolver', id='resolver-context')
                case = (self.entry.navigation or {}).get('case', {})
                if (case.get('component') or '').endswith('.service'):
                    yield Button('Check after fix', id='check-after-fix')
                if self.entry.kind=='service_message': yield Button('Context',id='service-context',variant='primary')
                if self.entry.kind=='socket':yield Button('Reported owners',id='socket-owners')
                if self.entry.kind=='network_issue':
                    yield Button('Investigate logs',id='network-logs')
                    if self.entry.original.get('candidate_indices'):yield Button('Referenced records',id='network-records')
                    if self.entry.original.get('socket_indices'):yield Button('Socket rows',id='network-sockets')
                if self.entry.kind=='process' and self.entry.original.get('service'):
                    yield Button('Reported service',id='process-service')
                if self.entry.kind == 'disk' and self.entry.original['binding']:
                    yield Button('Read device health', id='device-health')
                if self.entry.kind == 'filesystem':
                    from .device_health import supports_mount

                    if supports_mount(self.entry.original):
                        yield Button('Read device health', id='device-health')
                if self.entry.kind == 'raid_array' and self.entry.original['members']:
                    yield Button('Members', id='raid-members')
                if self.entry.kind == 'raid_array':
                    yield Button('Read RAID metadata', id='raid-metadata')
                    from .raid_progress import OPERATIONS

                    if self.entry.original.get('action') in OPERATIONS:
                        yield Button('Watch progress', id='raid-progress')
                if self.entry.kind == 'raid_member' and self.entry.original.get('disk_link'):
                    yield Button('Read device health', id='device-health')
                if self.entry.kind == 'raid_history_event' and self.entry.original['member']:
                    yield Button('Current disk health', id='current-raid-health')
                if 'Timeline position' in (self.entry.detail or {}): yield Button('Position',id='position')
                if self.entry.kind in {'boot', 'omitted_boot'}:
                    yield Button('Investigate this boot', id='select-boot', variant='primary')
                yield Button('Close',id='close')
            with actions(classes='buttons'):
                yield Button('Evidence',id='pin-evidence')
                if self.entry.kind == 'raid_array':
                    yield Button('Investigate RAID events', id='investigate-raid-array')
                    if self.entry.original.get('service_impact', {}).get('services'):
                        yield Button('Services', id='raid-services')
                if self.entry.kind == 'raid_history_event':
                    yield Button('Current array', id='current-raid-array')
                if self.entry.kind=='history_event':
                    yield Button('Investigate period',id='history-period')
                    if self.entry.navigation.get('record') is not None:yield Button('Recorded message',id='history-record')
            if self.entry.kind in {'port','port_translation'}:
                with ActionBar(classes='buttons'):
                    yield Button('Policy',id='port-policy');yield Button('Addresses',id='port-addresses');yield Button('Routes',id='port-routes')
                with ActionBar(classes='buttons'):
                    yield Button('External check',id='port-external')
                    if self.entry.kind=='port' and any(owner.get('service') for owner in self.entry.original['owners']):yield Button('Reported service',id='port-service')
                    if self.entry.kind=='port_translation':yield Button('Target sockets',id='port-targets')
            if self.entry.kind in {'firewall_ban','firewall_chain','firewall_jail'}:
                with ActionBar(classes='buttons'):
                    if self.entry.kind in {'firewall_ban','firewall_chain'}:yield Button('Matching rules' if self.entry.kind=='firewall_ban' else 'Chain rules',id='firewall-matches')
                    if self.entry.kind in {'firewall_ban','firewall_jail'}:yield Button('Related logs',id='firewall-logs')
                    if self.entry.kind=='firewall_jail':yield Button('Reported bans',id='firewall-bans')
            if self.entry.kind=='service_message':
                with ActionBar(classes='buttons'):
                    yield Button('Investigate period',id='service-period')
                    yield Button('Current Network' if self.entry.navigation['current_page']==2 else 'Current System',id='service-current')

    def action_evidence(self):self.app.show_evidence(self.entry,self.data)
    def action_original(self): self.app.push_screen(RawDialog(self.entry.original))
    def action_position(self):
        if 'Timeline position' in (self.entry.detail or {}):
            self.app.push_screen(RawDialog(self.entry.detail['Timeline position'],'Original timeline position'))

    def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='pin-evidence':self.action_evidence()
        elif event.button.id == 'baseline-records':
            self.app.push_screen(RecordsDialog(self.data, records=self.entry.navigation['baseline_records']))
        elif event.button.id == 'local-http-check':
            self.app.push_screen(LocalHttpDialog(self.entry.navigation['local_http_check']))
        elif event.button.id == 'resolver-context':
            self.app.push_screen(ResolverContextDialog(self.entry.original))
        elif event.button.id in {'port-policy','port-addresses','port-routes','port-targets'}:
            from .port_presentation import view
            kind='ports_listeners' if event.button.id=='port-targets' else 'ports_'+event.button.id.removeprefix('port-')
            self.app.push_screen(SourceDialog(Entry(('Related port evidence',),self.data,view(self.data),kind,navigation=self.entry.navigation),self.data))
        elif event.button.id=='port-external':
            from .port_presentation import external_check
            self.app.push_screen(DetailDialog(Entry(('External verification',),self.entry.original,external_check(self.entry.original if self.entry.kind=='port' else None)),self.data))
        elif event.button.id=='port-service':
            units=sorted({owner['service'] for owner in self.entry.original['owners'] if owner.get('service')})
            self.app.push_screen(SourceDialog(Entry(('Reported services',),{'state':'reported','rows':units},kind='port_services'),self.data))
        elif event.button.id in {'firewall-matches','firewall-bans'}:
            from .firewall_presentation import view
            kind='firewall_rules' if event.button.id=='firewall-matches' else 'firewall_bans'
            self.app.push_screen(SourceDialog(Entry(('Related firewall evidence',),self.data,view(self.data),kind,navigation=self.entry.navigation),self.data))
        elif event.button.id=='firewall-logs':
            from .firewall_rules import network
            subject=self.entry.navigation;records=[]
            for record in self.data['records']:
                event_data=record.get('observation')
                if not event_data or event_data['jail']!=subject['jail']:continue
                if subject.get('address') and event_data['address'] is not None and network(event_data['address'])!=network(subject['address']):continue
                records.append(record)
            self.app.push_screen(RecordsDialog(self.data,records=records))
        elif event.button.id=='history-record':
            self.app.push_screen(RecordsDialog(self.data,record=self.entry.navigation['record']))
        elif event.button.id=='history-period':
            from .investigation_flow import period
            window=period(self.entry.navigation['reference'])
            if window is None:self.app.notice='No usable receipt time was retained; no period was guessed.';self.app.update_status();return
            self.app.set_inquiry_anchor(self.entry,self.data)
            while len(self.app.screen_stack)>1:self.app.pop_screen()
            self.app.start_investigation('period',start=window[0],end=window[1],preserve_anchor=True)
        elif event.button.id=='original': self.action_original()
        elif event.button.id=='position': self.action_position()
        elif event.button.id == 'check-after-fix':
            import time
            case = self.entry.navigation['case']
            now = int(time.time() * 1_000_000)
            def check(since, until):
                period = {'since_us': since, 'until_us': until}
                entry = Entry((case['component'],), {'unit': case['component']}, kind='service',
                              navigation={'verification': case, 'period': period})
                self.app.push_screen(ServiceDialog(entry, self.data))

            self.app.push_screen(PeriodDialog('', str(now), check, after=case['realtime_us']))
        elif event.button.id=='references':
            if self.entry.kind=='system_change_record':
                from .system_changes import original_records
                self.app.push_screen(RecordsDialog(self.data,records=original_records(self.data,self.entry.original)))
            elif self.entry.kind=='root_cause_hypothesis':
                from .root_cause import original_records
                self.app.push_screen(RecordsDialog(self.data,records=original_records(self.data,self.entry.original)))
            else:
                self.app.push_screen(RecordsDialog(self.data,self.entry.original))
        elif event.button.id=='socket-owners':
            self.app.push_screen(SourceDialog(Entry(('Reported owners',),{'state':self.entry.original.get('owner_state','not_established'),'rows':self.entry.original.get('owners',[])},kind='socket_owners'),self.data))
        elif event.button.id=='network-records':
            source=self.data.get(self.entry.original.get('source_key'),{})
            records=source.get('records',[])
            self.app.push_screen(RecordsDialog(self.data,records=[records[index] for index in self.entry.original['candidate_indices'] if type(index) is int and 0<=index<len(records)]))
        elif event.button.id=='network-sockets':
            indices=set(self.entry.original['socket_indices']);source=self.data.get('sockets',{})
            subset=dict(source,rows=[row for row in source.get('rows',[]) if row['row_index'] in indices])
            self.app.push_screen(SourceDialog(Entry(('Referenced socket rows',),subset,kind='sockets'),self.data))
        elif event.button.id=='network-logs':
            self.app.open_network_logs(self.entry.original,data=self.data)
        elif event.button.id=='process-service' and self.entry.kind=='process':
            unit=self.entry.original['service']
            self.app.push_screen(ServiceDialog(Entry((unit,),{'unit':unit},None,'service'),self.data))
        elif event.button.id == 'raid-members':
            self.app.push_screen(SourceDialog(Entry(('RAID members',), self.entry.original, kind='raid_members'), self.data))
        elif event.button.id == 'raid-services':
            from .system_resource_views import raid_service_detail

            source = self.entry.original['service_impact']
            self.app.push_screen(SourceDialog(Entry(('Potentially affected services',), source,
                                                   raid_service_detail(source), 'raid_services'), self.data))
        elif event.button.id == 'raid-metadata':
            self.app.push_screen(RaidMetadataDialog(self.entry.original['name']))
        elif event.button.id == 'raid-progress':
            self.app.push_screen(RaidProgressDialog(self.entry.original['name']))
        elif event.button.id == 'device-health' and self.entry.kind == 'disk':
            from .system_resource_views import disk_view

            def update(report):
                disk = self.entry.original
                if self.data is self.app.snapshots.get(0):
                    self.app.disk_checks[disk['device']] = report
                cells, detail = disk_view(disk, self.data['disks'], report)
                self.entry = replace(self.entry, cells=cells, detail=detail)
                self.query_one('#detail-body', Static).update(Text(detail_text(detail)))

            self.app.push_screen(DeviceHealthDialog(disk=self.entry.original['binding'], on_result=update))
        elif event.button.id == 'device-health' and self.entry.kind == 'raid_member':
            self.app.push_screen(DeviceHealthDialog(raid_member=self.entry.original['disk_link']))
        elif event.button.id == 'current-raid-health':
            row = self.entry.original
            self.app.push_screen(DeviceHealthDialog(current_member=(row['array'], row['member'])))
        elif event.button.id in {'investigate-raid-array', 'current-raid-array'}:
            event.button.disabled = True
            self.run_worker(self.open_raid_followup(event.button))
        elif event.button.id == 'device-health':
            self.app.push_screen(DeviceHealthDialog(self.entry.original['device'], self.entry.original['mount_id']))
        elif event.button.id=='service-context' and self.entry.kind=='service_message':
            index=self.entry.navigation['record_index']
            self.app.push_screen(RecordsDialog(self.data,records=self.data['journal_records'][max(0,index-3):index+4]))
        elif event.button.id in {'service-period','service-current'} and self.entry.kind=='service_message':
            from .service_diagnostics import followup_window
            start,end=followup_window(self.entry.original)
            app=self.app;target=self.entry.navigation['current_page']
            while len(app.screen_stack)>1:app.pop_screen()
            if event.button.id=='service-period':
                app.set_inquiry_anchor(self.entry,self.data)
                app.start_investigation('period',start=start,end=end,preserve_anchor=True)
                app.notice='Selected two minutes around a service journal receipt time. Journal scope uses Settings; temporal proximity is not causality.'
                app.update_status()
            else:
                app.set_inquiry_anchor(self.entry,self.data)
                for cache in (app.snapshots,app.snapshot_options,app.collection_attempts):cache.pop(target,None)
                app.select_page(target)
                app.notice='Collect current readings for comparison; they do not establish conditions at the earlier service error.'
                app.update_status();app.call_later(app.ensure_snapshot)
        elif event.button.id=='select-boot':
            self.app.set_inquiry_anchor(self.entry,self.data)
            if self.entry.kind == 'omitted_boot':
                window = self.data['requested_window']
                if window['since_realtime_us'] is not None and window['until_realtime_us'] is not None:
                    mode = 'period'
                else:
                    mode = 'before-restart'
                while len(self.app.screen_stack) > 1:
                    self.app.pop_screen()
                self.app.start_investigation(mode, start=window['since_realtime_us'], end=window['until_realtime_us'],
                    boot_selector=self.entry.navigation['boot_id'], preserve_anchor=True,
                    system_journal=self.data['journal_scope']['requested'] == 'system')
                return
            source=self.entry.original; boot=source.get('boot',source)
            self.app.session.update_setting('boot_selector',boot['boot_id'])
            if self.app.session.settings.investigation_mode:
                self.app.session.update_setting('investigation_mode','now' if boot.get('index')==0 else 'before-restart')
            self.app.snapshots.pop(5,None)
            self.app.snapshot_options.pop(5,None)
            self.app.collection_attempts.pop(5,None)
            self.dismiss(); self.app.select_page(5)
            self.app.persist_settings()
            self.app.notice='Optional boot filter selected. Investigate loads the explicitly selected context.'; self.app.update_status()
        else: self.dismiss()

    async def open_raid_followup(self, button):
        from .raid_navigation import current_candidates, followup_settings
        from .workspace import current_raid_entry, related_raid_entry

        app = self.app
        current = button.id == 'current-raid-array'
        label = button.label
        button.label = 'Reading…'
        try:
            options = replace(app.session.settings)
            if current:
                snapshot = await app.collector(0, options)
                source = current_candidates(self.entry.original, snapshot)
                matches = source['candidates']
                target = (current_raid_entry(matches[0], source)
                          if len(matches) == 1 and matches[0]['array']['name'] == self.entry.original['array'] else
                          Entry(('Current Storage',), source,
                                {'Current storage sampled at': source['time'] or 'Not verified',
                                 'What it means': source['message']}, 'raid_current_matches'))
            else:
                snapshot = app.snapshots.get(5)
                if not snapshot or snapshot.get('command') != 'investigate' or 'raid_history' not in snapshot:
                    import time

                    snapshot = await app.collector(5, followup_settings(options, time.time_ns() // 1000))
                target = related_raid_entry(self.entry.original, snapshot)
        except (OSError, ValueError, TimeoutError, KeyError, TypeError) as error:
            title = 'Current RAID array' if current else 'Investigate RAID history'
            snapshot = self.data
            target = Entry((title,), None, {'Coverage': ui_collection.failure_message(title, error)})
        finally:
            if self.is_mounted:
                button.label = label
                button.disabled = False
        if self.is_mounted and app.screen is self:
            app.open_entry(target, snapshot)


class ServiceDialog(ModalScreen):
    """Load one selected unit on entry; cancellation reaps its isolated CLI worker."""
    BINDINGS=[Binding('escape','back','Back'),Binding('r','retry','Refresh'),Binding('p','problems','Messages'),
              Binding('e','original','Original fields')]

    def __init__(self,entry,data):
        super().__init__(); self.entry=entry; self.data=data
        self.report=None; self.collection_task=None
        self.period={}
        self.verification = (entry.navigation or {}).get('verification')
        self.http_target = {'unit': entry.original['unit']}
        self.scope_error=False

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static(literal(self.entry.original['unit']),classes='dialog-title')
            with VerticalScroll():
                yield Static('',id='service-explanation',markup=False)
            yield Static('Read-only system service query; existing access only. r refreshes; Esc returns.',classes='hint',markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Messages',id='service-messages',disabled=True,variant='primary')
                yield Button('Logs',id='service-logs',disabled=True)
                yield Button('Original fields',id='service-original',disabled=True)
                yield Button('Back',id='service-back')
            with ActionBar(classes='buttons'):
                yield Button('Evidence',id='service-evidence',disabled=True)
                if self.verification:
                    yield Button('Local HTTP check', id='service-http-check', disabled=True)

    def on_mount(self):
        if self.verification:
            self.period = dict(self.entry.navigation['period'])
            self.action_retry()
            return
        settings=self.app.session.settings
        context=(self.data or {}).get('inquiry_context')
        if context is None:
            snapshot=self.data if (self.data or {}).get('command')=='investigate' else self.app.snapshots.get(5)
            if snapshot and snapshot.get('command')=='investigate' and (
                    snapshot is self.data or self.app.snapshot_options.get(5)==asdict(settings)):
                boot=snapshot['boot_filter']
                context=dict(mode=snapshot['mode'],requested_window=snapshot['requested_window'],
                    requested_boot_filter=boot['requested'],resolved_boot_filter=boot['resolved'])
        if context is not None:
            window=context['requested_window']
            if window['since_realtime_us'] is not None:
                self.period=dict(since_us=window['since_realtime_us'],until_us=window['until_realtime_us'])
            boot_id=context['resolved_boot_filter']
            if boot_id: self.period['boot_id']=boot_id
            self.scope_error=not boot_id and (context['requested_boot_filter'] is not None or context['mode']=='before-restart')
        elif settings.investigation_mode:
            if settings.investigation_mode=='period' and settings.since_us and settings.until_us:
                self.period=dict(since_us=int(settings.since_us),until_us=int(settings.until_us))
            if len(settings.boot_selector)==32: self.period['boot_id']=settings.boot_selector
            self.scope_error=(bool(settings.boot_selector) and 'boot_id' not in self.period
                              or settings.investigation_mode=='before-restart' and not settings.boot_selector)
        self.action_retry()

    def action_retry(self):
        if self.collection_task is not None: return
        if self.verification:
            self.http_target = {'unit': self.entry.original['unit']}
            self.query_one('#service-http-check', Button).disabled = not self.scope_error
        if self.scope_error:
            self.query_one('#service-explanation',Static).update(
                'Selected boot is unresolved. Collect the Investigate inquiry first. No wider journal query was run.')
            return
        self.report=None
        self.query_one('#service-explanation',Static).update('Loading current service status and '+('unit logs for the Investigate scope...' if self.period else 'current-boot unit logs...'))
        for name in ('service-messages','service-logs','service-original','service-evidence'): self.query_one('#'+name,Button).disabled=True
        self.collection_task=asyncio.create_task(self.load_service())

    async def load_service(self):
        try:
            from .service import view
            value=await self.app.service_collector(self.entry.original['unit'],**self.period)
            content = view(value)
            if self.verification:
                from .service_diagnostics import after_fix
                value['verification'] = after_fix(value, self.verification)
                self.http_target = value['verification'].pop('probe_target', self.http_target)
                content = {**value['verification'], **content}
                self.query_one('#service-http-check', Button).disabled = 'Observed HTTP responses (UTC)' in value['verification']
            explanation=Text(detail_text(content))
            self.query_one('#service-explanation',Static).update(explanation)
            self.report=value
            self.query_one('#service-messages',Button).disabled=not value['journal_records']
            self.query_one('#service-logs',Button).disabled=not value['journal_records']
            self.query_one('#service-original',Button).disabled=False
            self.query_one('#service-evidence',Button).disabled=False
            self.query_one('#service-messages' if value['journal_records'] else '#service-original',Button).focus()
        except asyncio.CancelledError: raise
        except Exception as error:
            message=ui_collection.failure_message('Service '+self.entry.original['unit'],error)
            self.query_one('#service-explanation',Static).update(message+' Esc returns.')
            if self.verification:
                self.query_one('#service-http-check', Button).disabled = False
        finally: self.collection_task=None

    async def on_unmount(self):
        if self.collection_task is not None:
            task=self.collection_task;task.cancel()
            await asyncio.gather(task,return_exceptions=True)

    def action_back(self): self.dismiss()
    def action_original(self):
        if self.report is not None: self.app.push_screen(RawDialog(self.report,'Original service status and unit logs'))
    def action_problems(self):
        if self.report is not None:
            from .workspace import Entry
            self.app.push_screen(SourceDialog(Entry(('Service messages',),self.report,None,'service_messages'),self.report))
    def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='service-messages':self.action_problems()
        elif event.button.id=='service-logs' and self.report is not None:
            self.app.push_screen(RecordsDialog(self.report,records=self.report['journal_records']))
        elif event.button.id=='service-original': self.action_original()
        elif event.button.id == 'service-http-check': self.app.push_screen(LocalHttpDialog(self.http_target))
        elif event.button.id=='service-evidence' and self.report is not None:
            from .service import view
            entry=Entry((self.report['unit']+' — retained service messages',),self.report,
                        {**self.report.get('verification', {}), **view(self.report)},'service_messages')
            self.app.show_evidence(entry,self.report)
        else: self.dismiss()


class SshStatisticsDialog(ModalScreen):
    """One cancellable SSH query with retained source/time context."""
    time_windows=True
    domain='ssh';report_heading='SSH authentication history';default_window='boot'
    snapshot_key='ssh_snapshot';collector_key='ssh_collector';report_kind='ssh_report'
    groups=((('Usernames','users'),('Peers','peers'),('Times','timeline')),(('Records','records'),('Original','original'),('Evidence','evidence')))
    BINDINGS=[Binding('escape','dismiss','Back'),Binding('r','refresh','Refresh'),Binding('e','original','Original')]

    def __init__(self):
        super().__init__();self.report=None;self.collection_task=None;self.active_read=None;self.pending=None;self.generation=0
        self.options={'window':self.default_window,'since_us':None,'until_us':None}

    def report_view(self):
        from .ssh_presentation import view
        return view(self.report)

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static(self.report_heading+' — read-only',classes='dialog-title',markup=False)
            windows=((('Since boot','boot'),('Last hour','hour')),(('Last day','day'),('Period','period'))) if self.time_windows else ()
            if windows:
                with ActionBar(classes='buttons'):
                    for options in windows:
                        for label,key in options:yield Button(label,id=self.domain+'-'+key)
            with VerticalScroll():yield Static('Reading '+self.report_heading+' within source bounds; Esc cancels and returns.',id=self.domain+'-explanation',markup=False)
            with ActionBar(classes='buttons'):
                for options in self.groups:
                    for label,key in options:yield Button(label,id=self.domain+'-'+key,disabled=True)
            with ActionBar(classes='buttons'):
                yield Button('Refresh',id=self.domain+'-refresh');yield Button('Back',id=self.domain+'-back')

    def on_mount(self):
        if getattr(self.app,self.snapshot_key) is not None:
            self.report=getattr(self.app,self.snapshot_key)
            if self.time_windows:
                self.options={key:self.report[key] if key=='window' else self.report['requested_window'][key.replace('_us','_realtime_us')] for key in self.options}
                if self.options['window']!='period':self.options.update(since_us=None,until_us=None)
            self.present()
        else:self.action_refresh()

    def present(self):
        self.query_one('#'+self.domain+'-explanation',Static).update(Text(detail_text(self.report_view())))
        for key in (key for group in self.groups for _,key in group):self.query_one('#'+self.domain+'-'+key,Button).disabled=False
        if self.time_windows:
            for key in ('boot','hour','day','period'):self.query_one('#'+self.domain+'-'+key,Button).variant='primary' if self.options['window']==key else 'default'

    def action_refresh(self):
        self.generation+=1;self.report=None;setattr(self.app,self.snapshot_key,None)
        for key in (key for group in self.groups for _,key in group):self.query_one('#'+self.domain+'-'+key,Button).disabled=True
        self.query_one('#'+self.domain+'-explanation',Static).update('Reading '+self.report_heading+' within source bounds; Esc cancels and returns. No previous result is substituted on failure.')
        self.pending=(dict(self.options,system_journal=self.app.session.settings.system_journal) if self.time_windows else {},self.generation)
        if self.active_read is not None and not self.active_read.done() and not self.active_read.cancelling():self.active_read.cancel()
        if self.collection_task is None or self.collection_task.done():self.collection_task=asyncio.create_task(self.load())

    async def load(self):
        while self.pending is not None:
            options,generation=self.pending;self.pending=None
            self.active_read=asyncio.create_task(getattr(self.app,self.collector_key)(**options))
            try:
                value=await asyncio.shield(self.active_read)
                if generation!=self.generation:continue
                self.report=value;setattr(self.app,self.snapshot_key,value);self.present()
            except asyncio.CancelledError:
                if not self.active_read.done() and not self.active_read.cancelling():self.active_read.cancel()
                await asyncio.gather(self.active_read,return_exceptions=True)
                if self.pending is None:raise
            except Exception as error:
                if generation==self.generation and self.is_mounted:
                    message=ui_collection.failure_message(self.report_heading,error)
                    self.query_one('#'+self.domain+'-explanation',Static).update(message+' Esc returns.')
            finally:self.active_read=None

    async def on_unmount(self):
        self.pending=None
        if self.collection_task is not None:
            self.collection_task.cancel();await asyncio.gather(self.collection_task,return_exceptions=True)

    def action_original(self):
        if self.report is not None:self.app.push_screen(RawDialog(self.report,'Original '+self.report_heading+' report'))

    def on_button_pressed(self,event):
        event.stop();key=event.button.id.removeprefix(self.domain+'-')
        if key in {'boot','hour','day'}:
            self.options={'window':key,'since_us':None,'until_us':None};self.action_refresh()
        elif key=='period':
            def select(start,end):
                self.options={'window':'period','since_us':start,'until_us':end};self.action_refresh()
            self.app.push_screen(PeriodDialog(self.options['since_us'],self.options['until_us'],select))
        elif key=='refresh':self.action_refresh()
        elif key=='back':self.dismiss()
        elif key=='original':self.action_original()
        elif self.report is not None:
            if key=='external':
                from .port_presentation import external_check
                self.app.push_screen(DetailDialog(Entry(('External verification',),None,external_check()),self.report))
            elif key=='simulate':self.open_simulation()
            elif key=='records':self.app.push_screen(RecordsDialog(self.report,records=self.report['records']))
            elif key=='evidence':self.app.show_evidence(Entry((self.report_heading,),self.report,self.report_view(),self.report_kind),self.report)
            else:self.app.push_screen(SourceDialog(Entry((self.report_heading+' / '+key,),self.report,self.report_view(),self.domain+'_'+key),self.report))


class FirewallDialog(SshStatisticsDialog):
    """Firewall snapshots and Fail2ban evidence share bounded serial collection."""
    domain='firewall';report_heading='Firewall and Fail2ban';default_window='day'
    snapshot_key='firewall_snapshot';collector_key='firewall_collector';report_kind='firewall_report'
    groups=((('Rules','rules'),('Chains','chains'),('Sets','sets')),
            (('Jails','jails'),('Bans','bans'),('Sources','sources')),
            (('Records','records'),('Original','original'),('Evidence','evidence')))

    def report_view(self):
        from .firewall_presentation import view
        return view(self.report)


class PortsDialog(SshStatisticsDialog):
    """Explicit current binding/policy inquiry; no history selectors or remote probes."""
    time_windows=False;domain='ports';report_heading='Port accessibility'
    snapshot_key='ports_snapshot';collector_key='ports_collector';report_kind='ports_report'
    groups=((('Ports','listeners'),('Forwarding','translations'),('Sources','sources')),
            (('External check','external'),('Simulate','simulate'),('Original','original'),('Evidence','evidence')))

    def report_view(self):
        from .port_presentation import view
        return view(self.report)

    def open_simulation(self):
        def open_proposal(path):
            from .firewall_simulation import read_proposal, simulate

            result=simulate(self.report,read_proposal(path))
            entry=Entry(('Firewall simulation',),result,kind='firewall_simulation')
            self.app.call_later(self.app.push_screen,SourceDialog(entry,result))

        self.app.push_screen(ValueDialog('Firewall proposal JSON file','',open_proposal,
                                         file_input=True))


class RecordsDialog(ModalScreen):
    """Readable, scrollable source messages; exact retained objects remain available."""
    BINDINGS=[Binding('escape','dismiss','Back'),Binding('e','original','Original fields'),Binding('v','evidence','Evidence'),
              Binding('ctrl+right','next_records','Next records'),Binding('ctrl+left','previous_records','Previous records')]

    def __init__(self,data,finding=None,*,record=None,records=None):
        super().__init__()
        from .investigation import linked_records
        self.records=records if records is not None else [record] if record is not None else linked_records(data,finding)
        self.data=data
        self.record_offset=0
        self.linkage=records if records is not None else resolve(data,finding) if finding is not None else record

    def messages(self):
        from .investigation import utc
        if not self.records:
            yield Static('No original record resolved. Original fields retain reference details; no source message is guessed.',markup=False)
        for record in self.records[self.record_offset:self.record_offset+16]:
            if 'message' in record:
                metadata=record.get('metadata',{})
                text=utc(record['reference'].get('realtime_us'))+' | '+str(metadata.get('comm',''))+' | PID '+str(metadata.get('pid',''))
                if record.get('reported_local_time'):text='Reported local '+record['reported_local_time']+' | timezone / boot unverified'
                if metadata.get('kernel_device'): text+=' | Block device '+metadata['kernel_device']
                if metadata.get('reported_errno'): text+=' | Reported errno '+str(metadata['reported_errno'])
                yield Static(literal(text),markup=False)
                units=record.get('unit_metadata',{})
                if units:
                    yield Static(literal('Reported systemd fields | '+' | '.join(key+'='+value for key,value in units.items())),markup=False)
                if record.get('rejected_unit_metadata'):
                    yield Static(literal('Invalid systemd fields omitted | '+', '.join(record['rejected_unit_metadata'])),markup=False)
                yield Static(literal(record['message']),markup=False)
                if record.get('observation'):yield Static(literal(record['observation']['meaning']),markup=False)
            else:
                from .recording_presentation import sample_view
                yield Static(Text(detail_text(sample_view(record))),markup=False)

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static('Recorded source evidence',classes='dialog-title',markup=False)
            with VerticalScroll(id='readable-records'): yield from self.messages()
            yield Static('',id='record-position',classes='hint',markup=False)
            yield Static('Receipt time may differ from event time. e opens complete original fields; Esc returns.',classes='hint',markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Previous',id='record-previous'); yield Button('Next',id='record-next')
                yield Button('Original fields',id='original'); yield Button('Back',id='back')
            with ActionBar(classes='buttons'):yield Button('Evidence',id='pin-evidence')

    def on_mount(self): self.position()
    def position(self):
        self.query_one('#record-position',Static).update('Retained records '+str(self.record_offset+1 if self.records else 0)+'–'+str(min(self.record_offset+16,len(self.records)))+' of '+str(len(self.records))+'. Reports can overlap; no independent corroboration is inferred.')
        self.query_one('#record-previous',Button).disabled=self.record_offset==0
        self.query_one('#record-next',Button).disabled=self.record_offset+16>=len(self.records)
    def action_evidence(self):
        entry=Entry(('Referenced records',),self.records,{'What it means':'These exact retained records keep their original source context.'},'retained_records')
        self.app.show_evidence(entry,self.data)
    def action_original(self): self.app.push_screen(RawDialog(self.linkage,'Complete source references and originals'))
    async def change_records(self,step):
        self.record_offset=max(0,min(max(0,(len(self.records)-1)//16*16),self.record_offset+step))
        container=self.query_one('#readable-records',VerticalScroll)
        await container.remove_children(); await container.mount(*self.messages()); container.scroll_home(animate=False); self.position()
    async def action_next_records(self): await self.change_records(16)
    async def action_previous_records(self): await self.change_records(-16)
    async def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='pin-evidence':self.action_evidence()
        elif event.button.id=='original': self.action_original()
        elif event.button.id=='record-next': await self.action_next_records()
        elif event.button.id=='record-previous': await self.action_previous_records()
        else: self.dismiss()


class SourceDialog(ModalScreen):
    BINDINGS=[Binding('escape','dismiss','Back'),Binding('e','original','Original source'),
              Binding('v','evidence','Evidence'),Binding('ctrl+right','next_page','Next records'),Binding('ctrl+left','previous_page','Previous records'),
              Binding('s','summary','Source summary')]
    PAGE_SIZE=64

    def __init__(self,entry,data):
        super().__init__(); self.entry=entry; self.data=data
        self.heading,self.columns,self.entries=source_table(entry,data)
        self.page_offset=0

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static(literal(self.heading),classes='dialog-title')
            state=self.entry.original.get('state','retained') if isinstance(self.entry.original,dict) else 'retained report group'
            hint='Source state: '+str(state)+' | Bounded evidence; no complete-health verdict'
            if self.entry.kind == 'historical_baseline':
                summary = self.entry.original.get('outcome', self.entry.cells[2])
                hint = summary + ' | First check: ' + self.entry.original['next_check']
            if self.entry.kind=='atop' and self.entry.original.get('recordings'):
                labels={'recording_missing':'recording missing','atop_tool_missing':'Atop unavailable',
                        'recording_permission_denied':'access denied','no_samples_in_window':'no samples',
                        'combined_replay_limit':'replay limit reached'}
                dates=[row['date']+' '+('retained' if row['state']=='available' else
                       labels.get(row['reason'],'replay unavailable')) for row in self.entry.original['recordings']]
                hint=' | '.join(dates)+' | s explains coverage'
            if self.entry.kind=='ports_listeners':hint='Collected INPUT policy for new TCP/UDP flows; open a port for conditions and source coverage. Internet reachability has not been tested.'
            if self.entry.kind == 'firewall_simulation' and self.entry.original.get('edits') == []:
                hint = 'Open a flow to see matched rules and where an uncertain chain path stops.'
            if self.entry.kind == 'dns_investigation':
                hint = ('Resolver and lookup health remain unknown without supporting records.' if not self.entries else
                        'Open a report for its service, invocation, journal evidence and first check.')
            if self.entry.kind == 'raid_arrays':
                hint = 'Open an array for member states, rebuild progress and coverage.'
            if self.entry.kind == 'disks':
                hint = 'Enter opens disk details and health checks. (?) marks an uncertain mount. Press s for coverage.'
            if self.entry.kind == 'filesystems':
                hint = 'Open a mount for available space, inode counts and device health where supported.'
            if self.entry.kind == 'raid_history':
                hint = ('Matches use the retained investigation. Open Data coverage for its time window, boot and recording gaps.'
                        if 'focus_array' in self.entry.original else
                        'Open an event for its RAID report and disk evidence, or Data coverage for recording status and gaps.')
            if self.entry.kind == 'raid_current_matches':
                hint = self.entry.original['message']
            yield Static(literal(hint),id='source-hint',classes='hint')
            yield DataTable(id='source-table',cursor_type='row',zebra_stripes=True)
            empty='No session rows reported; this does not establish that nobody is logged in. s explains coverage.' if self.entry.kind=='login_sessions' else 'No rows in this view. Events may still exist; s explains coverage, e opens originals.'
            if self.entry.kind == 'disks':
                empty = ('No supported whole disk names were visible.' if state == 'available'
                         else 'The disk inventory is incomplete or unavailable. Press s for coverage.')
            if self.entry.kind == 'filesystems':
                empty = 'No mount measurements were retained. Press s to check filesystem coverage.'
            if self.entry.kind == 'raid_arrays':
                empty = ('No Linux md arrays were visible.' if state == 'available'
                         else 'Linux RAID inventory could not be assessed. Press s for coverage.')
            if self.entry.kind == 'raid_history' and 'focus_array' in self.entry.original:
                empty = 'No related RAID event was retained in this investigation. Open Data coverage for scope and gaps.'
            if self.entry.kind == 'raid_current_matches':
                empty = 'Current and historical array identities remain unresolved.'
            if (self.entry.navigation or {}).get('network_context_source'):
                detail=self.entry.detail or {}
                empty=detail.get('What it means',empty)+'\n'+' '.join(detail.get('What you can do',[]))
            yield Static(literal(empty),id='source-empty',classes='hint',markup=False)
            if self.entry.kind != 'disks' or len(self.entries) > self.PAGE_SIZE:
                with ActionBar(classes='buttons'):
                    yield Button('Previous',id='previous'); yield Button('Next',id='next'); yield Button('Back',id='back')
            with ActionBar(classes='buttons'):
                yield Button('Evidence',id='pin-evidence')
                if self.entry.kind == 'disks' and len(self.entries) <= self.PAGE_SIZE:
                    yield Button('Back', id='back')
                if self.entry.kind == 'dns_investigation':
                    yield Button('Current resolver', id='resolver-context')
                if self.entry.kind == 'raid_arrays':
                    yield Button('Save disk identities', id='record-raid-identity')
                if self.entry.kind == 'raid_history':
                    yield Button('Data coverage', id='raid-data-coverage')

    def on_mount(self):
        self.rebuild_table()
        self.query_one(DataTable).focus()

    def on_screen_resume(self):
        if self.entry.kind == 'disks' and self.data is self.app.snapshots.get(0) and self.app.disk_checks:
            from .workspace import disk_rows

            self.entries = disk_rows(self.entry.original, self.app.disk_checks)
            self.rebuild_table()

    def on_resize(self,event):
        if self.is_mounted and self.entry.kind in {'historical_baseline','port_services','ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources','ssh_report','ssh_users','ssh_peers','ssh_timeline','network_issues','network_context','network_addresses','network_routes','network_samples','socket_owners','observations','interfaces','failed_services','scope_details','login_sessions','service_messages','processes','filesystems','disks','raid_arrays','raid_members'}:
            self.call_after_refresh(self.rebuild_table)

    def rebuild_table(self):
        table=self.query_one(DataTable); selected=table.cursor_row; table.clear(columns=True)
        if self.entry.kind in {'historical_baseline','port_services','ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources','ssh_report','ssh_users','ssh_peers','ssh_timeline','network_issues','network_context','network_addresses','network_routes','network_samples','socket_owners','observations','interfaces','failed_services','scope_details','login_sessions','service_messages','processes','filesystems','disks','raid_arrays','raid_members'}:
            weights=([.23,.15,.35,.27] if self.entry.kind=='raid_arrays' else
                    [.29,.21,.22,.28] if self.entry.kind=='disks' else
                    [.30,.30,.19,.21] if self.entry.kind=='filesystems' else
                    [.38,.34,.28] if self.entry.kind=='historical_baseline' else
                    [.20,.13,.30,.37] if self.entry.kind=='login_sessions' else
                    [.20,.12,.20,.48] if self.entry.kind in {'firewall_sources','ports_sources'} else
                    [0.40,0.12,0.48] if len(self.columns)==3 else [0.28,0.26,0.14,0.32])
            usable=max(12,self.app.size.width-8-2*len(self.columns))
            if self.entry.kind == 'disks' and self.app.size.width < 70:
                table.add_column('Disk', width=max(8, self.app.size.width - 27))
                table.add_column('Health', width=14)
            else:
                for column,weight in zip(self.columns,weights): table.add_column(column,width=max(3,int(usable*weight)))
        else: table.add_columns(*self.columns)
        self.populate()
        if table.row_count: table.move_cursor(row=min(selected,table.row_count-1))

    def populate(self):
        table=self.query_one(DataTable); table.clear()
        self.query_one('#source-empty',Static).display=not self.entries
        for index in range(self.page_offset,min(len(self.entries),self.page_offset+self.PAGE_SIZE)):
            cells = self.entries[index].cells
            if self.entry.kind == 'disks' and len(table.columns) == 2:
                cells = cells[0].split(' | ')[0], cells[2]
            table.add_row(*(literal(c) for c in cells),key=str(index))
        title=self.heading+' | '+str(self.page_offset+1 if self.entries else 0)+'-'+str(min(len(self.entries),self.page_offset+self.PAGE_SIZE))+'/'+str(len(self.entries))
        self.query_one('.dialog-title',Static).update(literal(title))
        if self.entry.kind == 'disks':
            self.query_one('#source-hint', Static).display = self.app.size.height >= 16 and bool(self.entries)
        if self.query('#previous'):
            self.query_one('#previous',Button).disabled=self.page_offset==0
            self.query_one('#next',Button).disabled=self.page_offset+self.PAGE_SIZE>=len(self.entries)

    def action_next_page(self):
        if self.page_offset+self.PAGE_SIZE<len(self.entries): self.page_offset+=self.PAGE_SIZE; self.populate()
    def action_previous_page(self):
        if self.page_offset: self.page_offset=max(0,self.page_offset-self.PAGE_SIZE); self.populate()
    def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='pin-evidence':self.action_evidence()
        elif event.button.id == 'raid-data-coverage': self.action_summary()
        elif event.button.id == 'resolver-context':
            self.app.push_screen(ResolverContextDialog())
        elif event.button.id == 'record-raid-identity':
            event.button.disabled = True
            self.query_one('#source-hint', Static).update(literal('Reading and saving current member identities…'))
            self.run_worker(self.record_raid_identity())
        elif event.button.id=='next': self.action_next_page()
        elif event.button.id=='previous': self.action_previous_page()
        else: self.dismiss()

    def on_data_table_row_selected(self,event):
        event.stop(); self.app.open_entry(self.entries[int(event.row_key.value)],self.data)

    def on_data_table_row_highlighted(self, event):
        if self.entry.kind == 'raid_history' and event.row_key.value is not None:
            event.stop()
            detail = self.entries[int(event.row_key.value)].detail
            change = detail.get('Before member loss')
            hint = ('Before member loss | ' + change if change else
                    'No single disabled member identified. Open the event for journal evidence.')
            self.query_one('#source-hint', Static).update(literal(hint))
        if self.entry.kind == 'raid_arrays' and event.row_key.value is not None:
            event.stop()
            detail = self.entries[int(event.row_key.value)].detail
            self.query_one('#source-hint', Static).update(literal('First check | ' + detail['First check']))

    async def record_raid_identity(self):
        try:
            report = await ui_collection.collect_arguments(['record-raid-identity', '--json'])
            message = (f"Saved {report['members_recorded']} member identities. "
                       f"{report['members_skipped']} skipped. Open a new investigation to use them.")
        except (OSError, ValueError, TimeoutError, KeyError):
            message = 'No RAID identities were saved. Check local archive access and whether the members expose stable identifiers.'
        if self.is_mounted:
            self.query_one('#source-hint', Static).update(literal(message))
            self.query_one('#record-raid-identity', Button).disabled = False

    def action_evidence(self):self.app.show_evidence(self.entry,self.data)
    def action_original(self): self.app.push_screen(RawDialog(self.entry.original))

    def action_summary(self):
        from .workspace import Entry
        from .socket_presentation import snapshot_view
        from .recording_presentation import baseline_detail, recording_view
        from .crash_presentation import source_view
        source=self.entry.original
        explain={'sockets':snapshot_view,'atop':recording_view,'historical_baseline':baseline_detail,'pstore':source_view,'pstore_archive':source_view}
        if self.entry.kind == 'raid_history':
            from .raid_history import coverage_detail

            detail = {**(self.entry.detail or {}), **coverage_detail(source)}
            self.app.push_screen(DetailDialog(Entry(('RAID history | Data coverage',), source, detail), self.data))
            return
        if self.entry.kind in {'dns_investigation', 'raid_current_matches', 'raid_services'} or (self.entry.navigation or {}).get('network_context_source'):detail=self.entry.detail
        elif self.entry.kind in {'port_services','ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources','ssh_report','ssh_users','ssh_peers','ssh_timeline','network_issues','network_context','network_addresses','network_routes','network_samples','socket_owners','observations','interfaces','failed_services','scope_details','login_sessions','service_messages','processes','filesystems','disks','raid_arrays','raid_members'}: detail=self.entry.detail or {'What it means':'Retained source rows only; open an individual row for context.'}
        elif self.entry.kind in explain: detail=explain[self.entry.kind](source)
        else:
            detail={'Source':self.entry.cells[0],'State':source.get('state','retained') if isinstance(source,dict) else 'retained reports',
                'Meaning':'Only retained candidates and supported signatures are shown. No matches is not an all-clear; use original evidence for unclassified records.',
                'Coverage limits':source.get('limitations',[]) if isinstance(source,dict) else ['Counts are reports, not separate incidents.']}
        self.app.push_screen(DetailDialog(Entry((self.heading,),source,detail),self.data))


class PeriodDialog(ModalScreen):
    """Apply both explicit time boundaries atomically; invalid edits save nothing."""
    BINDINGS=[Binding('escape','cancel','Cancel')]

    def __init__(self,start,end,callback,*,after=None):
        super().__init__();self.start,self.end,self.callback=start,end,callback
        self.after = after

    def compose(self):
        from .time_window import display,HELP
        with Vertical(classes='edit-dialog'):
            title = ('Check after fix — start after your change' if self.after is not None
                     else 'Investigate a selected period — boot filter optional')
            yield Static(title,classes='dialog-title',markup=False)
            yield Static(HELP,markup=False)
            yield Input(value=display(self.start) if self.start else '',placeholder='Start with timezone',id='period-start',max_length=64)
            yield Input(value=display(self.end) if self.end else '',placeholder='End with timezone',id='period-end',max_length=64)
            yield Static('Both boundaries are required. Enter applies the complete range.',id='period-validation',markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Check later period' if self.after is not None else 'Investigate period',
                             id='period-apply',variant='primary')
                yield Button('Cancel',id='period-cancel')

    def on_mount(self):self.query_one('#period-start',Input).focus()
    def action_cancel(self):self.dismiss()
    def apply(self):
        from .time_window import parse
        from .journal import validate_window
        try:
            start=parse(self.query_one('#period-start',Input).value)
            end=parse(self.query_one('#period-end',Input).value)
            validate_window(start,end)
        except (ValueError,argparse.ArgumentTypeError):
            self.query_one('#period-validation',Static).update('Use valid start/end with explicit timezone; start must not exceed end. Nothing was saved.')
            return
        if self.after is not None and start <= self.after:
            self.query_one('#period-validation',Static).update('Choose a start after the retained incident and your change.')
            return
        self.dismiss();self.callback(start,end)
    def on_input_submitted(self,event):
        event.stop()
        if event.input.id=='period-start':self.query_one('#period-end',Input).focus()
        else:self.apply()
    def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='period-apply':self.apply()
        else:self.dismiss()


class ValueDialog(ModalScreen):
    BINDINGS=[Binding('escape','cancel','Cancel')]

    def __init__(self,label,value,callback,*,persistent=False,file_input=False):
        super().__init__(); self.label_text=label; self.value=str(value); self.callback=callback; self.persistent=persistent
        self.file_input=file_input

    def compose(self):
        with Vertical(classes='edit-dialog'):
            yield Static(literal(self.label_text),classes='dialog-title')
            yield Input(value=self.value,max_length=4096 if self.file_input else 64,id='value')
            if self.label_text in {'Incident start (date/time)','Incident end (date/time)'}:
                from .time_window import HELP
                yield Static(HELP,markup=False)
            hint=('Uses the retained firewall snapshot. Set "compare_filter_states": true in the JSON to show chain paths by conntrack state.' if self.file_input else
                  'Enter applies and saves preferences; Esc cancels.' if self.persistent else 'Session only. Enter applies; Esc cancels.')
            yield Static(hint,id='validation',markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Simulate' if self.file_input else 'Apply',id='apply',variant='primary'); yield Button('Cancel',id='cancel')

    def on_mount(self): self.query_one(Input).focus()
    def action_cancel(self): self.dismiss()
    def on_input_submitted(self,event): event.stop(); self.apply()
    def on_button_pressed(self,event):
        event.stop()
        if event.button.id=='apply': self.apply()
        else: self.dismiss()

    def apply(self):
        value=self.query_one(Input).value
        if self.file_input and not value.isprintable():
            self.query_one('#validation',Static).update('Enter a local proposal file path.'); return
        if not self.file_input and any(not 32<=ord(c)<=126 for c in value):
            self.query_one('#validation',Static).update('Use printable ASCII; original evidence is never changed.'); return
        try: self.callback(value)
        except (ValueError,argparse.ArgumentTypeError) as error:
            message=str(error) if self.file_input else 'Invalid value; previous setting retained.'
            self.query_one('#validation',Static).update(literal(message)); return
        self.dismiss()


class ResolverContextDialog(ModalScreen):
    BINDINGS = [Binding('escape', 'dismiss', 'Close')]

    def __init__(self, case=None):
        from .dns_investigation import invocation_selector, replica_selector

        super().__init__()
        self.case = case
        self.replica = replica_selector(case)
        self.invocation = invocation_selector(case)
        self.read_task = None

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static('Current resolver configuration', classes='dialog-title', markup=False)
            yield Static('Enter a service name to find its workload automatically. A local PID is optional.', markup=False)
            unit = self.case['unit'] if self.case else ''
            if self.case and self.case['evidence'][0].get('replica'):
                yield Static('FaultLens can look for the Compose service from the reporting replica. You can also enter a service name.', markup=False)
                if unit == 'docker.service' or not unit.endswith('.service'):
                    unit = ''
            if self.replica:
                unit = ''
            yield Input(value=unit, id='resolver-target', max_length=255)
            with VerticalScroll():
                yield Static('', id='resolver-result', markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Read configuration', id='read-resolver', variant='primary')
                yield Button('Close', id='close-resolver')

    def on_mount(self):
        if self.replica:
            self.start_read()

    def on_input_submitted(self, event):
        event.stop()
        self.start_read()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == 'read-resolver':
            self.start_read()
        else:
            self.dismiss()

    def start_read(self):
        if self.read_task is not None:
            return
        from .resolver_context import selector

        target = self.query_one('#resolver-target', Input).value.strip()
        automatic = not target and self.replica is not None
        try:
            if not automatic:
                selector(target)
        except ValueError as error:
            self.query_one('#resolver-result', Static).update(str(error))
            return
        progress = 'Finding the Compose systemd service...' if automatic else 'Reading the selected process configuration...'
        self.query_one('#resolver-result', Static).update(progress)
        self.query_one('#read-resolver', Button).disabled = True
        self.read_task = asyncio.create_task(self.collect(None if automatic else target))

    async def collect(self, target):
        from .resolver_context import detail, selector, with_journal

        try:
            replica = self.replica if target is None or selector(target)[1] else None
            invocation = {'invocation': self.invocation} if replica and self.invocation is not None else {}
            report = await ui_collection.collect_resolver_context(target, replica=replica, **invocation)
            self.query_one('#resolver-result', Static).update(Text(detail_text(detail(with_journal(report, self.case)))))
        except (OSError, ValueError, TimeoutError):
            self.query_one('#resolver-result', Static).update('Could not read the selected configuration. Check local access and retry.')
        finally:
            self.read_task = None
            if self.is_mounted:
                self.query_one('#read-resolver', Button).disabled = False

    async def on_unmount(self):
        if self.read_task is not None and not self.read_task.done():
            self.read_task.cancel()
            await asyncio.gather(self.read_task, return_exceptions=True)


class RaidProgressDialog(ModalScreen):
    BINDINGS = [Binding('escape', 'dismiss', 'Close')]

    def __init__(self, array):
        super().__init__()
        self.array = array
        self.read_task = None

    def compose(self):
        from .raid_progress import WAIT_SECONDS

        with Vertical(classes='dialog'):
            yield Static(literal('RAID progress · ' + self.array), classes='dialog-title')
            with VerticalScroll():
                yield Static(f'Comparing kernel readings over about {WAIT_SECONDS} seconds…',
                             id='raid-progress-result', markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Close', id='close-raid-progress')

    def on_mount(self):
        self.read_task = asyncio.create_task(self.collect())

    async def collect(self):
        from .system_resource_views import raid_watch_detail

        try:
            report = await ui_collection.collect_raid_progress(self.array)
            message = detail_text(raid_watch_detail(report))
        except (OSError, ValueError, TimeoutError):
            message = 'The RAID progress readings could not be completed.'
        self.query_one('#raid-progress-result', Static).update(Text(message))

    def on_button_pressed(self, event):
        if event.button.id == 'close-raid-progress':
            self.dismiss()

    async def on_unmount(self):
        if self.read_task is not None and not self.read_task.done():
            self.read_task.cancel()
            await asyncio.gather(self.read_task, return_exceptions=True)


class RaidMetadataDialog(ModalScreen):
    BINDINGS = [Binding('escape', 'dismiss', 'Close')]

    def __init__(self, array):
        super().__init__()
        self.array = array
        self.read_task = None

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static(literal('RAID metadata · ' + self.array), classes='dialog-title')
            yield Input(placeholder='Optional extra device, e.g. sdb1', id='raid-candidate', max_length=64)
            with VerticalScroll():
                yield Static('Read current members and the optional device with mdadm.', id='raid-metadata-result', markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Read', id='read-raid-metadata')
                yield Button('Close', id='close-raid-metadata')

    def on_button_pressed(self, event):
        if event.button.id == 'close-raid-metadata':
            self.dismiss()
        elif event.button.id == 'read-raid-metadata' and self.read_task is None:
            candidate = self.query_one('#raid-candidate', Input).value.strip()
            event.button.disabled = True
            self.read_task = asyncio.create_task(self.collect(candidate))

    async def collect(self, candidate):
        from .raid_metadata import detail

        result = self.query_one('#raid-metadata-result', Static)
        result.update('Reading RAID metadata…')
        try:
            report = await ui_collection.collect_raid_metadata(self.array, candidate)
            result.update(Text(detail_text(detail(report))))
        except (OSError, ValueError, TimeoutError):
            result.update('The read could not be completed. Use a kernel device name such as sdb1.')
        finally:
            self.read_task = None
            if self.is_mounted:
                self.query_one('#read-raid-metadata', Button).disabled = False

    async def on_unmount(self):
        if self.read_task is not None:
            self.read_task.cancel()
            await asyncio.gather(self.read_task, return_exceptions=True)


class DiskHistoryDialog(ModalScreen):
    """Preview the latest checks against local samples before choosing to save."""
    BINDINGS = [Binding('escape', 'dismiss', 'Back')]

    def __init__(self, data):
        super().__init__()
        self.data = data
        self.rows = []
        self.message = ''

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static('Disk history', classes='dialog-title')
            yield Static('', id='recording-status', classes='hint')
            yield Static('Reading local history…', id='history-status', classes='hint')
            yield DataTable(cursor_type='row', zebra_stripes=True)
            yield Static('', id='history-reason', classes='hint')
            with ActionBar(classes='buttons'):
                yield Button('Save readings', id='save-readings', disabled=True)
                yield Button('Recording', id='disk-recording', disabled=True)
                yield Button('Back', id='close-history')

    async def on_mount(self):
        await self.load_history()

    async def on_button_pressed(self, event):
        event.stop()
        if event.button.id == 'save-readings':
            await self.load_history(save=True)
        elif event.button.id == 'disk-recording':
            entry = Entry(('Disk recording',), self.recording_detail, self.recording_detail, 'disk_recording')
            self.app.open_entry(entry, self.data)
        else:
            self.dismiss()

    async def load_history(self, save=False):
        from .disk_recording import view

        button = self.query_one('#save-readings', Button)
        button.disabled = True
        result = await asyncio.to_thread(view, self.data['disks'], dict(self.app.disk_checks), save=save)
        self.recording_detail = result['recording_detail']
        self.query_one('#recording-status', Static).update(literal(result['summary']))
        self.query_one('#disk-recording', Button).disabled = False
        self.rows = result['rows']
        self.message = result['message']
        button.disabled = not result['can_save']
        self.draw_history()
        if self.rows:
            self.query_one(DataTable).focus()
        else:
            self.query_one('#disk-recording', Button).focus()

    def on_resize(self):
        if self.message:
            self.draw_history()

    def draw_history(self):
        table = self.query_one(DataTable)
        selected = table.cursor_row
        width = int(self.app.size.width * .96)
        small = self.app.size.height < 14
        self.query_one('#save-readings', Button).label = 'Save' if width < 52 else 'Save readings'
        self.query_one(ActionBar).fit_buttons()
        rising = sum(row['trend'] == 'Worsening' for row in self.rows)
        title = 'Disk history' + (f' | {rising} worsening' if rising else '')
        if self.data['disks']['state'] != 'available':
            title += ' | Partial' if small else ' | Partial inventory'
        self.query_one('.dialog-title', Static).update(literal(title))
        self.query_one('#recording-status', Static).styles.max_height = 1 if small else 2
        status = self.query_one('#history-status', Static)
        status.styles.max_height = 1 if small and self.rows else 3
        status.update(literal(self.message))
        table.clear(columns=True)
        table.add_column('Disk', width=14)
        table.add_column('Trend', width=12)
        if width >= 60:
            table.add_column('Change or limit', width=width - (72 if width >= 104 else 50 if width >= 78 else 38))
        if width >= 78:
            table.add_column('Recorder', width=10)
        if width >= 104:
            table.add_column('Last check (UTC)', width=19)
        for i, row in enumerate(self.rows):
            cells = [row['name'], row['trend']]
            if width >= 60:
                cells.append(row['reason'])
            if width >= 78:
                cells.append(row['recording'])
            if width >= 104:
                cells.append(row['latest'] or '-')
            table.add_row(*(literal(cell) for cell in cells), key=str(i))
        table.move_cursor(row=selected)
        self.show_reason()

    def show_reason(self):
        hint = self.query_one('#history-reason', Static)
        if not self.rows:
            hint.update('')
            return
        hint.styles.max_height = 1 if self.app.size.height < 14 else 3
        row = self.rows[self.query_one(DataTable).cursor_row]
        reason = row['reason']
        if self.app.size.width >= 110 and len(reason) <= int(self.app.size.width * .96) - 72:
            reason = row['detail']['Next check']
        if self.app.size.width < 82:
            reason += ' | Recorder ' + row['recording']
        hint.update(literal(reason + ' | Enter for readings and gaps.'))

    def on_data_table_row_highlighted(self, event):
        event.stop()
        self.show_reason()

    def on_data_table_row_selected(self, event):
        event.stop()
        row = self.rows[int(event.row_key.value)]
        entry = Entry((row['name'] + ' | Disk history',), row['series'], row['detail'], 'disk_trend')
        self.app.open_entry(entry, self.data)


class DiskChecksDialog(ModalScreen):
    """One explicit run against the current inventory. Keep finished reads on stop."""
    BINDINGS = [Binding('escape', 'stop_or_back', 'Stop / Back')]

    def __init__(self, data):
        super().__init__()
        self.data = data
        self.source = data['disks']
        self.targets = [row['binding'] for row in self.source['rows'] if row['binding']]
        self.results = {}
        self.entries = []
        self.read_task = None
        self.stopped = False

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static('Disk health', classes='dialog-title')
            yield Static('', id='disk-progress', classes='hint')
            yield DataTable(cursor_type='row', zebra_stripes=True)
            with ActionBar(classes='buttons'):
                yield Button('Stop', id='stop-disks')
                yield Button('Disk history', id='disk-history', disabled=True)

    def on_mount(self):
        self.app.disk_checks = self.results
        self.read_task = asyncio.create_task(self.collect())

    async def collect(self):
        from .system_resource_views import disk_assessment

        last_result = ''
        for index, binding in enumerate(self.targets, 1):
            self.query_one('#disk-progress', Static).update(literal(
                f"Reading {binding['name']} ({index}/{len(self.targets)}) | Esc to stop" + last_result))
            report = await ui_collection.checked_disk_health(binding)
            self.results[binding['device']] = report
            label, reason, _ = disk_assessment(report)
            last_result = f" | Last result for {binding['name']} | {label} | {reason}"
        self.show_results()

    async def action_stop_or_back(self):
        if self.entries:
            self.dismiss()
            return
        self.stopped = True
        self.read_task.cancel()
        await asyncio.gather(self.read_task, return_exceptions=True)
        self.show_results()

    async def on_button_pressed(self, event):
        event.stop()
        if event.button.id == 'disk-history' and self.entries:
            self.app.push_screen(DiskHistoryDialog(self.data))
            return
        await self.action_stop_or_back()

    async def on_unmount(self):
        if self.read_task and not self.read_task.done():
            self.read_task.cancel()
            await asyncio.gather(self.read_task, return_exceptions=True)

    def on_resize(self):
        if self.entries:
            self.show_results()

    def on_screen_resume(self):
        if self.entries:
            self.show_results()

    def show_results(self):
        from .workspace import disk_rows

        table = self.query_one(DataTable)
        selected = self.entries[table.cursor_row].original if self.entries else None
        priority = {'Warning': 0, 'Review': 1, 'Reported pass': 3}
        self.entries = sorted(disk_rows(self.source, self.results),
                              key=lambda item: priority.get(item.cells[2], 2))
        review = sum(item.cells[2] in {'Warning', 'Review'} for item in self.entries)
        passed = sum(item.cells[2] == 'Reported pass' for item in self.entries)
        unknown = len(self.entries) - review - passed
        title = 'Stopped' if self.stopped else 'Disk health'
        if self.source['state'] != 'available':
            title += ' | Partial inventory'
        compact = self.app.size.width < 64
        summary = (f'{review} review | {unknown} unresolved | {passed} reported pass' if compact else
                   f'{review} for review | {unknown} unresolved | {passed} reported pass')
        self.query_one('.dialog-title', Static).update(literal(f'{title} | {summary}'))
        table.clear(columns=True)
        table.add_column('Disk', width=15)
        table.add_column('Health', width=14)
        if not compact:
            table.add_column('Reason', width=int(self.app.size.width * .96) - 41)
        for index, entry in enumerate(self.entries):
            cells = [entry.original['name'], entry.cells[2]]
            if not compact:
                cells.append(self.reason(entry))
            table.add_row(*(literal(cell) for cell in cells), key=str(index))
            if entry.original is selected:
                table.move_cursor(row=index)
        self.query_one('#stop-disks', Button).label = 'Back'
        self.query_one('#disk-history', Button).disabled = False
        table.focus()
        self.show_reason()

    @staticmethod
    def reason(entry):
        detail = entry.detail
        if entry.cells[2] == 'Not checked':
            return 'Stopped before a result was available.'
        return detail.get('Follow-up') or detail.get('Health result') or detail['Next check']

    def show_reason(self):
        entry = self.entries[self.query_one(DataTable).cursor_row]
        hint = self.query_one('#disk-progress', Static)
        hint.styles.max_height = 1 if self.app.size.height < 14 else 3
        reason = self.reason(entry)
        if (entry.detail.get('Follow-up') and self.app.size.height >= 14
                and len(reason) <= int(self.app.size.width * .96) - 41):
            reason = entry.detail['Next check']
        hint.update(literal(reason + ' | Enter opens disk details and mount paths.'))

    def on_data_table_row_highlighted(self, event):
        event.stop()
        if self.entries:
            self.show_reason()

    def on_data_table_row_selected(self, event):
        event.stop()
        if self.entries:
            self.app.open_entry(self.entries[int(event.row_key.value)], self.data)


class DeviceHealthDialog(ModalScreen):
    BINDINGS = [Binding('escape', 'dismiss', 'Close')]

    def __init__(self, selector=None, mount_id=None, *, raid_member=None, current_member=None, disk=None, on_result=None):
        super().__init__()
        self.disk = disk
        self.on_result = on_result
        self.selector = selector
        self.mount_id = mount_id
        self.raid_member = raid_member
        self.current_member = current_member
        self.read_task = None

    def compose(self):
        with Vertical(classes='dialog'):
            yield Static('Current device health', classes='dialog-title', markup=False)
            with VerticalScroll():
                yield Static('Reading the selected disk…', id='device-health-result', markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Close', id='close-device-health')

    def on_mount(self):
        self.read_task = asyncio.create_task(self.collect())

    async def collect(self):
        from .device_health import detail

        try:
            if self.disk is not None:
                report = await ui_collection.checked_disk_health(self.disk)
                text = detail_text(detail(report))
                self.on_result(report)
            elif self.current_member is not None:
                from .raid_disk_history import CURRENT_SCOPE

                report = await ui_collection.collect_current_raid_member_health(*self.current_member)
                text = detail_text({'Historical relationship': CURRENT_SCOPE, **detail(report)})
            elif self.raid_member is None:
                report = await ui_collection.collect_device_health(self.selector, self.mount_id)
                text = detail_text(detail(report))
            else:
                report = await ui_collection.collect_raid_member_health(self.raid_member)
                text = detail_text(detail(report))
        except (OSError, ValueError, TimeoutError):
            text = ('The current member could not be verified or read.' if self.current_member is not None
                    else 'The device health read could not be completed.')
        self.query_one('#device-health-result', Static).update(Text(text))

    def on_button_pressed(self, event):
        if event.button.id == 'close-device-health':
            self.dismiss()

    async def on_unmount(self):
        if self.read_task is not None and not self.read_task.done():
            self.read_task.cancel()
            await asyncio.gather(self.read_task, return_exceptions=True)


class LocalHttpDialog(ModalScreen):
    """Show the outcome of one explicitly requested local HTTP check."""

    BINDINGS = [Binding('escape', 'dismiss', 'Close')]

    def __init__(self, target):
        super().__init__()
        self.target = target
        self.check_task = None

    def compose(self):
        from .local_http import MAX_ENDPOINT_LENGTH

        with Vertical(classes='edit-dialog'):
            yield Static('Local HTTP check', classes='dialog-title', markup=False)
            yield Static('One GET to the endpoint you enter. This checks the current response.', markup=False)
            if self.target.get('unit'):
                yield Static(f"Selected service: {self.target['unit']}", markup=False)
            yield Input(id='http-endpoint', placeholder='http://localhost:8080/health', max_length=MAX_ENDPOINT_LENGTH)
            with VerticalScroll(id='http-result-scroll'):
                yield Static('', id='http-result', markup=False)
                with Collapsible(title='Evidence and limits', id='http-evidence'):
                    yield Static('', id='http-evidence-text', markup=False)
            with ActionBar(classes='buttons'):
                yield Button('Run check', id='run-http-check', variant='primary')
                yield Button('Trace check', id='run-http-trace')
                yield Button('Close', id='close-http-check')

    def on_mount(self):
        self.query_one('#http-evidence', Collapsible).display = False
        self.query_one('#http-endpoint', Input).focus()

    def on_input_submitted(self, event):
        event.stop()
        self.query_one('#run-http-check', Button).focus()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == 'close-http-check':
            self.dismiss()
        elif event.button.id in {'run-http-check', 'run-http-trace'} and self.check_task is None:
            self.run_check(kernel_trace=event.button.id == 'run-http-trace')

    def run_check(self, *, kernel_trace=False):
        from .local_http import parse_endpoint

        field = self.query_one('#http-endpoint', Input)
        result = self.query_one('#http-result', Static)
        evidence = self.query_one('#http-evidence', Collapsible)
        evidence.collapsed = True
        evidence.display = False
        self.query_one('#http-result-scroll', VerticalScroll).scroll_home(animate=False, immediate=True)
        try:
            endpoint = parse_endpoint(field.value)
        except ValueError as error:
            result.update(literal(str(error)))
            field.focus()
            return
        field.disabled = True
        self.query_one('#run-http-check', Button).disabled = True
        self.query_one('#run-http-trace', Button).disabled = True
        result.update('Checking the local endpoint with kernel tracing…' if kernel_trace else 'Checking the local endpoint…')
        self.check_task = asyncio.create_task(self.collect(endpoint.url, kernel_trace))

    async def collect(self, url, kernel_trace):
        from .local_http import check, detail, summary

        try:
            result = await check(url, kernel_trace=True) if kernel_trace else await check(url)
            rows = [Text.assemble((label, 'bold'), '  ', value) for label, value in summary(result, self.target).items()]
            self.query_one('#http-result', Static).update(Text('\n').join(rows))
            self.query_one('#http-evidence-text', Static).update(Text(detail_text(detail(result, self.target))))
            self.query_one('#http-evidence', Collapsible).display = True
            self.query_one('#http-endpoint', Input).disabled = False
            self.query_one('#run-http-check', Button).disabled = False
            self.query_one('#run-http-trace', Button).disabled = False
        finally:
            self.check_task = None

    async def on_unmount(self):
        if self.check_task is not None:
            task = self.check_task
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


class FaultlensApp(App):
    TITLE='Faultlens'
    SUB_TITLE='Local diagnostics | Read-only'
    ENABLE_COMMAND_PALETTE=False
    CSS='''
    Screen { background: $surface; }
    #status-line { height: 1; padding: 0 1; background: $boost; color: $text-muted; }
    #operation-notice { height: 1; padding: 0 1; }
    #sections { height: 1fr; }
    #sections.compact Tab { padding: 0 0 0 1; }
    TabPane { padding: 0 1; }
    .summary { height: auto; max-height: 5; padding: 0 1; }
    .selected-evidence { height: auto; max-height: 5; background: $boost; padding: 0 1; }
    DataTable { height: 1fr; }
    .dialog-title { height: auto; max-height: 3; text-style: bold; }
    .hint { height: auto; max-height: 3; color: $text-muted; }
    ModalScreen { align: center middle; background: $background; }
    .dialog { width: 96%; height: 94%; padding: 0 1; border: round $primary; background: $surface; }
    .edit-dialog { width: 90%; max-width: 72; height: auto; max-height: 100%; padding: 0 1; border: round $primary; background: $surface; }
    .edit-dialog #validation { height: 1; }
    .buttons { height: 1; min-height: 1; }
    .buttons Button { height: 1; min-height: 1; border: none; min-width: 6; padding: 0 1; margin-right: 1; }
    .buttons Button { background: $primary-darken-2; color: $text; }
    .buttons Button:hover, .buttons Button:focus { background: $primary; text-style: bold; }
    .buttons Button.-primary { background: $primary; text-style: bold; }
    .buttons Button:disabled { background: $panel; color: $text-disabled; }
    ActionBar.buttons { grid-columns: 1fr; grid-rows: 1; grid-gutter: 0 1; }
    ActionBar.buttons Button { width: 100%; min-width: 0; margin: 0; }
    StorageActions.buttons Button { padding: 0; }
    #raw-scalar { height: 1fr; }
    #http-result-scroll { height: auto; max-height: 9; }
    #http-evidence { padding: 0; border: none; }
    '''
    BINDINGS=[Binding('q','quit','Quit'),Binding('r','refresh','Refresh'),Binding('enter','open','Open'),
              Binding('e','original','Original'),Binding('v','evidence','Evidence'),Binding('/','search','Search'),Binding('n','next_match','Next match'),
              Binding('N','previous_match','Previous match'),Binding('?','help','Help'),Binding('s','summary','Summary'),
              Binding('left','previous_tab','Previous section',priority=True),
              Binding('right','next_tab','Next section',priority=True),
              Binding('escape','cancel','Cancel collection'),Binding('ctrl+c','interrupt','Copy / interrupt',priority=True),
              Binding('f6','copy_row','Copy row',priority=True)]

    def __init__(self,session=None,collector=None,initial_collect=True,settings_store=None,settings_status='',service_collector=None,ssh_collector=None,firewall_collector=None,ports_collector=None):
        super().__init__(); self.session=session or Session(); self.collector=collector or ui_collection.collect
        if session is None: self.session.settings=Settings.administrator_defaults()
        self.page=0; self.snapshots={}; self.snapshot_options={}; self.entries={}; self.notice=''; self.job=None
        self.table_models={}; self.rendered_tables={}
        self.disk_checks = {}
        self.evidence_selection=None;self.inquiry_anchor=None;self.active_source_page=0;self.keep_inquiry_once=False
        self.initial_collect=initial_collect; self.search_query=''
        self.collection_attempts={}; self.collection_states={}; self.closing=False; self.workspace_ready=False
        self.settings_store=settings_store; self.settings_status=settings_status
        self.service_collector=service_collector or ui_collection.collect_service
        self.ssh_collector=ssh_collector or ui_collection.collect_ssh;self.ssh_snapshot=None
        self.firewall_collector=firewall_collector or ui_collection.collect_firewall;self.firewall_snapshot=None
        self.ports_collector=ports_collector or ui_collection.collect_ports;self.ports_snapshot=None

    def _handle_exception(self,error):
        # Pinned Textual hook: never render exception locals containing admin evidence.
        self._return_code=1
        if self._exception is None:
            self._exception=error; self._exception_event.set()
        self.exit(1)

    def compose(self):
        yield Header(show_clock=False)
        yield Static('Evidence: not collected',id='status-line',markup=False)
        yield Static('',id='operation-notice',markup=False)
        with WorkspaceTabs(initial='page-0',id='sections'):
            for page,title in TABS.items():
                with TabPane(title,id='page-'+str(page)):
                    if page==0: yield from self.section_widgets(page)
        yield WorkspaceFooter()

    def section_widgets(self,page):
        yield Static('',id='summary-'+str(page),classes='summary',markup=False)
        yield DataTable(id='grid-'+str(page),cursor_type='row',zebra_stripes=True)
        if page in {3,4,5,6,7,STORAGE}: yield Static('',id='selected-evidence-'+str(page),classes='selected-evidence',markup=False)

    def on_mount(self):
        self.populate(self.page)
        self.update_status()
        self.query_one('#grid-0',DataTable).focus()
        self.call_after_refresh(self.start_workspace)

    def start_workspace(self):
        self.workspace_ready=True
        self.ensure_snapshot()

    def on_resize(self,event):
        for tabs in self.query('#sections'):
            tabs.set_class(event.size.width < 85, 'compact')
        for widget in self.query('.summary'): widget.display=event.size.height>=16
        for widget in self.query('.selected-evidence'): widget.display=event.size.height>=20
        self.call_after_refresh(self.relayout)

    def relayout(self):
        if self.is_running:
            if self.query('#grid-'+str(self.page)): self.populate(self.page)

    def check_action(self,action,parameters):
        if action in {'previous_tab','next_tab','open','refresh','original','evidence','search','next_match','previous_match','help','summary'}:
            return len(self.screen_stack)==1
        return True

    def data(self,page=None):
        page=self.page if page is None else page
        if page==6:return self.evidence_selection.report if self.evidence_selection else self.snapshots.get(5) or self.snapshots.get(snapshot_page(self.active_source_page))
        return self.snapshots.get(snapshot_page(page))

    def last_source(self):return 5 if self.snapshots.get(5) is not None else self.active_source_page

    def populate(self,page):
        table=self.query_one('#grid-'+str(page),DataTable); selected=table.cursor_row
        data=self.data(page); options=tuple(asdict(self.session.settings).values())
        cached=self.table_models.get(page)
        if cached is not None and cached[0] is data and cached[1]==options:
            model=cached[2]
        else:
            if page==6 and self.evidence_selection:
                from .investigation_flow import evidence
                model=(('Evidence / finding','State','Retained context','Next step'),evidence(self.evidence_selection,data))
            else:model=page_table(page,data,self.session.settings)
            if page in {3,5,6} and self.inquiry_anchor:
                from .investigation_flow import context,subject
                anchor=self.inquiry_anchor
                anchor_row=Entry(('Inquiry origin',subject(anchor.entry,anchor.report),context(anchor.report),'Open original selection; filters shown in inquiry scope'),anchor.entry.original,
                    {'What it means':'Selected subject retained as navigation context; actual journal filters are shown separately. A service/peer subject alone does not narrow the query.','Scope':context(anchor.report)},'inquiry_origin')
                model=(model[0],[anchor_row,*model[1]])
            self.table_models[page]=(data,options,model)
        columns,entries=model
        if data is None and page not in {3,7} and not (page==5 and self.session.settings.investigation_mode): entries=[collection_entry(page,self.collection_states.get(snapshot_page(page),'not_collected'))]
        elif data is None and page==5 and self.session.settings.investigation_mode:
            status=collection_entry(page,self.collection_states.get(snapshot_page(page),'not_collected'))
            entries=entries[:-1]+[replace(status,cells=(status.cells[0],status.cells[1],status.cells[2],'Choose an inquiry or refresh/retry'))]
        if page==7:
            from .investigation_flow import availability
            entries=[replace(entry,cells=(*entry.cells[:2],entry.cells[2]+' '+availability(entry.original,self.snapshots)),
                detail={**(entry.detail or {}),'Last retained availability':availability(entry.original,self.snapshots)}) for entry in entries]
        if page==3 and data is None and self.collection_states.get(5) in {'loading','failed','cancelled'}:
            state=collection_entry(3,self.collection_states[5])
            entries=[replace(state,cells=(*state.cells,'Inquiry evidence not assessed')),*entries]
        self.entries[page]=entries
        view=(self.size.width,self.collection_states.get(snapshot_page(page)),self.settings_store is not None)
        rendered=self.rendered_tables.get(page)
        if rendered is None or rendered[0] is not model or rendered[1]!=view:
            table.clear(columns=True)
            visible=list(range(len(columns)))
            if self.size.width<70 and len(columns)>2:
                visible=[0,1,2] if page in {0,1,2,4} else [0,1]
            usable=max(12,self.size.width-6-2*len(visible))
            if page == STORAGE and len(visible) == 2:
                widths = [usable - 11, 11]
            elif page == STORAGE and len(visible) == 3:
                label, assessment = max(18, usable // 4), 12
                widths = [label, assessment, usable - label - assessment]
            elif len(visible)==3:
                widths=[max(4,int((usable-9)*0.55)),max(4,usable-9-int((usable-9)*0.55)),9]
            else:
                weights=({2:[0.45,0.55],4:[0.25,0.23,0.15,0.37] if page<3 else [0.27,0.19,0.39,0.15] if page in {5,6} else [0.34,0.18,0.18,0.30],5:[0.08,0.18,0.16,0.17,0.41]})[len(visible)]
                widths=[max(4,int(usable*weight)) for weight in weights]
            for index,width in zip(visible,widths): table.add_column(columns[index],width=width)
            for index,entry in enumerate(entries): table.add_row(*(literal(entry.cells[c]) for c in visible),key=str(index))
            if entries: table.move_cursor(row=min(selected,len(entries)-1))
            self.rendered_tables[page]=(model,view)
        if page==7:
            summary=literal('Collection options apply on source entry or refresh; server settings are unchanged.')
            if self.settings_status: summary.append('\n').append(literal(self.settings_status))
            if self.settings_store is not None:
                summary.append('\nPreferences file: ').append(literal(str(self.settings_store.path)))
        elif page==3:
            from .investigation_flow import context
            summary=literal('Signals from the selected inquiry')
            if data:summary.append('\n').append(literal(context(data)))
        elif page==6 and self.evidence_selection:
            from .investigation_flow import selected_scope
            summary=literal('Pinned selection: '+self.evidence_selection.entry.cells[0]+' | '+selected_scope(self.evidence_selection))
        elif page == STORAGE and data:
            summary = literal(storage_coverage(entries)['Summary'])
        elif page<3 and data:
            from .current_views import build
            view=build(data,('status','health','network')[page])
            summary=Text('Assessment  ',style='bold').append(literal(view['summary']))
        elif page in {5,6} and data and data['command'] in {'diagnose','investigate'}:
            from .investigation import story
            view=story(data)
            if data['command'] == 'investigate':
                summary = Text('Start here  ', style='bold').append(literal(
                    'Open First check for the recommended next step. All evidence and coverage opens the full investigation.'
                    if any(entry.cells[0] == 'First check' for entry in entries) else
                    'Open Investigation answer for the result, or All evidence and coverage for source limits.'))
            else:
                summary=Text('Assessment  ',style='bold').append(literal(view.get('assessment',view['answer'])))
                summary.append('\nScope  ',style='dim').append(literal(view['scope']))
        elif page==4 and data:
            summary=literal('Retained events by boot. Open an event to inspect its record and time window.')
        else:
            summary=literal(guide(data)['Summary'] if data else
                'No retained snapshot. Opening this source section loads data; r refreshes or retries.')
        self.query_one('#summary-'+str(page),Static).update(summary)

    def update_status(self):
        data=self.data()
        source_page=(self.evidence_selection.page if self.evidence_selection else self.last_source()) if self.page==6 else self.page
        source_page = snapshot_page(source_page)
        stale=(source_page in self.snapshot_options and self.snapshot_options[source_page]!=asdict(self.session.settings))
        collection=self.collection_states.get(source_page)
        if self.page==7:
            coverage='Collection settings'
        elif data is None:
            coverage='Evidence  '+{'loading':'Collecting','failed':'Collection failed',
                                   'cancelled':'Collection cancelled'}.get(collection,'Not collected')
        else:
            state=data.get('state')
            label={'available':'Source data retained','partial':'Source gaps',
                   'unavailable':'Source unavailable'}.get(state,'Snapshot retained')
            if data.get('command')=='investigate':
                queries=data['query_coverage'].values()
                if any(query['record_limit_reached'] for query in queries):
                    label+=' | Record cap reached'
                elif state=='available' and not any(query['records_retained'] for query in queries):
                    label='Journal queries returned no records'
                elif any(value not in {'available','not_requested'} for value in data['optional_sources'].values()):
                    label+=' | Optional source gaps'
            coverage='Evidence  '+label
        if stale: coverage+=' | SETTINGS CHANGED: refresh explicitly'
        elif data and data.get('collected_at'): coverage+=' | Collected '+str(data['collected_at'])
        self.query_one('#status-line',Static).update(literal(coverage))
        notice=self.query_one('#operation-notice',Static)
        message=self.notice or self.settings_status
        notice.display=bool(message)
        notice.update(literal(message))

    def select_page(self,page): self.query_one('#sections',TabbedContent).active='page-'+str(page)
    def action_previous_tab(self): self.select_page(TAB_ORDER[TAB_ORDER.index(self.page) - 1])
    def action_next_tab(self): self.select_page(TAB_ORDER[(TAB_ORDER.index(self.page) + 1) % len(TAB_ORDER)])
    async def on_tabbed_content_tab_activated(self,event):
        sections=self.query_one('#sections',TabbedContent)
        if event.tabbed_content is not sections or event.pane.id!=sections.active: return
        page=int(event.pane.id.removeprefix('page-'))
        if not self.query('#grid-'+str(page)):
            await event.pane.mount(*self.section_widgets(page))
            event.pane.query_one('.summary').display = self.size.height >= 16
            for widget in event.pane.query('.selected-evidence'):
                widget.display = self.size.height >= 20
        if event.pane.id!=sections.active: return
        if page in {0,1,2,4,5,STORAGE}:self.active_source_page=page
        if page!=self.page: self.page=page; self.populate(self.page)
        self.update_status()
        self.query_one('#grid-'+str(self.page),DataTable).focus()
        self.ensure_snapshot()

    def ensure_snapshot(self):
        if self.query_one('#sections',TabbedContent).active!='page-'+str(self.page): return
        if not self.workspace_ready or not self.initial_collect or self.closing or self.page in {6,7} or self.job is not None:return
        if self.page==3:
            if self.snapshots.get(5) is None and self.collection_attempts.get(5)!=asdict(self.session.settings):self.action_refresh()
            return
        if self.page==5 and self.keep_inquiry_once and self.snapshots.get(5) is not None:
            self.keep_inquiry_once=False;return
        options=asdict(self.session.settings)
        source = snapshot_page(self.page)
        if source in self.snapshots and self.snapshot_options.get(source)==options: return
        # Failed/cancelled reads need r to retry; tab events must never create a loop.
        if self.collection_attempts.get(source)!=options: self.action_refresh()

    def action_refresh(self):
        if self.job is not None: self.notice='Collection already running. Esc cancels.'; self.update_status(); return
        if self.page in {6,7}: self.notice='This section does not collect. Choose a source section.'; self.update_status(); return
        page=snapshot_page(self.page); options=replace(self.session.settings)
        self.collection_attempts[page]=asdict(options)
        self.collection_states[page]='loading'
        if page == 0:
            self.disk_checks.clear()
        self.snapshots.pop(page,None); self.populate(self.page)
        label = 'System and Storage' if page == 0 else TABS[page]
        self.notice = 'Collecting ' + label + '... Esc cancels. q exits.'
        self.update_status()
        self.job=asyncio.create_task(self.load(page,options))
        # A task cancelled before its first await may never enter load().
        self.job.add_done_callback(lambda job: self.finish_load(page, job))

    async def load(self,page,options):
        try:
            value=await self.collector(page,options)
            self.snapshots[page]=value; self.snapshot_options[page]=asdict(options)
            self.table_models.clear()
            self.collection_states[page]='completed'
            self.notice=''
        except Exception as error:
            self.collection_states[page]='failed'
            self.notice=ui_collection.failure_message('System and Storage' if page == 0 else TABS[page],error)

    def finish_load(self, page, job):
        if self.job is not job:
            return
        self.job = None
        if job.cancelled():
            self.collection_states[page] = 'cancelled'
            self.notice = 'Collection cancelled. Press r to retry.'
        if self.is_running and not self.closing:
            self.populate(self.page)
            self.update_status()
            if not job.cancelled():
                self.call_later(self.ensure_snapshot)

    async def action_cancel(self):
        job = self.job
        if job is not None:
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)
    async def action_quit(self): self.closing=True; await self.action_cancel(); self.exit(0)
    async def action_interrupt(self):
        focused=self.screen.focused
        if isinstance(focused,Input) and focused.selected_text:
            self.copy_to_clipboard(focused.selected_text)
            return
        selected=self.screen.get_selected_text()
        if selected:
            self.copy_to_clipboard(selected)
            return
        self.closing=True; await self.action_cancel(); self.exit(130)

    def action_copy_row(self):
        table=self.screen.focused
        if isinstance(table,DataTable) and 0 <= table.cursor_row < table.row_count:
            cells=table.get_row_at(table.cursor_row)
            self.copy_to_clipboard('\t'.join(cell.plain if isinstance(cell,Text) else str(cell) for cell in cells))
    async def on_unmount(self): self.closing=True; await self.action_cancel()

    def selected(self):
        entries=self.entries.get(self.page,[]); table=self.query_one('#grid-'+str(self.page),DataTable)
        return entries[table.cursor_row] if entries else None

    def on_data_table_row_highlighted(self,event):
        if len(self.screen_stack)!=1 or self.page not in {3,4,5,6,7,STORAGE} or event.data_table.id!='grid-'+str(self.page): return
        rows=self.entries.get(self.page,[])
        if not rows or not 0<=event.cursor_row<len(rows): return
        entry=rows[event.cursor_row];detail=entry.detail or {}
        text=Text()
        if self.page==7:
            text.append(literal(entry.cells[2]))
        elif self.page == STORAGE:
            if entry.kind == 'raid_array':
                text.append('First check | ', style='bold').append(literal(detail['First check']))
            elif entry.kind == 'filesystem':
                text.append(literal(entry.cells[2])).append('\nCheck file growth, inode use and retention on this mount.')
            else:
                text.append(literal(entry.cells[2])).append('\n').append(literal(detail.get('What it means', '')))
        elif self.page==4 and entry.kind=='history_event':
            text.append(literal('Recorded: '+entry.original['time']+' | '+entry.original['message_excerpt']))
            text.append('\nEnter opens the retained message and period actions; a report is not an independent incident.')
        elif self.page==4:
            text.append(literal('Retained UTC: '+str(detail.get('Retained UTC range','Not examined'))))
            for example in detail.get('Recorded examples',[])[:1]: text.append('\nRecorded: ').append(literal(example))
            text.append('\nEnter opens context and Investigate this boot.')
        else:
            lines=detail.get('Recorded evidence',detail.get('Recorded message',[]))
            if isinstance(lines,str):lines=[lines]
            if not lines and entry.kind=='journal_record':
                from .investigation import utc,excerpt
                lines=[utc(entry.original['reference'].get('realtime_us'))+' | '+excerpt(entry.original['message'],2048)]
            for line in lines[:1]: text.append(literal(line))
            meaning=detail.get('What it means','Enter opens full context; original source fields remain available.')
            if isinstance(meaning,str): text.append('\nMeaning: ').append(literal(meaning.split('. ',1)[0]+('.' if '. ' in meaning else '')))
            steps=detail.get('What you can do',[])
            if steps: text.append('\nNext: ').append(literal(steps[0]))
        self.query_one('#selected-evidence-'+str(self.page),Static).update(text)

    def set_inquiry_anchor(self,entry,data):
        from .investigation_flow import Selection
        if entry.context is not None:data=entry.context
        self.inquiry_anchor=Selection(entry,data,self.page)
        self.table_models.clear();self.rendered_tables.clear()

    def show_evidence(self,entry,data):
        from .investigation_flow import Selection
        if entry.context is not None:data=entry.context
        if entry.kind=='investigation_focus':entry=replace(entry,original=data,kind='retained_report')
        table=self.query_one('#grid-'+str(self.page),DataTable)
        origin=(self.evidence_selection.page if self.evidence_selection else self.last_source()) if self.page==6 else self.page
        self.evidence_selection=Selection(entry,data,origin,table.cursor_row)
        while len(self.screen_stack)>1:self.pop_screen()
        self.table_models.pop(6,None);self.rendered_tables.pop(6,None)
        self.select_page(6)
        if self.page==6:self.populate(6)
        self.notice='Evidence selection fixed to its original retained snapshot; no collection started.'
        self.update_status()

    def action_evidence(self):
        entry=self.selected()
        if entry and self.data() is not None and entry.kind not in {'setting', 'check_disks', 'disk_history'}:self.show_evidence(entry,self.data())

    def open_network_logs(self,issue=None,*,data=None):
        issue=issue or {};window=issue.get('window')
        if issue:
            entry=Entry((issue.get('title','Network observation'),),issue)
            self.set_inquiry_anchor(entry,data if data is not None else self.data() or {})
        while len(self.screen_stack)>1:self.pop_screen()
        self.session.settings=replace(self.session.settings,search_ssh=True,search_firewall=True)
        if window:
            self.start_investigation('period',start=max(0,window['since_us']-60000000),end=window['until_us']+60000000,preserve_anchor=bool(issue))
        else:self.start_investigation('now',preserve_anchor=bool(issue))
        self.notice='Network follow-up: journal scope uses Settings; optional boot filter cleared. Inspect original peers/ports and service logs; the query is not peer-filtered.'
        self.update_status()

    def start_investigation(self,mode,*,start=None,end=None,preserve_anchor=False,boot_selector='',system_journal=None):
        if not preserve_anchor:self.inquiry_anchor=None
        self.table_models.clear()
        self.rendered_tables.clear()
        self.session.settings=replace(self.session.settings,investigation_mode=mode,boot_selector=boot_selector,
            system_journal=self.session.settings.system_journal if system_journal is None else system_journal,
            since_us=str(start) if start is not None else self.session.settings.since_us,
            until_us=str(end) if end is not None else self.session.settings.until_us)
        self.persist_settings()
        self.snapshots.pop(5,None);self.snapshot_options.pop(5,None);self.collection_attempts.pop(5,None)
        if self.page!=5:self.select_page(5)
        elif self.job is None:self.action_refresh()
        else:self.notice='New inquiry selected; waiting for the active read to finish.';self.update_status()

    def setting_changed(self):
        self.persist_settings()
        if self.page==5 and self.session.settings.investigation_mode:
            self.collection_attempts.pop(5,None)
            if self.job is None:self.action_refresh()
            else:self.notice='Filter changed; waiting for the active read to finish.';self.update_status()
        else:self.populate(self.page);self.update_status()

    def action_open(self):
        entry=self.selected()
        if entry: self.open_entry(entry,self.data())
    def on_data_table_row_selected(self,event):
        if len(self.screen_stack)==1: event.stop(); self.action_open()

    def open_entry(self,entry,data):
        if entry.context is not None: data=entry.context
        if entry.kind in {'check_disks', 'disk_history'}:
            if (self.page == STORAGE and len(self.screen_stack) == 1 and data is self.snapshots.get(0)
                    and entry.original is data['disks']):
                self.push_screen(DiskChecksDialog(data) if entry.kind == 'check_disks' else DiskHistoryDialog(data))
            return
        if entry.kind=='port_accessibility':self.push_screen(PortsDialog());return
        if entry.kind=='firewall_state':self.push_screen(FirewallDialog());return
        if entry.kind in {'port_services','ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources'}:self.push_screen(SourceDialog(entry,data));return
        if entry.kind=='ssh_statistics':self.push_screen(SshStatisticsDialog());return
        if entry.kind in {'ssh_report','ssh_users','ssh_peers','ssh_timeline'}:self.push_screen(SourceDialog(entry,data));return
        if entry.kind=='return_source':
            selection=self.evidence_selection
            if selection:self.select_page(selection.page)
            self.notice='Returned to the source section. Pinned evidence retains its original snapshot even if this section has been refreshed.';self.update_status();return
        if entry.kind=='current_evidence':
            self.evidence_selection=None;self.table_models.pop(6,None);self.rendered_tables.pop(6,None);self.populate(6);self.update_status();return
        if entry.kind=='inquiry_origin':
            if self.inquiry_anchor:self.show_evidence(self.inquiry_anchor.entry,self.inquiry_anchor.report)
            return
        if entry.kind=='investigation_focus':
            self.keep_inquiry_once=self.page!=5 and self.snapshots.get(5) is not None
            self.select_page(5);return
        if entry.kind=='retained_records':self.push_screen(RecordsDialog(data,records=entry.original));return
        if entry.kind=='network_logs':
            self.open_network_logs();return
        if entry.kind=='investigation_start':
            if entry.original=='period':
                self.push_screen(PeriodDialog(self.session.settings.since_us,self.session.settings.until_us,
                    lambda start,end:self.start_investigation('period',start=start,end=end)))
            else: self.start_investigation(entry.original)
            return
        if len(self.screen_stack)>=32: return
        if entry.kind=='finding' and entry.detail is None:
            from .investigation import finding_detail
            entry=replace(entry,detail=finding_detail(data,entry.original))
        if entry.kind=='setting':
            key=entry.original; value=getattr(self.session.settings,key)
            if type(value) is bool:
                self.session.update_setting(key); self.setting_changed()
            else:
                if key in {'since_us','until_us'}:
                    from .time_window import display
                    value=display(value) if value else ''
                def save(text):
                    self.session.update_setting(key,text); self.setting_changed()
                self.push_screen(ValueDialog(entry.cells[0],value,save,persistent=self.settings_store is not None))
        elif entry.kind=='diagnostics_link':
            self.select_page(5)
            self.notice='Investigate uses the selected question/time and optional boot filter.'; self.update_status()
        elif entry.kind=='journal_record': self.push_screen(RecordsDialog(data,record=entry.original))
        elif entry.kind=='service': self.push_screen(ServiceDialog(entry,data))
        elif entry.kind=='raw': self.push_screen(RawDialog(entry.original))
        elif entry.kind in {'omitted_boots', 'sysstat', 'dns_investigation', 'raid_history', 'raid_current_matches'}: self.push_screen(SourceDialog(entry,data))
        elif entry.kind in {'system_changes','root_cause_overview','investigation_details','historical_baseline','ports_rule_order','firewall_firewalld','firewall_firewalld_policies','firewall_firewalld_rich','port_services','ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources','ssh_report','ssh_users','ssh_peers','ssh_timeline','network_issues','network_context','network_addresses','network_routes','network_samples','socket_owners','retained_report','service_messages','finding_group','sockets','atop','pstore','pstore_archive','ssh_analysis','firewall_analysis','event_search','analysis','timeline','observations','interfaces','failed_services','scope_details','login_sessions','processes','filesystems','disks','raid_arrays','raid_members'}:
            self.push_screen(SourceDialog(entry,data))
        else: self.push_screen(DetailDialog(entry,data))

    def persist_settings(self):
        if self.settings_store is None: return
        try:
            self.settings_store.save(self.session.settings)
            self.settings_status='Preferences saved for this user.'
        except (OSError,ValueError,argparse.ArgumentTypeError):
            self.settings_status='PREFERENCE SAVE NOT CONFIRMED: current session remains active; check configuration access.'

    def action_original(self):
        entry=self.selected()
        if entry and entry.kind!='setting': self.push_screen(RawDialog(entry.original))

    def action_search(self):
        def save(text): self.search_query=text; self.find_match(fresh=True)
        self.push_screen(ValueDialog('Find literal text; rows are not filtered',self.search_query,save))
    def action_next_match(self): self.find_match()
    def action_previous_match(self): self.find_match(reverse=True)
    def find_match(self,fresh=False,reverse=False):
        entries=self.entries.get(self.page,[]); table=self.query_one('#grid-'+str(self.page),DataTable)
        if not self.search_query or not entries: return
        direction=-1 if reverse else 1; start=0 if fresh else table.cursor_row+direction
        for offset in range(len(entries)):
            index=(start+offset*direction)%len(entries)
            if self.search_query.casefold() in ' '.join(entries[index].cells).casefold():
                table.move_cursor(row=index); self.notice='Match in this table; rows remain visible.'; self.update_status(); return
        self.notice='No match in this table.'; self.update_status()

    def action_help(self):
        from .workspace import Entry
        detail={'Navigation':['Left/Right changes main sections; Up/Down selects rows; Enter opens a record or source.',
            'Esc closes a dialog or cancels collection; e opens unchanged original evidence; r explicitly refreshes.',
            'Search moves the table cursor without filtering. q quits.',
            'Ctrl-C copies marked text or interrupts if there is no selection. F6 copies the highlighted table row.'],
            'Questions':['Storage opens current RAID and filesystem readings. System and Storage refresh together.',
            'Investigate offers Problems now, A selected period, and Before restart. Boot is an optional filter.',
            'Period queries may cross restarts. Current readings cannot establish past conditions.'],
            'Collection':['Source sections load when opened and reuse their snapshot; r refreshes. Changed options load on the next visit.',
            'Read-only coverage defaults on. System-only journal scope and dated Atop replay remain explicit. Preferences exclude evidence. Disk recordings are opt-in.',
            'Tables retain the latest bounded snapshot for each source section; timestamps and changed options remain visible.'],
            'Confidence':'A reported event is not a confirmed cause. Missing evidence is not an all-clear.'}
        self.push_screen(DetailDialog(Entry(('Keyboard and evidence help',),detail,detail),None))

    def action_summary(self):
        from .workspace import Entry
        data=self.data()
        if data:
            if self.page == STORAGE:
                detail = storage_coverage(self.entries[STORAGE])
            elif self.page<3:
                from .current_views import build
                detail=build(data,('status','health','network')[self.page])['detail']
            else: detail=guide(data)
            self.push_screen(DetailDialog(Entry(('Snapshot meaning and coverage',),data,detail),data))
