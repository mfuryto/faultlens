"""Bounded per-user TUI preferences; never persist diagnostic evidence."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path

from .local_storage import private_directory, read_private, replace_private
from .tui_model import Settings

MAX_BYTES=8192


def validated(values):
    """Validate a complete versioned snapshot before using any of its values."""
    from .cli import atop_date,boot_identity,boot_index,interval,overview_count,receipt_boundary
    from .journal import validate_window
    template=asdict(Settings())
    if not isinstance(values,dict) or set(values)!=set(template): raise ValueError('Invalid settings fields')
    for key,default in template.items():
        value=values[key]
        if type(default) is float:
            if type(value) not in {int,float}: raise ValueError('Invalid numeric setting')
        elif type(value) is not type(default): raise ValueError('Invalid setting type')
        if isinstance(value,str) and (len(value)>64 or any(not 32<=ord(c)<=126 for c in value)):
            raise ValueError('Invalid setting text')
    result=dict(values)
    selector=result['boot_selector']
    result['boot_selector']=(boot_identity(selector) if len(selector)==32 else str(boot_index(selector))) if selector else ''
    if result['investigation_mode'] not in {'','now','period','before-restart'}: raise ValueError('Invalid investigation entry')
    result['sample_seconds']=interval(str(result['sample_seconds']))
    result['boot_count']=overview_count(str(result['boot_count']))
    if result['atop_date']: result['atop_date']=atop_date(result['atop_date'])
    for key in ('since_us','until_us'):
        if result[key]: result[key]=str(receipt_boundary(result[key]))
    validate_window(int(result['since_us']) if result['since_us'] else None,
                    int(result['until_us']) if result['until_us'] else None)
    if not result['investigation_mode'] and not result['boot_selector']: raise ValueError('Technical reader requires an explicit boot selector')
    if result['investigation_mode']=='period' and (not result['since_us'] or not result['until_us']): raise ValueError('Period requires both boundaries')
    if result['atop_extended'] and not result['atop_date']: raise ValueError('Missing recording date')
    return Settings(**result)


def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate preference field')
        result[key]=value
    return result


class SettingsStore:
    def __init__(self,base=None):
        if base is None:
            configured=os.environ.get('XDG_CONFIG_HOME','')
            base=Path(configured) if configured and Path(configured).is_absolute() else Path.home()/'.config'
        self.base=Path(base)
        if not self.base.is_absolute() or '..' in self.base.parts: raise ValueError('Invalid configuration directory')
        self.path=self.base/'faultlens'/'settings.json'

    def directory(self,create=False):
        return private_directory(self.base, 'faultlens', create=create)

    def read_file(self,directory):
        return read_private(directory, 'settings.json', MAX_BYTES)

    def load(self,defaults):
        try:
            directory=self.directory()
            try: data=self.read_file(directory)
            finally: os.close(directory)
            value=json.loads(data.decode('utf-8'),object_pairs_hook=unique_object,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite preference')))
            if (not isinstance(value,dict) or set(value)!={'schema_version','settings'}
                    or type(value['schema_version']) is not int or value['schema_version'] not in {1,2}):
                raise ValueError('Unsupported preference format')
            previous = value['settings']
            if isinstance(previous, dict) and 'sysstat_history' not in previous:
                previous = {**previous, 'sysstat_history': False}
            if value['schema_version']==1:
                expected=set(asdict(Settings()))-{'investigation_mode'}
                if not isinstance(previous,dict) or set(previous)!=expected: raise ValueError('Invalid legacy preference fields')
                migrated=dict(previous)
                migrated['investigation_mode']=('period' if previous.get('since_us') and previous.get('until_us') else
                    '' if previous.get('since_us') or previous.get('until_us') else 'before-restart')
                return validated(migrated),'Migrated boot-scoped preferences; previous filter retained. Choose Problems now or A selected period for an unfiltered inquiry.'
            return validated(previous),'Preferences loaded for this user.'
        except FileNotFoundError: return defaults,'Preferences: defaults; changes will be saved.'
        except (OSError,ValueError,RecursionError,argparse.ArgumentTypeError):
            return defaults,'Saved preferences unavailable or invalid; defaults in use.'

    def save(self,settings):
        payload=json.dumps({'schema_version':2,'settings':asdict(validated(asdict(settings)))},
                           ensure_ascii=True,allow_nan=False,indent=2).encode()+b'\n'
        if len(payload)>MAX_BYTES: raise ValueError('Preference size limit')
        directory=self.directory(create=True)
        try:
            try: self.read_file(directory)
            except FileNotFoundError: pass
            replace_private(directory, 'settings.json', payload)
        finally: os.close(directory)
