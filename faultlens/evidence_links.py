"""Resolve normalized finding references within one retained report, without collection."""
from dataclasses import dataclass
import re

JOURNAL_FIELDS=('source','boot_id','realtime_us','monotonic_us','cursor_sha256')
LIMITS=[
    'Links describe references within this snapshot, not evidence authenticity or independent corroboration.',
    'Missing or ambiguous references are not guessed. Unopened sources are not collected.',
    'Journal receipt time is not necessarily event time. Atop host/boot identity remains unverified.',
]


@dataclass(frozen=True)
class Evidence:
    source: str
    index: int
    record: dict

    @property
    def reference(self):
        return self.record['reference']

    @property
    def scope(self):
        return self.reference['boot_id'], self.reference['monotonic_us']

    def link(self):
        return {'query':self.source,'index':self.index,
                'reference':{key:value for key,value in self.reference.items() if key!='cursor'}}


def journal_rows(data, main):
    yield 'main',main,data.get('findings',[])
    for query in data.get('event_search',{}).get('queries',[]):
        yield query['query'],query.get('records',[]),query['findings']


def _owner(data,finding):
    sources=[('main',data.get('findings',[]),data.get('journal_records',[]),'journal_records')]
    for key in ('ssh_analysis','firewall_analysis','security_analysis'):
        source=data.get(key,{})
        sources.append((key,source.get('findings',[]),source.get('records',[]),key+'.records'))
    for index,query in enumerate(data.get('event_search',{}).get('queries',[])):
        sources.append(('event_search.'+query['query'],query['findings'],query.get('records',[]),
                        'event_search.queries['+str(index)+'].records'))
    owners=[(name,records,path) for name,findings,records,path in sources
            if any(value is finding for value in findings)]
    return owners[0] if len(owners)==1 else None


def _index(value,records):
    return type(value) is int and 0<=value<len(records)


def _digest(value):
    return isinstance(value,str) and re.fullmatch(r'[a-f0-9]{64}',value)


def timeline_finding(data,values,position):
    """Resolve an actual retained timeline entry only against its own finding list."""
    sources=[data]+[data.get(key,{}) for key in ('ssh_analysis','firewall_analysis')]
    sources+=data.get('event_search',{}).get('queries',[])
    owners=[source for source in sources if source.get('timeline') is values]
    if len(owners)!=1 or sum(item is position for item in values)!=1:
        return None
    findings=owners[0].get('findings',[])
    index=position.get('finding_index')
    if not _index(index,findings):
        return None
    finding=findings[index]
    references=finding.get('evidence',[])
    if finding.get('rule_id')!=position.get('rule_id') or not references:
        return None
    reference=references[0]
    if owners[0] is data.get('firewall_analysis'):
        # Firewall timelines intentionally omit the packet body from their reference.
        reference={key:value for key,value in reference.items() if key!='packet'}
    if reference!=position.get('reference'):
        return None
    return finding if _owner(data,finding) is not None else None


def _journal(reference,records):
    if 'candidate_index' in reference:
        index=reference['candidate_index']
        candidates=[(index,records[index])] if _index(index,records) else []
    elif _digest(reference.get('cursor_sha256')):
        candidates=list(enumerate(records))
    else:
        return [],'No retained candidate index or usable cursor hash; timestamps alone are not used to choose a record.'
    matches=[(index,record) for index,record in candidates
             if all(field in reference and reference[field]==record['reference'].get(field)
                    for field in JOURNAL_FIELDS)]
    if len(matches)!=1:
        return [],'No unique matching record in the finding source; other source lists are not substituted.'
    return matches,'One retained source record matches the reference.'


def _derived(data,reference):
    name=reference.get('source_analysis')
    if name not in {'ssh_analysis','firewall_analysis'}:
        return [],'Unsupported source reference; inspect the original reference fields.'
    records=data.get(name,{}).get('records',[])
    indices=reference.get('candidate_indices',[])
    matches=[]
    missing=0
    for index in indices:
        if (_index(index,records) and records[index]['reference'].get('source')=='systemd-journal'
                and records[index]['reference'].get('boot_id')==reference.get('boot_id')):
            matches.append((name+'.records['+str(index)+']',records[index]))
        else:
            missing+=1
    return matches,(str(len(matches))+' retained candidate references resolved; '+str(missing)+' unresolved. '
                    'These are contributing reports, not confirmed attacks or independent incidents.')


def _atop(data,reference):
    source=data.get('atop',{})
    digest=reference.get('output_sha256')
    if not _digest(digest) or digest!=source.get('output_sha256'):
        return [],'Captured-output hash is missing or differs; recording samples are not substituted.'
    matches=[]
    indices=[reference.get('sample_index')]+reference.get('baseline_sample_indices',[])
    for index in indices:
        samples=[sample for sample in source.get('samples',[])
                 if type(index) is int and sample.get('sample_index')==index]
        if len(samples)==1:
            matches.append(('atop.samples (sample_index '+str(index)+')',samples[0]))
    return matches,(str(len(matches))+' of '+str(len(indices))+' sample references resolved within the same captured output. '
                    'The first requested sample is the observation; remaining samples form its baseline. Host/boot identity is unverified.')


def resolve(data,finding,*,association_keys=None):
    """Return small navigation wrappers that reference, rather than copy, source evidence."""
    owner=_owner(data,finding)
    if owner is None:
        return {'Scope':'Finding is not uniquely registered in this snapshot','References':[],'Limits':list(LIMITS)}
    name,records,path=owner
    values=[]
    for reference in finding.get('evidence',[]):
        if name=='security_analysis' and 'source_analysis' in reference:
            matches,explanation=_derived(data,reference)
        elif name=='security_analysis' and reference.get('source')=='atop':
            matches,explanation=_atop(data,reference)
        elif reference.get('source')=='systemd-journal':
            linked,explanation=_journal(reference,records)
            matches=[(path+'['+str(index)+']',record) for index,record in linked]
        else:
            matches=[]
            explanation='Measurements are embedded in this reference; no separately retained original record is linked.'
        values.append({'Source reference':reference,'Resolution':explanation,
                       'Retained source evidence':[{'Location':location,'Original evidence':value}
                                                   for location,value in matches]})
    keys=('oom_association','storage_association','service_recovery','network_service_association')
    if association_keys is not None:
        keys=tuple(key for key in keys if key in association_keys)
    associations=(finding.get(key,{}) for key in keys)
    for link in (link for association in associations for link in association.get('evidence',[])):
        query=link['query']
        if query=='main':
            candidates=data.get('journal_records',[])
            link_path='journal_records'
        else:
            candidates=[]
            link_path=''
            for position,source in enumerate(data.get('event_search',{}).get('queries',[])):
                if source['query']==query:
                    candidates=source.get('records',[])
                    link_path=f'event_search.queries[{position}].records'
                    break
        reference=dict(link['reference'],candidate_index=link['index'])
        linked,explanation=_journal(reference,candidates)
        values.append({'Source reference':reference,'Resolution':explanation,
                       'Retained source evidence':[{'Location':f'{link_path}[{index}]','Original evidence':record}
                                                   for index,record in linked]})
    atop_links=finding.get('network_service_association',{}).get('atop_evidence',[]) if 'network_service_association' in keys else ()
    for reference in atop_links:
        matches,explanation=_atop(data,reference)
        values.append({'Source reference':reference,'Resolution':explanation,
                       'Retained source evidence':[{'Location':location,'Original evidence':sample}
                                                   for location,sample in matches]})
    return {'Scope':name,'References':values,'Limits':list(LIMITS)}
