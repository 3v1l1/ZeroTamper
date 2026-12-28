"""Read-only Lynis and AIDE report parsers."""

import json
import os
import re
import stat


def parse_lynis_report(text):
    """Parse report data as text only; never execute audit content."""
    fields = {}
    warnings, suggestions = [], []
    scalar = {'lynis_version', 'report_datetime_start', 'report_datetime_end',
              'lynis_tests_done', 'hardening_index', 'hostname'}
    for line in text.splitlines():
        key, sep, value = line.partition('=')
        if not sep or line.startswith('#'):
            continue
        # Keep display text free of control characters; never interpret commands.
        value = ''.join(c for c in value.strip() if c.isprintable())
        if key in scalar:
            if key in fields and fields[key] != value:
                raise ValueError('Conflicting Lynis report fields.')
            fields[key] = value
        elif key in ('warning[]', 'suggestion[]') and value:
            (warnings if key == 'warning[]' else suggestions).append(value)
    if not re.fullmatch(r'[0-9]+(?:[.][0-9]+){1,3}', fields.get('lynis_version','')):
        raise ValueError('Not a recognized Lynis report.')
    try:
        for k in ('report_datetime_start','report_datetime_end'):
            __import__('datetime').datetime.fromisoformat(fields[k])
        score = int(fields['hardening_index'])
        tests = int(fields['lynis_tests_done'])
    except (ValueError, KeyError):
        raise ValueError('Incomplete or invalid audit report. Run Lynis to completion first.') from None
    if not 0 <= score <= 100 or tests <= 0:
        raise ValueError('Invalid hardening index or test count.')
    if fields['report_datetime_end'] < fields['report_datetime_start']:
        raise ValueError('Audit end time precedes its start.')
    host = fields.get('hostname','not reported')
    detail = [f"Imported Lynis {fields['lynis_version']} report (not a live scan).",
              f"Reported host: {host}", f"Audit time: {fields['report_datetime_end']} (source local time)",
              f"Hardening index: {score}/100 (not a probability of safety)", f"Tests performed: {tests}",
              f"Warnings: {len(warnings)} | Suggestions: {len(suggestions)}",
              'Report is unsigned; source, age and host must be independently verified.',
              'Warnings and suggestions are configuration findings, not confirmed compromise.']
    for title, items in [('WARNINGS', warnings), ('SUGGESTIONS', suggestions)]:
        detail.extend(['', title]); detail.extend(items[:100] or ['None reported.'])
        if len(items)>100: detail.append(f'{len(items)-100} further entries omitted from display.')
    return {'name':'Lynis security audit', 'status':'REVIEW' if warnings or suggestions else 'INFO',
            'detail':'\n'.join(detail), 'audit':{'fields':fields,'warnings':warnings,'suggestions':suggestions,
            'hardening_index':score,'tests':tests,'source':'manual import; unsigned'}}


def read_lynis_report(path):
    # Restrict to bounded regular files and reject symlinks/FIFOs.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > 4*1024*1024:
            raise ValueError('Select a regular report file no larger than 4 MiB.')
        data = stream.read(4*1024*1024+1)
        after = os.fstat(stream.fileno())
        if len(data)>4*1024*1024 or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError('Report changed during reading or exceeds the size limit.')
    return parse_lynis_report(data.decode('utf-8','strict'))


def parse_aide_report(raw):
    """Interpret bounded JSON reports from AIDE 0.19; never execute report content."""
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError('Duplicate field in AIDE report.')
            result[key]=value
        return result
    def reject_constant(_): raise ValueError('Invalid JSON constant in AIDE report.')
    try:
        obj=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=unique,parse_constant=reject_constant)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError('Invalid AIDE JSON report: '+str(exc)) from None
    if not isinstance(obj,dict): raise ValueError('Select a completed AIDE JSON check report.')
    def clean(value,limit=500):
        if not isinstance(value,str): raise ValueError('Invalid AIDE text field.')
        return ''.join(c if c.isprintable() else '\\u%04x'%ord(c) for c in value[:limit])
    version=obj.get('aide_version','')
    if not isinstance(version,str) or not re.fullmatch(r'0\.19(?:\.[0-9]+)?(?:[+~-][A-Za-z0-9.+~-]+)?',version):
        raise ValueError('This importer supports AIDE 0.19 JSON reports.')
    changed_outline='AIDE found differences between database and filesystem!!'
    clean_outline='AIDE found NO differences between database and filesystem. Looks okay!!'
    outline=obj.get('outline')
    if outline not in (changed_outline,clean_outline) or 'new_database' in obj:
        raise ValueError('Expected an English-language AIDE --check report, not initialization, update or database comparison.')
    def number(value):
        if type(value) is not int or not 0<=value<=10**12: raise ValueError('Invalid AIDE entry count or duration.')
        return value
    start=clean(obj.get('start_time','')); end=clean(obj.get('end_time',''))
    if not start or not end: raise ValueError('Missing report timestamps.')
    runtime=number(obj.get('run_time_seconds'))
    totals=obj.get('number_of_entries')
    if not isinstance(totals,dict): raise ValueError('Missing AIDE entry summary. Use report_level=list_entries.')
    total=number(totals.get('total'))
    categories=('added','removed','changed')
    if outline==changed_outline and not all(k in totals for k in categories):
        raise ValueError('Incomplete change summary.')
    counts={k:number(totals.get(k,0)) for k in categories}
    if bool(sum(counts.values()))!=(outline==changed_outline) or (not total and not sum(counts.values())):
        raise ValueError('Inconsistent or empty AIDE check summary.')
    samples={}
    for key in categories:
        entries=obj.get(key)
        if entries is None: continue
        if not isinstance(entries,(list,dict)) or len(entries)!=counts[key]:
            raise ValueError('AIDE entry list does not match its summary.')
        samples[key]=[clean(path,1000) for path in list(entries)[:100]]
    details=[f'Imported AIDE {version} check (not a live scan).',f'Start: {start}',f'End: {end} | Duration: {runtime}s',
             f'Reported total entries: {total}',f"Added: {counts['added']} | Removed: {counts['removed']} | Changed: {counts['changed']}",
             'Unsigned historical report; host, scan configuration and reference database are not independently verified.',
             'Changes may be legitimate. No reported differences is not proof of device trust.']
    if 'limit' in obj: details.append('Reported limit: '+clean(obj['limit'],1000))
    if 'root_prefix' in obj: details.append('Reported root prefix: '+clean(obj['root_prefix'],1000))
    for key in categories:
        if counts[key]:
            details.extend(['',key.upper()+' PATHS'])
            details.extend(samples.get(key,[]) or ['Path list unavailable in source report.'])
            if key in samples and counts[key]>len(samples[key]): details.append('Further paths omitted from display.')
    return {'name':'AIDE file integrity','status':'REVIEW' if sum(counts.values()) else 'INFO', 'detail':'\n'.join(details),
            'aide':{'version':version,'start_time':start,'end_time':end,'total':total,'counts':counts,'sample_paths':samples,'source':'manual import; unsigned'}}


def read_aide_report(path):
    limit=8*1024*1024
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size>limit: raise ValueError('Choose a regular AIDE JSON report up to 8 MiB.')
        raw=stream.read(limit+1)
        after=os.fstat(stream.fileno())
        if len(raw)>limit or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError('Report changed during reading or exceeds the size limit.')
    return parse_aide_report(raw)
