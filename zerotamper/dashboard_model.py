"""Presentation only: no scans, inference of compromise, or report mutation."""
import re
from collections import Counter
from .dashboard_reasons import PENDING as AUDIT_GUIDANCE, scan_stop

GROUPS = (
    ('clear','No finding / change','#49eeb9'),
    ('review','Needs review','#ffce70'),
    ('detected','Detections','#ff789a'),
    ('unchecked','Not checked','#a6b7c8'),
    ('info','Information','#7ad5ef'),
)
STATUS_GROUP = {'NO FINDING':'clear','NO CHANGE':'clear','REVIEW':'review',
                'DETECTED':'detected','NOT CHECKED':'unchecked','INFO':'info'}

def counts_for(rows):
    counts=Counter(STATUS_GROUP.get(r.get('status'),'unchecked') for r in rows)
    return {key:counts[key] for key,_,_ in GROUPS}

ACTIONS = {
    'Package integrity':'Run Deep Scan and review the recorded package evidence. Do not weaken system permissions.',
    'Secure Boot':'If disabled unexpectedly, review your boot configuration. Do not change firmware settings automatically.',
    'Device identity':'Load the independently trusted signed baseline and investigate unexpected differences.',
    'Administrator protected integrity':'Review protected configuration changes against independently trusted copies. Live checks are disabled in this build.',
    'Protected file integrity':'Compare changed or unverified files with independent trusted copies. Do not weaken file permissions.',
    'Enabled services':'Investigate unexpected enabled services before disabling anything.',
    'Privileged local accounts':'Review unexpected UID 0 accounts with your administrator.',
    'Listening network sockets':'Identify unfamiliar services and check whether they are exposed to the network.',
    'Startup persistence inventory':'Investigate additions, removals or modifications before changing startup entries.',
    'Connected USB devices':'Review unfamiliar attached devices.',
    'Recent recorded logins':'Review unfamiliar sessions; available records can be incomplete.',
    'Lynis security audit':'Open evidence, review the control IDs and recommendations, and evaluate each change before applying it.',
    'Rootkit screening':'Investigate indicator lines and related files with independent trusted tools. Do not remove files automatically.',
    'AIDE file integrity':'Review changed paths and the original configuration and reference. Do not replace a trusted database to clear warnings.',
    'ClamAV malware scan':'Inspect the scan scope and any detections or errors before taking action.',
    'Baseline signature':'Verify the signing key fingerprint independently and load the original trusted signed baseline.',
}
STATUS_SUMMARIES = {'DETECTED':'The engine reported a detection in the selected scope.', 'REVIEW':'This check returned evidence that requires review.', 'NOT CHECKED':'No completed verdict is available for this check.', 'INFO':'Inventory or contextual information; not a threat verdict.', 'NO CHANGE':'No change reported in the compared scope.', 'NO FINDING':'No finding reported in the completed scope.', 'PENDING':'This check has not run yet.'}



def aide_comparison_label(aide):
    """Describe recorded comparison evidence, not device safety."""
    if aide.get("source") != "live administrator-authorized run; unsigned":
        return "Not verified"

    comparison = aide.get("baseline_comparison")

    if not isinstance(comparison, dict):
        return "Not verified"

    state = comparison.get("state")
    changed = comparison.get("changed")

    if not isinstance(state, str) or not isinstance(changed, list):
        return "Not verified"

    if state == "mismatch":
        if changed in (
            ["configuration"],
            ["database"],
            ["configuration", "database"]
        ):
            return "Mismatch: " + ", ".join(changed)

        return "Not verified"

    if changed:
        return "Not verified"

    return {
        "match": "Matches signed baseline",
        "device_mismatch": "Device identity mismatch",
        "unverified": "Not verified"
    }.get(state, "Not verified")



def persistence_dashboard_view(row):
    metrics = row.get("persistence")

    if not isinstance(metrics, dict):
        return None

    if type(metrics.get("schema")) is not int or metrics["schema"] != 2:
        return None

    compared = metrics.get("compared")

    if type(compared) is not bool:
        return None

    required = (
        "directories", "individual_files", "observed",
        "current_limitations"
    )

    for key in required:
        value = metrics.get(key)

        if type(value) is not int or not 0 <= value <= 4096:
            return None

    for key in ("previous_limitations", "added", "removed", "changed"):
        value = metrics.get(key)

        if compared:
            if type(value) is not int or not 0 <= value <= 4096:
                return None
        elif value is not None:
            return None

    status = row.get("status")

    incomplete = bool(
        metrics["current_limitations"]
        or metrics["previous_limitations"]
    )

    def display(key):
        value = metrics.get(key)
        return "Unknown" if value is None else str(value)

    if not compared:
        summary = "Startup evidence collected; expanded comparison unavailable."

        if status == "REVIEW":
            summary += " Review the reported reference or legacy warning."

    elif metrics.get("index_exhausted") is True and metrics["removed"] and status == "REVIEW":
        summary = (f"Startup coverage index full. Baseline entries not observed: {metrics['removed']}. "
                   "Review the missing paths. Deletion could not be confirmed.")
    elif metrics.get("compact_coverage") and metrics["removed"] and status == "REVIEW":
        summary = (f"Startup entries not observed: {metrics['removed']}. Review the listed paths. "
                   "The compact index preserves coverage gaps.")
    elif metrics["added"] or metrics["changed"] or (
        metrics["removed"] and status == "REVIEW"
    ):
        summary = "Startup inventory differences require review."

    elif incomplete:
        summary = "Comparison completed, but coverage is incomplete."

        if not any(metrics[k] for k in ("added", "removed", "changed")):
            summary = (
                "No differences in observed entries; "
                "verification remains incomplete."
            )

    elif status == "NO CHANGE":
        summary = "No changes in the selected startup inventory."

    else:
        summary = "Review the recorded persistence evidence."

    evidence = [
        line.strip()[:500]
        for line in str(row.get("detail", "")).splitlines()
        if line.strip()
    ][:16]

    return {
        "summary": summary,
        "stats": [
            ("Configured locations", str(
                metrics["directories"] + metrics["individual_files"]
            )),
            ("Observed entries", display("observed")),
            ("Added / newly observed", display("added")),
            ("Removed / not observed", display("removed")),
            ("Changed", display("changed")),
            ("Coverage limitations", display("current_limitations")),
            ("Previous limitations", display("previous_limitations")),
        ],
        "evidence": evidence or ["No additional evidence available."],
        "why": (
            "Only selected startup locations are inspected. "
            "Matching entries do not prove that a device is clean."
        ),
        "action": (
            "Review unexpected changes and inaccessible locations. "
            "Use an independently trusted signed reference. "
            "Do not weaken system permissions or delete entries automatically."
        ),
    }



def _dpkg_content_clean(data, selected):
    """True only when dpkg's sole gap is the metadata it never verifies."""
    results = data.get("results")
    if (data.get("engine") != "dpkg" or data.get("limitations") != []
            or not isinstance(results, list) or not results
            or len(results) != len(selected) or data.get("attempted_packages") != len(selected)):
        return False
    for result in results:
        if not isinstance(result, dict) or not isinstance(result.get("coverage"), dict):
            return False
        notes = result.get("limitations")
        if (not isinstance(notes, list) or len(notes) != 2
                or not str(notes[0]).startswith("No content differences reported. ")
                or not str(notes[1]).startswith("Listed regular files without a checksum")
                or result.get("modified_files") or result.get("missing_files")
                or result.get("unverifiable_files")):
            return False
    return True


def package_dashboard_view(row):
    """Present package evidence without inferring device trust."""

    data = row.get("package_integrity")

    if not isinstance(data, dict):
        return None

    if type(data.get("schema")) is not int or data["schema"] != 1:
        return None

    status = row.get("status")

    if (
        status not in ("REVIEW", "NOT CHECKED", "NO FINDING")
        or data.get("status") != status
        or type(data.get("complete")) is not bool
    ):
        return None

    selected = data.get("selected_packages")

    if not isinstance(selected, list) or len(selected) > 32:
        return None

    keys = (
        "attempted_packages",
        "no_finding_packages",
        "review_packages",
        "incomplete_packages",
        "coverage_reported_packages",
    )

    for key in keys:
        value = data.get(key)
        if type(value) is not int or not 0 <= value <= len(selected):
            return None

    attempted = data["attempted_packages"]

    if any(data[key] > attempted for key in keys):
        return None

    if (
        data["no_finding_packages"] + data["review_packages"]
        > attempted
    ):
        return None

    if status == "NO FINDING" and (
        not data["complete"]
        or not attempted
        or attempted != len(selected)
        or data["incomplete_packages"]
        or data["review_packages"]
        or data["no_finding_packages"] != attempted
    ):
        return None

    for key in (
        "modified_records",
        "missing_records",
        "unverifiable_records",
    ):
        value = data.get(key)
        if type(value) is not int or not 0 <= value <= 10000000:
            return None

    eligible = data.get("digest_eligible_records")

    if eligible is not None and (
        type(eligible) is not int
        or not 0 <= eligible <= 10000000
    ):
        return None

    if status == "REVIEW":
        summary = "Reported package file differences require review."

        if not data["complete"]:
            summary += " Verification is also incomplete."

    elif not attempted:
        summary = "Package verification was unavailable."

    elif status == "NOT CHECKED" and _dpkg_content_clean(data, selected):
        summary = (f'No content differences reported in {attempted} evaluated packages. '
                   'Permissions, ownership and capabilities were not checked.')
        if any(r["coverage"].get("missing_checksums") for r in data["results"]):
            summary += ' Some files have no checksum to compare.'

    elif status == "NOT CHECKED" and not data["no_finding_packages"]:
        summary = "Package verification remains incomplete. No package returned a no-finding result."

    elif status == "NOT CHECKED":
        summary = (
            f'Partial check. {data["no_finding_packages"]} of {len(selected)} selected '
            'packages returned no findings. Verification remains incomplete.'
        )

    else:
        summary = "No findings in the selected package verification scope."

    denied = data.get("unreadable_digest_records")
    if type(denied) is int and 0 < denied <= data["unverifiable_records"] and attempted:
        summary += (f' Read access was unavailable for {denied} unverified '
                    + ('digest record.' if denied == 1 else 'digest records.'))
    def recorded(key):
        return str(data[key]) if attempted else "Unknown"

    evidence = [
        line.strip()[:500]
        for line in str(row.get("detail", "")).splitlines()
        if line.strip()
    ][:24]

    return {
        "summary": summary,
        "stats": [
            ("Packages evaluated", f"{attempted}/{len(selected)}"),
            ("Packages without findings", str(data["no_finding_packages"])),
            ("Packages requiring review", str(data["review_packages"])),
            ("Incomplete packages", str(data["incomplete_packages"])),
            ("Digest-eligible records",
             "Unknown" if eligible is None else str(eligible)),
            ("Packages with digest metadata",
             f'{data["coverage_reported_packages"]}/{attempted}'),
            ("Reported changes", recorded("modified_records")),
            ("Reported missing records", recorded("missing_records")),
            ("Unverifiable records", recorded("unverifiable_records")),
        ],
        "evidence": evidence or ["No additional evidence available."],
        "why": (
            "Only selected installed packages are evaluated. "
            "The local package database and running OS must be trusted. "
            "Digest-eligible records are not confirmed successful hashes. "
            "Package differences do not establish malware."
        ),
        "action": (
            "Review unexpected changes and incomplete checks. "
            "Check whether legitimate updates explain differences. "
            "Use independently trusted package sources when investigating. "
            "Do not weaken file permissions or repair packages automatically."
        ),
    }


def clamav_explanation(row):
    """Describe engine events without interpreting filenames as status text."""
    run = row.get('clamav_run')
    if not isinstance(run, dict):
        return ''
    parts = []
    if row.get('status') == 'DETECTED':
        parts.append('ClamAV reported a signature detection.')
    codes = run.get('phase_exit_codes', run.get('location_exit_codes'))
    if ((run.get('exit_code') == 1 or run.get('phase_hit_count_positive', run.get('location_hit_count_positive')) or (isinstance(codes, list) and 1 in codes))
            and not run.get('signature_alert')
            and not run.get('heuristic_alert') and not run.get('limit_types')):
        parts.append('ClamAV returned an alert without a recognized alert line.')
    if run.get('heuristic_alert'):
        parts.append('A heuristic alert needs investigation.')
    reason = {
        'timeout': 'ClamAV reached its time limit.',
        'cancelled': 'Scanning was cancelled.',
        'interrupted': 'The scanner stopped early.',
        'output_limit': 'The scanner reached its output limit.',
        'engine_error': 'ClamAV returned an error.',
        'finished_with_errors': 'ClamAV finished with errors. Some files may be unverified.',
        'summary_missing': 'ClamAV did not return usable file counts.',
    }.get(str(run.get('outcome')))
    if run.get('timed_out_locations') and run.get('outcome') == 'timeout':
        reason = 'One or more Deep Scan locations reached their time limit.'
    if run.get('timed_out_phases') and run.get('outcome') == 'timeout':
        reason = 'One or more Deep Scan phases reached their time limit.'
    labels = run.get("timed_out_phase_labels")
    if (isinstance(labels, list) and 0 < len(labels) <= 3
            and all(isinstance(label, str) and re.fullmatch(
                r"[1-3] of [1-3] · (System|Temporary files|Other locations)", label)
                    for label in labels)):
        reason = "Deep Scan reached the time limit in phase " + ", ".join(labels) + "."
    if run.get('unstarted_phases'):
        parts.append('Some scan phases never started.')
    if run.get('unstarted_locations'):
        parts.append('Some locations were never started.')
    partial = run.get("partial_counts")
    if (row.get("coverage_incomplete") and isinstance(partial, dict)
            and isinstance(partial.get("phases"), list) and 1 <= len(partial["phases"]) <= 3
            and all(type(partial.get(k)) is int and 0 <= partial[k] < 10**13
                    for k in ("scanned_files", "infected_files", "reported_errors"))):
        # Summaries omit unfinished phases, so never print a hit count beside an alert.
        alerted = (row.get('status') == 'DETECTED' or run.get('signature_alert')
                   or run.get('heuristic_alert') or run.get('phase_hit_count_positive'))
        hits = '' if alerted else f'engine hits {partial["infected_files"]}, '
        parts.append(f'Partial counts from {len(partial["phases"])} phase summaries only. '
                     f'Files scanned {partial["scanned_files"]}, {hits}'
                     f'reported errors {partial["reported_errors"]}. Full totals unavailable.')
    limits = run.get('limit_types')
    metrics = row.get('clamav_metrics')
    size_review = (
        row.get('status') == 'REVIEW' and run.get('outcome') == 'finished_with_errors'
        and limits == ['MaxFileSize'] and isinstance(metrics, dict)
        and metrics.get('Infected files') == 0 and not run.get('heuristic_alert')
        and not run.get('signature_alert') and not run.get('malformed_output')
    )
    if run.get("mounts_changed"):
        parts.append("Mounts changed or could not be rechecked during the scan.")
    if run.get("walk_incomplete"):
        parts.append("Directory coverage could not be verified. See original evidence.")
    if reason and not size_review:
        parts.append(reason)
    if isinstance(limits, list) and limits:
        if 'MaxFileSize' in limits:
            if size_review:
                parts.append('At least one file was too large for ClamAV to scan fully.')
                if metrics.get('Scanned files') == 0:
                    parts.append('ClamAV reported zero files scanned.')
            else:
                parts.append('At least one file exceeded the ClamAV file size limit.')
        if any(v != 'MaxFileSize' for v in limits):
            parts.append('ClamAV reached an additional inspection limit.' if 'MaxFileSize' in limits
                         else 'ClamAV reached an inspection limit.')
        parts.append('A limit alert alone does not confirm infection.')
    if size_review:
        total = metrics.get('Total errors')
        if total == 1:
            parts.append('ClamAV reported 1 error.')
        elif type(total) is int and 1 < total < 10**12:
            parts.append(f'ClamAV finished with errors ({total} total).')
        else:
            parts.append('ClamAV finished with errors.')
        parts.append('A size limit can cause an error. Check the original evidence for other causes.')
    if run.get('warnings_or_errors') and run.get('outcome') != 'finished_with_errors':
        parts.append('The scanner output contains warnings or errors.')
    diagnostics = run.get('diagnostic_lines')
    if isinstance(diagnostics, dict) and any(diagnostics.get(k) for k in ('access', 'open', 'read')):
        parts.append('ClamAV reported file access or read problems. Check the affected paths in original evidence.')
    if run.get('malformed_output'):
        parts.append('Some scanner output was incomplete or unreadable.')
    if run.get('display_truncated'):
        parts.append('The evidence display was truncated.')
    if run.get('excluded_mounts'):
        parts.append('Nested filesystems were excluded.')
    if run.get('mount_inventory_failed'):
        parts.append('The mount list could not be verified.')
    if run.get('skipped_targets'):
        parts.append('Some scan locations were unavailable.')
    freshness = run.get('freshness')
    if freshness in ('aging', 'stale', 'unverified'):
        parts.append(f'Signature database status is {freshness}. Check updates in Settings.')
    if row.get('coverage_incomplete'):
        parts.append('Coverage is incomplete.')
    return ' '.join(parts)


def _clamav_path_guidance(row, action):
    if row.get('alert_path_withheld'):
        return ('ClamAV could not reliably identify every filename. Verify the affected files '
                'independently before moving or deleting anything.')
    if row.get('alert_examples') or row.get('oversized_examples'):
        return 'Reported paths are unverified. Verify files independently before acting. ' + action
    return action


def finding_view(row, scope=''):
    name=row.get('name','Security check'); status=row.get('status','NOT CHECKED'); detail=str(row.get('detail',''))
    summary=STATUS_SUMMARIES.get(status,STATUS_SUMMARIES['NOT CHECKED']); evidence=[]; stats=[]
    why=scope or 'Interpret results only within the scope of the completed check.'

    if name == 'Package integrity':
        package = package_dashboard_view(row)
        if package is not None:
            return package

    if name == 'Startup persistence inventory':
        persistence = persistence_dashboard_view(row)
        if persistence is not None:
            return persistence

    if name == 'Administrator protected integrity':
        collection = row.get('protected_collection')
        coverage = row.get('protected_coverage')

        if status == 'NOT CHECKED' and isinstance(collection, dict):
            return {
                'summary': 'Evidence collected. Trusted baseline comparison required.',
                'stats': [
                    ('Hashed files', str(collection['hashed'])),
                    ('Unavailable', str(collection['unavailable'])),
                    ('Absent', str(collection['absent'])),
                    ('Incomplete directories', str(collection['incomplete_directories'])),
                ],
                'evidence': [
                    'Administrator-authorized collection completed.',
                    'No compatible protected inventory in the selected baseline.',
                ],
                'why': 'Collected evidence is not a security verdict.',
                'action': 'Load an independently trusted compatible signed baseline. Create a new reference only after independently establishing device trust.',
            }

        if isinstance(coverage, dict):
            changed = coverage['changed']
            unknown = coverage['unverified']
            incomplete = coverage['incomplete_directories']
            directory_changes = coverage['directory_changes']

            if changed or directory_changes:
                summary = ('Protected directory verification was lost.' if detail.startswith('Protected directory verification was lost.') else 'Protected configuration changes detected.')
            elif status == 'NOT CHECKED' and not coverage.get('matched'):
                summary = 'No matching file contents verified.'
            elif unknown or incomplete:
                summary = 'No confirmed changes; verification is partial.'
            else:
                summary = 'No changes in the compared protected inventory.'

            return {
                'summary': summary,
                'stats': [
                    ('Matching files', str(coverage['matched'])),
                    ('Changed files', str(changed)),
                    ('Unverified files', str(unknown)),
                    ('Incomplete directories', str(incomplete)),
                ],
                'evidence': [
                    f'Matching files: {coverage["matched"]}',
                    f'Changed files: {changed}',
                    f'Unverified files: {unknown}',
                    f'Directory presence changes: {directory_changes}',
                    f'Incomplete directories: {incomplete}',
                ],
                'why': 'Incomplete coverage is not proof of tampering or device safety.',
                'action': 'Review original evidence and investigate unexpected changes against trusted references. Do not weaken system permissions.',
            }

    if status not in ('NOT CHECKED','PENDING'):
        if isinstance(row.get('audit'),dict):
            a=row['audit']; warnings=len(a.get('warnings',[])); suggestions=len(a.get('suggestions',[]))
            stats=[('Hardening index',f"{a.get('hardening_index','—')}/100"),('Tests',str(a.get('tests','—'))),('Warnings',str(warnings)),('Suggestions',str(suggestions))]
            summary=f'Lynis reported {warnings} warning(s) and {suggestions} hardening suggestion(s).'
            evidence=[str(a.get('source','Source not stated')), 'Audit time: '+str(a.get('fields',{}).get('report_datetime_end','Not stated'))]
            why='A configuration audit, not a malware verdict. The hardening index is not a probability of safety; the report is unsigned.'
        elif isinstance(row.get('rootkit'),dict):
            r = row['rootkit']
            n = r.get('indicator_count', 'Unknown')
            skipped = r.get('skipped_count')
            path_lines = r.get('path_list_line_count')
            code = r.get('returncode')
            incomplete = r.get('coverage_incomplete')

            stats = [
                ('Indicator lines', str(n)),
                ('Engine', str(r.get('engine', 'Unknown'))),
                ('Skipped check lines', str(skipped)
                 if type(skipped) is int else 'Unknown'),
                ('Reported path-list lines', str(path_lines)
                 if type(path_lines) is int else 'Unknown'),
                ('Engine exit code', str(code)
                 if type(code) is int else 'Unknown'),
            ]

            summary = (
                f'{n} potential indicator line(s) identified. '
                'Manual review is required.'
            )

            if incomplete is True:
                summary += ' Screening coverage is incomplete.'
                evidence.append(
                    'Screening coverage is incomplete.'
                )
            elif incomplete is False:
                evidence.append(
                    'No additional coverage failures reported; '
                    'screening remains limited.'
                )
            else:
                evidence.append(
                    'Older report: coverage metadata unavailable.'
                )

            if type(code) is int and code != 0:
                evidence.append(
                    f'Engine exit code: {code}. Partial evidence retained.'
                )

            samples = r.get('indicator_samples')

            if isinstance(samples, list):
                evidence.extend(
                    str(line)[:240] for line in samples[:6]
                )

            raw = str(r.get('output', ''))
            lines = raw.splitlines()

            # Preserve listed paths as context, not confirmed threats.
            for i, line in enumerate(lines[:-1]):
                if (
                    'suspicious files and dirs' in line.lower()
                    and lines[i+1].startswith('/')
                ):
                    paths = lines[i+1].split()
                    evidence.extend(paths[:3])

                    if len(paths) > 3:
                        evidence.append(
                            f'+ {len(paths)-3} more paths in evidence'
                        )
                    break

            if (
                type(skipped) is int and skipped > 0
            ) or 'not tested' in raw.lower():
                evidence.append(
                    'Some engine checks were not tested.'
                )

            if 'ENGINE DIAGNOSTICS' in detail:
                evidence.append(
                    'Engine diagnostics available in evidence.'
                )

            if r.get('output_truncated'):
                evidence.append(
                    'Stored engine output was truncated.'
                )

            why = (
                'Indicators can be false positives. '
                'A compromised OS can conceal evidence; '
                'screening cannot prove absence of rootkits.'
            )
        elif isinstance(row.get('aide'),dict):
            a=row['aide']; c=a.get('counts',{})
            stats=[(k.title(),str(c.get(k,'—'))) for k in ('added','removed','changed')]
            summary='AIDE reported '+', '.join(str(c.get(k,0))+' '+k for k in ('added','removed','changed'))+' in the configured scope.'
            evidence=[str(a.get('source','Source not stated')),f"Reported entries: {a.get('total','—')}"]
            for key in ('added','removed','changed'):
                paths=a.get('sample_paths',{}).get(key,[])
                if paths:
                    evidence.extend(key.title()+': '+str(path) for path in paths[:2])
                    if len(paths)>2: evidence.append('More paths in stored evidence.')
            from .aide_reference import validate_aide_reference

            try:
                reference = validate_aide_reference(
                    a.get('reference')
                )
            except ValueError:
                reference = None

            if reference is not None:
                stats.append(('Reference trust', 'Unverified'))
                stats.append((
                    'Signed reference comparison',
                    aide_comparison_label(a)
                ))

                for key in ('configuration', 'database'):
                    item = reference[key]
                    evidence.append(
                        key.title() + ' SHA-256: ' + item['sha256']
                    )
                    evidence.append(
                        key.title() + ' size: ' +
                        str(item['size']) + ' bytes'
                    )

                evidence.append(
                    'Reference fingerprints are recorded, '
                    'but authenticity is not independently verified.'
                )
            else:
                evidence.append(
                    'Valid reference fingerprints are unavailable.'
                )

            why='Changes can be legitimate. Results depend on the reference database, configuration and trust in the running OS.'
        elif name=='Secure Boot' and status=='REVIEW' and 'disabled' in detail.lower():
            summary='Secure Boot is disabled. This may be intentional; it is not evidence of infection.'
            why='Secure Boot can help prevent unauthorized boot components. Driver signing and firmware settings affect compatibility.'
        elif name=='ClamAV malware scan':
            for field,title in [('Scanned files','Files scanned'),('Infected files','Infected files'),('Engine version','Engine')]:
                metrics = row.get('clamav_metrics') or {}
                value = metrics.get(field) if isinstance(metrics, dict) else None
                if value is not None:
                    stats.append((title, str(value)))
            why='Only selected accessible files were scanned. Engine limits and signature freshness affect coverage.'
    if name == 'ClamAV malware scan' and isinstance(row.get('clamav_run'), dict):
        run = row['clamav_run']
        summary = clamav_explanation(row) or summary
        metrics = row.get('clamav_metrics')
        if isinstance(metrics, dict) and metrics.get('Total errors'):
            stats.append(('Scanner errors', str(metrics['Total errors'])))
        for key, title in [('elapsed_seconds','Elapsed'), ('timeout_seconds','Time limit')]:
            seconds = run.get(key)
            if type(seconds) is int and seconds >= 0:
                stats.append((title, f'{seconds // 60}m {seconds % 60:02d}s'))
        for key, label in (('target_count','Planned targets'), ('excluded_mounts','Excluded mounts'),
                           ('timed_out_phases','Phase timeouts'), ('unstarted_phases','Phases not started'),
                           ('incomplete_phases','Incomplete phase outputs'),
                           ('timed_out_locations','Location timeouts'), ('unstarted_locations','Locations not started'),
                           ('incomplete_locations','Incomplete outputs'), ('skipped_targets','Scope gaps')):
            if type(run.get(key)) is int:
                stats.append((label, str(run[key])))
        for key, labels in (
            ('diagnostic_lines', {'access':'Access diagnostics','open':'Open diagnostics',
                'read':'Read diagnostics','warning':'Other warning lines','other':'Other error lines'}),
            ('limit_counts', {'MaxFileSize':'File size alerts','MaxScanSize':'Scan size alerts',
                'MaxRecursion':'Nesting alerts','MaxFiles':'File count alerts','MaxScanTime':'Time alerts',
                'MaxPartitions':'Partition alerts','MaxIconsPE':'Icon alerts','MaxEmbeddedPE':'Embedded PE alerts',
                'MaxHTMLNormalize':'HTML alerts','MaxScriptNormalize':'Script alerts','Other':'Other limit alerts'})):
            counts = run.get(key)
            if isinstance(counts, dict):
                stats.extend((label, str(counts[k])) for k,label in labels.items()
                             if type(counts.get(k)) is int and counts[k] > 0)
        why = 'Only selected accessible files are in scope. Oversized archive members may be skipped silently. Diagnostic lines and file errors are counted separately.'
        if run.get('limit_types'):
            stats = [('Engine-reported hits' if k == 'Infected files' else k, v) for k, v in stats]
        alerts = row.get('alert_examples')
        if isinstance(alerts, list) and (run.get('signature_alert') or run.get('heuristic_alert')):
            evidence.extend(line[:4096] for line in alerts[:6] if isinstance(line, str) and line.strip())
            counts = row.get('alert_record_counts')
            if isinstance(counts, dict):
                totals = [counts.get(k) for k in ('signature', 'heuristic')]
                if all(type(n) is int and 0 <= n < 2**31 for n in totals) and sum(totals) > len(evidence):
                    evidence.insert(0, f'Showing {len(evidence)} of {sum(totals)} captured signature and '
                                    'heuristic records. See original evidence for a larger sample.')
        # Older reports only have the original bounded samples in detail.
        if not evidence and (run.get('signature_alert') or run.get('heuristic_alert')):
            evidence.extend(line.strip()[:4096] for line in detail.splitlines()[:4] if line.strip())
        examples = row.get('oversized_examples')
        if (isinstance(examples, list) and isinstance(run.get('limit_types'), list)
                and 'MaxFileSize' in run['limit_types']):
            for sample in examples[:5]:
                if not isinstance(sample, dict) or not isinstance(sample.get('name'), str):
                    continue
                size = sample.get('bytes_before_scan')
                suffix = f' ({size:,} bytes before scanning)' if type(size) is int and 0 <= size < 2**64 else ''
                evidence.append('Not fully scanned • file size limit • Unverified filename • ' + sample['name'][:320] + suffix)
    if not evidence:
        evidence=[s.strip()[:220] for s in detail.splitlines() if s.strip()][:3]
    if not evidence: evidence=['No additional evidence available.']
    if status=='PENDING': action='Run a device scan first.'
    elif status == 'NOT CHECKED' and name in AUDIT_GUIDANCE:
        action = AUDIT_GUIDANCE[name]
    else: action=ACTIONS.get(name,'Review the original evidence before acting.')
    if name == 'ClamAV malware scan':
        action = _clamav_path_guidance(row, action)
    return {'summary':summary,'stats':stats,'evidence':evidence,'why':why,'action':action}


def home_scan_summary(report, phase='idle'):
    """Current report only; never present an incomplete scan as a clean result."""
    from datetime import datetime
    if report is None:
        title, message = {
            'running': ('Scan in progress', 'Collecting evidence. Results will appear here when the scan completes.'),
            'cancelled': ('Scan cancelled', 'No complete report was produced. Start another scan when ready.'),
            'failed': ('Scan failed', 'No complete report was produced. Review the scanner error before retrying.'),
        }.get(phase, ('No current scan results', 'Choose a scan mode and select Scan Device.'))
        return dict(title=title, message=message, timestamp='', counts=None, next_step='', color='#a6b7c8')
    rows=report.get('findings',[])
    c=counts_for(rows); total=len(rows); completed=total-c['unchecked']
    if report.get('cancelled') is True:
        return dict(title='Scan cancelled',
                    message=f"Incomplete scan · {c['detected']} detections · {c['review']} need review",
                    timestamp='', counts=c, next_step='Review retained alerts in Dashboard. Run a new scan for full results.',
                    color='#ff789a' if c['detected'] else '#ffce70')
    stamp=report.get('completed_at')
    try:
        stamp=datetime.fromisoformat(stamp).astimezone().strftime('%d %b %Y, %H:%M %Z') if stamp else 'Time not recorded'
    except (ValueError,TypeError,OverflowError):
        stamp='Time not recorded'
    if c['detected']:
        next_step='Investigate reported detections first. Open the evidence before taking action.'
        color='#ff789a'
    elif c['review']:
        next_step='Review the flagged checks and their recommended next steps in Dashboard.'
        color='#ffce70'
    elif c['unchecked'] or not total:
        next_step='Review the unchecked items. No detection in completed checks does not establish device safety.'
        color='#ffce70'
    else:
        next_step='Review the evidence and scan scope. A completed scan is not proof of security.'
        color='#49eeb9'
    stop = scan_stop(rows)
    title = f'Scan incomplete · ClamAV {stop}' if stop else 'Scan completed'
    return dict(title=title, message=f"{report.get('scan_mode','Device')} scan · {completed} of {total} checks with results", timestamp=stamp, counts=c, next_step=next_step,color=color)

# Beginner explanations are presentation only. Never turn an indicator into a verdict.
STATUS_HELP = {
    'DETECTED': 'Investigate first. The engine reported a detection; confirm the evidence before removing anything.',
    'REVIEW': 'Something needs your attention. This is not necessarily malware or an attack.',
    'NOT CHECKED': 'This check has no completed result — no security conclusion is available. It might need another tool, a reference or permission.',
    'PENDING': 'This check has not run yet.',
    'INFO': 'Useful context, not a security verdict. Look for anything you do not recognize.',
    'NO CHANGE': 'The compared items match the selected reference within the checked scope.',
    'NO FINDING': 'Nothing was flagged within the completed scope. This does not prove the device is safe.',
}

# What the check means, and safe manual next steps (no shell commands or automated repairs).
BEGINNER_GUIDES = {
    'Package integrity': (
        'Checks selected installed software against local package records.',
        'Run Deep Scan. Review differences and incomplete checks. '
        'Normal updates can change files. Do not change permissions '
        'or reinstall packages automatically.'
    ),
    'Secure Boot': ('Secure Boot helps prevent untrusted software from loading when your computer starts.', 'Check whether you intentionally disabled Secure Boot. If you want to enable it, check bootloader and driver compatibility before changing firmware. Do not change firmware settings blindly.'),
    'Device identity': ('Compares this installation’s machine identifier with a trusted reference, not the physical hardware.', 'Load your independently trusted signed baseline. If the identity differs, check whether the OS was reinstalled or the reference belongs to another device.'),
    'Administrator protected integrity': (
        'Checks important administrator-protected configuration files, including hashes and permissions.',
        'Review changes against the original signed baseline; do not replace a trusted baseline merely to clear warnings.'
    ),
    'Protected file integrity': ('Compares selected important configuration files with a saved reference. Some files may be inaccessible.', 'Open technical evidence to see changed or inaccessible paths. Check whether a known update explains the changes. Do not change permissions just to make a check pass.'),
    'Privileged local accounts': ('Accounts with user ID 0 can control the whole operating system.', 'Root is normally expected. If other UID 0 accounts appear, identify their purpose with your administrator before changing them.'),
    'Listening network sockets': ('A listening port is a place where software can receive network traffic. Many ordinary services need one.', 'Open technical evidence to see addresses and ports. Identify unfamiliar services and check firewall exposure. A listening port alone does not mean someone is connected.'),
    'Enabled services': ('Services can start automatically in the background. Updates and new software can change this list.', 'Compare additions and removals with your own installations and updates. Investigate unfamiliar services before disabling them.'),
    'Startup persistence inventory': ('Startup entries allow programs to run automatically. Attackers can also abuse them.', 'Open evidence and inspect unexpected paths. Check the owning package or program. Do not delete entries until you understand their purpose.'),
    'Connected USB devices': ('Lists USB devices attached now, including built-in components and hubs.', 'Compare the list with the devices you recognize. Investigate unfamiliar devices; this check does not show historical USB access.'),
    'Recent recorded logins': ('Lists recent recorded sessions and boots. The available history may be incomplete.', 'Check unfamiliar users and session times. A missing record alone does not prove tampering.'),
    'ClamAV malware scan': ('Looks for known malware in the selected accessible files. Quick Scan covers a limited scope. Oversized archive members may be skipped silently.', 'Check the files scanned, scan errors and signature freshness. Investigate any reported detection before moving or deleting the file.'),
    'Lynis security audit': ('Reviews system settings and suggests security improvements. It is not a malware scanner.', 'Open technical evidence and review the individual recommendations. Check their impact on your distribution and applications before changing settings.'),
    'AIDE file integrity': ('Compares files with a saved reference to find additions, removals or changes. Coverage depends on the reference configuration.', 'Review the changed paths and whether an expected update explains them. Keep the original reference until changes are independently verified; do not rebuild it just to remove warnings.'),
    'Rootkit screening': ('Looks for clues of software that may hide itself or interfere with the operating system. Legitimate files can also trigger alerts.', 'Inspect the indicator lines in technical evidence. Verify flagged files against trusted packages or independent evidence. Do not remove files merely because the scanner flagged them.'),
    'Baseline signature': ('Checks whether a reference was signed with the selected trusted key. A valid signature does not prove the device is clean.', 'Use a public key whose fingerprint you verified independently. If verification fails, do not use that baseline.'),
}


def beginner_view(row, scope=''):
    """Produce a plain-language view without losing access to original evidence."""
    name=row.get('name','Security check'); status=row.get('status','NOT CHECKED')
    technical=finding_view(row,scope)
    meaning, action=BEGINNER_GUIDES.get(name, ('A security check with a limited scope.', 'Read the original evidence before making changes.'))
    verdict=STATUS_HELP.get(status,STATUS_HELP['NOT CHECKED'])
    result=technical['summary']; facts=[]

    if name == 'Package integrity':
        package = package_dashboard_view(row)

        if package is not None:
            if status == 'NOT CHECKED':
                verdict = (
                    'Some or all package checks remain incomplete.'
                )

            return dict(
                package,
                verdict=verdict,
                meaning=meaning,
            )

    if name == 'Startup persistence inventory':
        persistence = persistence_dashboard_view(row)

        if persistence is not None:
            if status == 'NOT CHECKED':
                verdict = (
                    'Evidence collected, but full verification is unavailable.'
                )

            return dict(
                persistence,
                verdict=verdict,
                meaning=meaning
            )


    if name == 'Administrator protected integrity' and (
        isinstance(row.get('protected_collection'), dict)
        or isinstance(row.get('protected_coverage'), dict)
    ):
        if isinstance(row.get('protected_collection'), dict):
            verdict = 'Evidence collected, but no trusted comparison is available.'

        return dict(
            technical,
            verdict=verdict,
            meaning=meaning
        )

    if status in ('NOT CHECKED','PENDING') or status not in STATUS_HELP:
        result='This check has not completed.' if status!='PENDING' else 'This check is waiting for a scan.'
        facts=technical['evidence']
        if status=='PENDING': action='Go to Home and run a device scan.'
        elif name in AUDIT_GUIDANCE:
            action = AUDIT_GUIDANCE[name]
        elif name in ('Device identity','Protected file integrity','Enabled services','Startup persistence inventory','Administrator protected integrity','Baseline signature'):
            action='Review why the check was incomplete. If a trusted reference is missing, load your independently trusted signed baseline and run a new scan. Do not create a reference from a suspicious device.'
        else: action='Review the reason in technical evidence. Check the required tool or permissions before retrying.'
    elif name=='Secure Boot' and 'disabled' in str(row.get('detail','')).lower() and status=='REVIEW':
        result='Secure Boot is disabled (turned off).'
    elif name=='AIDE file integrity' and isinstance(row.get('aide'),dict):
        a=row['aide']; c=a.get('counts',{})
        result=f"Files or entries: {c.get('added','unknown')} added, {c.get('removed','unknown')} removed, {c.get('changed','unknown')} changed."
        facts=[f"Entries reported: {a.get('total','not stated')}"]
        from .aide_reference import validate_aide_reference

        try:
            validate_aide_reference(a.get('reference'))
        except ValueError:
            facts.append(
                'Reference fingerprints are unavailable.'
            )
        else:
            facts.append(
                'Reference fingerprints were recorded, '
                'but the saved reference is not independently verified.'
            )
            facts.append(
                'Saved reference comparison: '
                + aide_comparison_label(a)
            )
        for key in ('added','removed','changed'):
            paths=a.get('sample_paths',{}).get(key,[])
            facts.extend(f'{key.title()}: {p}' for p in paths[:2])
            if c.get(key,0) and not paths: facts.append(f'{key.title()} paths were not supplied by the engine.')
            elif isinstance(c.get(key),int) and c[key]>min(2,len(paths)): facts.append(f'More {key} entries than shown here; review technical evidence.')
    elif name=='Lynis security audit' and isinstance(row.get('audit'),dict):
        a=row['audit']; result=f"Lynis reported {len(a.get('warnings',[]))} warnings and {len(a.get('suggestions',[]))} security improvement suggestions."
        facts=['The hardening index is not a probability of safety.']
    elif name=='Rootkit screening' and isinstance(row.get('rootkit'),dict):
        result=f"The scanner reported {row['rootkit'].get('indicator_count','an unknown number of')} potential indicator lines, not a count of confirmed infections."
        facts=technical['evidence']+[ 'Some checks may be skipped; a compromised OS can conceal evidence.' ]
    elif name=='ClamAV malware scan':
        metrics=dict(technical['stats']); result='ClamAV reported '+metrics.get('Infected files','an unknown number of')+' infected file(s) in '+metrics.get('Files scanned','an unspecified number of')+' scanned files.'
        if status=='DETECTED': action='Avoid opening suspicious files. If you suspect compromise, isolate the device from the network and seek trusted incident-response help. Do not automatically delete evidence.'
    elif status in ('INFO','NO FINDING','NO CHANGE'):
        action='No immediate corrective action is indicated by this result alone. '+action
        if name not in ('Listening network sockets','Connected USB devices','Recent recorded logins'):
            facts=technical['evidence']
        else:
            facts=['Open original evidence for the complete recorded inventory.']
    elif status=='REVIEW':
        facts=technical['evidence']
    if status=='DETECTED' and name!='ClamAV malware scan':
        action='Investigate the reported detection using trusted evidence before changing or removing anything. '+action
    if status in ('NO FINDING','NO CHANGE') and not action.startswith('No immediate'):
        action='No immediate corrective action is indicated by this result alone. '+action
    if name == 'ClamAV malware scan' and clamav_explanation(row):
        result = technical['summary']
        facts = technical['evidence']
        if status != 'DETECTED' and row['clamav_run'].get('outcome') == 'timeout':
            action = 'Review any alerts first. Try a smaller Custom Scan.'
            if row['clamav_run'].get('scan_mode') == 'Deep':
                action += ' For Deep Scan, check the time limit in Settings.'
        limits = row['clamav_run'].get('limit_types')
        if status != 'DETECTED' and isinstance(limits, list) and limits:
            if row['clamav_run'].get('outcome') != 'timeout':
                action = 'Review alert names and paths in original evidence. Check Technical view for limit counts.'
            if 'MaxFileSize' in limits:
                action += (' For downloads, verify the publisher’s signed checksum and compare it in Vault. '
                           'A checksum match does not complete malware inspection. '
                           'A longer timeout cannot fix a file size limit. Oversized archive members may be skipped silently.')
            if 'MaxRecursion' in limits:
                action += ' Nested content exceeded the inspection depth. Treat deeper items as unverified.'
            if any(k not in ('MaxFileSize', 'MaxRecursion') for k in limits):
                action += ' Check which inspection limit prevented full coverage before rescanning.'
    if name == 'ClamAV malware scan' and status == 'NO FINDING':
        action += ' Oversized archive members can be skipped without a warning.'
    if name == 'ClamAV malware scan':
        action = _clamav_path_guidance(row, action)
    return dict(technical, summary=result, verdict=verdict, meaning=meaning, action=action, evidence=facts)

def review_overview(rows):
    c=counts_for(rows)
    if c['detected']: return f"Start here: investigate {c['detected']} reported detection(s) before reviewing other findings."
    if c['review']: return f"Start here: {c['review']} check(s) need your attention. Select Needs review to see what happened and what to do."
    if c['unchecked']: return f"{c['unchecked']} check(s) have no verdict. Open Not checked to understand the missing coverage."
    return 'No review items reported in the completed scope.' if rows else 'Run a scan from Home to get started.'
