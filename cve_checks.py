"""Applied-only official Linux CNA fix matching; OSV remains separate context."""
import argparse
import copy
import json
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if ROOT.name == 'outputs':
    ROOT = ROOT.parent / 'github-pages'
STORE = ROOT / 'local' / 'applied_cve_checks.json'
BEIJING_TIME = timezone(timedelta(hours=8))


def targets(records):
    result = {}
    for r in records:
        if r.get('kind') != 'patch' or not r.get('signals', {}).get('applied'):
            continue
        hashes = [c['sha'] for c in r.get('mainline_commits', []) if not c.get('reverted')]
        hashes += [c['sha'] for c in r.get('commit_refs', [])
                   if c.get('role') in {'patch_commit', 'upstream_fix', 'backport_commit'}]
        # A hash classified elsewhere as an introducing/reference commit must
        # not be promoted by an ambiguous stable-mail parser classification.
        excluded = {c['sha'].lower() for c in r.get('commit_refs', [])
                    if c.get('role') == 'introduced_by'}
        hashes = [s for s in hashes if not any(s.lower().startswith(x) for x in excluded)]
        hashes += [c['sha'] for c in r.get('maintainer_commits', []) if c.get('verified')]
        result[r['id']] = sorted({s.lower() for s in hashes if re.fullmatch('[0-9a-fA-F]{40}', s)})
    return result


def read_store():
    try:
        return json.loads(STORE.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}


def due(snapshot, now):
    # Gate each Beijing calendar day, including failed attempts.
    now_date = now.astimezone(BEIJING_TIME).date()
    last_attempt = snapshot.get('attempted_at')
    if last_attempt and now_date <= datetime.fromisoformat(last_attempt).astimezone(BEIJING_TIME).date():
        return False
    last = snapshot.get('completed_at')
    if snapshot.get('source_error') or any(e.get('state') == 'error' for e in snapshot.get('records', {}).values()):
        return True
    return not last or now_date > datetime.fromisoformat(last).astimezone(BEIJING_TIME).date()


def query_commit(sha):
    from api_transport import windows_json
    found = {}
    token = None
    seen = set()
    try:
        while True:
            request = {'commit': sha}
            if token:
                request['page_token'] = token
            response = windows_json('https://api.osv.dev/v1/query', request)
            if not isinstance(response, dict) or not isinstance(response.get('vulns', []), list):
                raise ValueError('Unexpected OSV response')
            for item in response.get('vulns', []):
                identifier = item['id']
                found[identifier] = {'id': identifier, 'commit': sha,
                    'summary': item.get('summary', ''),
                    'source': 'https://osv.dev/vulnerability/' + identifier}
            token = response.get('next_page_token')
            if not token:
                break
            if token in seen:
                raise ValueError('Repeated OSV page')
            seen.add(token)
        return sha, {'state': 'checked', 'candidates': list(found.values())}
    except Exception as exc:
        return sha, {'state': 'error', 'error': type(exc).__name__, 'candidates': list(found.values())}


def check_osv(records, query=query_commit):
    selected = targets(records)
    hashes = sorted({s for group in selected.values() for s in group})
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = dict(pool.map(query, hashes))
    at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    entries = {}
    for identifier, shas in selected.items():
        errors = [s for s in shas if responses[s]['state'] == 'error']
        entries[identifier] = {'at': at, 'commits': shas, 'errors': errors,
            'state': 'missing_commit' if not shas else 'error' if errors else 'checked',
            'candidates': [c for s in shas for c in responses[s]['candidates']]}
    return {'schema': 1, 'attempted_at': at,
            'completed_at': at if all(v['state'] != 'error' for v in entries.values()) else None,
            'source': 'OSV affected-commit query; not a CVE repair-association search',
            'records': entries, 'unique_commits': len(hashes)}


def check(records, index=None, crosscheck=None):
    import linux_cna
    at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    selected = targets(records)
    entries = {key: {'at': at, 'commits': shas, 'state': 'missing_commit' if not shas else 'unmatched',
                     'matches': [], 'candidates': [], 'errors': []} for key, shas in selected.items()}
    result = {'schema': 2, 'attempted_at': at, 'completed_at': None, 'records': entries,
              'unique_commits': len({s for shas in selected.values() for s in shas})}
    try:
        if index is None:
            index = linux_cna.build_index(linux_cna.update_source())
        reverse = linux_cna.reverse_index(index)
        result['official_source'] = {'repository': linux_cna.REPOSITORY, 'revision': index['revision'],
            'committed_at': index.get('source_committed_at', ''),
            'published_records': sum(e['state'] == 'PUBLISHED' for e in index['entries'].values()),
            'rejected_records': sum(e['state'] == 'REJECTED' for e in index['entries'].values())}
        crosscheck = crosscheck or linux_cna.cvelist_check
        groups = {}
        for shas in selected.values():
            for sha in shas:
                for match in reverse.get(sha, []):
                    groups.setdefault(match['id'], set()).add(sha)
        corroboration = {}
        def verify(item):
            identifier, shas = item
            try:
                return identifier, crosscheck(identifier, shas)
            except Exception as exc:
                return identifier, {'state': 'error', 'error': type(exc).__name__}
        with ThreadPoolExecutor(max_workers=3) as pool:
            corroboration.update(pool.map(verify, groups.items()))
        for identifier, shas in selected.items():
            entry = entries[identifier]
            seen = set()
            for sha in shas:
                for match in reverse.get(sha, []):
                    key = (match['id'], sha)
                    if key in seen:
                        continue
                    seen.add(key)
                    second = corroboration[match['id']]
                    evidence = {**match, 'cvelist': second, 'severity': second.get('severity', {'level': 'unknown'})}
                    if second.get('state') == 'PUBLISHED' and sha in second.get('matching_fixed', []):
                        entry['matches'].append(evidence)
                    else:
                        entry['candidates'].append(evidence)
                        if second.get('state') == 'error':
                            entry['errors'].append(match['id'] + ': ' + second['error'])
            if entry['errors']:
                entry['state'] = 'error'
            elif entry['candidates']:
                entry['state'] = 'pending_review'
            elif entry['matches']:
                entry['state'] = 'confirmed'
        if not any(e['errors'] for e in entries.values()):
            result['completed_at'] = at
    except Exception as exc:
        result['source_error'] = type(exc).__name__ + ': ' + str(exc)[:180]
        for entry in entries.values():
            if entry['commits']:
                entry['state'] = 'error'
                entry['errors'] = ['Official source update/index failed']
    return result


def save(snapshot):
    STORE.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=STORE.parent, prefix='.cve-', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=2)
            f.write('\n')
        os.replace(name, STORE)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def association_key(match):
    return match['id'], match['commit']


def unverified_associations(entry):
    return {association_key(match) for match in entry.get('candidates', [])
            if match.get('cvelist', {}).get('state') == 'error'}


def retained_confirmations(entry, source_failed=False):
    if 'retained_matches' in entry:
        return entry['retained_matches']
    # Older snapshots stored the last successful check as a whole.
    previous = entry.get('previous_check') or {}
    unavailable = unverified_associations(entry)
    return [{**match, 'confirmed_at': previous.get('at')}
            for match in previous.get('matches', [])
            if match['commit'] in entry['commits']
            and (source_failed or association_key(match) in unavailable)]


def reconcile_confirmations(entry, prior, source_failed=False, prior_source_failed=False):
    last_confirmed = {association_key(match): match
                      for match in retained_confirmations(prior, prior_source_failed)}
    for match in prior.get('matches', []):
        last_confirmed[association_key(match)] = {**match, 'confirmed_at': prior.get('at')}
    current = {association_key(match) for match in entry['matches']}
    unavailable = unverified_associations(entry)
    entry['retained_matches'] = []
    entry['removed_matches'] = []
    for key, match in last_confirmed.items():
        if key in current or match['commit'] not in entry['commits']:
            continue
        if source_failed or key in unavailable:
            entry['retained_matches'].append(match)
        else:
            entry['removed_matches'].append(match)


def overlay(records, snapshot=None):
    snapshot = read_store() if snapshot is None else snapshot
    selected = targets(records)
    for r in records:
        r['cve_matches'] = []
        r['cve_retained_matches'] = []
        r['cve_query'] = {}
        r['cve_state'] = 'pending_review' if r.get('cves_in_mail') else 'unqueried'
        entry = snapshot.get('records', {}).get(r['id'])
        if r['id'] not in selected:
            continue
        if not entry:
            r['osv_query'] = {}
            r['osv_candidates'] = []
            continue
        if snapshot.get('schema') == 1:
            if entry['commits'] != selected[r['id']]:
                r['osv_query'] = {}
                r['osv_candidates'] = []
                continue
            r['osv_query'] = {k: v for k, v in entry.items() if k != 'candidates'}
            r['osv_candidates'] = entry['candidates']
            continue
        shas = set(selected[r['id']])
        checked = shas.intersection(entry['commits'])
        if not shas and entry['commits']:
            r['cve_state'] = 'missing_commit'
            r['osv_query'] = {}
            r['osv_candidates'] = []
            continue
        if shas and not checked:
            r['cve_query']['pending_commits'] = sorted(shas)
            r['osv_query'] = {}
            r['osv_candidates'] = []
            continue
        pending = sorted(shas.difference(entry['commits']))
        r['cve_query'] = {**entry, 'official_source': snapshot.get('official_source', {}),
                          'source_error': snapshot.get('source_error', '')}
        r['cve_query']['commits'] = sorted(checked)
        r['cve_query']['pending_commits'] = pending
        for key in ('matches', 'retained_matches', 'candidates', 'removed_matches'):
            r['cve_query'][key] = [m for m in entry.get(key, []) if m['commit'] in shas]
        r['cve_matches'] = r['cve_query']['matches']
        r['cve_retained_matches'] = [m for m in retained_confirmations(entry, bool(snapshot.get('source_error')))
                                    if m['commit'] in shas]
        r['cve_query']['retained_matches'] = r['cve_retained_matches']
        r['cve_query'].pop('previous_check', None)
        r['cve_state'] = entry['state']
        if r['cve_state'] == 'confirmed' and not r['cve_matches']:
            r['cve_state'] = 'unmatched'
        if pending and r['cve_state'] != 'error':
            r['cve_state'] = 'pending_review'
        if entry['state'] == 'unmatched' and r.get('cves_in_mail'):
            r['cve_state'] = 'pending_review'
        r['osv_query'] = entry.get('osv_query', {})
        r['osv_candidates'] = entry.get('osv_affected', [])
    return records


def decorate(payload):
    payload = copy.deepcopy(payload)
    import resolve_maintainer_commits
    resolve_maintainer_commits.overlay(payload['records'])
    snapshot = read_store()
    overlay(payload['records'], snapshot)
    payload['cve_confirmed_records'] = sum(bool(r['cve_matches'] or r['cve_retained_matches'])
                                           for r in payload['records'])
    payload['cve_candidate_records'] = sum(r.get('cve_state') == 'pending_review' for r in payload['records'])
    if set(targets(payload['records'])) & set(snapshot.get('records', {})):
        payload['revision'] = payload.get('revision', '').split(':cve:')[0] + ':cve:' + snapshot.get('attempted_at', '') + ':' + snapshot.get('severity_checked_at', '')
    payload['cve_check_status'] = {key: snapshot.get(key) for key in ('attempted_at', 'completed_at')}
    return payload


def refresh_severity():
    """Refresh ratings of existing confirmed associations without changing fix-check dates."""
    import linux_cna
    snapshot = read_store()
    groups = {}
    for entry in snapshot.get('records', {}).values():
        for match in entry.get('matches', []):
            groups.setdefault(match['id'], set()).add(match['commit'])
    def fetch(item):
        identifier, shas = item
        try:
            record = linux_cna.cvelist_check(identifier, shas)
            if record['state'] != 'PUBLISHED' or not shas.issubset(record['matching_fixed']):
                raise ValueError('CVE association needs rechecking')
            return identifier, record['severity'], None
        except Exception as exc:
            return identifier, None, type(exc).__name__
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(fetch, groups.items()))
    at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    for identifier, rating, error in results:
        for entry in snapshot.get('records', {}).values():
            for match in entry.get('matches', []):
                if match['id'] == identifier:
                    if rating is not None:
                        match['severity'] = {**rating, 'checked_at': at}
                    match['severity_error'] = error
    snapshot['severity_checked_at'] = at
    save(snapshot)
    print(json.dumps({'queried': len(results), 'failed': sum(bool(x[2]) for x in results)}, ensure_ascii=False))
    return int(any(x[2] for x in results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--if-due', action='store_true')
    parser.add_argument('--refresh-severity', action='store_true', help='Refresh CVSS ratings for already confirmed CVEs')
    args = parser.parse_args()
    if args.refresh_severity:
        return refresh_severity()
    old = read_store()
    if args.if_due and not due(old, datetime.now().astimezone()):
        print('not_due: daily Applied-only Linux CNA check')
        return 0
    import mail_monitor
    import patch_status_dashboard as dashboard
    import resolve_maintainer_commits
    resolve_maintainer_commits.main()
    payload = dashboard.upgrade_payload(mail_monitor.load_seed())
    print('Updating official Linux CNA index and matching Applied repair commits...', flush=True)
    result = check(payload['records'])
    if not result['completed_at']:
        result['completed_at'] = old.get('completed_at')
    for key, entry in result['records'].items():
        prior = old.get('records', {}).get(key)
        if prior and old.get('schema') == 2:
            reconcile_confirmations(entry, prior, bool(result.get('source_error')),
                                    bool(old.get('source_error')))
        if prior and prior['commits'] == entry['commits']:
            entry['osv_query'] = prior.get('osv_query', {}) if old.get('schema') == 2 else {
                k: v for k, v in prior.items() if k not in {'candidates', 'previous_check'}}
            entry['osv_affected'] = prior.get('osv_affected', []) if old.get('schema') == 2 else prior.get('candidates', [])
    save(result)
    from collections import Counter
    print(json.dumps({'applied_patches': len(result['records']),
                      'unique_commits': result['unique_commits'],
                      'states': dict(Counter(e['state'] for e in result['records'].values())),
                      'confirmed_patches': sum(bool(e.get('matches')) for e in result['records'].values()),
                      'official_source': result.get('official_source'),
                      'source_error': result.get('source_error')}, ensure_ascii=False))
    return int(bool(result.get('source_error')) or any(e['state'] == 'error' for e in result['records'].values()))


if __name__ == '__main__':
    raise SystemExit(main())
