"""Refresh public mainline evidence from the incremental torvalds/linux Git cache."""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from linux_cna import atomic_json

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / 'applied_verifications.json'
CACHE = ROOT / 'local' / 'torvalds-linux.git'
STATUS = ROOT / 'local' / 'mainline-status.json'
REMOTE = 'https://github.com/torvalds/linux.git'
REFERENCE = 'refs/remotes/origin/master'
SHA = re.compile(r'[0-9a-f]{40}')
REVERT = re.compile(r'^This reverts commit ([0-9a-f]{40})\.', re.I | re.M)


def git(*args, timeout=60, check=True):
    return subprocess.run(['git', '-c', 'credential.interactive=false', '-C', str(CACHE), *args],
                          capture_output=True, encoding='utf-8', errors='replace',
                          timeout=timeout, check=check)


def update(previous, at, fetch_latest=True):
    old_head = previous['head_sha']
    base = previous.get('scan_base_sha', old_head)
    if previous['repository'] != 'torvalds/linux' or not all(SHA.fullmatch(s) for s in (old_head, base)):
        raise ValueError('Unexpected mainline evidence baseline')
    CACHE.mkdir(parents=True, exist_ok=True)
    if not (CACHE / 'config').exists():
        git('init', '--bare')
        git('remote', 'add', 'origin', REMOTE)
        git('config', 'remote.origin.promisor', 'true')
        git('config', 'remote.origin.partialclonefilter', 'tree:0')
    if git('remote', 'get-url', 'origin').stdout.strip() != REMOTE:
        raise ValueError('Unexpected mainline Git remote')
    if fetch_latest:
        fetch = ['-c', 'http.version=HTTP/1.1', 'fetch', '--no-tags', '--filter=tree:0']
        since = None
        if base != old_head:
            since = datetime.fromisoformat(previous.get('fetch_since') or previous['checked_at'])
            since -= timedelta(days=60)
            fetch.append('--shallow-since=' + since.date().isoformat())
        elif git('--no-lazy-fetch', 'cat-file', '-e', old_head + '^{commit}', check=False).returncode:
            since = datetime.fromisoformat(previous['checked_at']) - timedelta(days=30)
            fetch.append('--shallow-since=' + since.date().isoformat())
        git(*fetch, 'origin', 'refs/heads/master:' + REFERENCE, timeout=360)
    head = git('rev-parse', REFERENCE).stdout.strip()
    if not SHA.fullmatch(head) or git('--no-lazy-fetch', 'merge-base', '--is-ancestor',
                                      old_head, head, check=False).returncode:
        raise ValueError('Cached upstream history does not prove ancestry of the previous verified HEAD')
    if head == base:
        return previous

    fields = git('--no-lazy-fetch', 'log', '--topo-order', '--reverse', '-z',
                 '--format=%H%x00%an%x00%ae%x00%cI%x00%B', base + '..' + head,
                 timeout=180).stdout.split('\0')
    if fields.pop() != '' or len(fields) % 5:
        raise ValueError('Unrecognized mainline Git log')
    email = previous['author_email'].casefold()
    signature = re.compile(r'^Signed-off-by:\s*[^\n<]+<' + re.escape(email) + r'>\s*$', re.I | re.M)
    commits = {p['sha']: p for p in previous['commits'] if
               p.get('mainline_ancestor') is True and p.get('head_sha') == old_head
               and p.get('merge_base') == p['sha'] and p.get('behind_by') == 0}
    reverts = {p['sha']: p for p in previous.get('reverts', []) if
               p.get('mainline_ancestor') is True and p.get('head_sha') == old_head
               and p.get('merge_base') == p['sha'] and p.get('behind_by') == 0}
    shallow_file = CACHE / 'shallow'
    shallow = set(shallow_file.read_text(encoding='ascii').splitlines()) if shallow_file.exists() else set()
    missing = shallow.intersection(fields[::5])
    for index in range(0, len(fields), 5):
        sha, author, address, committed, message = fields[index:index + 5]
        if not SHA.fullmatch(sha):
            raise ValueError('Unexpected commit identifier in mainline log')
        reversal = REVERT.search(message)
        target = reversal[1].lower() if reversal else None
        authored = address.casefold() == email
        signed = bool(signature.search(message))
        known_target = target in commits or target in reverts
        if not (authored or signed or known_target):
            continue
        proof = {'sha': sha, 'title': message.split('\n', 1)[0], 'author': author,
                 'author_email': address, 'authored_by_user': authored, 'signed_off_by_user': signed,
                 'committed_at': committed, 'message': message, 'reverts_commit': target}
        if authored or signed:
            commits[sha] = proof
        if known_target:
            reverts[sha] = proof
    def verified(proofs):
        return [{**p, 'mainline_ancestor': True, 'merge_base': sha, 'behind_by': 0,
                 'head_sha': head, 'source': f'https://github.com/torvalds/linux/commit/{sha}',
                 'comparison_url': f'https://github.com/torvalds/linux/compare/{sha}...{head}',
                 'checked_at': at} for sha, p in sorted(proofs.items())]
    result = {**previous, 'head_sha': head, 'checked_at': at, 'scan_complete': not missing,
              'commits': verified(commits), 'reverts': verified(reverts)}
    if missing:
        result['scan_base_sha'] = base
        if fetch_latest and since is not None:
            result['fetch_since'] = since.date().isoformat()
    else:
        result['reverts_checked_at'] = at
        result.pop('scan_base_sha', None)
        result.pop('fetch_since', None)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cached', action='store_true', help='Reconcile a just-fetched local Git cache')
    args = parser.parse_args()
    at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    try:
        prior = json.loads(EVIDENCE.read_text(encoding='utf-8-sig'))
        snapshot = update(prior, at, fetch_latest=not args.cached)
        if snapshot != prior:
            atomic_json(EVIDENCE, snapshot, indent=2)
        info = {'attempted_at': at, 'status': 'partial' if snapshot.get('scan_complete') is False else 'success',
                'head_sha': snapshot['head_sha'],
                'changed': snapshot != prior}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        info = {'attempted_at': at, 'status': 'error', 'reason': type(exc).__name__}
    atomic_json(STATUS, info)
    print(json.dumps(info))
    return int(info['status'] == 'error')


if __name__ == '__main__':
    raise SystemExit(main())
