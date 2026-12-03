"""Download Lore's public full threads export and import through the local workbench."""
import argparse
import gzip
import hashlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, quote, urljoin, urlsplit

import patch_status_dashboard as dashboard

ROOT = Path(__file__).resolve().parent
REPORT = ROOT.parent / 'outputs' / 'runyu-patch-status-cve.html'
LORE = 'https://lore.kernel.org/all/'


class ExportForm(HTMLParser):
    def __init__(self, search):
        super().__init__()
        self.search = search
        self.action = None
        self.export = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.action = attrs.get('action') if attrs.get('method', '').lower() == 'post' else None
        if tag == 'input' and self.action and attrs.get('type') == 'submit' and attrs.get('value') == 'full threads':
            if attrs.get('name') == 'x':
                self.export = urljoin(self.search, self.action)

    def handle_endtag(self, tag):
        if tag == 'form':
            self.action = None


def check_gzip_mbox(path):
    if not 0 < path.stat().st_size <= dashboard.MAX_UPLOAD:
        raise ValueError('Lore archive is empty or exceeds the workbench upload limit')
    with gzip.open(path, 'rb') as stream:
        first = stream.readline(8192)
        if not first.startswith(b'From ') or not first.endswith(b'\n'):
            raise ValueError('The decompressed Lore response is not mbox')
        size = len(first)
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > dashboard.MAX_EXPANDED:
                raise ValueError('The decompressed Lore archive exceeds the workbench limit')


def download(full=False):
    query = dashboard.DEFAULT_EMAIL
    if not full:
        prior = dashboard.load_payload(REPORT) or {}
        imported_at = prior.get('last_import', {}).get('at')
        if imported_at:
            # Search received time with overlap for late indexing. Full threads preserve context.
            since = datetime.fromisoformat(imported_at).astimezone(timezone.utc) - timedelta(days=3)
            query += ' rt:' + since.date().isoformat() + '..'
    search = LORE + '?q=' + quote(query, safe='@')
    curl = ['curl.exe' if os.name == 'nt' else 'curl', '--fail', '--silent', '--show-error',
            '--connect-timeout', '15', '--user-agent', 'LinuxPatchStatus/1.0']
    directory = ROOT / 'local' / 'lore-downloads'
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        cookies = str(Path(temp) / 'session')
        page = subprocess.run(curl + ['--compressed', '--max-time', '30', '--max-filesize', '4194304',
                                       '--cookie-jar', cookies, search], capture_output=True, check=True)
        form = ExportForm(search)
        form.feed(page.stdout.decode('utf-8', errors='replace'))
        url = urlsplit(form.export or '')
        if (url.scheme, url.netloc, url.path, parse_qs(url.query)) != (
                'https', 'lore.kernel.org', '/all/', {'q': [query], 'x': ['m']}):
            raise ValueError('Lore full threads form unavailable; check whether Lore requires manual verification')
        candidate = Path(temp) / 'archive.mbox.gz'
        subprocess.run(curl + ['--max-time', '300', '--max-filesize', str(dashboard.MAX_UPLOAD),
                               '--cookie', cookies, '--referer', search, '--data-urlencode', 'x=full threads',
                               '--output', str(candidate), form.export], capture_output=True, check=True)
        check_gzip_mbox(candidate)
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        archive = directory / ('lore-full-threads-' + stamp + '.mbox.gz')
        candidate.replace(archive)
    return archive


def status(port):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request('GET', '/api/status')
        with conn.getresponse() as reply:
            if reply.status != 200:
                raise ValueError('Workbench status endpoint failed')
            return json.load(reply)
    finally:
        conn.close()


def import_archive(archive, report, port=8765):
    project_id = hashlib.sha256(str(report.resolve()).casefold().encode('utf-8')).hexdigest()
    try:
        current = status(port)
    except ConnectionRefusedError:
        log = ROOT / 'local' / 'workbench.log'
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open('ab') as output:
            server = subprocess.Popen(
                [sys.executable, '-X', 'utf8', str(ROOT / 'patch_status_dashboard.py'),
                 '--serve', '--output', str(report), '--port', str(port)],
                stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
                | getattr(subprocess, 'DETACHED_PROCESS', 0), start_new_session=os.name != 'nt')
        for _ in range(30):
            time.sleep(0.5)
            try:
                current = status(port)
                break
            except ConnectionRefusedError:
                if server.poll() is not None:
                    raise RuntimeError('Local workbench failed to start; see local/workbench.log') from None
        else:
            raise RuntimeError('Local workbench did not become ready')
    if (current.get('application'), current.get('project_id'), current.get('import_api')) != (
            'linux-patch-status', project_id, 1):
        raise ValueError('Port belongs to a different or older workbench; close it and use the current launcher')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
    try:
        with archive.open('rb') as stream:
            conn.request('POST', '/api/import', body=stream, headers={
                'Content-Type': 'application/octet-stream', 'X-Patch-Import': '1',
                'X-Archive-Name': quote(archive.name), 'Content-Length': str(archive.stat().st_size)})
            with conn.getresponse() as reply:
                if reply.status != 202:
                    raise RuntimeError(f'Workbench rejected the archive upload (HTTP {reply.status})')
                job_id = json.load(reply)['job_id']
    finally:
        conn.close()
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        job = status(port)['job']
        if job.get('id') != job_id:
            raise RuntimeError('Workbench import job changed before it could be confirmed')
        if job['state'] == 'complete':
            payload = dashboard.load_payload(report)
            return payload['last_import']
        if job['state'] == 'error':
            raise RuntimeError('Workbench failed to import the archive; see its local status')
        time.sleep(2)
    raise TimeoutError('Timed out waiting for workbench import; inspect its local status before retrying')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--archive', type=Path, help='Use an explicitly supplied new public Lore archive')
    source.add_argument('--full', action='store_true', help='Search the complete history instead of the incremental window')
    args = parser.parse_args()
    try:
        if args.archive:
            archive = args.archive.resolve()
            check_gzip_mbox(archive)
        else:
            archive = download(args.full)
    except subprocess.CalledProcessError as exc:
        print(f'Lore download failed (curl exit {exc.returncode})', file=sys.stderr)
        return 1
    except (OSError, ValueError, EOFError) as exc:
        print(f'Lore archive unavailable: {exc}', file=sys.stderr)
        return 1
    print(f'Validated Lore archive: {archive}', flush=True)
    try:
        result = import_archive(archive, REPORT)
    except (OSError, ValueError, RuntimeError, http.client.HTTPException) as exc:
        print(f'Lore import failed: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
