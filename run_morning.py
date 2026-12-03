"""Run the existing digest once Beijing's morning delivery window opens."""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from backlog_agent import SHANGHAI, clock


def run_digest(analyze=True):
    args = [sys.executable, '-X', 'utf8', str(Path(__file__).with_name('backlog_agent.py')), '--digest']
    if analyze:
        args += ['--analyze', '--limit', '5']
    return subprocess.run(args, capture_output=True, encoding='utf-8', errors='replace')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wait', action='store_true', help='Wait until 09:00 if invoked early')
    args = parser.parse_args()
    now = clock().astimezone(SHANGHAI)
    due = now.replace(hour=9, minute=0, second=0, microsecond=0)
    if now < due and not args.wait:
        print(json.dumps({'status': 'not_due', 'date': now.date().isoformat()}))
        return 0
    while (remaining := (due - clock().astimezone(SHANGHAI)).total_seconds()) > 0:
        time.sleep(min(remaining + 0.1, 45))

    for attempt in range(4):
        result = run_digest()
        lock_busy = ('backlog-worker.lock' in result.stderr and
                     ('PermissionError' in result.stderr or 'BlockingIOError' in result.stderr))
        if result.stdout.strip() or not lock_busy:
            break
        if attempt < 3:
            time.sleep(45)
    if not result.stdout.strip() and result.returncode:
        # The digest itself has a durable deduplication state.
        result = run_digest(analyze=False)
    for line in reversed(result.stdout.splitlines()):
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and data.get('status') in {
                'sent', 'empty', 'not_due', 'pending', 'uncertain', 'failed'}:
            print(json.dumps({key: data[key] for key in ('status', 'date', 'attempts') if key in data}))
            return result.returncode
    print(json.dumps({'status': 'failed'}))
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
