#!/usr/bin/env python3
"""Print the baseline commit of the CI base-image gate for a push to main.

The baseline must be a commit whose base images were ACCEPTED. The commit before the push is
not enough: if its own gate run failed, comparing with it would show its refused pin as
"unchanged" and let the next push through. So the baseline is the nearest earlier commit on
main (first parents of HEAD) whose push run of the CI workflow on main succeeded.

Prints one of:
  * that commit's SHA;
  * 40 zeros: no earlier commit passed and this is the first push (`before` is all zeros);
  * none: earlier commits exist, but none ever passed. plan.py then treats every pin as new.

RUNS is the GitHub API answer of `actions/workflows/<file>/runs?branch=main&event=push&
status=success&per_page=100`, newest first. If the newest accepted commit is older than one
page, the answer is an older baseline or `none`: more is compared, never less.

Usage: baseline.py --runs RUNS.json --before SHA --repository OWNER/NAME
"""
import argparse
import json
import pathlib
import re
import subprocess

SHA = re.compile(r'^[0-9a-f]{40}$')
FIRST_PUSH = '0' * 40
WORKFLOW = '.github/workflows/example-app-ci.yml'


def accepted_commits(data, repository):
    """Head commits of the successful push runs of WORKFLOW on this repository's main."""
    runs = data.get('workflow_runs') if isinstance(data, dict) else None
    if not isinstance(runs, list):
        raise ValueError('workflow-runs answer has an unexpected shape')
    # The query already filters; check again, so a wrong query can never accept a commit.
    return {r.get('head_sha') for r in runs if isinstance(r, dict)
            and str(r.get('path') or '').split('@', 1)[0] == WORKFLOW
            and r.get('event') == 'push' and r.get('head_branch') == 'main'
            and r.get('status') == 'completed' and r.get('conclusion') == 'success'
            and str((r.get('repository') or {}).get('full_name') or '').lower() == repository.lower()}


def baseline(earlier, accepted, before):
    """`earlier`: the commits before HEAD on main, newest first."""
    if not SHA.fullmatch(before or ''):
        raise ValueError('--before must be a full lowercase 40-hex commit SHA')
    for commit in earlier:
        if commit in accepted:
            return commit
    return FIRST_PUSH if before == FIRST_PUSH else 'none'


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--runs', required=True)
    p.add_argument('--before', required=True)
    p.add_argument('--repository', required=True)
    a = p.parse_args()
    try:
        accepted = accepted_commits(json.loads(pathlib.Path(a.runs).read_text()), a.repository)
        history = subprocess.run(['git', 'rev-list', '--first-parent', 'HEAD'],
                                 check=True, capture_output=True, text=True).stdout.split()
        print(baseline(history[1:], accepted, a.before))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f'BASE GATE BASELINE FAILED: {exc}')


if __name__ == '__main__':
    main()
