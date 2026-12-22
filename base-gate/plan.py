#!/usr/bin/env python3
"""Plan the CI base-image gate: which digest-pinned base images does this change move?

The baseline is the last accepted commit: for a pull request the first parent of the merge
commit actions/checkout tests (the current main), for a push to main the newest earlier commit
whose push run of the CI workflow succeeded (base-gate/baseline.py). The candidate is the
checked-out working tree.

For every Dockerfile listed in base-gate/config.json at the baseline OR at the candidate (so
a change cannot stop the gate from watching a file by dropping it from the list), the external
images (FROM, COPY --from=, RUN --mount=from=) are read and paired by repository:
  * changed  - same repository, different digest: compare old -> new;
  * added    - a repository with no baseline pin: compare the image with itself, so
               scripts/evaluate.py's self-comparison mode reports its absolute findings
               (SUID/SGID files, world-writable paths, Critical and High CVEs, ...);
  * removed / unchanged - reported only.
Identical (old, new) pairs found in several files are compared once.

Each comparison also lists `sources`: where compare_all.sh may READ each image. These are the
repositories in config.json `mirrors` for that image's repository, then the pinned registry
itself. compare_all.sh uses the first one that serves exactly the pinned digest, so a mirror
saves registry downloads (Docker Hub limits anonymous pulls) but can never change what is
compared. The plan's refs, and so every report and acceptance, keep naming the pinned image.

Every external image must be pinned by digest; an unpinned one cannot be compared and fails
the plan. Stage names and `scratch` are skipped. Nothing is compared when there is no
baseline: on the first push (`before` is all zeros), or when the baseline commit has no
base-gate/config.json yet (the change introduces the gate). A candidate without the config
fails. With `--base-rev none` (earlier commits exist, but none ever passed) every pin counts
as added.

Usage: plan.py --base-rev SHA|none [--config base-gate/config.json] [--output plan.json]
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from check_dockerfile_bases import logical_instructions, read_dockerfile  # noqa: E402

SHA = re.compile(r'^[0-9a-f]{40}$')
NO_BASE = '0' * 40
NONE_ACCEPTED = 'none'   # printed by baseline.py: no earlier commit ever passed
CONFIG = 'base-gate/config.json'
DOCKERFILE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_./-]*$')
DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
TAG = re.compile(r'^[\w][\w.-]{0,127}$')
REGISTRY = re.compile(r'^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?$')
COMPONENT = re.compile(r'^[a-z0-9]+(?:[._-][a-z0-9]+)*$')


def normalise(image):
    """`[registry/]path[:tag]@sha256:...` -> ('registry/path', 'sha256:...'); tag dropped."""
    name, _, digest = image.partition('@')
    if not DIGEST.fullmatch(digest):
        raise ValueError(f'base image {image!r} is not pinned by digest (repository[:tag]@sha256:...)')
    head, _, last = name.rpartition('/')
    if ':' in last:
        last, _, tag = last.partition(':')
        if not TAG.fullmatch(tag):
            raise ValueError(f'cannot parse tag of {image!r}')
    name = f'{head}/{last}' if head else last
    parts = name.split('/')
    if len(parts) > 1 and ('.' in parts[0] or ':' in parts[0] or parts[0] == 'localhost'):
        registry, path = parts[0], parts[1:]
        if not REGISTRY.fullmatch(registry):
            raise ValueError(f'cannot parse registry of {image!r}')
    else:
        registry, path = 'docker.io', parts
    if registry == 'docker.io' and len(path) == 1:
        path = ['library'] + path
    if not path or not all(COMPONENT.fullmatch(p) for p in path):
        raise ValueError(f'cannot parse repository of {image!r}')
    return f'{registry}/{"/".join(path)}', digest


def external_sources(tokens, where):
    """Values of `COPY --from=` and `RUN --mount=...,from=` in one split instruction."""
    if tokens[0].upper() == 'ONBUILD':
        tokens = tokens[1:]
    keyword = tokens[0].upper() if tokens else ''
    if keyword not in ('COPY', 'RUN'):
        return []
    found = []
    for flag in tokens[1:]:
        if not flag.startswith('--'):
            break
        name, _, value = flag.partition('=')
        if re.search(r'["\'\\`]', flag):
            raise ValueError(f'{where}: cannot read the {keyword} flag {flag!r}')
        if keyword == 'COPY' and name.lower() == '--from':
            found.append(value)
        elif keyword == 'RUN' and name.lower() == '--mount':
            found += [option.split('=', 1)[1] for option in value.split(',')
                      if option.lower().startswith('from=')]
    return found


def pins(text, where):
    """{repository: digest} for every external image of one Dockerfile: FROM, COPY --from=
    and RUN --mount=from=."""
    result, stages, stage_count = {}, set(), 0

    def add(image, number):
        if not image or '$' in image:
            raise ValueError(f'{where} line {number}: cannot read the image name {image!r}')
        repository, digest = normalise(image)
        if result.get(repository, digest) != digest:
            raise ValueError(f'{where}: {repository} is pinned to two different digests')
        result[repository] = digest

    for number, instruction in logical_instructions(text):
        tokens = instruction.split()
        if tokens[0].upper() != 'FROM':
            for source in external_sources(tokens, f'{where} line {number}'):
                index = source.isascii() and source.isdigit() and int(source) < stage_count
                if not index and source.lower() not in stages:
                    add(source, number)
            continue
        args = [t for t in tokens[1:] if not t.startswith('--')]
        if not args:
            raise ValueError(f'{where} line {number}: cannot read the FROM image')
        # Look the image up BEFORE registering this stage's own name: in
        # `FROM ubuntu AS ubuntu` the image is external.
        if args[0].lower() not in stages and args[0] != 'scratch':
            add(args[0], number)
        if len(args) >= 3 and args[1].lower() == 'as':
            stages.add(args[2].lower())
        stage_count += 1
    return result


def git_show(rev, path):
    result = subprocess.run(['git', 'show', f'{rev}:{path}'], cwd=ROOT, capture_output=True)
    return result.stdout.decode() if result.returncode == 0 else None


def mirrors(config_text):
    """config.json `mirrors`: {pinned repository: [other repositories serving the same digests]}."""
    data = json.loads(config_text).get('mirrors', {})
    if not isinstance(data, dict):
        raise ValueError('"mirrors" must map a repository to a list of repositories')
    for repository, others in data.items():
        if not (isinstance(others, list) and all(isinstance(o, str) for o in others)):
            raise ValueError(f'mirrors of {repository!r} must be a list of repositories')
        for name in [repository, *others]:
            if normalise(f'{name}@sha256:{"0" * 64}')[0] != name:
                raise ValueError(f'mirror entry {name!r} must be a full registry/path repository name')
    return data


def sources(ref, mirror_map):
    repository, _, digest = ref.partition('@')
    return [f'{m}@{digest}' for m in mirror_map.get(repository, [])] + [ref]


def dockerfiles(config_text, where):
    data = json.loads(config_text)
    files = data.get('dockerfiles') if isinstance(data, dict) else None
    if not isinstance(files, list) or not all(
            isinstance(f, str) and DOCKERFILE.fullmatch(f) and '..' not in f for f in files):
        raise ValueError(f'{where}: "dockerfiles" must be a list of relative paths')
    return files


def plan(base_rev, config_path=CONFIG):
    if base_rev == NO_BASE:
        return {'base': None, 'skipped': 'no previous commit to compare with (first push)',
                'comparisons': [], 'unchanged': [], 'removed': []}
    accepted = base_rev != NONE_ACCEPTED
    if accepted:
        if not SHA.fullmatch(base_rev or ''):
            raise ValueError('--base-rev must be a full lowercase 40-hex commit SHA')
        check = subprocess.run(['git', 'cat-file', '-e', f'{base_rev}^{{commit}}'], cwd=ROOT, capture_output=True)
        if check.returncode != 0:
            raise ValueError(f'baseline commit {base_rev} is not in this clone (fetch-depth: 0 needed)')
    head_config = (ROOT / config_path).read_text()   # deleting the config fails closed here
    base_config = git_show(base_rev, config_path) if accepted else '{"dockerfiles": []}'
    files = set(dockerfiles(head_config, 'candidate config'))
    mirrors(head_config)   # validate the candidate's mirrors too, so a bad entry fails its PR
    # Sources come from the baseline config: a change cannot redirect its own comparison.
    # (They only decide where bytes are read; the digest check in compare_all.sh is what
    # makes any source safe.)
    if base_config is None:
        # The baseline predates the gate (e.g. the first push onto a repository created with a
        # README): there is no accepted pin set to compare with yet.
        return {'base': base_rev, 'skipped': f'{config_path} does not exist at the baseline '
                f'{base_rev} (this change introduces the gate)',
                'comparisons': [], 'unchanged': [], 'removed': []}
    files |= set(dockerfiles(base_config, 'baseline config'))
    comparisons, unchanged, removed = {}, [], []
    for path in sorted(files):
        old_text = git_show(base_rev, path) if accepted else None
        new_file = ROOT / path
        new_text = read_dockerfile(new_file) if new_file.is_file() else None
        if old_text is None and new_text is None:
            raise ValueError(f'{path} is listed in {config_path} but exists in neither commit')
        old = pins(old_text, f'{path} (baseline)') if old_text is not None else {}
        new = pins(new_text, path) if new_text is not None else {}
        for repository in sorted(set(old) | set(new)):
            if repository not in new:
                removed.append({'file': path, 'ref': f'{repository}@{old[repository]}'})
                continue
            new_ref = f'{repository}@{new[repository]}'
            if old.get(repository) == new[repository]:
                unchanged.append({'file': path, 'ref': new_ref})
                continue
            old_ref = f'{repository}@{old[repository]}' if repository in old else new_ref
            entry = comparisons.setdefault((old_ref, new_ref), {
                'old_ref': old_ref, 'new_ref': new_ref,
                'kind': 'changed' if repository in old else 'added', 'files': []})
            entry['files'].append(path)
    mirror_map = mirrors(base_config)
    ordered = [dict(entry, id=f'c{i}', sources={'old': sources(entry['old_ref'], mirror_map),
                                                'new': sources(entry['new_ref'], mirror_map)})
               for i, entry in enumerate(comparisons.values(), 1)]
    return {'base': base_rev, 'comparisons': ordered, 'unchanged': unchanged, 'removed': removed}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--base-rev', required=True)
    p.add_argument('--config', default=CONFIG)
    p.add_argument('--output')
    a = p.parse_args()
    try:
        result = plan(a.base_rev, a.config)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f'BASE GATE PLAN FAILED: {exc}')
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if a.output:
        pathlib.Path(a.output).write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
