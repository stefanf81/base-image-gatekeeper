"""Tests for the CI base-image gate (base-gate/): plan, compare_all.sh, decide.

Needs python3, git and bash. compare_all.sh runs the kit's real scripts/compare.sh and
scripts/evaluate.py against stub crane/syft/grype/diffoci binaries.
"""
import datetime as dt
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

GATE = pathlib.Path(__file__).resolve().parents[1]
ROOT = GATE.parent
sys.path.insert(0, str(GATE))
import baseline  # noqa: E402
import decide  # noqa: E402
import plan  # noqa: E402

A, B, C = ('sha256:' + ch * 64 for ch in 'abc')
TEMURIN = 'docker.io/library/eclipse-temurin'
APPROVED = 'ghcr.io/acme/approved/eclipse-temurin'


def catalog(digest):
    return f'# pinned\nFROM eclipse-temurin:21-jre-resolute@{digest}\n'


def app(*images):
    lines = [f'FROM {image}' + (f' AS stage{i}' if i < len(images) - 1 else '') for i, image in enumerate(images)]
    return '\n'.join(lines) + '\nCOPY --chmod=0444 target/app.jar /opt/app/app.jar\n'


class NormaliseTests(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(plan.normalise(f'eclipse-temurin:21-jre@{A}'), (TEMURIN, A))
        self.assertEqual(plan.normalise(f'docker.io/library/eclipse-temurin@{A}'), (TEMURIN, A))
        self.assertEqual(plan.normalise(f'{APPROVED}:21-jre-resolute@{B}'), (APPROVED, B))
        self.assertEqual(plan.normalise(f'acme/tool:1.2@{A}'), ('docker.io/acme/tool', A))
        self.assertEqual(plan.normalise(f'localhost:5000/x/y@{A}'), ('localhost:5000/x/y', A))

    def test_refused(self):
        for image in ('eclipse-temurin:21', f'x@sha256:{"a" * 10}', f'Upper/case@{A}', f'a//b@{A}',
                      f'x:bad tag@{A}'):
            with self.subTest(image=image), self.assertRaises(ValueError):
                plan.normalise(image)


class PinsTests(unittest.TestCase):
    def test_multi_stage_flags_and_continuations(self):
        text = (f'FROM --platform=$BUILDPLATFORM {APPROVED}@{A} AS build\n'
                f'FROM \\\n  docker.io/acme/tool@{B} AS tools\nFROM build\nFROM scratch\n')
        self.assertEqual(plan.pins(text, 'x'), {APPROVED: A, 'docker.io/acme/tool': B})

    def test_unpinned_and_variables_fail(self):
        for text in ('FROM eclipse-temurin:21\n', 'FROM $BASE\n', 'FROM\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                plan.pins(text, 'x')

    def test_same_repository_two_digests_fails(self):
        with self.assertRaises(ValueError):
            plan.pins(f'FROM {APPROVED}@{A} AS a\nFROM {APPROVED}@{B}\n', 'x')


    def test_stage_named_after_its_own_image_is_external(self):
        with self.assertRaisesRegex(ValueError, 'not pinned by digest'):
            plan.pins('FROM ubuntu AS ubuntu\n', 'x')
        self.assertEqual(plan.pins(f'FROM ubuntu@{A} AS ubuntu\nFROM ubuntu\n', 'x'),
                         {'docker.io/library/ubuntu': A})

    def test_images_pulled_by_copy_and_mount_are_pins(self):
        base = f'FROM {APPROVED}@{A} AS build\nFROM {APPROVED}@{A}\n'
        tool = {APPROVED: A, 'docker.io/acme/tool': B}
        for line in (f'COPY --from=acme/tool:1@{B} /x /x', f'COPY --chown=1 --from=acme/tool@{B} /x /x',
                     f'RUN --mount=type=bind,from=acme/tool@{B},target=/t true',
                     f'ONBUILD COPY --from=acme/tool@{B} /x /x', f'CO\\\nPY --fr\\\nom=acme/tool@{B} /x /x'):
            with self.subTest(line=line):
                self.assertEqual(plan.pins(base + line + '\n', 'x'), tool)
        for line in ('COPY --from=build /x /x', 'COPY --from=0 /x /x', 'COPY a b',
                     'RUN --mount=type=cache,target=/c true', 'RUN tool --from=other'):
            with self.subTest(line=line):
                self.assertEqual(plan.pins(base + line + '\n', 'x'), {APPROVED: A})
        for line in ('COPY --from=evil:latest /x /x', 'COPY --from=9 /x /x', 'COPY --from=$X /x /x',
                     'COPY --from="evil" /x /x', 'RUN --mount=type=bind,from=evil,target=/t true'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                plan.pins(base + line + '\n', 'x')


class BaselineTests(unittest.TestCase):
    REPO = 'stefanf81/base-image-gatekeeper'

    def run_of(self, sha, **changes):
        return dict({'head_sha': sha, 'path': baseline.WORKFLOW, 'event': 'push', 'head_branch': 'main',
                     'status': 'completed', 'conclusion': 'success', 'repository': {'full_name': self.REPO}}, **changes)

    def pick(self, runs, before='3' * 40):
        accepted = baseline.accepted_commits({'workflow_runs': runs}, self.REPO)
        return baseline.baseline(['3' * 40, '2' * 40, '1' * 40], accepted, before)

    def test_nearest_accepted_commit(self):
        self.assertEqual(self.pick([self.run_of('1' * 40), self.run_of('3' * 40)]), '3' * 40)

    def test_commits_that_did_not_pass_are_skipped(self):
        for changes in ({'conclusion': 'failure'}, {'status': 'in_progress', 'conclusion': None},
                        {'event': 'pull_request'}, {'head_branch': 'x'}, {'path': '.github/workflows/other.yml'},
                        {'repository': {'full_name': 'fork/base-image-gatekeeper'}}):
            with self.subTest(changes=changes):
                self.assertEqual(self.pick([self.run_of('3' * 40, **changes), self.run_of('1' * 40)]), '1' * 40)

    def test_nothing_accepted_yet(self):
        self.assertEqual(self.pick([]), 'none')
        self.assertEqual(self.pick([self.run_of('9' * 40)]), 'none')     # not an ancestor
        self.assertEqual(self.pick([], before='0' * 40), '0' * 40)

    def test_malformed_input_fails(self):
        with self.assertRaises(ValueError):
            baseline.accepted_commits({'message': 'Not Found'}, self.REPO)
        with self.assertRaises(ValueError):
            baseline.baseline([], set(), 'HEAD')


class PlanTests(unittest.TestCase):
    """Runs a copy of plan.py inside a throwaway git repository with a real history."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        for rel in ('base-gate/plan.py', 'base-gate/baseline.py', 'scripts/check_dockerfile_bases.py'):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, self.repo / rel)
        self.git('init', '-q', '-b', 'main')
        self.write({'base-gate/config.json': json.dumps({'dockerfiles': ['catalog/Dockerfile.temurin',
                                                                         'example-app/Dockerfile'],
                                                         'acceptances': []}),
                    'catalog/Dockerfile.temurin': catalog(A),
                    'example-app/Dockerfile': app(f'{APPROVED}:21@{A}')})
        self.base = self.commit()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.org', *args],
                              cwd=self.repo, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, files):
        for rel, text in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'c')
        return self.git('rev-parse', 'HEAD')

    def run_plan(self, base=None):
        return subprocess.run([sys.executable, '-I', 'base-gate/plan.py', '--base-rev', base or self.base],
                              cwd=self.repo, capture_output=True, text=True)

    def plan(self, base=None):
        result = self.run_plan(base)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_nothing_moved(self):
        result = self.plan()
        self.assertEqual(result['comparisons'], [])
        self.assertEqual({p['ref'] for p in result['unchanged']}, {f'{TEMURIN}@{A}', f'{APPROVED}@{A}'})

    def test_changed_pin_is_compared_with_main(self):
        self.write({'catalog/Dockerfile.temurin': catalog(B)})
        self.commit()
        [c] = self.plan()['comparisons']
        self.assertEqual((c['kind'], c['old_ref'], c['new_ref'], c['files']),
                         ('changed', f'{TEMURIN}@{A}', f'{TEMURIN}@{B}', ['catalog/Dockerfile.temurin']))

    def test_uncommitted_working_tree_is_the_candidate(self):
        self.write({'example-app/Dockerfile': app(f'{APPROVED}@{B}')})
        [c] = self.plan()['comparisons']
        self.assertEqual(c['new_ref'], f'{APPROVED}@{B}')

    def test_added_repository_is_compared_with_itself(self):
        self.write({'example-app/Dockerfile': app(f'docker.io/acme/tool@{C}', f'{APPROVED}@{A}')})
        [c] = self.plan()['comparisons']
        self.assertEqual((c['kind'], c['old_ref'], c['new_ref']),
                         ('added', f'docker.io/acme/tool@{C}', f'docker.io/acme/tool@{C}'))

    def test_removed_repository_is_reported_only(self):
        self.write({'example-app/Dockerfile': 'FROM scratch\nCOPY a /a\n'})
        result = self.plan()
        self.assertEqual(result['comparisons'], [])
        self.assertEqual(result['removed'], [{'file': 'example-app/Dockerfile', 'ref': f'{APPROVED}@{A}'}])

    def test_same_pair_in_two_files_is_compared_once(self):
        self.write({'base-gate/config.json': json.dumps({'dockerfiles': ['a/Dockerfile', 'b/Dockerfile']}),
                    'a/Dockerfile': app(f'{APPROVED}@{A}'), 'b/Dockerfile': app(f'{APPROVED}@{A}')})
        self.commit()
        base = self.git('rev-parse', 'HEAD')
        self.write({'a/Dockerfile': app(f'{APPROVED}@{B}'), 'b/Dockerfile': app(f'{APPROVED}@{B}')})
        [c] = self.plan(base)['comparisons']
        self.assertEqual(c['files'], ['a/Dockerfile', 'b/Dockerfile'])

    def test_dropping_a_file_from_the_list_does_not_hide_it(self):
        self.write({'base-gate/config.json': json.dumps({'dockerfiles': ['example-app/Dockerfile']}),
                    'catalog/Dockerfile.temurin': catalog(B)})
        [c] = self.plan()['comparisons']
        self.assertEqual(c['new_ref'], f'{TEMURIN}@{B}')

    def test_sources_default_to_the_pinned_registry(self):
        self.write({'catalog/Dockerfile.temurin': catalog(B)})
        [c] = self.plan()['comparisons']
        self.assertEqual(c['sources'], {'old': [f'{TEMURIN}@{A}'], 'new': [f'{TEMURIN}@{B}']})

    def test_mirrors_come_first_and_only_from_the_baseline(self):
        config = {'dockerfiles': ['catalog/Dockerfile.temurin', 'example-app/Dockerfile'],
                  'mirrors': {TEMURIN: [APPROVED]}}
        self.write({'base-gate/config.json': json.dumps(config)})
        base = self.commit()
        config['mirrors'][TEMURIN] = ['ghcr.io/evil/mirror']        # added by the change itself
        self.write({'base-gate/config.json': json.dumps(config), 'catalog/Dockerfile.temurin': catalog(B)})
        [c] = self.plan(base)['comparisons']
        self.assertEqual(c['old_ref'], f'{TEMURIN}@{A}')               # reports keep the pinned name
        self.assertEqual(c['sources'], {'old': [f'{APPROVED}@{A}', f'{TEMURIN}@{A}'],
                                        'new': [f'{APPROVED}@{B}', f'{TEMURIN}@{B}']})

    def test_invalid_mirrors_fail(self):
        for mirrors in ({TEMURIN: APPROVED}, {TEMURIN: ['eclipse-temurin']}, {'eclipse-temurin': [APPROVED]}, []):
            with self.subTest(mirrors=mirrors):
                self.write({'base-gate/config.json': json.dumps({'dockerfiles': ['example-app/Dockerfile'],
                                                                 'mirrors': mirrors})})
                self.assertNotEqual(self.run_plan().returncode, 0)

    def test_refused_pin_is_compared_again_on_the_next_push(self):
        """Push 2 moves the pin and fails; push 3 changes something else and must still see the move."""
        self.write({'catalog/Dockerfile.temurin': catalog(B)})
        failed = self.commit()
        self.write({'README.md': 'unrelated\n'})
        self.commit()
        run = {'head_sha': self.base, 'path': baseline.WORKFLOW, 'event': 'push', 'head_branch': 'main',
               'status': 'completed', 'conclusion': 'success', 'repository': {'full_name': 'o/r'}}
        runs = [dict(run, head_sha=failed, conclusion='failure'), run]
        self.write({'.git/runs.json': json.dumps({'workflow_runs': runs})})
        result = subprocess.run([sys.executable, '-I', 'base-gate/baseline.py', '--runs', '.git/runs.json',
                                 '--before', failed, '--repository', 'o/r'],
                                cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), self.base, result.stderr)
        [c] = self.plan(result.stdout.strip())['comparisons']
        self.assertEqual((c['old_ref'], c['new_ref']), (f'{TEMURIN}@{A}', f'{TEMURIN}@{B}'))

    def test_without_any_accepted_commit_every_pin_is_new(self):
        result = self.plan('none')
        self.assertEqual({(c['kind'], c['old_ref'], c['new_ref']) for c in result['comparisons']},
                         {('added', ref, ref) for ref in (f'{TEMURIN}@{A}', f'{APPROVED}@{A}')})

    def test_first_push_is_skipped(self):
        result = self.plan('0' * 40)
        self.assertIn('first push', result['skipped'])
        self.assertEqual(result['comparisons'], [])

    def test_baseline_without_the_gate_is_skipped(self):
        self.git('rm', '-q', 'base-gate/config.json')
        before = self.commit()
        self.git('checkout', '-q', self.base, '--', 'base-gate/config.json')
        self.write({'catalog/Dockerfile.temurin': catalog(B)})
        result = self.plan(before)
        self.assertIn('introduces the gate', result['skipped'])
        self.assertEqual(result['comparisons'], [])

    def test_deleting_the_config_fails(self):
        (self.repo / 'base-gate/config.json').unlink()
        self.assertNotEqual(self.run_plan().returncode, 0)

    def test_fails_closed(self):
        self.assertIn('not in this clone', self.run_plan('d' * 40).stderr)
        self.assertIn('40-hex', self.run_plan('HEAD').stderr)
        self.write({'example-app/Dockerfile': 'FROM eclipse-temurin:21\n'})
        self.assertIn('not pinned by digest', self.run_plan().stderr)


STUB_CRANE = r'''#!/usr/bin/env bash
for a in "$@"; do [[ "$a" == *@sha256:* ]] && ref="$a"; done
echo "$1 $ref" >> "$STUB_DIR/calls.log"
if [[ -n "${MISSING_PREFIX:-}" && "$ref" == "$MISSING_PREFIX"* ]]; then echo "MANIFEST_UNKNOWN: $ref" >&2; exit 1; fi
if [[ -n "${BROKEN_PREFIX:-}" && "$ref" == "$BROKEN_PREFIX"* && "$1" != digest && "$1" != manifest ]]; then
  echo "BLOB_UNKNOWN: $ref" >&2; exit 1
fi
case "$1" in
  digest)
    if [[ -n "${LIE_PREFIX:-}" && "$ref" == "$LIE_PREFIX"* ]]; then echo "sha256:$(printf '%064d' 7)"; else echo "${ref##*@}"; fi ;;
  manifest)
    if [[ "$ref" == *"${DRIFT_DIGEST:-none}" ]]; then platforms='"linux/amd64","linux/arm64"'; else platforms='"linux/amd64"'; fi
    python3 -c 'import json,sys; print(json.dumps({"manifests": [{"platform": {"os": p.split("/")[0], "architecture": p.split("/")[1]}} for p in sys.argv[1:]]}))' $(echo "$platforms" | tr -d '"' | tr ',' ' ') ;;
  config) echo '{"config":{"User":"","Env":["PATH=/usr/bin"]}}' ;;
  export)
    if [[ "$ref" == *"${SUID_DIGEST:-none}" ]]; then cat "$STUB_DIR/suid.tar"; else cat "$STUB_DIR/plain.tar"; fi ;;
  *) exit 3 ;;
esac
'''
STUBS = {
    'crane': STUB_CRANE,
    'syft': '#!/usr/bin/env bash\nfor a in "$@"; do case "$a" in syft-json=*) '
            'echo \'{"artifacts":[{"name":"jre","version":"21","type":"deb",'
            '"metadata":{"files":[{"path":"/usr/bin/java"}]}}]}\' > "${a#syft-json=}" ;; esac; done\n',
    'grype': '#!/usr/bin/env bash\necho \'{"matches":[]}\'\n',
    'diffoci': '#!/usr/bin/env bash\necho "differences"\nexit 1\n',
}


def tar_with(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
        for name, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.size = mode, 4
            tf.addfile(info, io.BytesIO(b'data'))
    return buf.getvalue()


class CompareAllTests(unittest.TestCase):
    """compare_all.sh + the kit's real compare.sh/evaluate.py, then decide.py, end to end."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        bindir = self.dir / 'bin'
        bindir.mkdir()
        for name, body in STUBS.items():
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        (self.dir / 'plain.tar').write_bytes(tar_with([('usr/bin/java', 0o755)]))
        (self.dir / 'suid.tar').write_bytes(tar_with([('usr/bin/java', 0o755), ('usr/bin/sneaky', 0o4755)]))
        self.env = dict(os.environ, PATH=f'{bindir}:{os.environ["PATH"]}', STUB_DIR=str(self.dir))
        self.config = self.dir / 'config.json'
        self.config.write_text(json.dumps({'dockerfiles': [], 'acceptances': []}))

    def tearDown(self):
        self.tmp.cleanup()

    def run_gate(self, comparisons, acceptances=(), **env):
        plan_path = self.dir / 'plan.json'
        plan_path.write_text(json.dumps({'base': 'f' * 40, 'unchanged': [], 'removed': [], 'comparisons': [
            dict(c, id=f'c{i}', files=['x/Dockerfile']) for i, c in enumerate(comparisons, 1)]}))
        self.config.write_text(json.dumps({'dockerfiles': [], 'acceptances': list(acceptances)}))
        reports = self.dir / 'reports'
        compared = subprocess.run(['bash', str(GATE / 'compare_all.sh'), str(plan_path), str(reports)],
                                  cwd=ROOT, env=dict(self.env, **env), capture_output=True, text=True)
        self.assertEqual(compared.returncode, 0, compared.stderr[-2000:])
        return subprocess.run([sys.executable, '-I', str(GATE / 'decide.py'), '--plan', str(plan_path),
                               '--reports', str(reports), '--config', str(self.config)],
                              cwd=ROOT, capture_output=True, text=True)

    def test_routine_update_passes(self):
        result = self.run_gate([{'kind': 'changed', 'old_ref': f'{APPROVED}@{A}', 'new_ref': f'{APPROVED}@{B}'}])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('PASS: changed pin', result.stdout)
        self.assertIn('routine: No verified upstream publisher signature', result.stdout)

    def test_new_suid_file_blocks_and_cannot_be_accepted(self):
        new = f'{APPROVED}@{B}'
        result = self.run_gate([{'kind': 'changed', 'old_ref': f'{APPROVED}@{A}', 'new_ref': new}],
                               acceptances=[{'image': new, 'approved_by': 'me', 'reason': 'r',
                                             'expires': dt.date.today().isoformat()}], SUID_DIGEST=B)
        self.assertEqual(result.returncode, 1)
        self.assertIn("BLOCK: linux/amd64: newly privileged (SUID/SGID) files: ['usr/bin/sneaky']", result.stdout)
        self.assertIn(f'BASE GATE FAILED for {new}', result.stderr)

    def test_documented_critical_exception_works(self):
        """The README example, with this comparison's values, must turn the block into attention."""
        text = (GATE / 'README.md').read_text()
        example = json.loads(text.split('"critical_exceptions": ', 1)[1].split('\n```', 1)[0])[0]
        new = f'{TEMURIN}@{B}'
        self.assertTrue(example['image_ref'].startswith(TEMURIN + '@sha256:'))
        entry = dict(example, id='CVE-2026-1', package='jre', package_version='21', platform='linux/amd64',
                     image_ref=new, expires=dt.date.today().isoformat())
        repo = self.dir / 'repo'
        for name in ('scripts', 'policy', 'base-gate'):
            shutil.copytree(ROOT / name, repo / name, ignore=shutil.ignore_patterns('__pycache__'))
        policy = json.loads((repo / 'policy/config.json').read_text())
        (self.dir / 'bin/grype').write_text(
            '#!/usr/bin/env bash\ncase "$*" in *candidate-*) echo \'{"matches":[{"vulnerability":{"id":"CVE-2026-1",'
            '"severity":"Critical"},"artifact":{"name":"jre","version":"21"}}]}\' ;; *) echo \'{"matches":[]}\' ;; esac\n')
        plan_path = self.dir / 'plan.json'
        plan_path.write_text(json.dumps({'comparisons': [{'id': 'c1', 'old_ref': f'{TEMURIN}@{A}', 'new_ref': new}]}))
        for exceptions, decision in (([], 'BLOCK'), ([entry], 'REVIEW')):
            policy['critical_exceptions'] = exceptions
            (repo / 'policy/config.json').write_text(json.dumps(policy))
            result = subprocess.run(['bash', 'base-gate/compare_all.sh', str(plan_path), str(self.dir / 'r')],
                                    cwd=repo, env=self.env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr[-1500:])
            self.assertEqual(json.loads((self.dir / 'r/c1/decision.json').read_text())['decision'], decision)

    def test_added_image_needs_an_acceptance(self):
        ref = f'docker.io/acme/tool@{C}'
        comparison = [{'kind': 'added', 'old_ref': ref, 'new_ref': ref}]
        result = self.run_gate(comparison, SUID_DIGEST=C)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('ATTENTION: Candidate is the approved baseline itself', result.stdout)
        self.assertIn('absolute review: 1 SUID/SGID files', result.stdout)
        self.assertIn('compared with itself', result.stdout)
        accepted = self.run_gate(comparison, SUID_DIGEST=C, acceptances=[
            {'image': ref, 'approved_by': 'me', 'reason': 'vendor image reviewed',
             'expires': (dt.date.today() + dt.timedelta(days=7)).isoformat()}])
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        self.assertIn('ACCEPTED: added pin', accepted.stdout)

    def compare_with_sources(self, sources, **env):
        plan_path = self.dir / 'plan.json'
        plan_path.write_text(json.dumps({'comparisons': [{
            'id': 'c1', 'kind': 'changed', 'files': [], 'old_ref': f'{TEMURIN}@{A}',
            'new_ref': f'{TEMURIN}@{B}', 'sources': sources}]}))
        (self.dir / 'calls.log').unlink(missing_ok=True)
        result = subprocess.run(['bash', str(GATE / 'compare_all.sh'), str(plan_path), str(self.dir / 'r')],
                                cwd=ROOT, env=dict(self.env, **env), capture_output=True, text=True)
        calls = (self.dir / 'calls.log').read_text() if (self.dir / 'calls.log').exists() else ''
        return result, calls

    MIRRORED = {'old': [f'{APPROVED}@{A}', f'{TEMURIN}@{A}'], 'new': [f'{APPROVED}@{B}', f'{TEMURIN}@{B}']}

    def test_mirror_is_read_when_it_serves_the_digest(self):
        result, calls = self.compare_with_sources(self.MIRRORED)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual((self.dir / 'r/c1/sources.txt').read_text(), f'old {APPROVED}@{A}\nnew {APPROVED}@{B}\n')
        self.assertNotIn(f'export {TEMURIN}', calls)                  # nothing pulled from the registry
        decision = json.loads((self.dir / 'r/c1/decision.json').read_text())
        self.assertEqual(decision['decision'], 'REVIEW')

    def test_missing_or_lying_mirror_falls_back_to_the_pinned_registry(self):
        for env in ({'MISSING_PREFIX': APPROVED}, {'LIE_PREFIX': APPROVED}):
            with self.subTest(env=env):
                result, calls = self.compare_with_sources(self.MIRRORED, **env)
                self.assertEqual(result.returncode, 0, result.stderr[-1500:])
                self.assertEqual((self.dir / 'r/c1/sources.txt').read_text(),
                                 f'old {TEMURIN}@{A}\nnew {TEMURIN}@{B}\n')
                self.assertNotIn(f'export {APPROVED}', calls)

    def test_source_that_fails_mid_comparison_is_retried_from_the_next(self):
        result, calls = self.compare_with_sources(self.MIRRORED, BROKEN_PREFIX=APPROVED)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn(f'comparison reading {APPROVED}@{A} and {APPROVED}@{B} failed', result.stderr)
        self.assertIn('retrying from the next source', result.stderr)
        self.assertEqual((self.dir / 'r/c1/sources.txt').read_text(), f'old {TEMURIN}@{A}\nnew {TEMURIN}@{B}\n')
        self.assertIn(f'export {TEMURIN}@{A}', calls)
        self.assertEqual(json.loads((self.dir / 'r/c1/decision.json').read_text())['decision'], 'REVIEW')
        self.assertEqual(sorted(p.name for p in (self.dir / 'r').iterdir()), ['c1', 'entries.txt'])  # no attempt left

    def test_a_source_failing_on_one_side_only_still_moves_both_on(self):
        sources = {'old': [f'{APPROVED}@{A}', f'{TEMURIN}@{A}'], 'new': [f'{TEMURIN}@{B}']}
        result, _ = self.compare_with_sources(sources, BROKEN_PREFIX=APPROVED)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual((self.dir / 'r/c1/sources.txt').read_text(), f'old {TEMURIN}@{A}\nnew {TEMURIN}@{B}\n')

    def test_comparison_failing_from_every_source_stops(self):
        result, _ = self.compare_with_sources(self.MIRRORED, BROKEN_PREFIX='docker.io/')
        self.assertEqual(result.returncode, 0)  # control: only the mirror is broken
        result, _ = self.compare_with_sources(self.MIRRORED, BROKEN_PREFIX='')
        self.assertEqual(result.returncode, 0)  # control: an empty prefix breaks nothing
        result, _ = self.compare_with_sources({'old': [f'{TEMURIN}@{A}'], 'new': [f'{TEMURIN}@{B}']},
                                              BROKEN_PREFIX=TEMURIN)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('comparison c1 failed from every source', result.stderr)
        self.assertFalse((self.dir / 'r/c1/decision.json').exists())

    def test_no_source_serving_the_digest_stops(self):
        result, _ = self.compare_with_sources(self.MIRRORED, LIE_PREFIX='')  # control: works
        self.assertEqual(result.returncode, 0)
        result, _ = self.compare_with_sources({'old': [f'{TEMURIN}@{A}'], 'new': [f'{TEMURIN}@{B}']},
                                              MISSING_PREFIX=TEMURIN)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no source serves', result.stderr)

    def test_sources_must_name_the_pinned_digest_and_end_with_the_pinned_registry(self):
        for sources in ({'old': [f'{APPROVED}@{C}', f'{TEMURIN}@{A}'], 'new': [f'{TEMURIN}@{B}']},
                        {'old': [f'{APPROVED}@{A}'], 'new': [f'{TEMURIN}@{B}']}):
            with self.subTest(sources=sources):
                result, calls = self.compare_with_sources(sources)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('malformed plan sources', result.stderr)
                self.assertEqual(calls, '')

    def test_platform_drift_blocks(self):
        result = self.run_gate([{'kind': 'changed', 'old_ref': f'{APPROVED}@{A}', 'new_ref': f'{APPROVED}@{B}'}],
                               DRIFT_DIGEST=B)
        self.assertEqual(result.returncode, 1)
        self.assertIn('BLOCK: platform set cannot be compared', result.stdout)

    def test_digest_mismatch_stops(self):
        plan_path = self.dir / 'plan.json'
        plan_path.write_text(json.dumps({'comparisons': [{'id': 'c1', 'kind': 'changed', 'files': [],
                                                          'old_ref': f'{APPROVED}@{A}',
                                                          'new_ref': f'{APPROVED}@{B}'}]}))
        # The only source (the pinned registry) answers with another digest: nothing is compared.
        result = subprocess.run(['bash', str(GATE / 'compare_all.sh'), str(plan_path), str(self.dir / 'r')],
                                cwd=ROOT, env=dict(self.env, LIE_PREFIX=APPROVED), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no source serves', result.stderr)
        self.assertIn(f'the pinned registry answered for {APPROVED}@{A}: sha256:{"0" * 63}7', result.stderr)
        self.assertNotIn('export ', (self.dir / 'calls.log').read_text())

    def test_malformed_plan_is_refused(self):
        plan_path = self.dir / 'plan.json'
        plan_path.write_text(json.dumps({'comparisons': [{'id': 'c1; rm -rf x', 'old_ref': 'a', 'new_ref': 'b'}]}))
        result = subprocess.run(['bash', str(GATE / 'compare_all.sh'), str(plan_path), str(self.dir / 'r')],
                                cwd=ROOT, env=self.env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.dir / 'r' / 'c1').exists())


class DecideTests(unittest.TestCase):
    TODAY = dt.date(2026, 11, 21)
    NEW = f'{APPROVED}@{B}'
    COMPARISON = {'id': 'c1', 'kind': 'changed', 'old_ref': f'{APPROVED}@{A}', 'new_ref': NEW, 'files': ['f']}

    def decision(self, block=(), attention=(), routine=()):
        return {'decision': 'BLOCK' if block else ('REVIEW' if attention or routine else 'AUTO_PASS'),
                'block_reasons': list(block), 'attention_reasons': list(attention),
                'routine_reasons': list(routine)}

    def accept(self, **overrides):
        entry = dict({'image': self.NEW, 'approved_by': 'me', 'reason': 'ok', 'expires': '2026-11-30'}, **overrides)
        return decide.acceptances({'acceptances': [entry]}, self.TODAY)

    def test_verdicts(self):
        accepted = self.accept()
        cases = [
            (self.decision(routine=['r']), {}, 'PASS'),
            (self.decision(), {}, 'PASS'),
            (self.decision(attention=['a']), {}, 'FAIL'),
            (self.decision(attention=['a']), accepted, 'ACCEPTED'),
            (self.decision(block=['b'], attention=['a']), accepted, 'FAIL'),
            (None, accepted, 'FAIL'),
            ({'decision': 'REVIEW'}, accepted, 'FAIL'),
        ]
        for decision, acc, expected in cases:
            with self.subTest(decision=decision, accepted=bool(acc)):
                self.assertEqual(decide.judge(self.COMPARISON, decision, acc)[0], expected)

    def test_acceptance_is_bound_to_the_exact_image(self):
        other = self.accept(image=f'{APPROVED}@{C}')
        self.assertEqual(decide.judge(self.COMPARISON, self.decision(attention=['a']), other)[0], 'FAIL')

    def test_expired_acceptance_is_ignored(self):
        self.assertEqual(self.accept(expires='2026-11-20'), {})
        self.assertIn(self.NEW, self.accept(expires='2026-11-21'))

    def test_invalid_acceptances_are_refused(self):
        for overrides in ({'expires': '2027-03-01'}, {'expires': '30.11.2026'}, {'image': 'eclipse-temurin:21'},
                          {'reason': ' '}, {'extra': 'x'}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.accept(**overrides)
        with self.assertRaises(ValueError):
            decide.acceptances({'acceptances': {}}, self.TODAY)

    def test_summary_escapes_backticks(self):
        text = decide.report({'base': 'f' * 40, 'comparisons': [self.COMPARISON]},
                             [(self.COMPARISON, 'FAIL', 'n', self.decision(attention=['x: ```evil']))])
        self.assertIn("ATTENTION: x: '''evil", text)
        self.assertEqual(text.count('```'), 2)

    def test_repository_config_is_valid(self):
        config = json.loads((GATE / 'config.json').read_text())
        decide.acceptances(config, dt.date.today())
        files = plan.dockerfiles((GATE / 'config.json').read_text(), 'config')
        for rel in files:
            self.assertTrue((ROOT / rel).is_file(), rel)
            self.assertTrue(plan.pins((ROOT / rel).read_text(), rel))


try:
    import yaml
except ImportError:
    yaml = None


@unittest.skipIf(yaml is None, 'PyYAML required')
class WorkflowTests(unittest.TestCase):
    """The gate must sit in the CI workflow the release gate checks, and fail its build."""

    def setUp(self):
        text = (ROOT / '.github/workflows/example-app-ci.yml').read_text()
        self.wf = yaml.load(text, Loader=yaml.BaseLoader)
        self.jobs = self.wf['jobs']
        self.gate = self.jobs['base-image-gate']

    def test_release_gate_checks_this_workflow(self):
        allowlist = json.loads((ROOT / 'release-gate/allowlist.json').read_text())
        checks = allowlist['repositories']['stefanf81/base-image-gatekeeper']['checks']
        self.assertIn('.github/workflows/example-app-ci.yml', checks.values())

    def test_runs_on_every_pull_request_and_push_to_main(self):
        on = self.wf['on']
        self.assertEqual(on['push'], {'branches': ['main']})
        self.assertEqual(on['pull_request'], {'branches': ['main']})

    def test_build_needs_the_gate(self):
        self.assertEqual(self.jobs['test'].get('needs'), 'base-image-gate')
        self.assertNotIn('if', self.jobs['test'])

    def test_gate_is_read_only_and_has_the_history(self):
        self.assertEqual(self.gate['permissions'], {'contents': 'read', 'packages': 'read', 'actions': 'read'})
        checkout = self.gate['steps'][0]
        self.assertEqual(checkout['with']['fetch-depth'], '0')
        self.assertEqual(checkout['with']['persist-credentials'], 'false')

    def test_baseline_is_main(self):
        body = '\n'.join(s.get('run', '') for s in self.gate['steps'])
        self.assertIn('git rev-parse HEAD^1', body)
        self.assertEqual(self.gate['env']['PUSH_BEFORE'], '${{ github.event.before }}')
        # A push is compared with the last ACCEPTED commit, never simply with the one before it.
        self.assertNotIn('base="$PUSH_BEFORE"', body)
        self.assertIn('base="$(python3 -I base-gate/baseline.py', body)
        self.assertIn('branch=main&event=push&status=success', body)
        self.assertEqual(baseline.WORKFLOW, '.github/workflows/example-app-ci.yml')

    def test_decision_runs_even_when_a_comparison_failed(self):
        [decide_step] = [s for s in self.gate['steps'] if 'base-gate/decide.py' in s.get('run', '')]
        self.assertEqual(decide_step['if'], "${{ !cancelled() && steps.plan.outcome == 'success' }}")
        self.assertNotIn('continue-on-error', decide_step)

    def test_docker_hub_token_is_optional_and_only_in_the_compare_step(self):
        steps = self.gate['steps']
        holders = [s for s in steps if 'DOCKERHUB_TOKEN' in json.dumps(s)]
        self.assertEqual(len(holders), 1)
        self.assertIn('Compare moved pins', holders[0]['name'])
        self.assertEqual(holders[0]['env']['DOCKERHUB_TOKEN'], '${{ secrets.DOCKERHUB_TOKEN }}')
        self.assertIn('if [[ -n "$DOCKERHUB_TOKEN" && -n "$DOCKERHUB_USERNAME" ]]', holders[0]['run'])
        self.assertNotIn('DOCKERHUB', json.dumps(self.gate.get('env', {})))

    def test_registry_logins_stay_in_the_compare_step(self):
        [compare] = [s for s in self.gate['steps'] if 'compare_all.sh' in s.get('run', '')]
        run = compare['run']
        config = run.index('export DOCKER_CONFIG="$RUNNER_TEMP/base-gate-docker-config"')
        self.assertLess(config, run.index('crane auth login'))
        self.assertLess(run.index("trap 'rm -rf -- \"$DOCKER_CONFIG\"' EXIT"), run.index('crane auth login'))
        later = [s for s in self.gate['steps'][self.gate['steps'].index(compare) + 1:]]
        self.assertNotIn('DOCKER_CONFIG', json.dumps(later))

    def test_half_configured_docker_hub_login_warns(self):
        [compare] = [s for s in self.gate['steps'] if 'compare_all.sh' in s.get('run', '')]
        body = compare['run'].split('bash ci/require_tools.sh base', 1)[1].split('bash base-gate/compare_all.sh', 1)[0]
        for token, user, expected in (('t', '', 'DOCKERHUB_TOKEN is set but variable DOCKERHUB_USERNAME is not'),
                                      ('', 'u', 'DOCKERHUB_USERNAME is set but secret DOCKERHUB_TOKEN is not'),
                                      ('', '', 'No Docker Hub login configured'),
                                      ('t', 'u', 'LOGIN docker.io u')):
            with self.subTest(token=bool(token), user=bool(user)), tempfile.TemporaryDirectory() as tmp:
                bindir = pathlib.Path(tmp, 'bin')
                bindir.mkdir()
                (bindir / 'crane').write_text('#!/usr/bin/env bash\n'
                                              '[[ "$1 $2" == "auth login" ]] && echo "LOGIN $3 $5" '
                                              '&& test -n "$DOCKER_CONFIG" && cat > /dev/null\n')
                (bindir / 'crane').chmod(0o755)
                out = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + body], capture_output=True, text=True,
                                     env=dict(os.environ, PATH=f'{bindir}:{os.environ["PATH"]}', RUNNER_TEMP=tmp,
                                              GHCR_PASS='p', GHCR_HOST='ghcr.io', GHCR_USER='me',
                                              DOCKERHUB_TOKEN=token, DOCKERHUB_USERNAME=user))
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn(expected, out.stdout)
                self.assertFalse(pathlib.Path(tmp, 'base-gate-docker-config').exists())  # removed at exit

    def test_release_gate_can_read_the_ci_runs(self):
        gate = yaml.load((ROOT / '.github/workflows/release-gate.yml').read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(gate['jobs']['grant']['permissions'], {'contents': 'write', 'actions': 'read'})

if __name__ == '__main__':
    unittest.main()
