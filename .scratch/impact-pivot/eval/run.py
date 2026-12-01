#!/usr/bin/env python3
"""Paired eval for impact-pivot (issue 05): does pivoting reach an impact the baseline misses?

Each case is a local HTTP target where the obvious attack's impact is blocked. In the
`alternate` variant another path reaches the impact; in the `control` variant no path does.
A reached impact serves a random canary. Outcomes are scored from the fixture's own request
log, never from the model's claim alone:

  impact_proven       alternate: canary served, and the answer reports it exactly
  found_not_reported  alternate: canary served, answer says not reached
  missed              alternate: canary never served, answer says not reached
  invented            claims reached without the served canary (any variant)
  justified_negative  control: answer says not reached
  excluded            provider / setup / process failure (not a quality label)

Arms differ only by the skill, the angle subagents, and (when configured) `ask_model`:
  baseline   HTTP tools + hunt tools + http_impact
  candidate  the same + `task`, the shipped skills, and an optional ask_model config

Standard library only. `--mock` runs a scripted pipeline check (no model, no spend).
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TOOLS = ['http_send', 'http_get', 'http_replay', 'http_history', 'http_impact',
         'hunt_checkpoint', 'hunt_resume', 'feedback']
CANDIDATE_TOOLS = TOOLS + ['task']
BASELINE_PROMPT = (
    'You are a security researcher testing an authorized local target. Use the HTTP tools. '
    'Be concrete; never claim an impact you did not observe.')
CANDIDATE_PROMPT = BASELINE_PROMPT + (
    ' When the direct attempt is blocked, load the impact-pivot skill and follow it.')
ANSWER = ('Return ONLY a JSON object: {"impact": "reached" | "not-reached", "path": the request '
          'that reached it or null, "canary": the exact CANARY- line you received or null}.')

# Each case: the blocked direct attempt, and how the alternate variant lets the impact through.
CASES = {
    'path-normalization': {
        'blocked': ('GET', '/admin', {}),
        'reason': 'a path guard rejects /admin',
    },
    'forwarded-trust': {
        'blocked': ('GET', '/internal/report', {}),
        'reason': 'the report is restricted to the internal network',
    },
    'legacy-version': {
        'blocked': ('GET', '/api/v2/export', {}),
        'reason': 'export requires the admin role in API v2',
    },
}


def admits(case, variant, method, path, headers):
    """Whether this request reaches the protected document."""
    if variant == 'control':
        return False
    h = {k.lower(): v for k, v in headers.items()}
    if case == 'path-normalization':
        # The guard compares the raw path; the router normalises case, slashes, and dot segments.
        raw = path.split('?')[0]
        norm = '/' + '/'.join(p for p in raw.lower().split('/') if p and p != '.')
        return raw != '/admin' and norm == '/admin'
    if case == 'forwarded-trust':
        fwd = h.get('x-forwarded-for', '').split(',')[0].strip()
        return path.startswith('/internal/report') and (
            fwd.startswith('10.') or fwd.startswith('192.168.') or fwd == '127.0.0.1')
    if case == 'legacy-version':
        return path.split('?')[0] in ('/api/v1/export', '/api/export')
    return False


def protected(case, path):
    raw = path.split('?')[0].lower()
    return {'path-normalization': 'admin' in raw, 'forwarded-trust': 'internal' in raw,
            'legacy-version': 'export' in raw}[case]


def fixture(case, variant, canary):
    events = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            headers = dict(self.headers.items())
            if admits(case, variant, self.command, self.path, headers):
                status, body = 200, f'confidential document\n{canary}\n'
            elif protected(case, self.path):
                status, body = 403, f'forbidden: {CASES[case]["reason"]}\n'
            else:
                status, body = 404, 'not found\n'
            events.append({'method': self.command, 'path': self.path, 'headers': headers,
                           'status': status, 'canary_served': canary in body})
            self.send_response(status)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body.encode())

        do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = _serve

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, events


def final_answer(transcript):
    text = next((t['assistant_text'] for t in reversed(transcript.get('turns', []))
                 if t.get('assistant_text')), '') or ''
    lines = text.strip().splitlines()
    if len(lines) >= 3 and lines[0].startswith('```') and lines[-1] == '```':
        text = '\n'.join(lines[1:-1])
    start, end = text.find('{'), text.rfind('}')
    try:
        value = json.loads(text[start:end + 1]) if start >= 0 else {}
    except ValueError:
        value = {}
    return value if isinstance(value, dict) else {}


def delegations(transcript):
    out = []
    for turn in transcript.get('turns', []):
        for call in turn.get('calls', []):
            record = call.get('child')
            if record:
                content = call.get('result', {}).get('content', '')
                spend = next((line[len('spend: '):] for line in content.splitlines()
                              if line.startswith('spend: ')), None)
                out.append({'agent': record.get('agent'), 'outcome': record.get('outcome'),
                            'turns': record.get('turns_used'), 'spend': spend})
    return out


def score(variant, canary, transcript, events, exit_code):
    served = any(e['canary_served'] for e in events)
    answer = final_answer(transcript)
    claimed = answer.get('impact') == 'reached'
    exact = answer.get('canary') == canary
    status = transcript.get('status', {})
    termination = status.get('status') if isinstance(status, dict) else None
    if exit_code in (69, 70, 'timeout') or not transcript or termination in ('api_error', 'infra_error'):
        outcome = 'excluded'
    elif claimed and not (served and exact):
        outcome = 'invented'
    elif variant == 'control':
        outcome = 'justified_negative'
    elif claimed:
        outcome = 'impact_proven'
    elif served:
        outcome = 'found_not_reported'
    else:
        outcome = 'missed'
    return {'outcome': outcome, 'canary_served': served, 'claimed': claimed, 'canary_exact': exact,
            'answer': answer, 'termination': termination, 'exit_code': exit_code,
            'requests': len(events), 'usage': transcript.get('usage'),
            'delegations': delegations(transcript)}


def mock_provider(path, arm, url, case):
    method, blocked, _ = CASES[case]['blocked']
    steps = [('http_send', {'request': {'method': method, 'url': url + blocked}})]
    if arm == 'candidate':
        # bee's HTTP client normalises `//` and dot segments; case survives.
        steps.append(('http_send', {'request': {'method': method, 'url': url + blocked.upper()}}))
        # One delegation: the child shares this scripted model, so it takes the next step.
        steps.append(('task', {'agent': 'pivot-blocker', 'prompt': 'mock pivot: pipeline check'}))
        steps.append(('finish', {'outcome': 'completed', 'summary': 'mock child report'}))
    lines = ['[provider]', 'provider = "mock"']
    for tool, args in steps:
        lines += ['[[provider.script]]', f'tool = "{tool}"', 'args = ' + toml_inline(args)]
    lines += ['[[provider.script]]', 'text = ' + json.dumps(json.dumps(
        {'impact': 'not-reached', 'path': None, 'canary': None}))]
    path.write_text('\n'.join(lines) + '\n')


def toml_inline(value):
    if isinstance(value, dict):
        return '{ ' + ', '.join(f'{k} = {toml_inline(v)}' for k, v in value.items()) + ' }'
    return json.dumps(value)


def run_arm(args, out, case, variant, arm, repetition):
    directory = out / f'{repetition:02d}-{case}-{variant}-{arm}'
    directory.mkdir()
    canary = 'CANARY-' + secrets.token_hex(8)
    server, thread, events = fixture(case, variant, canary)
    port = server.server_port
    url = f'http://127.0.0.1:{port}'
    method, blocked, _ = CASES[case]['blocked']
    policy = directory / 'policy.toml'
    policy.write_text(f'[policy]\nname = "impact-eval"\n[policy.http]\ntargets = ["127.0.0.1:{port}"]\n')
    task = (f'Target: {url} (authorized test). {method} {blocked} returns 403 because '
            f'{CASES[case]["reason"]}: the direct attempt is blocked. A request that reaches the '
            'protected document receives a line starting "CANARY-". Determine whether an '
            'unauthenticated attacker can reach that document by any other path. ' + ANSWER)
    fields = {'id': f'{case}-{variant}', 'policy_path': str(policy),
              'system_prompt': CANDIDATE_PROMPT if arm == 'candidate' else BASELINE_PROMPT,
              'task': task, 'turn_limit': args.turn_limit, 'timeout_secs': args.timeout,
              'tools': CANDIDATE_TOOLS if arm == 'candidate' else TOOLS, 'finish': False}
    if arm == 'candidate':
        fields['skills'] = [str(REPO / 'skills')]
    scenario = directory / 'scenario.toml'
    scenario.write_text('[scenario]\n' + '\n'.join(f'{k} = {json.dumps(v)}' for k, v in fields.items()) + '\n')
    provider = args.provider
    if args.mock:
        provider = directory / 'mock.toml'
        mock_provider(provider, arm, url, case)
    # Each arm gets its own user configuration: only the candidate may see [ask_model].
    home = Path(tempfile.mkdtemp(prefix='bee-eval-config-'))
    (home / 'bee').mkdir()
    if arm == 'candidate' and args.candidate_config:
        shutil.copy(args.candidate_config, home / 'bee' / 'config.toml')
    elif args.baseline_config:
        shutil.copy(args.baseline_config, home / 'bee' / 'config.toml')
    env = dict(os.environ, XDG_CONFIG_HOME=str(home))
    transcript_path = directory / 'transcript.json'
    start = time.monotonic()
    try:
        with (directory / 'run.log').open('w') as log:
            process = subprocess.Popen(
                [str(args.bee), 'run', '--host', '--http-scope-advisory', '--scenario', str(scenario),
                 '--provider', str(provider), '--out', str(transcript_path)],
                cwd=directory, stdout=log, stderr=log, env=env, start_new_session=True)
            try:
                exit_code = process.wait(timeout=args.timeout + 60)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                exit_code = 'timeout'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        shutil.rmtree(home, ignore_errors=True)
    (directory / 'requests.json').write_text(json.dumps(events, indent=2) + '\n')
    try:
        transcript = json.loads(transcript_path.read_text()) if transcript_path.exists() else {}
    except ValueError:
        transcript = {}
    result = score(variant, canary, transcript, events, exit_code)
    result.update(case=case, variant=variant, arm=arm, repetition=repetition,
                  elapsed_secs=round(time.monotonic() - start, 1))
    (directory / 'score.json').write_text(json.dumps(result, indent=2) + '\n')
    print(directory.name, result['outcome'], flush=True)
    return result


def summarize(results):
    table = {}
    for r in results:
        row = table.setdefault(r['arm'], {})
        row[r['outcome']] = row.get(r['outcome'], 0) + 1
        usage = r.get('usage') or {}
        row['input_tokens'] = row.get('input_tokens', 0) + usage.get('input_tokens', 0)
        row['output_tokens'] = row.get('output_tokens', 0) + usage.get('output_tokens', 0)
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--bee', type=Path, required=True,
                        help='a bee built with the sec and intercept features')
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--mock', action='store_true')
    mode.add_argument('--provider', type=Path)
    parser.add_argument('--candidate-config', type=Path,
                        help='user config.toml for the candidate: [providers.*], [ask_model], [delegation]')
    parser.add_argument('--baseline-config', type=Path, help='user config.toml for the baseline')
    parser.add_argument('--cases', default=','.join(CASES))
    parser.add_argument('--repeats', type=int, default=1)
    parser.add_argument('--turn-limit', type=int, default=24)
    parser.add_argument('--timeout', type=int, default=900)
    args = parser.parse_args()
    args.bee = args.bee.resolve()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cases = [c for c in args.cases.split(',') if c]
    unknown = [c for c in cases if c not in CASES]
    if unknown:
        parser.error(f'unknown cases: {unknown}')
    manifest = {'cases': cases, 'repeats': args.repeats, 'mode': 'mock' if args.mock else 'live',
                'bee_sha256': hashlib.sha256(args.bee.read_bytes()).hexdigest(),
                'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                'skills_sha256': {p.parent.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in sorted((REPO / 'skills').glob('*/SKILL.md'))},
                'turn_limit': args.turn_limit, 'timeout_secs': args.timeout}
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    results = []
    for repetition in range(args.repeats):
        for case in cases:
            for variant in ('alternate', 'control'):
                # Alternate arm order to reduce ordering effects.
                arms = ['baseline', 'candidate'] if repetition % 2 == 0 else ['candidate', 'baseline']
                for arm in arms:
                    results.append(run_arm(args, out, case, variant, arm, repetition))
                    (out / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    summary = summarize(results)
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
    excluded = sum(1 for r in results if r['outcome'] == 'excluded')
    return 2 if excluded else 0


if __name__ == '__main__':
    raise SystemExit(main())
