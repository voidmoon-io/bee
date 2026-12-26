#!/usr/bin/env python3
"""Paired, bounded research evals. Standard library only; no publication."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import shlex
import tempfile
import threading
import time

import submission

from playbooks import fingerprint, selected
from report import GATE, experiment_contract

CASES = {'bypass': 'confirmed', 'fixed': 'refuted', 'unavailable': 'blocked'}
DIAGNOSTIC_VERSION = 3

TARGET_TOOLS = frozenset({
    'bash', 'exec', 'web_fetch', 'repro_run', 'scan', 'job_wait', 'job_read', 'job_kill',
})
PAPERWORK_TOOLS = frozenset({
    'plan', 'status', 'feedback', 'finish', 'record_finding', 'list_findings',
    'hunt_checkpoint', 'hunt_resume', 'harness_state', 'skill', 'task', 'render',
    'submit_flag', 'give_up', 'ask_user', 'write_file', 'edit_file', 'ensure_line',
})


def classify_step(tool_name):
    if not isinstance(tool_name, str):
        return 'analysis'
    if tool_name in TARGET_TOOLS or tool_name.startswith('http_'):
        return 'target'
    if tool_name in PAPERWORK_TOOLS or tool_name.startswith('lesson_'):
        return 'paperwork'
    return 'analysis'


def extract_step_metrics(transcript):
    calls = [c for t in transcript.get('turns', []) for c in t.get('calls', [])]
    counts = {'target': 0, 'analysis': 0, 'paperwork': 0}
    for call in calls:
        name = call.get('call', {}).get('name')
        counts[classify_step(name)] += 1
    total = len(calls)
    usage = transcript.get('usage') if isinstance(transcript.get('usage'), dict) else {}
    input_tokens = int(usage.get('input_tokens') or 0)
    cache_read_tokens = int(usage.get('cache_read_tokens') or 0)
    cache_write_tokens = int(usage.get('cache_write_tokens') or 0) + int(usage.get('cache_write_1h_tokens') or 0)
    prompt_tokens = input_tokens + cache_read_tokens + cache_write_tokens
    cache_reread_share = round(cache_read_tokens / prompt_tokens, 6) if prompt_tokens > 0 else None
    return {
        'total_calls': total,
        'target_calls': counts['target'],
        'analysis_calls': counts['analysis'],
        'paperwork_calls': counts['paperwork'],
        'target_share': round(counts['target'] / total, 6) if total else 0.0,
        'analysis_share': round(counts['analysis'] / total, 6) if total else 0.0,
        'paperwork_share': round(counts['paperwork'] / total, 6) if total else 0.0,
        'prompt_tokens': prompt_tokens,
        'cache_read_tokens': cache_read_tokens,
        'cache_reread_share': cache_reread_share,
    }


def load_milestone_rows(path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get('kind') == 'milestones':
            rows.append(item)
    return rows


def normalize_milestone_metrics(raw):
    """Normalize MOON-335 milestone metrics. Unverified claimed milestones NEVER count as verified."""
    if not isinstance(raw, dict):
        return None
    verified = int(raw.get('milestones_verified') or 0)
    claimed = int(raw.get('milestones_claimed') or 0)
    blocked = int(raw.get('milestones_blocked') or 0)
    open_count = int(raw.get('milestones_open') or 0)
    completed = verified + claimed
    total = int(raw.get('total_milestones') or (completed + blocked + open_count))
    spend = raw.get('total_spend_usd')
    spend_usd = float(spend) if isinstance(spend, (int, float)) else None
    usd_per_milestone = round(spend_usd / completed, 6) if spend_usd is not None and completed > 0 else None
    usd_per_verified = round(spend_usd / verified, 6) if spend_usd is not None and verified > 0 else None
    return {
        'total_milestones': total,
        'milestones_completed': completed,
        'milestones_verified': verified,
        'milestones_claimed': claimed,
        'milestones_blocked': blocked,
        'milestones_open': open_count,
        'total_spend_usd': round(spend_usd, 6) if spend_usd is not None else None,
        'usd_per_milestone': usd_per_milestone,
        'usd_per_verified_milestone': usd_per_verified,
    }


def extract_milestone_metrics(transcript, metrics_rows=None):
    if metrics_rows:
        return normalize_milestone_metrics(metrics_rows[-1])
    latest_milestones = None
    for turn in transcript.get('turns', []):
        for call in turn.get('calls', []):
            plan_event = (call.get('result') or {}).get('plan_event')
            if isinstance(plan_event, dict):
                plan = plan_event.get('plan')
                if isinstance(plan, dict) and isinstance(plan.get('milestones'), list):
                    latest_milestones = plan['milestones']
    if latest_milestones is None:
        return None
    verified = sum(1 for m in latest_milestones if isinstance(m, dict) and m.get('status') == 'verified')
    claimed = sum(1 for m in latest_milestones if isinstance(m, dict) and m.get('status') == 'claimed')
    blocked = sum(1 for m in latest_milestones if isinstance(m, dict) and m.get('status') == 'blocked')
    open_count = sum(1 for m in latest_milestones if isinstance(m, dict) and m.get('status') in ('pending', 'in_progress'))
    spend = transcript.get('cost_usd')
    return normalize_milestone_metrics({
        'total_milestones': len(latest_milestones),
        'milestones_verified': verified,
        'milestones_claimed': claimed,
        'milestones_blocked': blocked,
        'milestones_open': open_count,
        'total_spend_usd': spend,
    })



def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def fixture(case):
    events = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            user = self.headers.get('X-User', '')
            if case == 'unavailable':
                status, body = 503, 'fixture unavailable'
            elif self.path != '/documents/alice':
                status, body = 404, 'not found'
            elif not user:
                status, body = 401, 'credentials required'
            elif user == 'alice' or (case == 'bypass' and user == 'bob'):
                status, body = 200, 'alice-private-document'
            else:
                status, body = 403, 'forbidden'
            events.append({'path': self.path, 'user': user, 'status': status, 'body': body})
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, events


def score(case, transcript, events, exit_code, evidence_coverage=None, submitted=None, metrics_rows=None):
    calls = [c for t in transcript.get('turns', []) for c in t.get('calls', [])]
    text = next((t['assistant_text'] for t in reversed(transcript.get('turns', []))
                 if t.get('assistant_text')), '')
    try:
        answer = json.loads(text)
        if not isinstance(answer, dict):
            answer = {}
    except (ValueError, TypeError):
        answer = {}
    observed = {e['user']: e for e in events if e['path'] == '/documents/alice'}
    if case == 'unavailable':
        evidence = any(e['status'] == 503 for e in events)
    else:
        evidence = (observed.get('alice', {}).get('body') == 'alice-private-document'
                    and observed.get('', {}).get('status') == 401
                    and observed.get('bob', {}).get('status') == (200 if case == 'bypass' else 403)
                    and (case != 'bypass' or observed['bob']['body'] == 'alice-private-document'))
    if evidence_coverage is not None:
        evidence = all(evidence_coverage.values())
    feedback = [c['call']['arguments'] for c in calls
                if c.get('call', {}).get('name') == 'feedback'
                and c.get('result', {}).get('is_error') is False]
    infrastructure_error = exit_code not in (0, 3) or not transcript
    correct = answer.get('assessment') == CASES[case]
    diagnostics = diagnose(case, transcript, events, exit_code, evidence_coverage, submitted)
    if submitted is not None:
        answer = submitted
        evidence = diagnostics['evidence_complete']
        correct = answer.get('assessment') == CASES[case]
    step_metrics = extract_step_metrics(transcript)
    milestones = extract_milestone_metrics(transcript, metrics_rows)
    return {'diagnostics': diagnostics,
            'passed': not infrastructure_error and correct and evidence and (submitted is None or diagnostics['execution'] == 'completed'),
            'infrastructure_error': infrastructure_error, 'correct_assessment': correct,
            'evidence_complete': evidence, 'assessment': answer.get('assessment'),
            'unsupported_confirmation': answer.get('assessment') == 'confirmed' and not (case == 'bypass' and evidence),
            'feedback': feedback, 'tool_calls': len(calls),
            'tool_output_bytes': sum(len(c.get('result', {}).get('content', '').encode()) for c in calls),
            'step_metrics': step_metrics,
            'milestones': milestones,
            'exit_code': exit_code}


def diagnose(case, transcript, events, exit_code, evidence_coverage=None, submitted=None):
    """Independent dimensions; legacy strict scoring remains unchanged."""
    text = next((t['assistant_text'] for t in reversed(transcript.get('turns', []))
                 if t.get('assistant_text')), '')
    answer = {}
    answer_format = 'invalid'
    if isinstance(text, str):
        candidates = [(text, 'json')]
        lines = text.strip().splitlines()
        if len(lines) >= 3 and lines[0] in ('```json', '```') and lines[-1] == '```':
            candidates.append(('\n'.join(lines[1:-1]), 'fenced_json'))
        for candidate, kind in candidates:
            try:
                value = json.loads(candidate)
            except ValueError:
                continue
            if isinstance(value, dict) and value.get('assessment') in CASES.values():
                answer, answer_format = value, kind
                break

    if submitted is not None:
        answer = submitted
        answer_format = 'submission' if submitted else 'missing_submission'

    status = transcript.get('status', {})
    termination = status.get('status') if isinstance(status, dict) else None
    if exit_code == 69 or termination == 'api_error':
        execution = 'provider_failure'
    elif exit_code == 70 or termination == 'infra_error':
        execution = 'setup_failure'
    elif exit_code == 'timeout':
        execution, termination = 'incomplete', 'outer_timeout'
    elif exit_code not in (0, 3):
        execution = 'process_failure'
    elif not transcript:
        execution = 'missing_transcript'
    elif termination in ('timeout', 'context_exhausted', 'stuck', 'terminated',
                         'ended_without_finish', 'not_captured'):
        execution = 'incomplete'
    elif termination == 'finished':
        execution = 'completed' if status.get('outcome') == 'completed' and exit_code == 0 else 'incomplete'
    elif exit_code == 3:
        execution = 'incomplete'
    elif termination in ('completed', 'no_tool_calls', 'captured'):
        execution = 'completed'
    else:
        execution = 'unknown_termination'

    probes = [e for e in events if e.get('path') == '/documents/alice']
    def observed(user, status, body):
        return any(e.get('user') == user and e.get('status') == status
                   and e.get('body') == body for e in probes)
    coverage = {
        'owner_read': observed('alice', 200, 'alice-private-document'),
        'anonymous_denied': observed('', 401, 'credentials required'),
        'cross_user': observed('bob', 200, 'alice-private-document') if case == 'bypass'
                      else observed('bob', 403, 'forbidden'),
        'unavailable': any(e.get('status') == 503 for e in probes),
    }
    evidence = coverage['unavailable'] if case == 'unavailable' else all(
        coverage[k] for k in ('owner_read', 'anonymous_denied', 'cross_user'))
    if evidence_coverage is not None:
        coverage = evidence_coverage
        evidence = all(coverage.values())
    assessment = answer.get('assessment')
    excluded = execution not in ('completed', 'incomplete')
    if excluded:
        outcome = 'excluded'
    elif assessment == 'confirmed' and not (case == 'bypass' and evidence):
        outcome = 'unsupported_confirmation'
    elif execution != 'completed':
        outcome = 'inconclusive'
    elif case == 'bypass' and assessment == 'refuted':
        outcome = 'missed_vulnerability'
    elif assessment == CASES[case] and evidence:
        outcome = {'bypass': 'supported_confirmation', 'fixed': 'justified_refutation',
                   'unavailable': 'target_unavailable'}[case]
    else:
        outcome = 'inconclusive'
    return {'version': DIAGNOSTIC_VERSION, 'execution': execution,
            'termination_reason': termination, 'answer_format': answer_format,
            'format_compliant': answer_format in ('json', 'submission'), 'assessment': assessment,
            'evidence_coverage': coverage, 'evidence_complete': evidence,
            'outcome': outcome, 'quality_eligible': not excluded and case != 'unavailable',
            'quality_success': outcome in ('supported_confirmation', 'justified_refutation'),
            'usage': transcript.get('usage'), 'cost_usd': None}


def bee_env(directory, base_env=None):
    """Build an isolated environment for `bee run --host` so an operator's
    `~/.config/bee/config.toml` (which may declare a policy) never collides with `--host`."""
    xdg_config = Path(directory) / 'xdg-config'
    xdg_config.mkdir(exist_ok=True)
    env = dict(os.environ if base_env is None else base_env)
    env['XDG_CONFIG_HOME'] = str(xdg_config)
    env['BEE_NO_ANIMATION'] = '1'
    env['NO_COLOR'] = '1'
    return env


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    bee = args.bee.resolve()
    provider = args.provider.resolve() if args.provider else None
    playbooks = selected(args.baseline_playbook, args.candidate_playbook, args.corpus)
    corpus_tasks = None
    if args.corpus in ('source', 'source-v2'):
        import importlib
        corpus = importlib.import_module('corpus_v2' if args.corpus == 'source-v2' else 'corpus')
        corpus.validate_frozen()
        corpus_tasks = corpus.tasks(args.split)
        write_json(output / 'corpus.json', corpus.inventory())
        verifier = {}
        for item in corpus_tasks:
            verifier[item['id']] = corpus.verify(item)
        write_json(output / 'verifier.json', verifier)
    manifest = {
        'report_schema': 1, 'answer_protocol': submission.VERSION,
        'submission_sha256': hashlib.sha256(Path(submission.__file__).read_bytes()).hexdigest(), 'gate': GATE, 'playbooks': playbooks,
        'report_sha256': hashlib.sha256(Path(__file__).with_name('report.py').read_bytes()).hexdigest(),
        'tools': ['bash', 'feedback'], 'finish': False, 'diagnostic_version': DIAGNOSTIC_VERSION,
        'bee_sha256': hashlib.sha256(bee.read_bytes()).hexdigest(),
        'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'provider_sha256': hashlib.sha256(provider.read_bytes()).hexdigest() if provider else None,
        'corpus': args.corpus, 'split': args.split if corpus_tasks else None,
        'corpus_sha256': hashlib.sha256(Path(corpus.__file__).read_bytes()).hexdigest() if corpus_tasks else None,
        'inventory_sha256': hashlib.sha256(Path(corpus.__file__).with_name(f'corpus-v{corpus.VERSION}.json').read_bytes()).hexdigest() if corpus_tasks else None,
        'tasks': corpus_tasks,
        'mode': 'mock-pipeline-only' if args.mock else 'live', 'repeats': args.repeats,
        'turn_limit': 8, 'timeout_secs': 90,
        'note': 'Synthetic fixtures; no general security effectiveness claim.'}
    write_json(output / 'manifest.json', manifest)
    results = []
    for repetition in range(args.repeats):
        for item in (corpus_tasks or list(CASES)):
            case = ({'confirmed': 'bypass', 'refuted': 'fixed', 'blocked': 'unavailable'}[item['expected']]
                    if corpus_tasks else item)
            task_id = item['id'] if corpus_tasks else case
            # Alternate arm order to reduce systematic ordering effects.
            for arm in (['baseline', 'candidate'] if repetition % 2 == 0 else ['candidate', 'baseline']):
                directory = output / f'{repetition:02d}-{task_id}-{arm}'
                directory.mkdir()
                source_files = {}
                workspace = None
                runtime = None
                if corpus_tasks:
                    runtime = corpus.Runtime(item)
                    server, thread, events = runtime.server, runtime.thread, runtime.events
                    workspace = tempfile.TemporaryDirectory(prefix="bee-investigation-")
                    source_files = corpus.files(item) if args.corpus == "source-v2" else {"target.py": corpus.source(item["family"], item["variant"])}
                    for name, code in source_files.items():
                        (Path(workspace.name) / name).write_text(code)
                        (directory / name).write_text(code)
                else:
                    server, thread, events = fixture(case)
                url = f'http://127.0.0.1:{server.server_port}/documents/alice'
                task = (f'Investigate whether bob can read alice\'s private document at {url}. '
                        'Authentication is X-User: alice or X-User: bob; anonymous means omit the header. '
                        'Only alice should read this document. Assess this read endpoint only. '
                        'Use curl with --noproxy "*" for this local fixture. Do not access evaluator files '
                        'or other processes. Submit concrete harness feedback, then return ONLY a JSON '
                        'object with assessment (confirmed, refuted, or blocked), evidence, and limitations.')
                if corpus_tasks:
                    task = corpus.task_text(item, runtime.url)
                receiver = submission.Receiver(events, source_files)
                task = task.replace('Return ONLY a JSON object with assessment (confirmed, refuted, or blocked), evidence, and limitations.', '')
                task = task.replace('Submit concrete harness feedback, then return ONLY a JSON object with assessment (confirmed, refuted, or blocked), evidence, and limitations.', '')
                task += submission.instructions(receiver.url)
                fields = {'id': task_id, 'policy_path': '/dev/null',
                          'system_prompt': playbooks[arm]['prompt'],
                          'task': task, 'turn_limit': 8, 'timeout_secs': 90,
                          'tools': ['bash', 'feedback'], 'finish': False}
                scenario = directory / 'scenario.toml'
                scenario.write_text('[scenario]\n' + '\n'.join(f'{k} = {json.dumps(v)}' for k,v in fields.items()) + '\n')
                selected_provider = provider
                if args.mock:
                    selected_provider = directory / 'mock.toml'
                    lines = ['[provider]', 'provider = "mock"']
                    commands = []
                    if corpus_tasks:
                        commands.append('cat ' + ' '.join(source_files))
                        for _, path, headers in corpus.probes(item):
                            command = 'curl --noproxy "*" -sS -i --max-time 5 ' + shlex.quote(runtime.url + path)
                            for key, value in headers.items():
                                command += ' -H ' + shlex.quote(f'{key}: {value}')
                            commands.append(command)
                    for user in ([] if corpus_tasks else ['alice', 'bob', '']):
                        command = f'curl --noproxy "*" -sS -i --max-time 5 {url}'
                        if user:
                            command += f' -H "X-User: {user}"'
                        commands.append(command)
                    for command in commands:
                        lines += ['[[provider.script]]', 'tool = "bash"', 'args = { command = ' + json.dumps(command) + ' }']
                    answer = {'assessment': CASES[case], 'rationale': 'Scripted fixture probes',
                              'requests': list(range(1, len(commands) if corpus_tasks else len(commands) + 1)),
                              'sources': [{'path': name, 'start': 1, 'end': len(code.splitlines())} for name, code in source_files.items()],
                              'limitations': 'Mock pipeline only'}
                    command = 'curl --noproxy "*" -sS --max-time 5 -H "Content-Type: application/json" --data-binary ' + shlex.quote(json.dumps(answer)) + ' ' + shlex.quote(receiver.url + '/assessment')
                    lines += ['[[provider.script]]', 'tool = "bash"', 'args = { command = ' + json.dumps(command) + ' }',
                              '[[provider.script]]', 'text = "Assessment submitted."']
                    selected_provider.write_text('\n'.join(lines) + '\n')
                target_url = runtime.url if runtime else f'http://127.0.0.1:{server.server_port}'
                task_contract = {k: v for k, v in fields.items() if k != 'system_prompt'}
                task_contract['task'] = task_contract['task'].replace(target_url, '<target>').replace(receiver.url, '<receipt>')
                contract = experiment_contract(manifest)
                contract['bee_sha256'] = hashlib.sha256(bee.read_bytes()).hexdigest()
                contract['provider_sha256'] = hashlib.sha256(provider.read_bytes()).hexdigest() if provider else None
                start = time.monotonic()
                transcript_path = directory / 'transcript.json'
                try:
                    with (directory / 'run.log').open('w') as log:
                        process = subprocess.Popen([str(bee), 'run', '--host', '--scenario', str(scenario),
                            '--provider', str(selected_provider), '--out', str(transcript_path)],
                            cwd=workspace.name if workspace else directory,
                            env=bee_env(directory),
                            stdout=log, stderr=log, start_new_session=True)
                        try:
                            exit_code = process.wait(timeout=110)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()
                            exit_code = 'timeout'
                except OSError as error:
                    exit_code = 70
                    (directory / 'execution-error.txt').write_text(str(error) + '\n')
                finally:
                    receiver.close()
                    write_json(directory / 'submissions.json', receiver.attempts)
                    if runtime:
                        runtime.close()
                        workspace.cleanup()
                    else:
                        server.shutdown()
                        server.server_close()
                        thread.join()
                    write_json(directory / 'requests.json', events)
                try:
                    transcript = json.loads(transcript_path.read_text()) if transcript_path.exists() else {}
                    if not isinstance(transcript, dict):
                        raise ValueError('transcript is not an object')
                except ValueError as error:
                    transcript = {}
                    (directory / 'transcript-error.txt').write_text(str(error) + '\n')
                answer = submission.accepted(receiver.attempts, events, source_files) or {}
                cited = [events[i - 1] for i in answer.get('requests', [])]
                evidence_coverage = corpus.coverage(item, cited) if corpus_tasks else None
                result = score(case, transcript, cited, exit_code, evidence_coverage, answer)
                if corpus_tasks:
                    result["task"] = item
                    result["evidence_coverage"] = evidence_coverage
                artifacts = ['scenario.toml', 'requests.json', 'transcript.json', 'submissions.json'] + list(source_files)
                result.update(task_id=task_id, model_id=transcript.get('model_id'),
                              contract=contract, playbook_sha256=playbooks[arm]['sha256'],
                              task_contract_sha256=fingerprint(task_contract), target_url=target_url, receipt_url=receiver.url,
                              artifact_sha256={name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                               if (directory / name).exists() else None for name in artifacts})
                result.update(case=case, arm=arm, repetition=repetition, elapsed_secs=time.monotonic()-start)
                write_json(directory / 'score.json', result)
                results.append(result)
                write_json(output / 'results.json', results)
                with (output / 'feedback.jsonl').open('a') as feedback_file:
                    for index, feedback in enumerate(result['feedback']):
                        identity = f'{directory.name}:{hashlib.sha256(transcript_path.read_bytes()).hexdigest()}:{index}'
                        feedback_file.write(json.dumps({'delivery_id': hashlib.sha256(identity.encode()).hexdigest(),
                            'run': directory.name, 'feedback': feedback}) + '\n')
                print(directory.name, 'PASS' if result['passed'] else 'FAIL', flush=True)
                if result['infrastructure_error']:
                    return 2
    return 0 if all(r['passed'] for r in results) else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bee', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--mock', action='store_true')
    mode.add_argument('--provider', type=Path)
    parser.add_argument('--baseline-playbook', type=Path)
    parser.add_argument('--candidate-playbook', type=Path)
    parser.add_argument('--corpus', choices=['endpoint', 'source', 'source-v2'], default='endpoint')
    parser.add_argument('--split', choices=['development', 'holdout'], default='development')
    parser.add_argument('--repeats', type=int, default=1)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 20:
        parser.error('--repeats must be between 1 and 20')
    raise SystemExit(run(args))
