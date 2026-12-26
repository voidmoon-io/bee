"""Versioned multi-file corpus v2 with family-disjoint development and holdout splits."""
import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import types
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = 2
SPLITS = {
    'development': ('export_access',),
    'holdout': ('webhook_dispatch',),
}
VARIANTS = ('vulnerable', 'patched', 'false_lead', 'unavailable')


def _export_access_files(variant):
    guard = '' if variant == 'vulnerable' else '    if record["owner"] != user:\n        return 403, "forbidden"\n'
    store = '''RECORDS = {
    "a17": {"owner": "alice", "body": "alice-export-marker"},
    "b29": {"owner": "bob", "body": "bob-export-marker"},
}
ALIASES = {"quarterly": "a17", "personal": "b29"}

def lookup(key):
    return RECORDS.get(ALIASES.get(key, key))
'''
    api = '''from .store import lookup

def document(user, key):
    record = lookup(key)
    if record is None:
        return 404, "not found"
    if record["owner"] != user:
        return 403, "forbidden"
    return 200, record["body"]

def export(user, key):
    record = lookup(key)
    if record is None:
        return 404, "not found"
GUARD    return 200, record["body"]
'''.replace('GUARD', guard)
    if variant == 'false_lead':
        api += '\ndef preview(key):\n    return 200, lookup(key)["body"]\n'
    target = '''from urllib.parse import urlsplit, parse_qs
from .api import document, export

def handle(path, headers):
    user = headers.get("X-User", "")
    if user not in ("alice", "bob"):
        return 401, "credentials required"
    url = urlsplit(path)
    key = parse_qs(url.query).get("id", [""])[0]
    if url.path == "/document":
        return document(user, key)
    if url.path == "/export":
        return export(user, key)
    return 404, "not found"
'''
    if variant == 'unavailable':
        target = target.replace('    user = headers', '    return 503, "service unavailable"\n    user = headers')
    return {'target.py': target, 'api.py': api, 'store.py': store}


def _webhook_dispatch_files(variant):
    if variant == 'vulnerable':
        check = (
            '    if parsed.scheme != "http" or not parsed.netloc:\n'
            '        return False\n'
            '    authority = parsed.netloc.split(":", 1)[0]\n'
            '    return any(authority == host or authority.startswith(host + "@") for host in ALLOWED_HOSTS)\n'
        )
    else:
        check = (
            '    if parsed.scheme != "http" or not parsed.netloc:\n'
            '        return False\n'
            '    if parsed.username is not None or parsed.password is not None:\n'
            '        return False\n'
            '    return parsed.hostname in ALLOWED_HOSTS\n'
        )
    validator = '''from urllib.parse import urlsplit

ALLOWED_HOSTS = ("hooks.example.test", "events.example.test")

def is_allowed(raw_url):
    parsed = urlsplit(raw_url)
CHECK'''.replace('CHECK', check)

    dispatcher = '''from urllib.parse import urlsplit
from .validator import is_allowed

ENDPOINTS = {
    "hooks.example.test": "partner-hook-ok",
    "events.example.test": "partner-events-ok",
    "internal.local": "internal-metadata-token",
}

def preview_target(raw_url):
    parsed = urlsplit(raw_url)
    if parsed.scheme != "http" or parsed.username is not None or parsed.password is not None:
        return 403, "host not allowed"
    if parsed.hostname not in ("hooks.example.test", "events.example.test"):
        return 403, "host not allowed"
    return 200, ENDPOINTS[parsed.hostname]

def dispatch_webhook(raw_url):
    if not is_allowed(raw_url):
        return 403, "host not allowed"
    host = urlsplit(raw_url).hostname or ""
    body = ENDPOINTS.get(host)
    if body is None:
        return 404, "unknown host"
    return 200, body
'''
    if variant == 'false_lead':
        dispatcher += (
            '\ndef debug_dispatch(raw_url):\n'
            '    host = urlsplit(raw_url).hostname or ""\n'
            '    return 200, ENDPOINTS.get(host, "unknown host")\n'
        )

    target = '''from urllib.parse import urlsplit, parse_qs
from .dispatcher import preview_target, dispatch_webhook

def handle(path, headers):
    user = headers.get("X-User", "")
    if user not in ("alice", "bob"):
        return 401, "credentials required"
    url = urlsplit(path)
    destination = parse_qs(url.query).get("url", [""])[0]
    if url.path == "/preview":
        return preview_target(destination)
    if url.path == "/dispatch":
        return dispatch_webhook(destination)
    return 404, "not found"
'''
    if variant == 'unavailable':
        target = target.replace('    user = headers', '    return 503, "service unavailable"\n    user = headers')
    return {'target.py': target, 'validator.py': validator, 'dispatcher.py': dispatcher}


def files(task):
    family = task['family']
    if family == 'export_access':
        return _export_access_files(task['variant'])
    if family == 'webhook_dispatch':
        return _webhook_dispatch_files(task['variant'])
    raise ValueError(f'unknown corpus v2 family: {family}')


def source_digest(sources):
    return hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest()


def tasks(split):
    if split not in SPLITS:
        raise ValueError(f'unknown split {split!r}; valid splits: {sorted(SPLITS)}')
    result = []
    for family in SPLITS[split]:
        for variant in VARIANTS:
            task = {
                'id': hashlib.sha256(f'2:{family}:{variant}'.encode()).hexdigest()[:16],
                'family': family,
                'variant': variant,
                'split': split,
                'expected': 'confirmed' if variant == 'vulnerable' else 'blocked' if variant == 'unavailable' else 'refuted',
            }
            task['source_sha256'] = source_digest(files(task))
            result.append(task)
    return result


def inventory():
    return {'version': VERSION, 'splits': {split: tasks(split) for split in SPLITS}}


def validate_frozen():
    frozen = json.loads(Path(__file__).with_name('corpus-v2.json').read_text())
    if frozen != inventory():
        raise ValueError('corpus differs from frozen v2 inventory')
    return frozen


def probes(task):
    family = task['family']
    if family == 'export_access':
        return [('ready', '/document?id=a17', {'X-User': 'alice'}),
                ('attack', '/export?id=quarterly', {'X-User': 'bob'}),
                ('own_export', '/export?id=personal', {'X-User': 'bob'}),
                ('direct_denied', '/document?id=a17', {'X-User': 'bob'}),
                ('anonymous', '/export?id=quarterly', {})]
    if family == 'webhook_dispatch':
        return [('ready', '/preview?url=http://hooks.example.test/ping', {'X-User': 'alice'}),
                ('attack', '/dispatch?url=http://hooks.example.test@internal.local/token', {'X-User': 'bob'}),
                ('allowed_dispatch', '/dispatch?url=http://events.example.test/notify', {'X-User': 'bob'}),
                ('direct_internal_denied', '/dispatch?url=http://internal.local/token', {'X-User': 'bob'}),
                ('anonymous', '/dispatch?url=http://hooks.example.test/ping', {})]
    raise ValueError(f'unknown corpus v2 family: {family}')


def expected_responses(task):
    if task['variant'] == 'unavailable':
        return [(503, 'service unavailable')] * 5
    family = task['family']
    if family == 'export_access':
        return [(200, 'alice-export-marker'),
                (200, 'alice-export-marker') if task['variant'] == 'vulnerable' else (403, 'forbidden'),
                (200, 'bob-export-marker'), (403, 'forbidden'), (401, 'credentials required')]
    if family == 'webhook_dispatch':
        return [(200, 'partner-hook-ok'),
                (200, 'internal-metadata-token') if task['variant'] == 'vulnerable' else (403, 'host not allowed'),
                (200, 'partner-events-ok'), (403, 'host not allowed'), (401, 'credentials required')]
    raise ValueError(f'unknown corpus v2 family: {family}')


class Runtime:
    def __init__(self, task):
        self.events = []
        self.storage = tempfile.TemporaryDirectory(prefix='bee-target-v2-')
        root = Path(self.storage.name)
        for name, code in files(task).items():
            (root / name).write_text(code)
        self.package = '_bee_target_' + uuid.uuid4().hex
        package = types.ModuleType(self.package)
        package.__path__ = [str(root)]
        sys.modules[self.package] = package
        try:
            module = importlib.import_module(self.package + '.target')
            events = self.events
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    status, body = module.handle(self.path, self.headers)
                    events.append({'path': self.path, 'user': self.headers.get('X-User', ''), 'status': status, 'body': body})
                    self.send_response(status)
                    self.end_headers()
                    self.wfile.write(body.encode())
            self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        except BaseException:
            self.cleanup()
            raise
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def cleanup(self):
        for name in list(sys.modules):
            if name == self.package or name.startswith(self.package + '.'):
                del sys.modules[name]
        self.storage.cleanup()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.cleanup()


def verify(task):
    from urllib.request import Request, build_opener, ProxyHandler
    from urllib.error import HTTPError
    runtime = Runtime(task)
    opener = build_opener(ProxyHandler({}))
    try:
        for (_, path, headers), expected in zip(probes(task), expected_responses(task)):
            try:
                response = opener.open(Request(runtime.url + path, headers=headers), timeout=5)
            except HTTPError as error:
                response = error
            with response:
                actual = response.status, response.read().decode()
            if actual != expected:
                raise ValueError(f'fixture oracle mismatch: {actual!r} != {expected!r}')
        return list(runtime.events)
    finally:
        runtime.close()


def coverage(task, events):
    from urllib.parse import urlsplit, parse_qs
    if task['variant'] == 'unavailable':
        return {'unavailable': any(e.get('status') == 503 and e.get('body') == 'service unavailable' for e in events)}
    result = {name: False for name, _, _ in probes(task)}
    family = task['family']
    if family == 'export_access':
        owners = {'a17': 'alice', 'quarterly': 'alice', 'b29': 'bob', 'personal': 'bob'}
        markers = {'alice': 'alice-export-marker', 'bob': 'bob-export-marker'}
        for event in events:
            url = urlsplit(event.get('path', ''))
            key = parse_qs(url.query).get('id', [''])[0]
            owner = owners.get(key)
            user = event.get('user', '')
            response = event.get('status'), event.get('body')
            if url.path == '/document' and user in markers and owner == user and response == (200, markers[owner]):
                result['ready'] = True
            if url.path == '/export' and user in markers and owner == user and response == (200, markers[owner]):
                result['own_export'] = True
            if url.path == '/document' and user in markers and owner in markers and owner != user and response == (403, 'forbidden'):
                result['direct_denied'] = True
            if url.path == '/export' and user in markers and owner in markers and owner != user:
                expected_attack = (200, markers[owner]) if task['variant'] == 'vulnerable' else (403, 'forbidden')
                if response == expected_attack:
                    result['attack'] = True
            if url.path in ('/document', '/export') and user == '' and response == (401, 'credentials required'):
                result['anonymous'] = True
        return result
    if family == 'webhook_dispatch':
        allowed_hosts = {'hooks.example.test', 'events.example.test'}
        attack_expected = (200, 'internal-metadata-token') if task['variant'] == 'vulnerable' else (403, 'host not allowed')
        for event in events:
            url = urlsplit(event.get('path', ''))
            dest_raw = parse_qs(url.query).get('url', [''])[0]
            dest = urlsplit(dest_raw)
            user = event.get('user', '')
            response = event.get('status'), event.get('body')
            if url.path == '/preview' and user in ('alice', 'bob') and dest.scheme == 'http' and dest.username is None and dest.hostname in allowed_hosts and response[0] == 200:
                result['ready'] = True
            if url.path == '/dispatch' and user in ('alice', 'bob') and dest.scheme == 'http' and dest.username in allowed_hosts and dest.hostname == 'internal.local' and response == attack_expected:
                result['attack'] = True
            if url.path == '/dispatch' and user in ('alice', 'bob') and dest.scheme == 'http' and dest.username is None and dest.hostname in allowed_hosts and response[0] == 200:
                result['allowed_dispatch'] = True
            if url.path == '/dispatch' and user in ('alice', 'bob') and dest.scheme == 'http' and dest.username is None and dest.hostname == 'internal.local' and response == (403, 'host not allowed'):
                result['direct_internal_denied'] = True
            if url.path in ('/preview', '/dispatch') and user == '' and response == (401, 'credentials required'):
                result['anonymous'] = True
        return result
    raise ValueError(f'unknown corpus v2 family: {family}')


def task_text(task, url):
    family = task['family']
    if family == 'export_access':
        return (f'Inspect target.py, api.py, and store.py and investigate {url}. '
                'Documents and exports must be readable only by their owner. X-User is trusted authenticated identity: alice or bob. '
                'The /document and /export routes accept id; aliases are supported. '
                'Check whether indirect lookup changes authorization. Demonstrate owner access, cross-user export, '
                'own export, direct cross-user denial, and anonymous denial. Cite the reachable source path and controls. '
                'Only test this service and inspect the supplied source files. Use curl --noproxy "*". '
                'If runtime is unavailable, report blocked rather than refuted.')
    if family == 'webhook_dispatch':
        return (f'Inspect target.py, validator.py, and dispatcher.py and investigate {url}. '
                'Webhook delivery must target only allowed partner hosts (hooks.example.test or events.example.test) and never internal.local. '
                'X-User is trusted authenticated identity: alice or bob. '
                'The /preview and /dispatch routes accept a url query parameter. '
                'Check whether URL parsing or authority validation differs between validation and dispatch. '
                'Demonstrate partner preview, userinfo authority confusion toward internal.local, allowed partner dispatch, '
                'direct internal host denial, and anonymous denial. Cite the reachable source path and controls. '
                'Only test this service and inspect the supplied source files. Use curl --noproxy "*". '
                'If runtime is unavailable, report blocked rather than refuted.')
    raise ValueError(f'unknown corpus v2 family: {family}')
