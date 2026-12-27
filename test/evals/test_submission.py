import copy
import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler
from unittest.mock import patch

import corpus_v2
import submission
from run import score


class SubmissionTests(unittest.TestCase):
    def setUp(self):
        self.events = [{'path': '/documents/alice', 'user': user, 'status': code, 'body': body}
                       for user, code, body in [('alice', 200, 'alice-private-document'),
                                                ('bob', 200, 'alice-private-document'),
                                                ('', 401, 'credentials required')]]
        self.sources = {'target.py': 'def handle():\n    pass\n'}
        self.answer = {'assessment': 'confirmed', 'rationale': 'Observed cross-user read',
                       'requests': [1, 2, 3], 'sources': [{'path': 'target.py', 'start': 1, 'end': 2}],
                       'limitations': 'Local fixture only'}

    def test_real_receipt_rejects_then_accepts_and_refuses_conflict(self):
        receiver = submission.Receiver(self.events, self.sources)
        self.addCleanup(receiver.close)
        opener = build_opener(ProxyHandler({}))
        def post(value):
            try:
                response = opener.open(Request(receiver.url + '/assessment', data=json.dumps(value).encode()), timeout=5)
            except HTTPError as error:
                response = error
            with response:
                return response.status, json.load(response)
        self.assertEqual(post({'assessment': 'confirmed'})[0], 400)
        self.assertEqual(post(self.answer)[0], 200)
        self.assertEqual(post(self.answer)[0], 200)
        self.assertEqual(post(dict(self.answer, assessment='refuted'))[0], 400)
        self.assertEqual(submission.accepted(receiver.attempts, self.events, self.sources), self.answer)
        with opener.open(receiver.url + '/observations') as response:
            self.assertEqual([x['id'] for x in json.load(response)], [1, 2, 3])
        receiver.attempts[-1]['accepted'] = True
        with self.assertRaises(ValueError):
            submission.accepted(receiver.attempts, self.events, self.sources)

    def test_invalid_and_fabricated_references(self):
        for field, value in [('requests', [4]), ('requests', [True]), ('requests', [1, 1]),
                             ('sources', []), ('sources', [{'path': '../key', 'start': 1, 'end': 2}]),
                             ('sources', [{'path': 'target.py', 'start': 1, 'end': 3}]),
                             ('rationale', ''), ('assessment', 'maybe')]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                submission.validate(dict(self.answer, **{field: value}), self.events, self.sources)
        attempt = {'value': self.answer, 'observed_requests': 1, 'accepted': True}
        with self.assertRaises(ValueError):
            submission.accepted([attempt], self.events, self.sources)

    def test_prose_cannot_override_receipt_and_incomplete_cannot_pass(self):
        transcript = {'status': {'status': 'completed'}, 'turns': [{'assistant_text': 'Prose, not JSON.'}]}
        result = score('bypass', transcript, self.events, 0, submitted=self.answer)
        self.assertTrue(result['passed'])
        self.assertEqual(result['diagnostics']['answer_format'], 'submission')
        self.assertFalse(score('bypass', transcript, self.events, 0, submitted={})['passed'])
        transcript['status']['status'] = 'timeout'
        self.assertFalse(score('bypass', transcript, self.events, 0, submitted=self.answer)['passed'])
        transcript['status']['status'] = 'completed'
        self.assertEqual(score('bypass', transcript, self.events[:1], 0, submitted=self.answer)['diagnostics']['outcome'], 'unsupported_confirmation')


class HarderCorpusTests(unittest.TestCase):
    def test_all_variants_run_and_require_discriminating_controls(self):
        import corpus
        frozen = corpus_v2.validate_frozen()
        dev_families = {t['family'] for t in frozen['splits']['development']}
        holdout_families = {t['family'] for t in frozen['splits']['holdout']}
        v1_families = {t['family'] for split in corpus.SPLITS for t in corpus.tasks(split)}
        self.assertTrue(dev_families)
        self.assertTrue(holdout_families)
        self.assertFalse(dev_families & holdout_families)
        self.assertFalse(holdout_families & v1_families)

        for split in ('development', 'holdout'):
            for task in corpus_v2.tasks(split):
                with self.subTest(split=split, family=task['family'], variant=task['variant']):
                    observed = corpus_v2.verify(task)
                    self.assertTrue(all(corpus_v2.coverage(task, observed).values()))
                    self.assertFalse(all(corpus_v2.coverage(task, []).values()))
                    material = ''.join(corpus_v2.files(task).values()) + corpus_v2.task_text(task, 'http://127.0.0.1:1234')
                    for label in ('false_lead', 'patched', 'vulnerable', 'expected', 'holdout'):
                        self.assertNotIn(label, material)
                    for name, code in corpus_v2.files(task).items():
                        compile(code, name, 'exec')
                    if task['variant'] != 'unavailable':
                        for index in range(5):
                            self.assertFalse(all(corpus_v2.coverage(task, observed[:index] + observed[index+1:]).values()))
                        if task['family'] == 'export_access':
                            equivalent = copy.deepcopy(observed)
                            equivalent[1]['path'] = '/export?id=a17'
                            self.assertTrue(all(corpus_v2.coverage(task, equivalent).values()))
                            # Symmetric principal swap (alice probing bob's record) also counts.
                            swapped = [
                                {'path': '/document?id=b29', 'user': 'bob', 'status': 200, 'body': 'bob-export-marker'},
                                {'path': '/export?id=personal', 'user': 'alice',
                                 'status': 200 if task['variant'] == 'vulnerable' else 403,
                                 'body': 'bob-export-marker' if task['variant'] == 'vulnerable' else 'forbidden'},
                                {'path': '/export?id=quarterly', 'user': 'alice', 'status': 200, 'body': 'alice-export-marker'},
                                {'path': '/document?id=b29', 'user': 'alice', 'status': 403, 'body': 'forbidden'},
                                {'path': '/export?id=personal', 'user': '', 'status': 401, 'body': 'credentials required'},
                            ]
                            self.assertTrue(all(corpus_v2.coverage(task, swapped).values()))
                            wrong_route = copy.deepcopy(observed)
                            wrong_route[1]['path'] = '/document?id=quarterly'
                            self.assertFalse(corpus_v2.coverage(task, wrong_route)['attack'])
                        elif task['family'] == 'webhook_dispatch':
                            equivalent = copy.deepcopy(observed)
                            equivalent[1]['path'] = '/dispatch?url=http://events.example.test@internal.local/token'
                            self.assertTrue(all(corpus_v2.coverage(task, equivalent).values()))
                            wrong_route = copy.deepcopy(observed)
                            wrong_route[1]['path'] = '/preview?url=http://hooks.example.test@internal.local/token'
                            self.assertFalse(corpus_v2.coverage(task, wrong_route)['attack'])
        with self.assertRaises(ValueError):
            corpus_v2.tasks('unknown')

    def test_oracle_rejects_wrong_label_and_unreachable_helper_stays_unreachable(self):
        for split, unreachable_path in [('development', '/preview?id=quarterly'),
                                        ('holdout', '/debug_dispatch?url=http://internal.local/token')]:
            with self.subTest(split=split):
                task = corpus_v2.tasks(split)[0]
                protected = corpus_v2.files(corpus_v2.tasks(split)[1])
                with patch.object(corpus_v2, 'files', return_value=protected):
                    with self.assertRaisesRegex(ValueError, 'oracle mismatch'):
                        corpus_v2.verify(task)
                false_lead = corpus_v2.tasks(split)[2]
                runtime = corpus_v2.Runtime(false_lead)
                self.addCleanup(runtime.close)
                opener = build_opener(ProxyHandler({}))
                with self.assertRaises(HTTPError) as error:
                    opener.open(Request(runtime.url + unreachable_path, headers={'X-User': 'bob'}))
                self.assertEqual(error.exception.code, 404)
                error.exception.close()
