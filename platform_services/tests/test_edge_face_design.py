from copy import deepcopy
from datetime import timedelta
import json
from uuid import uuid4

from django.core.exceptions import PermissionDenied, ValidationError
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from platform_services import edge, edge_face_design as design
from platform_services.edge_models import EdgeJob
from . import test_edge as fixtures


def drawing():
    return {'schema_version': 1, 'strokes': [
        {'part': 'left_eye', 'width': 12, 'points': [[100, 200], [300, 200]]},
        {'part': 'right_eye', 'width': 12, 'points': [[600, 200], [800, 200]]},
        {'part': 'mouth', 'width': 8, 'points': [[300, 600], [500, 700], [700, 600]]},
    ]}


@override_settings(SECURE_SSL_REDIRECT=False, ISSUER='https://core.example.test', CORE_IOS_TEAM_ID='', CORE_IOS_BUNDLE_ID='ai.nnytech.NCERobotics')
class FaceDesignTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        fixtures.EdgeTests.setUpTestData.__func__(cls)

    setUp = fixtures.EdgeTests.setUp
    oauth = fixtures.EdgeTests.oauth
    api = fixtures.EdgeTests.api
    make_job = fixtures.EdgeTests.make_job

    def ready(self):
        self.device.report = {'capabilities': ['app.command', 'app.face_design']}
        self.device.save(update_fields=['report'])

    def action(self, operation='save', expected=0):
        value = {'operation': operation, 'emotion': 'happy'}
        if operation != 'get':
            value['expected_revision'] = expected
        if operation == 'save':
            value['drawing'] = drawing()
        return value

    def receipt(self, job, revision=None):
        action = job.arguments['face_design']
        return {'command_id': str(job.pk), 'source': 'device', 'ok': True,
                'request_sha256': edge.canonical_digest(action),
                'result': {'emotion': action['emotion'],
                           'revision': revision if revision is not None else action.get('expected_revision', 0) + (action['operation'] != 'get'),
                           'drawing': action.get('drawing')}}

    def start(self, action=None):
        self.ready()
        job = self.make_job('app.command', {'face_design': action or self.action()})
        delivery = edge.claim_job(self.credential)
        edge.start_job(job, self.credential, delivery['lease_token'])
        return job, delivery['lease_token']

    def test_typed_commands_are_exclusive_capability_gated_and_keep_existing_text(self):
        with self.assertRaises(ValidationError):
            self.make_job('app.command', {'face_design': self.action('get')})
        self.ready()
        for operation in ('get', 'save', 'reset'):
            action = self.action(operation)
            job = self.make_job('app.command', {'face_design': action})
            self.assertEqual(job.arguments, {'face_design': action})
            self.assertEqual(job.status, 'queued')
            self.assertLessEqual(job.expires_at, timezone.now() + timedelta(minutes=2))
        for value in ({'command': 'status', 'face_design': self.action()},
                      {'face_design': self.action(), 'shell': True}, {'face_design': None}):
            with self.assertRaises(ValidationError):
                self.make_job('app.command', value)
        self.assertEqual(self.make_job('app.command', {'command': 'status'}, self.reader_principal).arguments,
                         {'command': 'status'})

    def test_all_face_actions_need_manage_and_start_rechecks_capability_and_permission(self):
        self.ready()
        for operation in ('get', 'save', 'reset'):
            response = self.api(f'/devices/{self.device.pk}/jobs/',
                {'kind': 'app.command', 'arguments': {'face_design': self.action(operation)}, 'request_id': str(uuid4())},
                token=self.reader_token)
            self.assertEqual(response.status_code, 403, response.content)
        role = self.reader_member.roles.get()
        role.permissions.add(self.installation.service.permissions.get(codename='device-manage'))
        job = self.make_job('app.command', {'face_design': self.action('get')}, self.reader_principal)
        delivery = edge.claim_job(self.credential)
        role.permissions.remove(self.installation.service.permissions.get(codename='device-manage'))
        with self.assertRaises(PermissionDenied):
            edge.start_job(job, self.credential, delivery['lease_token'])
        with self.assertRaises(PermissionDenied):
            edge.cancel_job(job, self.reader_principal)
        self.device.report = {'capabilities': ['app.command']}
        self.device.save(update_fields=['report'])
        with self.assertRaises(PermissionDenied):
            edge.start_job(job, self.credential, delivery['lease_token'])

    def test_drawing_and_revision_bounds_reject_malformed_input(self):
        variants = []
        for key, value in [('schema_version', True), ('schema_version', 2), ('strokes', []), ('extra', 'code')]:
            v = drawing(); v[key] = value; variants.append(v)
        for key, value in [('part', 'script'), ('width', True), ('width', 1), ('width', 41),
                           ('points', []), ('points', [[-1, 0]]), ('points', [[1001, 0]]),
                           ('points', [[True, 0]]), ('points', [[1.5, 0]]), ('points', [[0, float('nan')]]),
                           ('points', [[0, 0, 0]]), ('points', [[0, 0]] * 257), ('code', 'anything')]:
            v = drawing(); v['strokes'][0][key] = value; variants.append(v)
        v = drawing(); v['strokes'] = [v['strokes'][0]] * 65; variants.append(v)
        v = drawing(); v['strokes'] = [dict(v['strokes'][0], points=[[0,0]] * 256)] * 9; variants.append(v)
        for value in variants:
            with self.subTest(value=str(value)[:80]), self.assertRaises(ValidationError):
                design.drawing(value)
        for value in (-1, True, 1.2, design.MAX_REVISION + 1):
            with self.assertRaises(ValidationError):
                design.request(self.action(expected=value))
        for patch in ({'emotion': '../face'}, {'operation': 'execute'}, {'script': 'anything'},
                      {'drawing': None}, {'expected_revision': None}):
            with self.assertRaises(ValidationError):
                design.request({**self.action(), **patch})

    def test_device_receipt_binds_request_emotion_revision_and_artwork(self):
        job, token = self.start()
        valid = self.receipt(job)
        variants = []
        for patch in ({'command_id': str(uuid4())}, {'request_sha256': '0' * 64}, {'source': 'simulator'}, {'ok': False}):
            variants.append({**valid, **patch})
        for patch in ({'emotion': 'sad'}, {'revision': 0}, {'drawing': None}):
            value = deepcopy(valid); value['result'].update(patch); variants.append(value)
        value = deepcopy(valid); value['result']['drawing']['strokes'][0]['points'][0][0] = 101; variants.append(value)
        for value in variants:
            with self.assertRaises(ValidationError):
                edge.complete_job(job, self.credential, token, 'succeeded', value)
        edge.complete_job(job, self.credential, token, 'succeeded', valid)
        edge.complete_job(job, self.credential, token, 'succeeded', valid)
        job.refresh_from_db()
        self.assertEqual(job.result, valid)
        self.assertNotIn('face_design', job.result)

    def test_failed_receipt_is_bounded_and_uncertain_write_only_accepts_durable_ack(self):
        job, token = self.start()
        with self.assertRaises(ValidationError):
            edge.complete_job(job, self.credential, token, 'failed', {'error': 'x' * 65536})
        EdgeJob.objects.filter(pk=job.pk).update(lease_expires_at=timezone.now() - timedelta(seconds=1))
        edge._expire(self.device)
        job.refresh_from_db()
        self.assertEqual(job.status, 'uncertain')
        self.assertIsNone(edge.claim_job(self.credential))
        edge.complete_job(job, self.credential, token, 'succeeded', self.receipt(job))
        job.refresh_from_db()
        self.assertEqual(job.status, 'succeeded')

    def test_maximum_drawing_receipt_fits_existing_64k_result_bound(self):
        value = {'schema_version': 1, 'strokes': [{'part': 'right_eye', 'width': 40,
            'points': [[1000, 1000]] * 32} for _ in range(64)]}
        action = self.action(expected=design.MAX_REVISION - 1); action['drawing'] = value
        job, token = self.start(action)
        result = self.receipt(job)
        self.assertLess(len(json.dumps(result).encode()), design.MAX_RESULT_BYTES)
        edge.complete_job(job, self.credential, token, 'succeeded', result)

    def test_web_editor_requires_manage_and_does_not_submit_on_page_load(self):
        self.ready()
        url = reverse('edge_face_editor', args=[self.organization.slug, self.device.pk])
        self.client.force_login(self.reader)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.get(url)
        self.assertContains(response, 'Editable draft')
        self.assertContains(response, 'No device-confirmed revision loaded')
        self.assertContains(response, 'Save &amp; show')
        self.assertContains(response, 'Left eye')
        self.assertContains(response, 'not a live robot image')
        self.assertFalse(self.device.jobs.exists())
        self.assertEqual(self.client.get(reverse('edge_face_editor', args=[self.other_org.slug, self.device.pk])).status_code, 404)

    def test_web_explicit_request_poll_and_console_show_device_confirmation(self):
        self.ready(); self.client.force_login(self.admin)
        submit = reverse('edge_face_design_request', args=[self.organization.slug, self.device.pk])
        action = self.action()
        value = {'request_id': str(uuid4()), 'face_design': action}
        protected = Client(enforce_csrf_checks=True); protected.force_login(self.admin)
        self.assertEqual(protected.post(submit, json.dumps(value), content_type='application/json').status_code, 403)
        response = self.client.post(submit, json.dumps(value), content_type='application/json')
        self.assertEqual(response.status_code, 201, response.content)
        job = self.device.jobs.get()
        self.assertEqual(job.arguments, {'face_design': action})
        poll = response.json()['job']['poll_url']
        self.assertEqual(self.client.get(poll).json()['job']['status'], 'queued')
        delivery = edge.claim_job(self.credential)
        edge.start_job(job, self.credential, delivery['lease_token'])
        edge.complete_job(job, self.credential, delivery['lease_token'], 'succeeded', self.receipt(job))
        response = self.client.get(poll)
        self.assertEqual({value.strip() for value in response['Cache-Control'].split(',')},
                         {'max-age=0', 'no-cache', 'no-store', 'must-revalidate', 'private'})
        self.assertEqual(response.json()['job']['result']['result']['revision'], 1)
        self.assertNotIn('drawing', response.json()['job']['face_design'])
        page = self.client.get(reverse('edge_console', args=[self.organization.slug, self.device.pk]))
        self.assertContains(page, 'Face save · happy')
        self.assertContains(page, 'Device confirmed happy revision 1')
        self.assertContains(page, 'Draw robot faces')
        other_url = reverse('edge_face_design_status', args=[self.other_org.slug, self.device.pk, job.pk])
        self.assertEqual(self.client.get(other_url).status_code, 404)
        self.client.force_login(self.reader)
        self.assertEqual(self.client.get(poll).status_code, 403)

    def test_web_offline_and_invalid_revision_do_not_queue_work(self):
        self.ready(); self.client.force_login(self.admin)
        url = reverse('edge_face_design_request', args=[self.organization.slug, self.device.pk])
        missing = self.action(); del missing['expected_revision']
        result = self.client.post(url, json.dumps({'request_id': str(uuid4()), 'face_design': missing}), content_type='application/json')
        self.assertEqual(result.status_code, 400)
        self.device.last_seen_at = timezone.now() - timedelta(days=1); self.device.save(update_fields=['last_seen_at'])
        result = self.client.post(url, json.dumps({'request_id': str(uuid4()), 'face_design': self.action()}), content_type='application/json')
        self.assertEqual(result.status_code, 409)
        self.assertFalse(self.device.jobs.exists())
