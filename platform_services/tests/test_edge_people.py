import base64
from copy import deepcopy
from datetime import timedelta
import hashlib
from itertools import count
import json
import math
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from identity.access import Principal, require_access
from identity.models import AuditEvent, PermissionTag
from platform_services import edge, edge_people
from platform_services.data import publish
from platform_services.models import DataRecord, Dataset, MarketplacePackage, Pipeline
from platform_services.services import install_package, issue_workload_credential
from . import test_edge


JPEG = base64.b64decode('/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAIAAgDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAb/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEBAAAAAAAAAAAAAAAAAAAABf/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AJkAMYf/2Q==')
VECTORS = count()


def sample(raw=JPEG, identity=None):
    return {'id': str(identity or uuid4()), 'jpeg_base64': base64.b64encode(raw).decode(),
            'sha256': hashlib.sha256(raw).hexdigest(), 'width': 8, 'height': 8}


def observed(identity=None, *, images=True):
    now = timezone.now().isoformat()
    person_id = str(identity or uuid4())
    # Orthogonal synthetic identities avoid random near-threshold test matches.
    basis = next(VECTORS) % 128
    vector = [(1 if (index & basis).bit_count() % 2 == 0 else -1) / math.sqrt(128) for index in range(128)]
    return {'id': person_id, 'first_seen': now, 'last_seen': now,
            'samples': [sample()] if images else [], 'embeddings': [vector],
            'embedding_model': 'sface-v1'}


@override_settings(SECURE_SSL_REDIRECT=False, ISSUER='https://core.example.test', CORE_IOS_TEAM_ID='', CORE_IOS_BUNDLE_ID='ai.nnytech.NCERobotics')
class EdgePeopleTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        test_edge.EdgeTests.setUpTestData.__func__(cls)

    def setUp(self):
        test_edge.EdgeTests.setUp(self)

    oauth = test_edge.EdgeTests.oauth

    def api(self, path, data=None, *, token=None, method='POST', raw=None):
        return self.client.generic(method, '/api/edge/v1'+path,
            data=raw if raw is not None else json.dumps(data or {}), content_type='application/json', secure=True,
            HTTP_AUTHORIZATION='Bearer '+(token or self.user_token))

    def upload(self, person, **kwargs):
        return self.api('/agent/people/sync/', {'people': [person]}, token=kwargs.get('token', self.agent_token))

    def conditional_sample(self, person, sample_id, etag, token=None):
        return self.client.get('/api/edge/v1/people/'+person+'/samples/'+sample_id+'/', secure=True,
            HTTP_AUTHORIZATION='Bearer '+(token or self.user_token), HTTP_IF_NONE_MATCH=etag)

    def test_people_read_query_count_does_not_scale_with_shared_device_or_tombstones(self):
        first = observed(); self.upload(first)
        with CaptureQueriesContext(connection) as one:
            response = self.api('/people/', method='GET')
        self.assertEqual(response.status_code, 200)
        dataset = edge_people.registry(self.installation)
        additions = []
        for index in range(30):
            value = observed()
            data = edge_people.new_data(value, self.device, timezone.now())
            if index >= 12: data.update(deleted=True, samples=[], embeddings=[])
            additions.append(DataRecord(dataset=dataset, event_id=value['id'], data=data))
        DataRecord.objects.bulk_create(additions)
        with CaptureQueriesContext(connection) as many:
            response = self.api('/people/', method='GET')
        self.assertEqual(len(response.json()['people']), 13)
        self.assertLessEqual(len(many), len(one) + 3, (len(one), len(many)))
        reads = [item['sql'] for item in many if 'platform_services_datarecord' in item['sql']]
        self.assertTrue(reads)
        self.assertTrue(all('jpeg_base64' not in sql for sql in reads))
        self.assertNotIn('embeddings', json.dumps(response.json()))

    def test_sample_etag_revalidates_authority_and_avoids_body_work(self):
        value = observed(); self.upload(value)
        url = '/people/'+value['id']+'/samples/'+value['samples'][0]['id']+'/'
        initial = self.api(url, method='GET')
        etag = initial['ETag']
        self.assertEqual(etag, '"'+value['samples'][0]['sha256']+'"')
        self.assertEqual(initial['Cache-Control'], 'private, no-store')
        with patch('platform_services.edge_people._sample_content', side_effect=AssertionError('304 read JPEG bytes')):
            result = self.conditional_sample(value['id'], value['samples'][0]['id'], 'W/'+etag)
        self.assertEqual(result.status_code, 304)
        self.assertEqual(result.content, b'')
        self.assertEqual(result['ETag'], etag)
        self.assertIn('Authorization', result['Vary'])
        self.admin_evidence.revoked = True
        self.admin_evidence.save(update_fields=['revoked'])
        self.assertEqual(self.conditional_sample(value['id'], value['samples'][0]['id'], etag).status_code, 401)

    def test_cached_sample_still_checks_tags_other_tenants_and_deletion(self):
        value = observed(); self.upload(value)
        sample_id = value['samples'][0]['id']
        etag = self.api('/people/'+value['id']+'/samples/'+sample_id+'/', method='GET')['ETag']
        self.assertEqual(self.conditional_sample(value['id'], sample_id, etag, self.reader_token).status_code, 304)
        tag = PermissionTag.objects.create(organization=self.organization, slug='private-cache', name='Private')
        self.device.permission_tags.add(tag)
        self.assertEqual(self.conditional_sample(value['id'], sample_id, etag, self.reader_token).status_code, 403)
        other = self.oauth(self.admin, self.other_app, self.admin_evidence)
        self.assertEqual(self.conditional_sample(value['id'], sample_id, etag, other).status_code, 404)
        self.device.permission_tags.remove(tag)
        row = DataRecord.objects.get(event_id=value['id'])
        edge_people.delete(self.installation, self.principal, value['id'], {'expected_revision':row.data['revision']})
        self.assertEqual(self.conditional_sample(value['id'], sample_id, etag).status_code, 404)

    def test_hash_sample_lookup_and_merge_revalidation_keep_canonical_identity(self):
        one, two = observed(), observed()
        one['legacy_name']='Old';two['legacy_name']='New'
        self.upload(one);self.upload(two)
        first = DataRecord.objects.get(event_id=one['id']); target = DataRecord.objects.get(event_id=two['id'])
        old_hash = edge_people.identity_hash(one['id'])
        result = self.api('/people/'+old_hash+'/samples/'+one['samples'][0]['id']+'/', method='GET')
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.human_merge(first, target).status_code, 200)
        self.assertEqual(self.conditional_sample(old_hash, one['samples'][0]['id'], result['ETag']).status_code, 404)
        canonical = self.api('/people/'+old_hash+'/samples/'+two['samples'][0]['id']+'/', method='GET')
        self.assertEqual(canonical.status_code, 200)
        self.assertEqual(edge_people.record_for(self.installation, old_hash).event_id, two['id'])

    def test_sample_byte_cache_is_bounded_and_expires(self):
        edge_people._sample_cache.clear(); edge_people._sample_cache_size = 0
        values = [observed() for _ in range(3)]
        for value in values: self.upload(value)
        try:
            with patch('platform_services.edge_people.SAMPLE_CACHE_BYTES', 2*len(JPEG)), \
                 patch('platform_services.edge_people.time.monotonic', return_value=0):
                for value in values:
                    self.assertEqual(edge_people.sample_bytes(self.installation,self.principal,value['id'],value['samples'][0]['id'])[0],JPEG)
            self.assertEqual(len(edge_people._sample_cache), 2)
            self.assertEqual(edge_people._sample_cache_size, 2*len(JPEG))
            with patch('platform_services.edge_people.time.monotonic', return_value=301):
                edge_people.sample_bytes(self.installation,self.principal,values[0]['id'],values[0]['samples'][0]['id'])
            self.assertEqual(len(edge_people._sample_cache), 1)
        finally:
            edge_people._sample_cache.clear(); edge_people._sample_cache_size = 0

    def test_upload_list_sample_and_agent_page_have_separate_private_shapes(self):
        value = observed()
        result = self.upload(value)
        self.assertEqual(result.status_code, 200, result.content)
        body = result.json()
        self.assertEqual(body['accepted'], [value['id']])
        canonical = body['people'][0]
        self.assertEqual(canonical['name'], 'Unknown-'+value['id'])
        self.assertFalse(canonical['named'])
        self.assertTrue(canonical['face_ready'])
        self.assertEqual(canonical['source_device_id'], str(self.device.pk))
        self.assertEqual(canonical['embeddings'], value['embeddings'])
        self.assertNotIn('jpeg_base64', json.dumps(body))
        listing = self.api('/people/', method='GET')
        self.assertEqual(listing.status_code, 200)
        person = listing.json()['people'][0]
        self.assertEqual(person['id'], value['id'])
        self.assertNotIn('embeddings', person)
        self.assertNotIn('jpeg_base64', json.dumps(person))
        self.assertEqual(listing['Cache-Control'], 'private, no-store')
        photo = self.api(f"/people/{value['id']}/samples/{value['samples'][0]['id']}/", method='GET')
        self.assertEqual(photo.status_code, 200)
        self.assertEqual(photo.content, JPEG)
        self.assertEqual(photo['Content-Type'], 'image/jpeg')
        self.assertEqual(photo['X-Content-SHA256'], hashlib.sha256(JPEG).hexdigest())
        self.assertEqual(photo['Cache-Control'], 'private, no-store')

    def test_idempotent_seen_updates_coalesce_and_preserve_samples(self):
        value = observed()
        self.assertEqual(self.upload(value).status_code, 200)
        record = DataRecord.objects.get(event_id=value['id'])
        original = deepcopy(record.data)
        value['last_seen'] = (timezone.now()+timedelta(minutes=1)).isoformat()
        value.pop('samples')
        self.assertEqual(self.upload(value).status_code, 200)
        record.refresh_from_db()
        self.assertEqual(record.data, original)
        self.assertEqual(DataRecord.objects.filter(dataset=record.dataset).count(), 1)
        with patch('platform_services.edge_people.timezone.now', return_value=timezone.now()+timedelta(hours=2)):
            result = edge_people.sync(self.credential, {'people': [value]})
        self.assertEqual(result['people'][0]['revision'], 2)
        record.refresh_from_db()
        self.assertEqual(len(record.data['samples']), 1)
        self.assertEqual(record.data['last_seen'], value['last_seen'])
        value['embeddings'] = [[number+1e-8 for number in original['embeddings'][0]]]
        self.assertEqual(self.upload(value).status_code, 200)
        record.refresh_from_db()
        self.assertEqual(record.data['embeddings'], original['embeddings'])

    def test_human_rename_is_idempotent_and_authoritative(self):
        value = observed()
        self.upload(value)
        path = '/people/'+value['id']+'/'
        rename = {'name': 'A known person', 'expected_revision': 1}
        result = self.api(path, rename, method='PATCH')
        self.assertEqual(result.status_code, 200, result.content)
        self.assertEqual(result.json()['person']['revision'], 2)
        self.assertTrue(result.json()['person']['named'])
        self.assertEqual(self.api(path, rename, method='PATCH').json()['person']['revision'], 2)
        self.assertEqual(self.api(path, {'name':'Different', 'expected_revision':1}, method='PATCH').status_code, 409)
        value['legacy_name'] = 'Stale migrated name'
        resynced = self.upload(value)
        self.assertEqual(resynced.status_code, 200)
        self.assertEqual(resynced.json()['people'][0]['name'], 'A known person')
        value['name'] = 'Device overwrite'
        self.assertEqual(self.upload(value).status_code, 400)
        self.assertNotIn('A known person', json.dumps(list(AuditEvent.objects.values('action','target','reason_code'))))

    def test_legacy_name_only_applies_to_first_creation_and_body_candidates_can_enrich(self):
        value = observed(images=False)
        value.update(legacy_name='Earlier human name', embeddings=[])
        created = self.upload(value).json()['people'][0]
        self.assertEqual(created['name'], 'Earlier human name')
        self.assertTrue(created['named'])
        self.assertFalse(created['face_ready'])
        value['embeddings'] = [[1.0]+[0.0]*127]
        value['samples'] = [sample()]
        value['legacy_name'] = 'Not a rename'
        enriched = self.upload(value).json()['people'][0]
        self.assertEqual(enriched['name'], 'Earlier human name')
        self.assertEqual(enriched['revision'], 2)
        self.assertTrue(enriched['face_ready'])

    def test_tenant_isolation_source_tags_and_write_permission(self):
        value = observed()
        self.upload(value)
        other_token = self.oauth(self.admin, self.other_app, self.admin_evidence)
        self.assertEqual(self.api('/people/', token=other_token, method='GET').json()['people'], [])
        photo = f"/people/{value['id']}/samples/{value['samples'][0]['id']}/"
        self.assertEqual(self.api(photo, token=other_token, method='GET').status_code, 404)
        self.assertEqual(self.api('/people/'+value['id']+'/', {'name':'Reader rename','expected_revision':1},
                                  token=self.reader_token, method='PATCH').status_code, 403)
        tag = PermissionTag.objects.create(organization=self.organization, slug='person-sensitive', name='Restricted')
        self.device.permission_tags.add(tag)
        self.assertEqual(self.api('/people/', token=self.reader_token, method='GET').json()['people'], [])
        self.assertEqual(self.api(photo, token=self.reader_token, method='GET').status_code, 403)

    def test_other_device_cannot_overwrite_uuid_and_revocation_blocks_sync(self):
        value = observed()
        self.upload(value)
        device, _, code = edge.create_enrollment(self.installation, self.principal, 'Other robot')
        _, _, token = edge.enroll(code, 'Other robot', '0.1.0', {})
        self.assertEqual(self.upload(value, token=token).status_code, 409)
        self.credential.active = False
        self.credential.save(update_fields=['active'])
        self.assertEqual(self.upload(value).status_code, 401)
        self.credential.active = True
        self.credential.save(update_fields=['active'])
        self.device.active = False
        self.device.save(update_fields=['active'])
        self.assertEqual(self.upload(value).status_code, 401)

    def test_sample_hash_dimensions_limits_and_embeddings_reject_atomically(self):
        value = observed()
        bad = []
        for key, content in (('sha256','0'*64), ('width',9), ('jpeg_base64','not base64')):
            item = deepcopy(value); item['samples'][0][key] = content; bad.append(item)
        too_large = deepcopy(value); too_large['samples'] = [sample(b'x'*(edge_people.MAX_JPEG+1))]; bad.append(too_large)
        huge = bytearray(JPEG); marker=huge.index(b'\xff\xc0'); huge[marker+7:marker+9]=(321).to_bytes(2,'big')
        wrong_size = deepcopy(value); wrong_size['samples'] = [sample(bytes(huge))]; bad.append(wrong_size)
        for vectors in ([[0.0]*128], [[2.0]+[0.0]*127], [[float('nan')]+[0.0]*127], [[1.0]*127], [[True]+[0.0]*127]):
            item=deepcopy(value);item['embeddings']=vectors;bad.append(item)
        future=deepcopy(value);future['last_seen']=(timezone.now()+timedelta(days=1)).isoformat();bad.append(future)
        for item in bad:
            with self.subTest(item=bad.index(item)):
                self.assertEqual(self.upload(item).status_code, 400)
        self.assertEqual(DataRecord.objects.count(), 0)
        request={'people':[observed() for _ in range(6)]}
        self.assertEqual(self.api('/agent/people/sync/', request, token=self.agent_token).status_code, 400)
        self.assertEqual(self.api('/agent/people/sync/', token=self.agent_token, raw=b' '*(edge_people.MAX_REQUEST+1)).status_code, 400)

    def test_samples_are_content_deduplicated_immutable_and_bounded(self):
        value=observed()
        self.upload(value)
        value['samples']=[sample(),sample()]
        self.assertEqual(self.upload(value).status_code, 200)
        record=DataRecord.objects.get(event_id=value['id'])
        self.assertEqual(len(record.data['samples']), 1)
        value['samples']=[sample()]
        self.assertEqual(self.upload(value).status_code, 200)
        original=record.data['samples'][0]
        replacement=sample(JPEG[:2]+b'\xff\xfe\x00\x03x'+JPEG[2:], original['id'])
        value['samples']=[replacement]
        self.assertEqual(self.upload(value).status_code, 409)
        record.refresh_from_db()
        self.assertEqual(record.data['samples'][0], original)

    def test_pagination_accepted_rows_and_tombstone_cache(self):
        values=[observed() for _ in range(3)]
        self.assertEqual(self.api('/agent/people/sync/', {'people':values}, token=self.agent_token).status_code, 200)
        first=self.api('/people/?limit=1', method='GET').json()
        second=self.api('/people/?limit=1&after='+str(first['next_cursor']), method='GET').json()
        self.assertNotEqual(first['people'][0]['id'],second['people'][0]['id'])
        path='/people/'+values[0]['id']+'/'
        deletion=self.api(path,{'expected_revision':1},method='DELETE')
        self.assertEqual(deletion.status_code,200)
        tombstone=deletion.json()['person']
        self.assertTrue(tombstone['deleted']);self.assertEqual(tombstone['samples'],[])
        self.assertEqual(self.api(path,{'expected_revision':1},method='DELETE').status_code,200)
        self.assertEqual(len(self.api('/people/',method='GET').json()['people']),2)
        cached=self.upload(values[0]).json()['people'][0]
        self.assertTrue(cached['deleted']);self.assertEqual(cached['embeddings'],[])
        # An accepted person is returned even if its primary-key page was passed.
        record=DataRecord.objects.get(event_id=values[2]['id'])
        result=self.api('/agent/people/sync/',{'people':[values[2]],'cursor':record.pk},token=self.agent_token).json()
        self.assertEqual(result['people'][0]['id'],values[2]['id'])
        for path in ('/people/?limit=51','/people/?after=-1','/people/?after=1&after=2'):
            self.assertEqual(self.api(path,method='GET').status_code,400)

    def test_registry_capacity_includes_tombstones_and_owner_is_immutable(self):
        value=observed()
        self.upload(value)
        record=DataRecord.objects.get(event_id=value['id'])
        template=record.data
        rows=[]
        for _ in range(edge_people.MAX_PEOPLE-1):
            identity=str(uuid4());data={**template,'id':identity,'deleted':True,'samples':[],'embeddings':[]}
            rows.append(DataRecord(dataset=record.dataset,event_id=identity,data=data))
        DataRecord.objects.bulk_create(rows)
        full=self.upload(observed())
        self.assertEqual(full.status_code,409)
        self.assertEqual(full.json()['error'],'people_registry_full')
        self.assertEqual(record.dataset.records.count(),500)
        for field,replacement in (('slug','renamed'),('schema',{}),('organization_id',self.other_org.pk)):
            dataset=Dataset.objects.get(pk=record.dataset_id)
            setattr(dataset,field,replacement)
            with self.assertRaises(ValidationError):dataset.save()
        self.assertEqual(Dataset.objects.get(pk=record.dataset_id).slug,edge_people.SLUG)

    def test_reserved_registry_blocks_generic_data_and_federation_access(self):
        value=observed()
        self.upload(value)
        dataset=Dataset.objects.get(slug=edge_people.SLUG)
        with self.assertRaises(PermissionDenied):publish(dataset,'bypass',{})
        package=MarketplacePackage.objects.create(slug='people-data-consumer',name='Data consumer',kind='application',description='Fixture data consumer',
            manifest={'image':'registry.example.test/app@sha256:'+'a'*64,'dependencies':['core-data'],
                      'capabilities':['data.read','data.write']})
        app=install_package(self.organization,package,['data.read','data.write'])
        credential,token=issue_workload_credential(app,'Test data consumer')
        response=self.client.get('/api/platform/v1/datasets/'+edge_people.SLUG+'/records/',
                                 HTTP_AUTHORIZATION='Bearer '+token,secure=True)
        self.assertEqual(response.status_code,403)
        pipeline=Pipeline.objects.create(organization=self.organization,slug='people-bypass',name='Bypass',dataset=dataset)
        response=self.client.post('/api/platform/v1/pipelines/people-bypass/events/',
            json.dumps({'event_id':'bypass','data':{}}),content_type='application/json',
            HTTP_AUTHORIZATION='Bearer '+token,secure=True)
        self.assertEqual(response.status_code,403)
        from core_fabric.models import FabricContract,FabricPeer
        from core_fabric.api import bridge
        peer=FabricPeer.objects.create(organization=self.organization,name='Peer',issuer='https://peer.example.test',
            remote_organization_id=uuid4(),inbound_installation=app,credential_file='/not-read')
        contract=FabricContract.objects.create(organization=self.organization,peer=peer,direction='export',name='Private export',
            dataset=dataset,purpose_code='testing',fields=['samples','embeddings'])
        principal=Principal(credential=credential,purpose='testing')
        request=SimpleNamespace(access_principal=principal,credential=credential,organization=self.organization,
                                headers={'X-Core-Fabric-Issuer':peer.issuer})
        # Even otherwise approved/capable export requests stop at the source access check.
        with patch('core_fabric.api.approved'),patch('core_fabric.api.capability'):
            with self.assertRaises(PermissionDenied):bridge(request,contract)
        with self.assertRaises(PermissionDenied):require_access(self.principal,pipeline,'workflow.execute')
        self.assertEqual(DataRecord.objects.filter(dataset=dataset).count(),1)

    def test_cross_device_reconciliation_keeps_uuid_alias_and_canonical_hash(self):
        first = observed()
        self.upload(first)
        other, _, code = edge.create_enrollment(self.installation, self.principal, 'Second robot')
        _, _, token = edge.enroll(code, 'Second robot', '0.1.0', {})
        incoming = observed()
        incoming['embeddings'] = first['embeddings']
        incoming['identity_hash'] = edge_people.identity_hash(incoming['id'])
        response = self.upload(incoming, token=token)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['accepted'], [incoming['id']])
        rows = {person['id']: person for person in response.json()['people']}
        self.assertTrue(rows[incoming['id']]['deleted'])
        self.assertEqual(rows[incoming['id']]['merged_into'], first['id'])
        self.assertEqual(rows[first['id']]['identity_hash'], edge_people.identity_hash(first['id']))
        self.assertEqual(rows[incoming['id']]['identity_hash'], rows[first['id']]['identity_hash'])
        self.assertEqual(set(rows[first['id']]['source_device_ids']), {str(self.device.pk), str(other.pk)})
        self.assertEqual(len(self.api('/people/', method='GET').json()['people']), 1)
        # A lost acknowledgment cannot recreate an alias or append its photo.
        self.assertEqual(self.upload(incoming, token=token).json()['accepted'], [incoming['id']])
        self.assertEqual(DataRecord.objects.count(), 2)
        target = DataRecord.objects.get(event_id=first['id'])
        self.assertEqual(len(target.data['samples']), 1)

    def test_hash_lookup_and_malformed_or_wrong_input_hash(self):
        value = observed()
        created = self.upload(value).json()['people'][0]
        key = created['identity_hash']
        renamed = self.api('/people/'+key+'/', {'name':'Known', 'expected_revision':1}, method='PATCH')
        self.assertEqual(renamed.status_code, 200, renamed.content)
        self.assertEqual(renamed.json()['person']['id'], value['id'])
        self.assertEqual(renamed.json()['person']['identity_hash'], key)
        value['identity_hash'] = '0'*64
        self.assertEqual(self.upload(value).status_code, 400)
        self.assertEqual(self.api('/people/not-an-identity/', {'expected_revision':1}, method='DELETE').status_code, 400)

    def test_unknown_matches_named_but_separate_named_records_never_merge(self):
        named = observed()
        named['legacy_name'] = 'First label'
        self.upload(named)
        unknown = observed()
        unknown['embeddings'] = named['embeddings']
        result = self.upload(unknown).json()
        rows = {person['id']: person for person in result['people']}
        self.assertEqual(rows[named['id']]['name'], 'First label')
        self.assertTrue(rows[unknown['id']]['deleted'])
        other_named = observed()
        other_named.update(embeddings=named['embeddings'], legacy_name='Separate label')
        self.assertEqual(self.upload(other_named).status_code, 200)
        people = self.api('/people/', method='GET').json()['people']
        self.assertEqual({person['name'] for person in people}, {'First label', 'Separate label'})

    def test_ambiguous_matching_defers_without_new_row_or_acknowledgement(self):
        first, second = observed(), observed()
        first.update(legacy_name='First', embeddings=[[1.] + [0.]*127])
        second.update(legacy_name='Second', embeddings=[[1.] + [0.]*127])
        self.upload(first); self.upload(second)
        unknown = observed()
        unknown['embeddings'] = first['embeddings']
        result = self.upload(unknown)
        self.assertEqual(result.status_code, 200, result.content)
        self.assertEqual(result.json()['accepted'], [])
        self.assertEqual(result.json()['deferred'], [{'id':unknown['id'], 'reason':'ambiguous_match'}])
        self.assertEqual(DataRecord.objects.count(), 2)

    def test_body_only_and_image_free_novel_entries_are_deferred(self):
        one, two = observed(), observed()
        one['embeddings'] = []; two['embeddings'] = []
        for value in (one, two, observed(images=False)):
            result = self.upload(value).json()
            self.assertEqual(result['accepted'], [])
            self.assertEqual(len(result['deferred']), 1)
        self.assertEqual(len(self.api('/people/', method='GET').json()['people']), 0)

    def test_all_contributor_permissions_protect_reconciled_identity(self):
        first = observed()
        self.upload(first)
        other, _, code = edge.create_enrollment(self.installation, self.principal, 'Restricted robot')
        _, _, token = edge.enroll(code, 'Restricted robot', '0.1.0', {})
        tag = PermissionTag.objects.create(organization=self.organization, slug='second-private', name='Private', allow_workloads=True)
        other.permission_tags.add(tag)
        incoming = observed(); incoming['embeddings'] = first['embeddings']
        response = self.upload(incoming, token=token)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.api('/people/', token=self.reader_token, method='GET').json()['people'], [])
        photo = '/people/'+first['id']+'/samples/'+first['samples'][0]['id']+'/'
        self.assertEqual(self.api(photo, token=self.reader_token, method='GET').status_code, 403)

    def test_cleanup_is_reviewed_idempotent_preserves_named_and_stops_replay(self):
        named, unknown = observed(), observed()
        named['legacy_name'] = 'Keep this person'
        self.upload(named); self.upload(unknown)
        before = deepcopy(DataRecord.objects.get(event_id=named['id']).data)
        plan = edge_people.plan_cleanup(self.installation, self.principal, [unknown['id']], clear_unknown=True)
        self.assertNotIn('Keep this person', json.dumps(plan))
        self.assertNotIn('jpeg_base64', json.dumps(plan))
        self.assertFalse(DataRecord.objects.get(event_id=unknown['id']).data['deleted'])
        result = edge_people.apply_cleanup(self.installation, self.principal, plan)
        self.assertEqual(result, {'merged':0, 'cleared':1, 'already_applied':False})
        self.assertTrue(edge_people.apply_cleanup(self.installation, self.principal, plan)['already_applied'])
        self.assertEqual(DataRecord.objects.get(event_id=named['id']).data, before)
        replay = self.upload(unknown).json()['people']
        erased = next(row for row in replay if row['id'] == unknown['id'])
        self.assertTrue(erased['deleted']); self.assertEqual(erased['samples'], []); self.assertEqual(erased['embeddings'], [])
        self.assertEqual(DataRecord.objects.count(), 2)

    def test_cleanup_rejects_concurrent_rename_changed_plan_and_wrong_tenant(self):
        unknown = observed(); self.upload(unknown)
        plan = edge_people.plan_cleanup(self.installation, self.principal, [unknown['id']])
        changed = deepcopy(plan); changed['actions'] = []
        with self.assertRaises(ValidationError): edge_people.apply_cleanup(self.installation, self.principal, changed)
        with self.assertRaises(PermissionDenied): edge_people.apply_cleanup(self.other_installation, self.principal, plan)
        self.api('/people/'+unknown['id']+'/', {'name':'Named meanwhile', 'expected_revision':1}, method='PATCH')
        with self.assertRaises(edge.Conflict): edge_people.apply_cleanup(self.installation, self.principal, plan)
        self.assertTrue(DataRecord.objects.get(event_id=unknown['id']).data['named'])

    def test_reconcile_only_plan_merges_unknown_without_clearing_other_people(self):
        first, second = observed(), observed()
        self.upload(first); self.upload(second)
        record = DataRecord.objects.get(event_id=second['id'])
        record.data['embeddings'] = first['embeddings']; record.save(update_fields=['data'])
        plan = edge_people.plan_cleanup(self.installation, self.principal, [first['id'], second['id']], clear_unknown=False)
        self.assertEqual(len(plan['actions']), 1)
        self.assertEqual(edge_people.apply_cleanup(self.installation, self.principal, plan)['merged'], 1)
        self.assertEqual(len(self.api('/people/', method='GET').json()['people']), 1)

    def test_inconsistent_vectors_do_not_create_or_poison_identity(self):
        value = observed()
        value['embeddings'] = [[1.] + [0.]*127, [0., 1.] + [0.]*126]
        result = self.upload(value).json()
        self.assertEqual(result['accepted'], [])
        self.assertEqual(result['deferred'], [{'id':value['id'], 'reason':'ambiguous_match'}])
        self.assertEqual(DataRecord.objects.count(), 0)

    def test_merged_alias_cannot_edit_canonical_using_stale_revision(self):
        first, second = observed(), observed()
        self.upload(first)
        second['embeddings'] = first['embeddings']
        self.upload(second)
        for key in (second['id'], edge_people.identity_hash(second['id'])):
            response = self.api('/people/'+key+'/', {'name':'Unexpected', 'expected_revision':2}, method='PATCH')
            self.assertEqual(response.status_code, 409)
        self.assertFalse(DataRecord.objects.get(event_id=first['id']).data['named'])

    def test_tombstone_and_canonical_are_included_after_their_cursor_page(self):
        first, second = observed(), observed()
        self.upload(first)
        original = DataRecord.objects.get(event_id=first['id'])
        second['embeddings'] = first['embeddings']
        response = self.api('/agent/people/sync/', {'people':[second], 'cursor':original.pk}, token=self.agent_token)
        self.assertEqual({item['id'] for item in response.json()['people']}, {first['id'], second['id']})

    def test_uncertain_similarity_does_not_create_duplicate(self):
        first = observed(); first['embeddings'] = [[1.] + [0.]*127]
        self.upload(first)
        incoming = observed(); incoming['embeddings'] = [[.49, math.sqrt(1-.49**2)] + [0.]*126]
        result = self.upload(incoming).json()
        self.assertEqual(result['accepted'], [])
        self.assertEqual(result['deferred'], [{'id':incoming['id'], 'reason':'ambiguous_match'}])
        self.assertEqual(DataRecord.objects.count(), 1)

    def test_known_face_without_new_image_can_reconcile(self):
        first = observed(); self.upload(first)
        incoming = observed(images=False); incoming['embeddings'] = first['embeddings']
        result = self.upload(incoming).json()
        self.assertEqual(result['accepted'], [incoming['id']])
        self.assertEqual(DataRecord.objects.filter(data__deleted=False).count(), 1)

    def test_legacy_named_import_is_preserved_without_reliable_face_features(self):
        value = observed(images=False)
        value.update(legacy_name='Preserved label', embeddings=[[1.] + [0.]*127, [0., 1.] + [0.]*126])
        response = self.upload(value)
        self.assertEqual(response.status_code, 200, response.content)
        person = response.json()['people'][0]
        self.assertTrue(person['named'])
        self.assertEqual(person['name'], 'Preserved label')
        self.assertEqual(response.json()['accepted'], [value['id']])

    def test_pull_page_includes_alias_target_from_an_earlier_page(self):
        first, alias = observed(), observed()
        self.upload(first)
        canonical = DataRecord.objects.get(event_id=first['id'])
        alias['embeddings'] = first['embeddings']
        self.upload(alias)
        response = self.api('/agent/people/sync/', {'people':[], 'cursor':canonical.pk}, token=self.agent_token)
        self.assertEqual(response.status_code, 200, response.content)
        people = {item['id']:item for item in response.json()['people']}
        self.assertEqual(set(people), {first['id'], alias['id']})
        self.assertEqual(people[alias['id']]['merged_into'], first['id'])
        self.assertFalse(people[first['id']]['deleted'])
        self.assertEqual(response.json()['accepted'], [])

    def test_alias_to_a_deleted_canonical_is_a_standalone_tombstone(self):
        first, alias = observed(), observed()
        self.upload(first)
        alias['embeddings'] = first['embeddings']
        self.upload(alias)
        canonical = DataRecord.objects.get(event_id=first['id'])
        deleted = self.api('/people/'+first['id']+'/',
            {'expected_revision':canonical.data['revision']}, method='DELETE')
        self.assertEqual(deleted.status_code, 200, deleted.content)
        for updates in ([], [alias]):
            response = self.api('/agent/people/sync/', {'people':updates, 'cursor':canonical.pk}, token=self.agent_token)
            self.assertEqual(response.status_code, 200, response.content)
            value = next(item for item in response.json()['people'] if item['id'] == alias['id'])
            self.assertTrue(value['deleted'])
            self.assertIsNone(value['merged_into'])
            self.assertEqual(value['identity_hash'], edge_people.identity_hash(alias['id']))
            self.assertEqual(value['samples'], [])
            self.assertEqual(value['embeddings'], [])
        # The API projection does not erase durable lineage in the stored alias.
        self.assertEqual(DataRecord.objects.get(event_id=alias['id']).data['merged_into'], first['id'])

    def test_agent_page_and_accepted_alias_closure_fit_existing_response_limit(self):
        now = timezone.now()
        canonical = [observed(images=False) for _ in range(50)]
        DataRecord.objects.bulk_create([DataRecord(dataset=edge_people.registry(self.installation, create=True),
            event_id=item['id'], data=edge_people.new_data(item,self.device,now)) for item in canonical])
        dataset = edge_people.registry(self.installation)
        cursor = dataset.records.order_by('-pk').first().pk
        aliases = []
        for original in canonical[:edge_people.AGENT_PAGE_SIZE]:
            item = observed(images=False)
            data = edge_people.new_data(item,self.device,now)
            data.update(deleted=True, embeddings=[], merged_into=original['id'],
                        identity_hash=edge_people.identity_hash(original['id']))
            aliases.append(DataRecord(dataset=dataset,event_id=item['id'],data=data))
        DataRecord.objects.bulk_create(aliases)
        updates = []
        for original in canonical[edge_people.AGENT_PAGE_SIZE:]:
            item = observed(images=False); item['embeddings'] = original['embeddings']; updates.append(item)
        response = self.api('/agent/people/sync/', {'people':updates,'cursor':cursor}, token=self.agent_token)
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual(len(body['people']), 100)
        self.assertLessEqual(len(body['people']), 105)
        self.assertEqual(len(body['accepted']), 5)
        self.assertTrue(body['has_more'])
        live = {item['id'] for item in body['people'] if not item['deleted']}
        self.assertTrue(all(item['merged_into'] in live for item in body['people'] if item['merged_into']))

    def person_record(self, value, name=None, **kwargs):
        if name is not None:
            value = {**value, 'legacy_name': name}
        result = self.upload(value, **kwargs)
        self.assertEqual(result.status_code, 200, result.content)
        return DataRecord.objects.get(event_id=value['id'])

    def human_merge(self, source, target, **kwargs):
        return self.api('/people/'+edge_people.identity_hash(source.data['id'])+'/merge/', {
            'target_id':edge_people.identity_hash(target.data['id']),
            'expected_revision':source.data['revision'],
            'target_expected_revision':target.data['revision'],
        }, **kwargs)

    def test_human_merge_keeps_selected_named_target_and_flattens_aliases(self):
        source_value, target_value, alias_value = observed(), observed(), observed()
        source = self.person_record(source_value, 'Older source')
        target = self.person_record(target_value, 'Chosen target')
        alias_value['embeddings'] = source_value['embeddings']
        alias = self.person_record(alias_value)
        source.refresh_from_db()
        self.assertEqual(alias.data['merged_into'], source.data['id'])
        old_target_revision = target.data['revision']
        response = self.human_merge(source, target)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response['Cache-Control'], 'private, no-store')
        self.assertEqual(response.json()['merged_person_id'], source.data['id'])
        person = response.json()['person']
        self.assertEqual((person['id'], person['identity_hash'], person['name'], person['named']),
            (target.data['id'], edge_people.identity_hash(target.data['id']), 'Chosen target', True))
        self.assertEqual(person['revision'], old_target_revision+1)
        for row in (source, alias):
            row.refresh_from_db()
            self.assertTrue(row.data['deleted'])
            self.assertEqual(row.data['merged_into'], target.data['id'])
            self.assertEqual(row.data['samples'], [])
            self.assertEqual(row.data['embeddings'], [])
        self.assertEqual(len(self.api('/people/', method='GET').json()['people']), 1)
        audit = AuditEvent.objects.get(action='edge.person_merged')
        self.assertEqual(audit.actor, self.admin)
        self.assertEqual(audit.target, source.data['id'])
        self.assertEqual(audit.reason_code, 'merged-into:'+target.data['id'])

    def test_human_merge_rejects_self_stale_deleted_and_alias_selections(self):
        source = self.person_record(observed(), 'Source')
        target = self.person_record(observed(), 'Target')
        self.assertEqual(self.human_merge(source, source).status_code, 400)
        stale = deepcopy(source)
        stale.data['revision'] -= 1
        self.assertEqual(self.human_merge(stale, target).status_code, 400)
        changed = deepcopy(target)
        changed.data['revision'] += 1
        self.assertEqual(self.human_merge(source, changed).status_code, 409)
        changed = deepcopy(source)
        changed.data['revision'] += 1
        self.assertEqual(self.human_merge(changed, target).status_code, 409)
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        target.refresh_from_db()
        self.assertEqual(self.human_merge(source, target).status_code, 409)
        fresh = self.person_record(observed(), 'Fresh')
        self.assertEqual(self.human_merge(fresh, source).status_code, 409)
        self.api('/people/'+target.data['id']+'/', {'expected_revision':target.data['revision']}, method='DELETE')
        target.refresh_from_db()
        self.assertEqual(self.human_merge(fresh, target).status_code, 409)
        fresh.refresh_from_db()
        self.assertFalse(fresh.data['deleted'])

    def test_human_merge_rejects_nonpositive_boolean_or_unknown_fields(self):
        source = self.person_record(observed(), 'Source')
        target = self.person_record(observed(), 'Target')
        payload = {'target_id':target.data['id'], 'expected_revision':source.data['revision'],
                   'target_expected_revision':target.data['revision']}
        for update in ({'expected_revision':True}, {'target_expected_revision':0},
                       {'target_id':[]}, {'manual_identity_confirmed':True}):
            response = self.api('/people/'+source.data['id']+'/merge/', {**payload, **update})
            self.assertEqual(response.status_code, 400, response.content)
        self.assertEqual(self.api('/people/'+source.data['id']+'/merge/', payload, method='GET').status_code, 405)

    def test_human_merge_requires_manage_on_all_sources_and_same_installation(self):
        source = self.person_record(observed(), 'Source')
        target = self.person_record(observed(), 'Target')
        before = {row.pk:deepcopy(row.data) for row in (source, target)}
        self.assertEqual(self.human_merge(source, target, token=self.reader_token).status_code, 403)
        self.assertEqual({row.pk:row.data for row in DataRecord.objects.filter(pk__in=before)}, before)
        other_token = self.oauth(self.admin, self.other_app, self.admin_evidence)
        self.assertEqual(self.human_merge(source, target, token=other_token).status_code, 404)
        other_device, _, code = edge.create_enrollment(self.installation, self.principal, 'Private source')
        _, _, token = edge.enroll(code, 'Private source', '0.1.0', {})
        self.person_record(observed(), 'Private', token=token)
        source.data['source_device_ids'] = [str(self.device.pk), str(other_device.pk)]
        source.save(update_fields=['data'])
        reader_role = self.reader_member.roles.get(slug='robot-reader')
        reader_role.permissions.add(self.installation.service.permissions.get(codename='device-manage'))
        tag = PermissionTag.objects.create(organization=self.organization, slug='private-merge-source',
                                          name='Private merge source', allow_workloads=True)
        other_device.permission_tags.add(tag)
        before = {row.pk:deepcopy(row.data) for row in (source, target)}
        self.assertEqual(self.human_merge(source, target, token=self.reader_token).status_code, 403)
        self.assertEqual(self.human_merge(target, source, token=self.reader_token).status_code, 403)
        self.assertEqual({row.pk:row.data for row in DataRecord.objects.filter(pk__in=before)}, before)
        self.admin.memberships.get(organization=self.organization).access_tags.add(tag)
        with patch('platform_services.edge_people.MAX_SOURCES', 1):
            self.assertEqual(self.human_merge(source, target).status_code, 409)
        self.assertEqual({row.pk:row.data for row in DataRecord.objects.filter(pk__in=before)}, before)
        with patch('platform_services.edge_people.edge.authorize', wraps=edge.authorize) as authorize:
            self.assertEqual(self.human_merge(source, target).status_code, 200)
        managed_devices = {str(call.kwargs['resource'].pk) for call in authorize.call_args_list
                           if len(call.args)>2 and call.args[2]=='device-manage' and 'resource' in call.kwargs}
        self.assertEqual(managed_devices, {str(self.device.pk), str(other_device.pk)})

    def test_human_merge_refuses_embedding_model_mismatch_without_partial_writes(self):
        source = self.person_record(observed(), 'Source')
        target = self.person_record(observed(), 'Target')
        source.data['embedding_model'] = 'other-model'; source.save(update_fields=['data'])
        before = {row.pk:deepcopy(row.data) for row in (source, target)}
        self.assertEqual(self.human_merge(source, target).status_code, 409)
        self.assertEqual({row.pk:row.data for row in DataRecord.objects.filter(pk__in=before)}, before)

    def test_human_merge_preserves_time_and_face_photo_over_legacy_body_sample(self):
        legacy = observed(); legacy['embeddings'] = []
        target = self.person_record(legacy, 'Person')
        face = observed(); face['first_seen'] = (timezone.now()-timedelta(days=2)).isoformat()
        face['last_seen'] = (timezone.now()+timedelta(minutes=1)).isoformat()
        source = self.person_record(face)
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        target.refresh_from_db()
        self.assertEqual(target.data['samples'], face['samples'])
        self.assertEqual(target.data['embeddings'], face['embeddings'])
        self.assertEqual(target.data['first_seen'], face['first_seen'])
        self.assertEqual(target.data['last_seen'], face['last_seen'])
        self.assertTrue(target.data['manual_identity_confirmed'])

    def test_human_confirmed_appearances_match_without_relaxing_automatic_candidates(self):
        original = observed(); original['embeddings'] = [[1.] + [0.]*127]
        target = self.person_record(original, 'Person')
        appearance = observed(); appearance['embeddings'] = [[0., 1.] + [0.]*126]
        source = self.person_record(appearance)
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        target.refresh_from_db()
        self.assertFalse(edge_people.coherent(target.data['embeddings']))
        seen = observed(); seen['embeddings'] = appearance['embeddings']
        response = self.upload(seen)
        self.assertEqual(response.status_code, 200, response.content)
        seen_record = DataRecord.objects.get(event_id=seen['id'])
        self.assertEqual(seen_record.data['merged_into'], target.data['id'])
        forged = observed(); forged['manual_identity_confirmed'] = True
        self.assertEqual(self.upload(forged).status_code, 400)
        inconsistent = observed(); inconsistent['embeddings'] = original['embeddings'] + appearance['embeddings']
        self.assertEqual(self.upload(inconsistent).json()['deferred'],
                         [{'id':inconsistent['id'], 'reason':'ambiguous_match'}])
        self.assertFalse(DataRecord.objects.filter(event_id=inconsistent['id']).exists())

    def test_manually_merged_unknown_keeps_its_selected_identity_during_sync(self):
        one, two = observed(), observed()
        one['embeddings'] = [[1.] + [0.]*127]
        two['embeddings'] = [[0., 1.] + [0.]*126]
        target = self.person_record(one)
        source = self.person_record(two)
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        other = observed(); other.update(embeddings=one['embeddings'], legacy_name='Separate human label')
        self.assertEqual(self.upload(other).status_code, 200)
        replay = self.upload(one)
        self.assertEqual(replay.status_code, 200, replay.content)
        target.refresh_from_db()
        self.assertFalse(target.data['deleted'])
        self.assertFalse(target.data['named'])
        self.assertTrue(target.data['manual_identity_confirmed'])

    def test_older_ordinary_identity_cannot_replace_a_manually_selected_target(self):
        earlier = observed(); earlier['embeddings'] = [[0., 0., 1.] + [0.]*125]
        older_record = self.person_record(earlier)
        source_value = observed(); source_value['embeddings'] = [[0., 1.] + [0.]*126]
        source = self.person_record(source_value)
        chosen = observed(); chosen['embeddings'] = [[1.] + [0.]*127]
        target = self.person_record(chosen)
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        target.refresh_from_db()
        prototypes = deepcopy(target.data['embeddings'])
        earlier['embeddings'] = chosen['embeddings']
        self.assertEqual(self.upload(earlier).status_code, 200)
        target.refresh_from_db(); older_record.refresh_from_db()
        self.assertFalse(target.data['deleted'])
        self.assertTrue(target.data['manual_identity_confirmed'])
        self.assertEqual(target.data['embeddings'], prototypes)
        self.assertEqual(older_record.data['merged_into'], chosen['id'])

    def test_confirmed_roots_require_explicit_merge_and_cleanup_defers(self):
        source, target = self.person_record(observed()), self.person_record(observed())
        self.assertEqual(self.human_merge(source, target).status_code, 200)
        target.refresh_from_db()
        other = self.person_record(observed())
        # Independently reviewed roots can later carry overlapping appearances.
        other.data.update(manual_identity_confirmed=True,
                          embeddings=deepcopy(target.data['embeddings']))
        other.save(update_fields=['data'])
        for named in (False, True):
            other.data['named'] = named
            other.save(update_fields=['data'])
            before = {row.pk:deepcopy(row.data) for row in (target, other)}
            with self.assertRaises(edge.Conflict):
                edge_people.merge_records(edge_people.registry(self.installation), target, other, timezone.now())
            self.assertEqual({row.pk:row.data for row in DataRecord.objects.filter(pk__in=before)}, before)
        other.data['named'] = False
        other.save(update_fields=['data'])
        plan = edge_people.plan_cleanup(self.installation, self.principal, [target.event_id], clear_unknown=False)
        self.assertEqual(plan['actions'], [])
        self.assertEqual(plan['deferred'], [{'id':target.event_id, 'reason':'ambiguous_match'}])
        repeated = observed(other.event_id); repeated['embeddings'] = other.data['embeddings']
        self.assertEqual(self.upload(repeated).status_code, 200)
        other.refresh_from_db()
        self.assertFalse(other.data['deleted'])
        self.assertTrue(other.data['manual_identity_confirmed'])

    def test_human_merge_keeps_prototype_and_image_bounds_and_stops_stale_replay(self):
        target = self.person_record(observed(), 'Person')
        anchor = target.data['embeddings'][0]
        first_picture = target.data['samples'][0]
        merged = []
        for index in range(1, 6):
            value = observed(); value['embeddings'] = [[0.]*index+[1.]+[0.]*(127-index)]
            source = self.person_record(value, 'Source '+str(index))
            self.assertEqual(self.human_merge(source, target).status_code, 200)
            target.refresh_from_db(); merged.append(value)
            self.assertIn(value['embeddings'][0], target.data['embeddings'])
        self.assertLessEqual(len(target.data['embeddings']), 3)
        self.assertEqual(target.data['embeddings'][0], anchor)
        self.assertEqual(target.data['samples'], [first_picture])
        for value in merged:
            response = self.upload(value)
            self.assertEqual(response.status_code, 200, response.content)
            self.assertTrue(DataRecord.objects.get(event_id=value['id']).data['deleted'])
        response = self.api('/agent/people/sync/', {'people':[], 'cursor':target.pk}, token=self.agent_token)
        page = response.json()['people']; live = {p['id'] for p in page if not p['deleted']}
        self.assertIn(target.data['id'], live)
        self.assertTrue(all(p['merged_into'] in live for p in page if p['merged_into']))
