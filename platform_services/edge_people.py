"""Bounded, tenant-local robot people registry. Never logs biometric payloads."""
import base64
from collections import OrderedDict
from copy import deepcopy
from datetime import timedelta, timezone as datetime_timezone
import hashlib
import json
import math
import re
import threading
import time
from uuid import UUID

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from identity.models import AuditEvent, Organization
from identity.policy_evaluation import policy_evaluation
from . import edge
from .edge_models import EdgeDevice
from .models import DataRecord, Dataset

SLUG = 'nce-robotics-people'
MARKER = 'robotics-people-v1'
MAX_PEOPLE = 500  # Includes tombstones: deletion cannot create unbounded history.
MAX_SAMPLES = 1
MAX_UPLOAD_SAMPLES = 3  # Older agents may still send their bounded three-image cache.
MAX_EMBEDDINGS = 3
MAX_SOURCES = 32
MATCH_THRESHOLD = .5
MATCH_MARGIN = .1
NOVELTY_FLOOR = .35
MAX_JPEG = 32 * 1024
MAX_SIDE = 320
MAX_UPDATES = 5
PAGE_SIZE = 50
AGENT_PAGE_SIZE = 45  # Page + five accepted aliases + their roots stays below 105.
MAX_REQUEST = 1024 * 1024
SEEN_INTERVAL = timedelta(hours=1)
SAMPLE_CACHE_BYTES = 8 * 1024 * 1024
SAMPLE_CACHE_ENTRIES = 256
SAMPLE_CACHE_SECONDS = 300
_sample_cache = OrderedDict()
_sample_cache_lock = threading.Lock()
_sample_cache_size = 0


class RegistryFull(edge.Conflict):
    pass


def request_body(request, limit=MAX_REQUEST):
    if request.content_type != 'application/json':
        raise ValidationError('Use an application/json body.')
    try:
        if int(request.META.get('CONTENT_LENGTH') or 0) > limit:
            raise ValidationError('Request exceeds the registry size limit.')
        raw = request.read(limit + 1)
        if len(raw) > limit:
            raise ValidationError('Request exceeds the registry size limit.')
        def pairs(rows):
            value = {}
            for key, item in rows:
                if key in value:
                    raise ValueError('Duplicate key')
                value[key] = item
            return value
        def constant(_):
            raise ValueError('Non-finite JSON')
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ValidationError('Use a valid JSON object.') from None
    if not isinstance(value, dict):
        raise ValidationError('Use a JSON object.')
    return value


def fields(value, allowed, required=()):
    if not isinstance(value, dict) or set(value) - set(allowed) or set(required) - set(value):
        raise ValidationError('Unexpected or missing registry fields.')


def identifier(value):
    if not isinstance(value, str):
        raise ValidationError('Use a UUID identifier.')
    try:
        return str(UUID(value))
    except ValueError:
        raise ValidationError('Use a UUID identifier.') from None


def identity_hash(person_id):
    return hashlib.sha256(('nce-face-identity-v1:' + identifier(str(person_id))).encode()).hexdigest()


def source_ids(data):
    return sorted(set(data.get('source_device_ids', []) + [data['source_device_id']]))


def canonical_values(data):
    """Upgrade older JSON records without changing their public UUID or name."""
    result = deepcopy(data)
    target = result.get('merged_into') or result['id']
    result.update(identity_hash=identity_hash(target), merged_into=result.get('merged_into'),
                  source_device_ids=source_ids(result))
    result['samples'] = result['samples'][:MAX_SAMPLES]
    return result


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValidationError('Use an ISO timestamp with a timezone.')
    parsed = parse_datetime(value)
    if parsed is None or timezone.is_naive(parsed):
        raise ValidationError('Use an ISO timestamp with a timezone.')
    if parsed > timezone.now() + timedelta(minutes=5):
        raise ValidationError('Observation timestamp is too far in the future.')
    return parsed.astimezone(datetime_timezone.utc).isoformat()


def name_value(value):
    if (not isinstance(value, str) or not 1 <= len(value.strip()) <= 80
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ValidationError('Use a name of 1–80 characters without control characters.')
    return value.strip()


def cursor_value(value):
    if value in (None, ''):
        return 0
    if isinstance(value, bool) or not re.fullmatch(r'[0-9]{1,19}', str(value)):
        raise ValidationError('Use a nonnegative registry cursor.')
    result = int(value)
    if result > 2**63 - 1:
        raise ValidationError('Registry cursor exceeds the supported range.')
    return result


def jpeg_dimensions(data):
    """Read bounded JPEG framing without decoding pixels or accepting other formats."""
    if not data.startswith(b'\xff\xd8') or not data.endswith(b'\xff\xd9'):
        raise ValidationError('Sample must be a complete JPEG.')
    offset, dimensions = 2, None
    while offset < len(data) - 2:
        if data[offset] != 255:
            raise ValidationError('Invalid JPEG framing.')
        while offset < len(data) and data[offset] == 255:
            offset += 1
        if offset >= len(data):
            break
        marker = data[offset]
        offset += 1
        if marker in (0, 0xd8, 0xd9) or 0xd0 <= marker <= 0xd7:
            raise ValidationError('Invalid JPEG marker.')
        if offset + 2 > len(data):
            break
        size = int.from_bytes(data[offset:offset+2], 'big')
        if size < 2 or offset + size > len(data):
            raise ValidationError('Invalid JPEG segment size.')
        if marker in (0xc0, 0xc1, 0xc2):
            segment = data[offset+2:offset+size]
            if len(segment) < 6 or segment[0] != 8 or segment[5] not in (1, 3):
                raise ValidationError('Unsupported JPEG sample.')
            if len(segment) != 6 + 3 * segment[5] or dimensions is not None:
                raise ValidationError('Invalid JPEG dimensions.')
            height, width = int.from_bytes(segment[1:3], 'big'), int.from_bytes(segment[3:5], 'big')
            if not 1 <= width <= MAX_SIDE or not 1 <= height <= MAX_SIDE:
                raise ValidationError('Sample dimensions exceed 320 pixels.')
            dimensions = (width, height)
        if marker == 0xda:
            if dimensions is None or offset + size >= len(data) - 2:
                raise ValidationError('JPEG sample has no scan or dimensions.')
            return dimensions
        offset += size
    raise ValidationError('JPEG sample has no complete image header.')


def sample_value(value):
    fields(value, {'id', 'jpeg_base64', 'sha256', 'width', 'height'},
           {'id', 'jpeg_base64', 'sha256', 'width', 'height'})
    sample_id = identifier(value['id'])
    encoded, digest = value['jpeg_base64'], value['sha256']
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_JPEG + 2) // 3):
        raise ValidationError('JPEG sample exceeds 32 KiB.')
    if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValidationError('Use a lowercase SHA-256 digest.')
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise ValidationError('Invalid JPEG encoding.') from None
    if not 1 <= len(data) <= MAX_JPEG or hashlib.sha256(data).hexdigest() != digest:
        raise ValidationError('JPEG size or digest did not match.')
    dimensions = jpeg_dimensions(data)
    if any(type(value[key]) is not int for key in ('width', 'height')) or dimensions != (value['width'], value['height']):
        raise ValidationError('JPEG dimensions did not match.')
    return {'id': sample_id, 'sha256': digest, 'width': dimensions[0], 'height': dimensions[1],
            'jpeg_base64': base64.b64encode(data).decode()}


def person_update(value):
    fields(value, {'id', 'first_seen', 'last_seen', 'samples', 'embeddings', 'embedding_model', 'legacy_name', 'identity_hash'},
           {'id', 'first_seen', 'last_seen', 'embeddings', 'embedding_model'})
    person_id = identifier(value['id'])
    if 'identity_hash' in value and value['identity_hash'] != identity_hash(person_id):
        raise ValidationError('Identity hash does not match the submitted person UUID.')
    first, last = timestamp(value['first_seen']), timestamp(value['last_seen'])
    if parse_datetime(first) > parse_datetime(last):
        raise ValidationError('First seen cannot follow last seen.')
    if value['embedding_model'] != 'sface-v1':
        raise ValidationError('Unsupported embedding model.')
    samples = value.get('samples', [])
    vectors = value['embeddings']
    if not isinstance(samples, list) or len(samples) > MAX_UPLOAD_SAMPLES:
        raise ValidationError('Use at most three samples per person.')
    samples = [sample_value(sample) for sample in samples]
    if len({sample['id'] for sample in samples}) != len(samples):
        raise ValidationError('Duplicate sample identifier.')
    if not isinstance(vectors, list) or len(vectors) > MAX_EMBEDDINGS:
        raise ValidationError('Use at most three embeddings per person.')
    for vector in vectors:
        if (not isinstance(vector, list) or len(vector) != 128
                or any(type(x) not in (int, float) or not math.isfinite(x) or abs(x) > 1e6 for x in vector)):
            raise ValidationError('Use finite 128-value embeddings.')
        if not .98 <= sum(x*x for x in vector) <= 1.02:
            raise ValidationError('Embeddings must have nonzero unit length.')
    result = {'id': person_id, 'first_seen': first, 'last_seen': last, 'samples': samples,
              'embeddings': vectors, 'embedding_model': 'sface-v1'}
    if 'legacy_name' in value:
        result['legacy_name'] = name_value(value['legacy_name'])
    return result


def registry(installation, *, create=False, lock=False):
    if create:
        # Serialize first creation and the organization-wide 500-record cap.
        Organization.objects.select_for_update().get(pk=installation.organization_id)
    rows = Dataset.objects.filter(organization_id=installation.organization_id, slug=SLUG)
    if lock:
        rows = rows.select_for_update()
    dataset = rows.first()
    schema = {'type': 'object', 'x-nce-managed': MARKER, 'x-nce-installation-id': str(installation.pk)}
    if dataset is None and create:
        dataset = Dataset.objects.create(organization_id=installation.organization_id,
            slug=SLUG, name='NCE Robotics people (private managed state)', schema=schema)
    if dataset is not None and (not dataset.active or dataset.data_class != 'operational' or dataset.schema != schema):
        raise edge.Conflict('The reserved people registry has incompatible ownership or configuration.')
    return dataset


def person_values(data, *, agent=False):
    value = {key: data[key] for key in ('id', 'name', 'revision', 'first_seen', 'last_seen',
                                      'last_synced_at', 'source_device_id', 'named', 'deleted')}
    value.update(identity_hash=identity_hash(data.get('merged_into') or data['id']),
                 merged_into=data.get('merged_into'), source_device_ids=source_ids(data))
    value['samples'] = [{key: sample[key] for key in ('id', 'sha256', 'width', 'height')}
                        for sample in data['samples'][:MAX_SAMPLES]]
    value['face_ready'] = bool(data['embeddings'])
    if agent:
        value.update(embeddings=deepcopy(data['embeddings']), embedding_model=data['embedding_model'])
    return value


def authorize_record(installation, principal, record, permission='device-read', *, devices=None):
    if record.data.get('installation_id') != str(installation.pk):
        raise PermissionDenied
    for source_id in source_ids(record.data):
        source = (devices.get(source_id) if devices is not None else
                  EdgeDevice.objects.select_related('installation__organization', 'installation__service',
                      'installation__package', 'environment__boundary_tag').filter(pk=source_id, installation=installation).first())
        if source is None:
            raise PermissionDenied
        edge.authorize(principal, installation, permission, resource=source)


def _human_rows(rows, dataset):
    """Project only public metadata, never transfer stored JPEGs/vectors from SQL."""
    names = ('id', 'name', 'revision', 'first_seen', 'last_seen', 'last_synced_at',
             'source_device_id', 'source_device_ids', 'installation_id', 'named', 'deleted', 'merged_into')
    samples = ('id', 'sha256', 'width', 'height')
    selected = ['pk', 'event_id', *('data__' + name for name in names),
                *('data__samples__0__' + name for name in samples), 'data__embeddings__0__0']
    for value in rows.values(*selected):
        data = {name: value['data__' + name] for name in names}
        if data['source_device_ids'] is None: data.pop('source_device_ids')
        data['samples'] = ([{name: value['data__samples__0__' + name] for name in samples}]
                           if value['data__samples__0__id'] is not None else [])
        data['embeddings'] = [True] if value['data__embeddings__0__0'] is not None else []
        yield DataRecord(pk=value['pk'], dataset=dataset, event_id=value['event_id'], data=data)


@policy_evaluation()
def list_people(installation, principal, after=None, limit=PAGE_SIZE):
    edge.authorize(principal, installation)
    after = cursor_value(after)
    if type(limit) is not int or not 1 <= limit <= PAGE_SIZE:
        raise ValidationError('Use a page limit from 1 to 50.')
    dataset = registry(installation)
    if dataset is None:
        return {'people': [], 'next_cursor': None, 'limit': limit, 'max_limit': PAGE_SIZE}
    rows = list(_human_rows(dataset.records.filter(pk__gt=after).order_by('pk')[:limit+1], dataset))
    sources = {source for row in rows[:limit] if not row.data['deleted'] for source in source_ids(row.data)}
    devices = {str(device.pk): device for device in EdgeDevice.objects.filter(pk__in=sources, installation=installation)
        .select_related('installation__organization', 'installation__service', 'installation__package', 'environment__boundary_tag')}
    people = []
    for row in rows[:limit]:
        if row.data['deleted']:
            continue
        try:
            authorize_record(installation, principal, row, devices=devices)
        except PermissionDenied:
            continue
        people.append(person_values(row.data))
    return {'people': people, 'next_cursor': rows[limit-1].pk if len(rows) > limit else None,
            'limit': limit, 'max_limit': PAGE_SIZE}


def record_for(installation, person_id, *, lock=False, allow_alias=True, metadata_only=False):
    dataset = registry(installation, lock=lock)
    rows = DataRecord.objects.filter(dataset=dataset, event_id=str(person_id)) if dataset else DataRecord.objects.none()
    if lock:
        rows = rows.select_for_update()
    key = str(person_id)
    if re.fullmatch('[0-9a-f]{64}', key):
        # At most 500 rows; keep the existing indexed UUID key and compatibility
        # aliases rather than changing the shared DataRecord table.
        found = next((pk for pk, stored_id in (dataset.records.values_list('pk', 'data__id') if dataset else [])
                      if identity_hash(stored_id) == key), None)
        rows = DataRecord.objects.filter(dataset=dataset, pk=found) if found is not None else DataRecord.objects.none()
        if lock: rows = rows.select_for_update()
    else:
        key = identifier(key)
        rows = DataRecord.objects.filter(dataset=dataset, event_id=key) if dataset else DataRecord.objects.none()
        if lock:
            rows = rows.select_for_update()
    record = next(_human_rows(rows[:1], dataset), None) if metadata_only else rows.first()
    if record is None:
        raise Http404
    if record.data.get('merged_into'):
        if not allow_alias:
            raise edge.Conflict('Person was merged; refresh its canonical identity before editing.')
        rows = DataRecord.objects.filter(dataset=dataset, event_id=record.data['merged_into'])
        if lock: rows = rows.select_for_update()
        record = next(_human_rows(rows[:1], dataset), None) if metadata_only else rows.first()
        if record is None or record.data.get('merged_into'):
            raise edge.Conflict('Canonical identity is unavailable.')
    return record


@policy_evaluation()
def sample_metadata(installation, principal, person_id, sample_id):
    record = record_for(installation, person_id, metadata_only=True)
    authorize_record(installation, principal, record)
    if record.data['deleted']:
        raise Http404
    sample = next((item for item in record.data['samples'][:MAX_SAMPLES] if item['id'] == str(sample_id)), None)
    if sample is None:
        raise Http404
    return record, sample


def _sample_content(installation, record, sample):
    global _sample_cache_size
    key = (str(installation.pk), record.pk, sample['id'], sample['sha256'])
    now = time.monotonic()
    with _sample_cache_lock:
        for expired in [key for key, value in _sample_cache.items() if value[0] <= now]:
            _sample_cache_size -= len(_sample_cache.pop(expired)[1])
        found = _sample_cache.get(key)
        if found is not None:
            _sample_cache.move_to_end(key)
            return found[1]
    encoded = DataRecord.objects.filter(pk=record.pk, dataset_id=record.dataset_id,
        data__deleted=False, data__samples__0__id=sample['id'], data__samples__0__sha256=sample['sha256'])
    raw = encoded.values_list('data__samples__0__jpeg_base64', flat=True).first()
    if raw is None: raise Http404
    try: content = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError): raise ValidationError('Stored sample encoding is invalid.') from None
    if not 1 <= len(content) <= MAX_JPEG or hashlib.sha256(content).hexdigest() != sample['sha256']:
        raise ValidationError('Stored sample integrity check failed.')
    with _sample_cache_lock:
        prior = _sample_cache.pop(key, None)
        if prior is not None: _sample_cache_size -= len(prior[1])
        _sample_cache[key] = (now + SAMPLE_CACHE_SECONDS, content)
        _sample_cache_size += len(content)
        while _sample_cache_size > SAMPLE_CACHE_BYTES or len(_sample_cache) > SAMPLE_CACHE_ENTRIES:
            _sample_cache_size -= len(_sample_cache.popitem(last=False)[1][1])
    return content


def sample_bytes(installation, principal, person_id, sample_id):
    record, sample = sample_metadata(installation, principal, person_id, sample_id)
    return _sample_content(installation, record, sample), sample['sha256']


@transaction.atomic
def rename(installation, principal, person_id, value):
    fields(value, {'name', 'expected_revision'}, {'name', 'expected_revision'})
    name = name_value(value['name'])
    expected = value['expected_revision']
    if type(expected) is not int or expected < 1:
        raise ValidationError('Use a positive expected revision.')
    record = record_for(installation, person_id, lock=True, allow_alias=False)
    authorize_record(installation, principal, record, 'device-manage')
    data = deepcopy(record.data)
    if data['deleted']:
        raise edge.Conflict('This person has been deleted.')
    if data['named'] and data['name'] == name:
        return person_values(data)
    if data['revision'] != expected:
        raise edge.Conflict('Person revision changed; refresh before renaming.')
    data.update(name=name, named=True, revision=data['revision']+1)
    record.data = data
    record.save(update_fields=['data'])
    edge.audit(installation, 'edge.person_renamed', principal=principal, target=person_id)
    return person_values(data)


def manual_prototypes(original, incoming):
    """Keep a bounded, diverse set of appearances explicitly joined by a person."""
    unique = []
    for vector in [*original, *incoming]:
        if not any(cosine(vector, stored) >= .95 for stored in unique):
            unique.append(vector)
    if not unique:
        return []
    # Retain the target's first anchor, then cover the most different confirmed
    # appearances. A human merge can legitimately join dissimilar face poses.
    selected = [unique.pop(0)]
    novel_incoming = [vector for vector in incoming
                      if not any(cosine(vector, stored) >= .95 for stored in original)]
    if original and novel_incoming:
        # The confirmation must teach at least one new source appearance even
        # when the target already occupies all three prototype slots.
        newest = min(novel_incoming, key=lambda vector: cosine(vector, selected[0]))
        selected.append(newest)
        unique = [vector for vector in unique if cosine(vector, newest) < .95]
    while unique and len(selected) < MAX_EMBEDDINGS:
        index = min(range(len(unique)), key=lambda i: max(cosine(unique[i], old) for old in selected))
        selected.append(unique.pop(index))
    return selected


@transaction.atomic
def merge_person(installation, principal, person_id, value):
    fields(value, {'target_id', 'expected_revision', 'target_expected_revision'},
           {'target_id', 'expected_revision', 'target_expected_revision'})
    if (not isinstance(value['target_id'], str)
            or any(type(value[key]) is not int or value[key] < 1
                   for key in ('expected_revision', 'target_expected_revision'))):
        raise ValidationError('Use a target identity and positive expected revisions.')
    dataset = registry(installation, lock=True)
    source = record_for(installation, person_id, lock=True, allow_alias=False)
    target = record_for(installation, value['target_id'], lock=True, allow_alias=False)
    authorize_record(installation, principal, source, 'device-manage')
    authorize_record(installation, principal, target, 'device-manage')
    if source.pk == target.pk:
        raise ValidationError('Choose a different person to merge into.')
    if source.data['deleted'] or target.data['deleted']:
        raise edge.Conflict('A selected person was deleted; refresh before merging.')
    if (source.data['revision'] != value['expected_revision']
            or target.data['revision'] != value['target_expected_revision']):
        raise edge.Conflict('A selected person changed; refresh before merging.')
    if source.data['embedding_model'] != target.data['embedding_model'] or target.data['embedding_model'] != 'sface-v1':
        raise edge.Conflict('The selected face models differ.')
    aliases = list(dataset.records.filter(data__merged_into=source.data['id']))
    for alias in aliases:
        authorize_record(installation, principal, alias, 'device-manage')
    now = timezone.now()
    data = merge_data(target.data, source.data, source_ids(source.data), now)
    if not target.data['embeddings'] and source.data['embeddings']:
        # Prefer an actual face example over a preserved legacy body-only photo.
        data['samples'] = deepcopy(source.data['samples'][:MAX_SAMPLES])
    data['embeddings'] = manual_prototypes(target.data['embeddings'], source.data['embeddings'])
    data['manual_identity_confirmed'] = True
    data['last_seen'] = max(parse_datetime(target.data['last_seen']),
                            parse_datetime(source.data['last_seen'])).isoformat()
    data['last_synced_at'] = now.isoformat()
    data['revision'] = target.data['revision'] + 1
    target.data = data
    target.save(update_fields=['data'])
    tombstone(source, merged_into=target.data['id'])
    for alias in aliases:
        tombstone(alias, merged_into=target.data['id'])
    edge.audit(installation, 'edge.person_merged', principal=principal,
               target=source.data['id'], reason='merged-into:' + target.data['id'])
    return {'person': person_values(target.data), 'merged_person_id': source.data['id']}


@transaction.atomic
def delete(installation, principal, person_id, value):
    fields(value, {'expected_revision'}, {'expected_revision'})
    if type(value['expected_revision']) is not int or value['expected_revision'] < 1:
        raise ValidationError('Use a positive expected revision.')
    record = record_for(installation, person_id, lock=True, allow_alias=False)
    authorize_record(installation, principal, record, 'device-manage')
    data = deepcopy(record.data)
    if data['deleted']:
        return person_values(data)
    if data['revision'] != value['expected_revision']:
        raise edge.Conflict('Person revision changed; refresh before deleting.')
    data.update(deleted=True, named=False, name='Unknown-'+data['id'], samples=[], embeddings=[], merged_into=None,
                revision=data['revision']+1)
    record.data = data
    record.save(update_fields=['data'])
    edge.audit(installation, 'edge.person_deleted', principal=principal, target=person_id)
    return person_values(data)


def merge_data(original, update, contributors, now):
    data = canonical_values(original)
    sources = sorted(set(data['source_device_ids']) | set(contributors))
    if len(sources) > MAX_SOURCES:
        raise edge.Conflict('Person source-device capacity reached.')
    data['source_device_ids'] = sources
    known = {sample['id']: sample for sample in data['samples']}
    digests = {sample['sha256'] for sample in data['samples']}
    for sample in update['samples']:
        if sample['id'] in known and sample != known[sample['id']]:
            raise edge.Conflict('An existing sample cannot be replaced.')
        if sample['sha256'] not in digests and len(data['samples']) < MAX_SAMPLES:
            data['samples'].append(sample)
            known[sample['id']] = sample
            digests.add(sample['sha256'])
    for vector in update['embeddings']:
        if len(data['embeddings']) >= MAX_EMBEDDINGS:
            break
        if any(cosine(vector, stored) < MATCH_THRESHOLD for stored in data['embeddings']):
            continue
        if not any(cosine(vector, stored) >= .95 for stored in data['embeddings']):
            data['embeddings'].append(vector)
    data['first_seen'] = min(parse_datetime(data['first_seen']), parse_datetime(update['first_seen'])).isoformat()
    if now - parse_datetime(data['last_synced_at']) >= SEEN_INTERVAL:
        data['last_seen'] = max(parse_datetime(data['last_seen']), parse_datetime(update['last_seen'])).isoformat()
        data['last_synced_at'] = now.isoformat()
    return data


def save_data(record, data):
    if data != record.data:
        data['revision'] = record.data['revision'] + 1
        record.data = data
        record.save(update_fields=['data'])
    return record.data


def merge_update(record, update, device, now):
    if record.data['source_device_id'] != str(device.pk):
        raise edge.Conflict('Person identifier belongs to another device.')
    if record.data['deleted']:
        return record.data
    return save_data(record, merge_data(record.data, update, [str(device.pk)], now))


def cosine(left, right):
    denominator = math.sqrt(sum(x*x for x in left) * sum(x*x for x in right))
    return sum(a*b for a, b in zip(left, right)) / denominator if denominator else -1.


def coherent(vectors):
    return all(cosine(left, right) >= MATCH_THRESHOLD
               for index, left in enumerate(vectors) for right in vectors[index+1:])


def match_person(records, update, *, exclude=None):
    """Bounded matching against distinct canonical identities, never names."""
    if not update['embeddings']:
        return None, None
    scores = []
    for record in records:
        data = record.data
        if (data['id'] == exclude or data['deleted'] or data.get('merged_into')
                or data['embedding_model'] != update['embedding_model'] or not data['embeddings']
                or not (data.get('manual_identity_confirmed') is True or coherent(data['embeddings']))):
            continue
        # Every incoming representative must support the same identity; one
        # matching vector cannot import unrelated faces into a canonical row.
        score = min(max(cosine(a, b) for b in data['embeddings']) for a in update['embeddings'])
        scores.append((score, record))
    scores.sort(key=lambda pair: (-pair[0], pair[1].pk))
    if not scores:
        return None, None
    if scores[0][0] < MATCH_THRESHOLD:
        return None, 'ambiguous_match' if scores[0][0] >= NOVELTY_FLOOR else None
    if len(scores) > 1 and scores[0][0] - scores[1][0] < MATCH_MARGIN:
        return None, 'ambiguous_match'
    return scores[0][1], None


def tombstone(record, *, merged_into=None):
    data = canonical_values(record.data)
    data.update(deleted=True, named=False, name='Unknown-' + data['id'], samples=[], embeddings=[],
                merged_into=merged_into, identity_hash=identity_hash(merged_into or data['id']))
    return save_data(record, data)


def merge_records(dataset, left, right, now):
    """Retain human authority before choosing the oldest ordinary identity."""
    if left.data['named'] and right.data['named']:
        raise edge.Conflict('Separately named identities cannot be automatically merged.')
    if all(row.data['named'] or row.data.get('manual_identity_confirmed') is True for row in (left, right)):
        raise edge.Conflict('Separately confirmed identities cannot be automatically merged.')
    target, old = sorted((left, right), key=lambda row: (
        not row.data['named'], row.data.get('manual_identity_confirmed') is not True, row.pk))
    update = right.data if target is left else left.data
    data = merge_data(target.data, update, source_ids(old.data), now)
    save_data(target, data)
    tombstone(old, merged_into=target.data['id'])
    # Flatten existing aliases so clients never have to follow unbounded chains.
    for alias in dataset.records.filter(data__merged_into=old.data['id']):
        tombstone(alias, merged_into=target.data['id'])
    return target, old


def new_data(update, device, now):
    legacy = update.get('legacy_name')
    data = {**update, 'name': legacy or 'Unknown-' + update['id'], 'named': bool(legacy),
            'revision': 1, 'source_device_id': str(device.pk), 'source_device_ids': [str(device.pk)],
            'installation_id': str(device.installation_id), 'last_synced_at': now.isoformat(),
            'deleted': False, 'merged_into': None, 'identity_hash': identity_hash(update['id'])}
    data.pop('legacy_name', None)
    data['samples'] = data['samples'][:MAX_SAMPLES]
    return data


def agent_page(dataset, page):
    """Every live alias target travels with its tombstone in the same response."""
    rows = {row.event_id: row for row in page}
    targets = {row.data.get('merged_into') for row in page if row.data.get('merged_into')}
    roots = {row.event_id: row for row in dataset.records.filter(event_id__in=targets)}
    for target in roots.values():
        if not target.data['deleted'] and not target.data.get('merged_into'):
            rows.setdefault(target.event_id, target)
    values = []
    for row in rows.values():
        data = row.data
        target_id = data.get('merged_into')
        target = roots.get(target_id)
        if target_id and (target is None or target.data['deleted'] or target.data.get('merged_into')):
            # A cleared/missing target is not a live identity redirect. Retain
            # deletion and use this UUID's own tombstone hash for v1 clients.
            data = {**data, 'merged_into': None}
        values.append(person_values(data, agent=True))
    return values


@transaction.atomic
def sync(credential, value):
    fields(value, {'people', 'cursor'}, {'people'})
    updates = value['people']
    if not isinstance(updates, list) or len(updates) > MAX_UPDATES:
        raise ValidationError('Send at most five person updates.')
    updates = [person_update(item) for item in updates]
    if len({item['id'] for item in updates}) != len(updates):
        raise ValidationError('Duplicate person identifier in batch.')
    after = cursor_value(value.get('cursor'))
    device = EdgeDevice.objects.select_for_update().get(pk=credential.device_id)
    credential = edge.current_credential(credential)
    installation = credential.device.installation
    dataset = registry(installation, create=bool(updates), lock=True)
    if dataset is None:
        return {'accepted': [], 'deferred': [], 'people': [], 'next_cursor': None, 'has_more': False}
    now = timezone.now()
    accepted, deferred, include = [], [], set()
    for update in updates:
        record = dataset.records.filter(event_id=update['id']).first()
        if record is not None and record.data['source_device_id'] != str(device.pk):
            raise edge.Conflict('Person identifier belongs to another device.')
        if record is not None and record.data['deleted']:
            accepted.append(update['id'])
            include.add(record.event_id)
            if record.data.get('merged_into'):
                include.add(record.data['merged_into'])
            continue
        if (not coherent(update['embeddings']) and not update.get('legacy_name')
                and not (record is not None and (record.data['named']
                         or record.data.get('manual_identity_confirmed') is True))):
            deferred.append({'id': update['id'], 'reason': 'ambiguous_match'})
            continue
        # Legacy named imports preserve their own identity; a device cannot
        # silently merge two labels or rename the existing Core authority.
        target, reason = (None, None) if update.get('legacy_name') or record and (
            record.data['named'] or record.data.get('manual_identity_confirmed') is True) else match_person(
            list(dataset.records.all()), update, exclude=update['id'])
        if reason:
            deferred.append({'id': update['id'], 'reason': reason})
            continue
        if record is None and target is None and not update.get('legacy_name'):
            if not update['embeddings'] or not update['samples']:
                deferred.append({'id': update['id'],
                                 'reason': 'awaiting_face' if not update['embeddings'] else 'awaiting_sample'})
                continue
        if record is None:
            if dataset.records.count() >= MAX_PEOPLE:
                raise RegistryFull('Organization people registry capacity reached.')
            data = new_data(update, device, now)
            record = DataRecord.objects.create(dataset=dataset, event_id=update['id'], data=data)
            edge.audit(installation, 'edge.person_created', device=device, target=update['id'])
        else:
            merge_update(record, update, device, now)
        if target is not None:
            canonical, alias = merge_records(dataset, record, target, now)
            include.update((canonical.event_id, alias.event_id))
            edge.audit(installation, 'edge.person_reconciled', device=device, target=canonical.event_id)
        accepted.append(update['id'])
        include.add(update['id'])
    rows = list(dataset.records.filter(pk__gt=after).order_by('pk')[:AGENT_PAGE_SIZE+1])
    page = rows[:AGENT_PAGE_SIZE]
    seen = {row.event_id for row in page}
    # Include accepted records immediately even when the paging cursor is later.
    page += list(dataset.records.filter(event_id__in=include-seen).order_by('pk'))
    return {'accepted': accepted, 'deferred': deferred, 'people': agent_page(dataset, page),
            'next_cursor': rows[AGENT_PAGE_SIZE-1].pk if len(rows) > AGENT_PAGE_SIZE else None,
            'has_more': len(rows) > AGENT_PAGE_SIZE}


def _cleanup_snapshot(dataset):
    rows = list(dataset.records.order_by('pk')) if dataset else []
    return rows, edge.canonical_digest([{'id': row.event_id, 'data': row.data} for row in rows])


@transaction.atomic
def plan_cleanup(installation, principal, person_ids, *, clear_unknown=True):
    """Plan exact reviewed UUIDs only. The plan contains no names or biometrics."""
    edge.authorize(principal, installation, 'device-manage')
    if (type(clear_unknown) is not bool or not isinstance(person_ids, list)
            or not 1 <= len(person_ids) <= MAX_PEOPLE):
        raise ValidationError('Choose a bounded list of unknown person UUIDs and an explicit cleanup mode.')
    ids = sorted(identifier(value) for value in person_ids)
    if len(set(ids)) != len(ids):
        raise ValidationError('Choose each unknown person only once.')
    dataset = registry(installation, lock=True)
    rows, snapshot = _cleanup_snapshot(dataset)
    by_id = {row.event_id: row for row in rows}
    for person_id in ids:
        row = by_id.get(person_id)
        if row is None:
            raise Http404
        authorize_record(installation, principal, row, 'device-manage')
        if row.data['named'] or row.data['deleted']:
            raise edge.Conflict('Cleanup requires current unnamed, active records; refresh the selection.')
    actions, deferred = [], []
    if clear_unknown:
        actions = [{'kind': 'clear', 'id': value, 'revision': by_id[value].data['revision']} for value in ids]
    else:
        # Reconciliation-only planning is deterministic and bounded. Simulate
        # merges in memory; the plan never writes records or retains crop bytes.
        visible = []
        for row in rows:
            try:
                authorize_record(installation, principal, row, 'device-manage')
            except PermissionDenied:
                continue
            clone = deepcopy(row)
            clone.data = canonical_values(clone.data)
            visible.append(clone)
        simulated = {row.event_id: row for row in visible}
        for person_id in ids:
            row = simulated[person_id]
            if row.data['deleted']:
                continue
            target, reason = match_person(visible, row.data, exclude=person_id)
            if reason or target is None:
                deferred.append({'id': person_id, 'reason': reason or 'no_confident_match'})
                continue
            if all(item.data['named'] or item.data.get('manual_identity_confirmed') is True for item in (row, target)):
                deferred.append({'id': person_id, 'reason': 'ambiguous_match'})
                continue
            keep, old = sorted((row, target), key=lambda item: (
                not item.data['named'], item.data.get('manual_identity_confirmed') is not True, item.pk))
            if old.event_id not in ids:
                deferred.append({'id': person_id, 'reason': 'outside_reviewed_selection'})
                continue
            actions.append({'kind': 'merge', 'id': old.event_id, 'target': keep.event_id})
            keep.data = merge_data(keep.data, old.data, source_ids(old.data), timezone.now())
            old.data['deleted'] = True
    plan = {'schema_version': 1, 'installation_id': str(installation.pk), 'snapshot_sha256': snapshot,
            'selected_ids': ids, 'clear_unknown': clear_unknown, 'actions': actions, 'deferred': deferred}
    plan['plan_sha256'] = edge.canonical_digest(plan)
    return plan


@transaction.atomic
def apply_cleanup(installation, principal, plan):
    """Apply a reviewed snapshot once; tombstones remain durable for old agents."""
    fields(plan, {'schema_version', 'installation_id', 'snapshot_sha256', 'selected_ids',
                  'clear_unknown', 'actions', 'deferred', 'plan_sha256'},
                 {'schema_version', 'installation_id', 'snapshot_sha256', 'selected_ids',
                  'clear_unknown', 'actions', 'deferred', 'plan_sha256'})
    edge.authorize(principal, installation, 'device-manage')
    if plan['schema_version'] != 1 or plan['installation_id'] != str(installation.pk):
        raise ValidationError('Cleanup plan belongs to a different installation or version.')
    unsigned = {key: value for key, value in plan.items() if key != 'plan_sha256'}
    if plan['plan_sha256'] != edge.canonical_digest(unsigned):
        raise ValidationError('Cleanup plan digest does not match.')
    dataset = registry(installation, lock=True)
    if AuditEvent.objects.filter(organization_id=installation.organization_id,
            action='edge.people_cleanup_applied', target=plan['plan_sha256']).exists():
        for row in dataset.records.filter(event_id__in=plan['selected_ids']):
            authorize_record(installation, principal, row, 'device-manage')
        return {'merged': sum(item['kind'] == 'merge' for item in plan['actions']),
                'cleared': sum(item['kind'] == 'clear' for item in plan['actions']), 'already_applied': True}
    expected = plan_cleanup(installation, principal, plan['selected_ids'], clear_unknown=plan['clear_unknown'])
    if expected != plan:
        raise edge.Conflict('Registry changed after cleanup review; generate a fresh plan.')
    merged = cleared = 0
    for action in plan['actions']:
        row = dataset.records.get(event_id=action['id'])
        if action['kind'] == 'clear':
            tombstone(row)
            cleared += 1
        else:
            target = dataset.records.get(event_id=action['target'])
            merge_records(dataset, row, target, timezone.now())
            merged += 1
    edge.audit(installation, 'edge.people_cleanup_applied', principal=principal, target=plan['plan_sha256'],
               reason=f'merged:{merged},cleared:{cleared}')
    return {'merged': merged, 'cleared': cleared, 'already_applied': False}
