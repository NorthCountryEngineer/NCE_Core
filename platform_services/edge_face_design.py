"""Bounded declarative robot artwork. This accepts data, never drawing code."""
import hashlib
import json
from uuid import UUID

from django.core.exceptions import ValidationError


EMOTIONS = ('party', 'angry', 'sad', 'happy', 'neutral', 'grimace', 'stop', 'battery', 'sleeping', 'driving')
PARTS = ('left_eye', 'right_eye', 'mouth', 'detail')
MAX_DRAWING_BYTES = 48 * 1024
MAX_RESULT_BYTES = 64 * 1024
# JavaScript and native clients must be able to preserve a revision exactly.
MAX_REVISION = 2**31 - 1


def exact(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValidationError('Unexpected or missing face design fields.')


def revision(value):
    if type(value) is not int or not 0 <= value <= MAX_REVISION:
        raise ValidationError('Use a nonnegative, exact face revision.')
    return value


def drawing(value):
    exact(value, ('schema_version', 'strokes'))
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        raise ValidationError('Unsupported face drawing version.')
    strokes = value['strokes']
    if not isinstance(strokes, list) or not 1 <= len(strokes) <= 64:
        raise ValidationError('Use 1–64 face strokes.')
    result, count = [], 0
    for stroke in strokes:
        exact(stroke, ('part', 'width', 'points'))
        if (stroke['part'] not in PARTS or type(stroke['width']) is not int
                or not 2 <= stroke['width'] <= 40):
            raise ValidationError('Use a known face layer and stroke width from 2 to 40.')
        points = stroke['points']
        if not isinstance(points, list) or not 1 <= len(points) <= 256:
            raise ValidationError('Use 1–256 points per face stroke.')
        count += len(points)
        if count > 2048:
            raise ValidationError('Use at most 2048 face points.')
        copied = []
        for point in points:
            if (not isinstance(point, list) or len(point) != 2
                    or any(type(n) is not int or not 0 <= n <= 1000 for n in point)):
                raise ValidationError('Face coordinates must be integers from 0 to 1000.')
            copied.append(list(point))
        result.append({'part': stroke['part'], 'width': stroke['width'], 'points': copied})
    checked = {'schema_version': 1, 'strokes': result}
    if len(json.dumps(checked, separators=(',', ':'), allow_nan=False).encode()) > MAX_DRAWING_BYTES:
        raise ValidationError('Face drawing exceeds 48 KiB.')
    return checked


def request(value):
    if not isinstance(value, dict):
        raise ValidationError('Use a face design object.')
    operation = value.get('operation')
    names = {'get': ('operation', 'emotion'), 'save': ('operation', 'emotion', 'drawing', 'expected_revision'),
             'reset': ('operation', 'emotion', 'expected_revision')}
    if not isinstance(operation, str) or operation not in names:
        raise ValidationError('Use get, save, or reset for a face design.')
    exact(value, names[operation])
    if not isinstance(value['emotion'], str) or value['emotion'] not in EMOTIONS:
        raise ValidationError('Choose a supported face expression.')
    checked = {'operation': operation, 'emotion': value['emotion']}
    if operation != 'get':
        checked['expected_revision'] = revision(value['expected_revision'])
        if checked['expected_revision'] == MAX_REVISION:
            raise ValidationError('Face revision is exhausted.')
    if operation == 'save':
        checked['drawing'] = drawing(value['drawing'])
    return checked


def response(value, *, job_id, requested):
    exact(value, ('command_id', 'source', 'ok', 'request_sha256', 'result'))
    try:
        matches = UUID(value['command_id']) == UUID(str(job_id))
    except (ValueError, TypeError, AttributeError):
        matches = False
    expected = hashlib.sha256(json.dumps(requested, sort_keys=True, separators=(',', ':'),
                                        allow_nan=False).encode()).hexdigest()
    if (not matches or value['source'] != 'device' or value['ok'] is not True
            or value['request_sha256'] != expected):
        raise ValidationError('Face design receipt does not match the requested job.')
    result = value['result']
    exact(result, ('emotion', 'revision', 'drawing'))
    if result['emotion'] != requested['emotion']:
        raise ValidationError('Face design receipt has the wrong expression.')
    revision(result['revision'])
    checked_drawing = drawing(result['drawing']) if result['drawing'] is not None else None
    if requested['operation'] != 'get' and result['revision'] != requested['expected_revision'] + 1:
        raise ValidationError('Face design receipt has the wrong revision.')
    if requested['operation'] == 'save' and checked_drawing != requested['drawing']:
        raise ValidationError('The device did not confirm the requested drawing.')
    if requested['operation'] == 'reset' and checked_drawing is not None:
        raise ValidationError('The device did not confirm built-in artwork.')
    return value
