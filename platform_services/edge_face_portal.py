"""Core-hosted face editor; explicit queued actions, no browser-to-robot bridge."""
import json

from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_POST

from . import edge, edge_face_design
from .edge_models import EdgeDevice, EdgeJob
from .edge_portal import portal


def private_json(value, status=200):
    response = JsonResponse(value, status=status)
    response['Cache-Control'] = 'private, no-store'
    return response


def device_for(installation, principal, pk):
    device = get_object_or_404(EdgeDevice, installation=installation, pk=pk)
    edge.authorize(principal, installation, 'device-manage', device)
    return device


def job_value(job, slug):
    # Never send credentials or unrelated job results to the editor.
    return {'id': str(job.pk), 'status': job.status, 'error': job.error,
            'face_design': {key: value for key, value in job.arguments['face_design'].items() if key != 'drawing'},
            'result': job.result if job.status == 'succeeded' else {},
            'poll_url': reverse('edge_face_design_status', args=[slug, job.device_id, job.pk])}


@require_GET
@portal('device-manage')
def editor(request, organization, installation, principal, pk):
    device = device_for(installation, principal, pk)
    pending = None
    for job in device.jobs.filter(kind='app.command').exclude(status__in=edge.TERMINAL).order_by('-created_at')[:100]:
        if edge.is_face_design(job.kind, job.arguments):
            edge.authorize(principal, installation, 'device-manage', job)
            pending = job_value(job, organization.slug)
            break
    data = {'device_id': str(device.pk), 'emotions': list(edge_face_design.EMOTIONS), 'parts': list(edge_face_design.PARTS),
            'device_online': device.online, 'capable': edge.face_design_capable(device),
            'request_url': reverse('edge_face_design_request', args=[organization.slug, device.pk]),
            'pending': pending}
    return render(request, 'platform_services/edge_face_editor.html',
                  {'organization': organization, 'device': device, 'editor_data': data})


@require_POST
@portal('device-manage')
def submit(request, organization, installation, principal, pk):
    device = device_for(installation, principal, pk)
    try:
        if request.content_type != 'application/json' or len(request.body) > 64 * 1024:
            raise ValidationError('Use a bounded JSON face request.')
        value = json.loads(request.body)
        edge_face_design.exact(value, ('request_id', 'face_design'))
        if not device.online:
            return private_json({'error': 'The robot is offline. Keep your draft and load its current revision after reconnecting.'}, 409)
        job, created = edge.request_job(device, principal, 'app.command',
                                       {'face_design': value['face_design']}, value['request_id'])
        return private_json({'job': job_value(job, organization.slug), 'device_online': device.online},
                            201 if created else 200)
    except (ValidationError, edge.Conflict, ValueError, TypeError) as error:
        message = error.messages[0] if isinstance(error, ValidationError) else str(error)
        return private_json({'error': message or 'Invalid face design request.'},
                            409 if isinstance(error, edge.Conflict) else 400)


@require_GET
@portal('device-manage')
def status(request, organization, installation, principal, pk, job_pk):
    device = device_for(installation, principal, pk)
    job = get_object_or_404(EdgeJob, pk=job_pk, device=device, kind='app.command')
    edge.authorize(principal, installation, 'device-manage', job)
    if not edge.is_face_design(job.kind, job.arguments):
        from django.http import Http404
        raise Http404
    return private_json({'job': job_value(job, organization.slug), 'device_online': device.online})
