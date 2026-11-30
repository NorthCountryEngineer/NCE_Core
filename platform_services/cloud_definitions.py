"""Backfill the initial definition for each existing application placement."""
from itertools import batched


def backfill_definitions(applications, definitions):
    # Migration 0048 calls this with historical models. Keep the backfill
    # limited to fields and relations present in that migration.
    missing = applications.filter(application_definition__isnull=True).order_by('pk').values_list('pk', flat=True)
    for target_ids in batched(missing.iterator(chunk_size=500), 500):
        definitions.bulk_create([definitions.model(primary_target_id=target_id) for target_id in target_ids],
            ignore_conflicts=True)
