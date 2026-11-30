from django.core.management.base import BaseCommand, CommandError
from django.db import DEFAULT_DB_ALIAS, connections, transaction

from platform_services.cloud_definitions import backfill_definitions
from platform_services.cloud_models import CloudApplication, CloudApplicationDefinition


class Command(BaseCommand):
    help = 'Link cloud applications created by an older Core image to their own logical definitions.'
    requires_migrations_checks = True

    def add_arguments(self, parser):
        parser.add_argument('--database', default=DEFAULT_DB_ALIAS, choices=tuple(connections))

    def handle(self, **options):
        database = options['database']
        applications = CloudApplication.objects.using(database)
        definitions = CloudApplicationDefinition.objects.using(database)
        with transaction.atomic(using=database):
            backfill_definitions(applications, definitions)
            if applications.filter(application_definition__isnull=True).exists():
                raise CommandError('Some applications are still unlinked. Stop application writes and retry.')
        self.stdout.write('All cloud applications have logical definitions.')
