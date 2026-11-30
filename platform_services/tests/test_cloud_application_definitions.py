"""Verify the additive cloud application definition without provider calls."""
from importlib import import_module
from io import StringIO
from types import SimpleNamespace

from django.core.exceptions import PermissionDenied, ValidationError
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, TransactionTestCase
from django.urls import reverse

from identity.access import Principal
from identity.models import Membership, Organization, User
from platform_services.cloud_deployments import create_application, prepare_release, update_application, verify_platform
from platform_services.cloud_models import CloudApplication, CloudApplicationDefinition, CloudPlatform
from platform_services.environments import create_environment


class CloudApplicationDefinitionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = Organization.objects.create(name='Owner', slug='definition-owner')
        cls.other = Organization.objects.create(name='Other', slug='definition-other')
        cls.admin = User.objects.create_user('definition-owner@example.test')
        cls.other_admin = User.objects.create_user('definition-other@example.test')
        Membership.objects.create(organization=cls.owner, user=cls.admin, kind='administrator')
        Membership.objects.create(organization=cls.other, user=cls.other_admin, kind='administrator')
        cls.environment = create_environment(cls.owner, name='development', namespace='definition-dev',
            application_origin='https://definition.example.test')
        platform = CloudPlatform.objects.create(organization=cls.owner, name='Simulation',
            allowed_repositories=['Example/app'], config={'environment_ids': [str(cls.environment.pk)],
                'archetypes': ['amplify-static']})
        cls.platform = verify_platform(platform, Principal(user=cls.admin))

    def placement(self, slug):
        return {'name': 'Example app', 'slug': slug, 'repository': 'Example/app', 'branch': 'main',
            'commit': 'a' * 40, 'archetype': 'amplify-static', 'platform': self.platform,
            'environment': self.environment, 'public_origin': 'https://definition.example.test'}

    def test_legacy_create_update_and_release_keep_the_placement_identity(self):
        principal = Principal(user=self.admin)
        app = create_application(self.owner, principal, **self.placement('example'))
        release = prepare_release(app, principal)
        definition = app.application_definition
        self.assertEqual(definition.primary_target_id, app.pk)
        self.assertEqual(definition.organization_id, self.owner.pk)
        self.assertEqual(release.snapshot['app_identifier'], str(app.pk))
        with self.assertRaises(IntegrityError), transaction.atomic():
            CloudApplicationDefinition.objects.create(primary_target=app)

        updated = update_application(app, principal, name='Renamed app')
        self.assertEqual(updated.application_definition.pk, definition.pk)
        self.assertEqual(updated.application_definition.name, 'Renamed app')
        self.assertEqual(CloudApplicationDefinition.objects.count(), 1)

        old_url = reverse('cloud_application', kwargs={'slug': self.owner.slug, 'pk': app.pk})
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(old_url), 'Renamed app')
        self.client.force_login(self.other_admin)
        self.assertEqual(self.client.get(old_url).status_code, 403)

    def test_service_refuses_forged_definition_links_and_foreign_updates(self):
        principal = Principal(user=self.admin)
        app = create_application(self.owner, principal, **self.placement('example'))
        for field, value in [('primary_target', app), ('application_definition', app.application_definition)]:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    create_application(self.owner, principal, **self.placement('forged'), **{field: value})
                with self.assertRaises(ValidationError):
                    update_application(app, principal, **{field: value})
        with self.assertRaises(PermissionDenied):
            update_application(app, Principal(user=self.other_admin), name='Unauthorized name')
        app.refresh_from_db()
        self.assertEqual(app.name, 'Example app')
        self.assertEqual(CloudApplication.objects.count(), 1)
        self.assertEqual(CloudApplicationDefinition.objects.count(), 1)

    def test_legacy_writes_can_be_reconciled_after_rollback(self):
        old = CloudApplication.objects.create(organization=self.owner, **self.placement('old'))
        older = CloudApplication.objects.create(organization=self.owner, **self.placement('older'))
        self.assertFalse(CloudApplicationDefinition.objects.exists())
        reconciled = update_application(old, Principal(user=self.admin), name='Updated legacy app')
        self.assertEqual(reconciled.application_definition.primary_target_id, old.pk)
        for _ in range(2):
            call_command('backfill_cloud_application_definitions', stdout=StringIO())
            self.assertCountEqual(CloudApplicationDefinition.objects.values_list('primary_target_id', flat=True),
                [old.pk, older.pk])


class CloudApplicationDefinitionMigrationTests(TransactionTestCase):
    previous = ('platform_services', '0047_local_control_permission')
    current = ('platform_services', '0048_cloud_application_definition')

    def migrate_to(self, target):
        executor = MigrationExecutor(connection)
        executor.migrate([target])
        return executor.loader.project_state([target]).apps

    def populate(self, apps):
        organization = apps.get_model('identity', 'Organization')
        tag = apps.get_model('identity', 'PermissionTag')
        user = apps.get_model('identity', 'User')
        environment = apps.get_model('platform_services', 'DeploymentEnvironment')
        platform = apps.get_model('platform_services', 'CloudPlatform')
        application = apps.get_model('platform_services', 'CloudApplication')
        release = apps.get_model('platform_services', 'CloudRelease')
        admin = user.objects.create(email='historical@example.test')
        for slug in ['first-owner', 'other-owner']:
            owner = organization.objects.create(slug=slug, name=slug)
            boundary = tag.objects.create(organization=owner, slug='environment-production', name='Production')
            placement = environment.objects.create(organization=owner, name='production', namespace=slug,
                boundary_tag=boundary, application_origin='https://historical.example.test')
            destination = platform.objects.create(organization=owner, name='Existing platform', mode='aws',
                account_id='000000000000', region='us-east-1', prefix=slug,
                role_arn=f'arn:aws:iam::000000000000:role/{slug}', allowed_repositories=['Example/app'],
                encrypted_external_id='synthetic-unchanged-ciphertext')
            slugs = ['demo', 'separate-demo'] if slug == 'first-owner' else ['demo']
            for app_slug in slugs:
                target = application.objects.create(organization=owner, environment=placement, platform=destination,
                    name='Historical app', slug=app_slug, archetype='amplify-fargate', repository='Example/app',
                    public_origin='https://historical.example.test', commit='a' * 40)
                release.objects.create(application=target, requested_by=admin, status='succeeded', digest='b' * 64,
                    snapshot={'app_identifier': str(target.pk), 'commit': target.commit, 'hosting_binding_digest': 'c' * 64},
                    provider_state={'build_id': 'lightsail:retained'}, outputs={'origin': target.public_origin})

    def retained_rows(self, apps):
        return {
            name: list(apps.get_model('platform_services', name).objects.order_by('pk').values())
            for name in ['CloudApplication', 'CloudPlatform', 'CloudRelease']
        }

    def assert_linkage(self, apps, expected):
        definition = apps.get_model('platform_services', 'CloudApplicationDefinition')
        self.assertCountEqual(definition.objects.values_list('primary_target_id', 'primary_target__organization_id'),
            [(row['id'], row['organization_id']) for row in expected['CloudApplication']])

    def test_populated_upgrade_backfill_and_rollback_preserve_legacy_rows(self):
        self.addCleanup(self.migrate_to, self.current)
        old_apps = self.migrate_to(self.previous)
        self.populate(old_apps)
        expected = self.retained_rows(old_apps)

        migrated_apps = self.migrate_to(self.current)
        self.assert_linkage(migrated_apps, expected)
        self.assertEqual(self.retained_rows(migrated_apps), expected)

        migration = import_module('platform_services.migrations.0048_cloud_application_definition')
        migration.backfill(migrated_apps, SimpleNamespace(connection=connection))
        self.assert_linkage(migrated_apps, expected)
        self.assertEqual(self.retained_rows(migrated_apps), expected)

        rolled_back_apps = self.migrate_to(self.previous)
        with self.assertRaises(LookupError):
            rolled_back_apps.get_model('platform_services', 'CloudApplicationDefinition')
        self.assertEqual(self.retained_rows(rolled_back_apps), expected)

        application = rolled_back_apps.get_model('platform_services', 'CloudApplication')
        prior = application.objects.order_by('pk').first()
        application.objects.create(organization_id=prior.organization_id, platform_id=prior.platform_id,
            environment_id=prior.environment_id, name='Created on rollback', slug='created-on-rollback',
            repository=prior.repository, commit=prior.commit, archetype=prior.archetype)
        expected = self.retained_rows(rolled_back_apps)
        restored_apps = self.migrate_to(self.current)
        self.assert_linkage(restored_apps, expected)
        self.assertEqual(self.retained_rows(restored_apps), expected)
