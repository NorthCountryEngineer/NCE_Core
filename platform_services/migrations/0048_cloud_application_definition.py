from django.db import migrations, models
import django.db.models.deletion

from platform_services.cloud_definitions import backfill_definitions


def backfill(apps, schema_editor):
    database = schema_editor.connection.alias
    applications = apps.get_model('platform_services', 'CloudApplication').objects.using(database)
    definitions = apps.get_model('platform_services', 'CloudApplicationDefinition').objects.using(database)
    backfill_definitions(applications, definitions)


class Migration(migrations.Migration):
    dependencies = [('platform_services', '0047_local_control_permission')]

    operations = [
        migrations.CreateModel(
            name='CloudApplicationDefinition',
            fields=[('primary_target', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE,
                primary_key=True, related_name='application_definition', serialize=False,
                to='platform_services.cloudapplication'))],
        ),
        migrations.RunPython(backfill, migrations.RunPython.noop),
    ]
