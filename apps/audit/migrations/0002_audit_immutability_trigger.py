"""PostgreSQL immutability trigger for audit ledger (no-op on non-Postgres)."""
from django.db import migrations


FORWARD_SQL = r'''
DO $$
BEGIN
    IF current_setting('server_version_num')::int > 0 THEN
        -- Only meaningful on PostgreSQL; CREATE FUNCTION is standard.
        NULL;
    END IF;
END$$;

CREATE OR REPLACE FUNCTION prevent_audit_auditevent_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_auditevent is append-only; %% is not allowed', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_auditevent_no_update ON audit_auditevent;
DROP TRIGGER IF EXISTS audit_auditevent_no_delete ON audit_auditevent;

CREATE TRIGGER audit_auditevent_no_update
BEFORE UPDATE ON audit_auditevent
FOR EACH ROW EXECUTE FUNCTION prevent_audit_auditevent_mutation();

CREATE TRIGGER audit_auditevent_no_delete
BEFORE DELETE ON audit_auditevent
FOR EACH ROW EXECUTE FUNCTION prevent_audit_auditevent_mutation();
'''

REVERSE_SQL = r'''
DROP TRIGGER IF EXISTS audit_auditevent_no_update ON audit_auditevent;
DROP TRIGGER IF EXISTS audit_auditevent_no_delete ON audit_auditevent;
DROP FUNCTION IF EXISTS prevent_audit_auditevent_mutation();
'''


def forwards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute(FORWARD_SQL)


def backwards(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute(REVERSE_SQL)


class Migration(migrations.Migration):
    dependencies = [
        ("audit", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
