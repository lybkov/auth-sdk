"""Initial Django migration for lybkov-auth ORM models."""

from __future__ import annotations

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="AuthCredentialRecord",
            fields=[
                ("namespace", models.CharField(max_length=128, primary_key=True, serialize=False)),
                ("version", models.IntegerField(default=1)),
                ("payload", models.TextField()),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={"db_table": "lybkov_auth_dj_credentials"},
        ),
        migrations.CreateModel(
            name="AuthSessionRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(db_index=True, max_length=128)),
                ("session_id", models.CharField(max_length=128)),
                ("subject", models.CharField(db_index=True, max_length=255)),
                ("sid", models.CharField(db_index=True, max_length=255)),
                ("version", models.IntegerField(default=1)),
                ("refresh_digest", models.CharField(blank=True, max_length=128, null=True)),
                ("expires_at", models.DateTimeField(db_index=True)),
                ("payload", models.TextField()),
            ],
            options={"db_table": "lybkov_auth_dj_sessions"},
        ),
        migrations.AddConstraint(
            model_name="authsessionrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "session_id"), name="uq_lybkov_dj_sess_ns_id"
            ),
        ),
        migrations.CreateModel(
            name="AuthPendingAuthRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(max_length=128)),
                ("state", models.CharField(max_length=255)),
                ("expires_at", models.DateTimeField(db_index=True)),
                ("payload", models.TextField()),
            ],
            options={"db_table": "lybkov_auth_dj_pending"},
        ),
        migrations.AddConstraint(
            model_name="authpendingauthrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "state"), name="uq_lybkov_dj_pending_ns_state"
            ),
        ),
        migrations.CreateModel(
            name="AuthBackChannelRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(max_length=128)),
                ("jti", models.CharField(max_length=512)),
                ("status", models.CharField(max_length=32)),
                ("expires_at", models.DateTimeField(db_index=True)),
            ],
            options={"db_table": "lybkov_auth_dj_backchannel"},
        ),
        migrations.AddConstraint(
            model_name="authbackchannelrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "jti"), name="uq_lybkov_dj_bcl_ns_jti"
            ),
        ),
        migrations.CreateModel(
            name="AuthDeletionRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(max_length=128)),
                ("jti", models.CharField(max_length=512)),
                ("expires_at", models.DateTimeField(db_index=True)),
            ],
            options={"db_table": "lybkov_auth_dj_deletion_jti"},
        ),
        migrations.AddConstraint(
            model_name="authdeletionrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "jti"), name="uq_lybkov_dj_del_ns_jti"
            ),
        ),
        migrations.CreateModel(
            name="AuthDeletionReceiptRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(max_length=128)),
                ("request_id", models.CharField(max_length=255)),
                ("payload", models.TextField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={"db_table": "lybkov_auth_dj_deletion_receipts"},
        ),
        migrations.AddConstraint(
            model_name="authdeletionreceiptrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "request_id"), name="uq_lybkov_dj_delrcpt_ns_req"
            ),
        ),
        migrations.CreateModel(
            name="AuthLockRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("namespace", models.CharField(max_length=128)),
                ("lock_key", models.CharField(max_length=255)),
                ("owner", models.CharField(max_length=128)),
                ("expires_at", models.DateTimeField()),
            ],
            options={"db_table": "lybkov_auth_dj_locks"},
        ),
        migrations.AddConstraint(
            model_name="authlockrecord",
            constraint=models.UniqueConstraint(
                fields=("namespace", "lock_key"), name="uq_lybkov_dj_lock_ns_key"
            ),
        ),
        migrations.CreateModel(
            name="AuthUserIdentity",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("issuer", models.CharField(max_length=512)),
                ("subject", models.CharField(max_length=255)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "user",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="lybkov_auth_identities",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={"db_table": "lybkov_auth_dj_user_identities"},
        ),
        migrations.AddConstraint(
            model_name="authuseridentity",
            constraint=models.UniqueConstraint(
                fields=("issuer", "subject"), name="uq_lybkov_dj_issuer_sub"
            ),
        ),
    ]
