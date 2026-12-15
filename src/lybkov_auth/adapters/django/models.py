"""Django ORM models for lybkov-auth storage and (issuer, sub) user mapping."""

from __future__ import annotations

from django.conf import settings
from django.db import models


class AuthCredentialRecord(models.Model):
    namespace = models.CharField(max_length=128, primary_key=True)
    version = models.IntegerField(default=1)
    payload = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "lybkov_auth_dj_credentials"


class AuthSessionRecord(models.Model):
    namespace = models.CharField(max_length=128, db_index=True)
    session_id = models.CharField(max_length=128)
    subject = models.CharField(max_length=255, db_index=True)
    sid = models.CharField(max_length=255, db_index=True)
    version = models.IntegerField(default=1)
    refresh_digest = models.CharField(max_length=128, null=True, blank=True)
    expires_at = models.DateTimeField(db_index=True)
    payload = models.TextField()

    class Meta:
        db_table = "lybkov_auth_dj_sessions"
        constraints = [
            models.UniqueConstraint(
                fields=["namespace", "session_id"], name="uq_lybkov_dj_sess_ns_id"
            )
        ]


class AuthPendingAuthRecord(models.Model):
    namespace = models.CharField(max_length=128)
    state = models.CharField(max_length=255)
    expires_at = models.DateTimeField(db_index=True)
    payload = models.TextField()

    class Meta:
        db_table = "lybkov_auth_dj_pending"
        constraints = [
            models.UniqueConstraint(
                fields=["namespace", "state"], name="uq_lybkov_dj_pending_ns_state"
            )
        ]


class AuthBackChannelRecord(models.Model):
    namespace = models.CharField(max_length=128)
    jti = models.CharField(max_length=512)
    status = models.CharField(max_length=32)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "lybkov_auth_dj_backchannel"
        constraints = [
            models.UniqueConstraint(fields=["namespace", "jti"], name="uq_lybkov_dj_bcl_ns_jti")
        ]


class AuthDeletionRecord(models.Model):
    namespace = models.CharField(max_length=128)
    jti = models.CharField(max_length=512)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "lybkov_auth_dj_deletion_jti"
        constraints = [
            models.UniqueConstraint(fields=["namespace", "jti"], name="uq_lybkov_dj_del_ns_jti")
        ]


class AuthDeletionReceiptRecord(models.Model):
    namespace = models.CharField(max_length=128)
    request_id = models.CharField(max_length=255)
    payload = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "lybkov_auth_dj_deletion_receipts"
        constraints = [
            models.UniqueConstraint(
                fields=["namespace", "request_id"], name="uq_lybkov_dj_delrcpt_ns_req"
            )
        ]


class AuthLockRecord(models.Model):
    namespace = models.CharField(max_length=128)
    lock_key = models.CharField(max_length=255)
    owner = models.CharField(max_length=128)
    expires_at = models.DateTimeField()

    class Meta:
        db_table = "lybkov_auth_dj_locks"
        constraints = [
            models.UniqueConstraint(
                fields=["namespace", "lock_key"], name="uq_lybkov_dj_lock_ns_key"
            )
        ]


class AuthUserIdentity(models.Model):
    """Maps central Auth (issuer, sub) strictly to local AUTH_USER_MODEL."""

    issuer = models.CharField(max_length=512)
    subject = models.CharField(max_length=255)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="lybkov_auth_identities",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "lybkov_auth_dj_user_identities"
        constraints = [
            models.UniqueConstraint(fields=["issuer", "subject"], name="uq_lybkov_dj_issuer_sub")
        ]
