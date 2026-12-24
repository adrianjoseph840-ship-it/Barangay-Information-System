"""Committed first-administrator bootstrap race acceptance."""

from io import StringIO
from threading import Barrier, local
from unittest.mock import patch
from uuid import uuid4

import pyotp
import pytest

from cryptography.fernet import Fernet
from django.core.management import call_command, CommandError

from accounts.admin_services import (
    _lock_administration,
    administrator_is_ready,
)
from accounts.capabilities import Role
from accounts.models import (
    AccountAuthorization,
    AdministratorMFA,
    User,
)
from accounts.test_credential_concurrency import concurrent
from accounts.test_reactivation_concurrency import _django_db_helper
from audit.models import AuditEvent


pytestmark = pytest.mark.django_db

MODULE = "accounts.management.commands.bootstrap_system_admin"


def test_simultaneous_first_administrator_bootstrap(
    _django_db_helper,
    monkeypatch,
):
    monkeypatch.setenv(
        "BIMS_MFA_ENCRYPTION_KEY",
        Fernet.generate_key().decode(),
    )

    assert not AccountAuthorization.objects.filter(
        role=Role.SYSTEM_ADMIN
    ).exists()

    prefix = f"bootstrap-race-{uuid4().hex}"
    names = [prefix + "-a", prefix + "-b"]

    password = "Synthetic-Concurrent-Password-927!"
    barrier = Barrier(2)
    context = local()

    def synchronized_lock():
        barrier.wait(timeout=15)
        return _lock_administration()

    def read_input(prompt):
        return next(context.inputs)

    def read_password(prompt):
        return next(context.passwords)

    def attempt(username):
        secret = pyotp.random_base32()

        context.secret = secret
        context.inputs = iter([
            username,
            "Synthetic Race Administrator",
            "Synthetic operator authorization",
            f"BOOTSTRAP {username}",
        ])

        context.passwords = iter([
            password,
            password,
            pyotp.TOTP(secret).now(),
        ])

        try:
            call_command(
                "bootstrap_system_admin",
                stdout=StringIO(),
            )
            return "created"

        except CommandError as error:
            return str(error)

    with (
        patch(f"{MODULE}.sys.stdin.isatty", return_value=True),
        patch(f"{MODULE}.sys.stdout.isatty", return_value=True),
        patch("builtins.input", side_effect=read_input),
        patch(f"{MODULE}.getpass", side_effect=read_password),
        patch(
            f"{MODULE}.generate_secret",
            side_effect=lambda: context.secret,
        ),
        patch(
            f"{MODULE}._lock_administration",
            side_effect=synchronized_lock,
        ),
    ):
        results = concurrent(
            lambda: attempt(names[0]),
            lambda: attempt(names[1]),
        )

    assert sorted(results) == [
        "A System Administrator already exists.",
        "created",
    ]

    assert User.objects.filter(
        username__in=names
    ).count() == 1

    state = AccountAuthorization.objects.get(
        role=Role.SYSTEM_ADMIN,
    )

    assert state.account.username in names
    assert administrator_is_ready(state.account, state)

    assert AdministratorMFA.objects.filter(
        authorization=state
    ).count() == 1

    assert AuditEvent.objects.filter(
        action="accounts.admin.bootstrap",
        target_id=uuid_from_user(state.account_id),
    ).count() == 1


def uuid_from_user(account_id):
    from uuid import UUID
    return UUID(int=account_id)
