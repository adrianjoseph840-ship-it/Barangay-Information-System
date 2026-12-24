"""Regression tests for first administrator provisioning."""

import os
from io import StringIO
from unittest.mock import patch

import pyotp
from cryptography.fernet import Fernet
from django.core.management import call_command, CommandError
from django.test import TestCase

from accounts.admin_services import administrator_is_ready
from accounts.capabilities import Role
from accounts.models import AccountAuthorization, AdministratorMFA, User
from audit.models import AuditEvent


MODULE = "accounts.management.commands.bootstrap_system_admin"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PASSWORD = "Synthetic-Bootstrap-927!Test"


class BootstrapSystemAdminTests(TestCase):

    def setUp(self):
        self.env = patch.dict(
            os.environ,
            {"BIMS_MFA_ENCRYPTION_KEY": Fernet.generate_key().decode()},
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def bootstrap(
        self,
        code=None,
        password=PASSWORD,
        confirmation=None,
        username="bootstrapadmin",
        terminal=True,
        final_confirmation=None,
    ):
        if code is None:
            code = pyotp.TOTP(SECRET).now()

        if confirmation is None:
            confirmation = password

        if final_confirmation is None:
            final_confirmation = f"BOOTSTRAP {username}"

        with (
            patch(f"{MODULE}.sys.stdin.isatty", return_value=terminal),
            patch(f"{MODULE}.sys.stdout.isatty", return_value=terminal),
            patch("builtins.input", side_effect=[
                username,
                "Bootstrap Administrator",
                "Synthetic test authorization",
                final_confirmation,
            ]),
            patch(f"{MODULE}.getpass", side_effect=[
                password, confirmation, code,
            ]),
            patch(f"{MODULE}.generate_secret", return_value=SECRET),
        ):
            call_command(
                "bootstrap_system_admin",
                stdout=StringIO(),
            )

    def assert_no_bootstrap(self):
        self.assertFalse(
            AccountAuthorization.objects.filter(
                role=Role.SYSTEM_ADMIN
            ).exists()
        )
        self.assertFalse(AdministratorMFA.objects.exists())
        self.assertFalse(
            User.objects.filter(username="bootstrapadmin").exists()
        )
        self.assertFalse(
            AuditEvent.objects.filter(
                action="accounts.admin.bootstrap"
            ).exists()
        )

    def test_successful_bootstrap(self):
        self.bootstrap()

        user = User.objects.get(username="bootstrapadmin")
        state = AccountAuthorization.objects.get(account=user)

        self.assertTrue(user.is_active)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertTrue(user.check_password(PASSWORD))
        self.assertEqual(state.role, Role.SYSTEM_ADMIN)
        self.assertTrue(administrator_is_ready(user, state))
        self.assertEqual(AdministratorMFA.objects.count(), 1)

    def test_duplicate_bootstrap_rejected(self):
        self.bootstrap()

        with self.assertRaises(CommandError):
            self.bootstrap(username="secondadmin")

        self.assertEqual(
            AccountAuthorization.objects.filter(
                role=Role.SYSTEM_ADMIN
            ).count(),
            1,
        )

    def test_invalid_mfa_rolls_back(self):
        with self.assertRaises(CommandError):
            self.bootstrap(code="invalid")

        self.assert_no_bootstrap()

    def test_weak_password_rejected(self):
        with self.assertRaises(CommandError):
            self.bootstrap(password="123")

        self.assert_no_bootstrap()

    def test_password_mismatch_rejected(self):
        with self.assertRaises(CommandError):
            self.bootstrap(confirmation="different")

        self.assert_no_bootstrap()

    def test_noninteractive_terminal_rejected(self):
        with self.assertRaises(CommandError):
            self.bootstrap(terminal=False)

        self.assert_no_bootstrap()

    def test_cancelled_confirmation(self):
        with self.assertRaises(CommandError):
            self.bootstrap(final_confirmation="CANCEL")

        self.assert_no_bootstrap()

    def test_audit_record_created(self):
        self.bootstrap()

        event = AuditEvent.objects.get(
            action="accounts.admin.bootstrap"
        )

        self.assertEqual(event.metadata["outcome"], "success")
        self.assertNotIn(PASSWORD, str(event.metadata))
        self.assertNotIn(SECRET, str(event.metadata))

    def test_existing_account_preserved(self):
        existing = User.objects.create_user(
            username="legacyadmin",
            password="Synthetic-Legacy-Password!",
            is_staff=True,
            is_superuser=True,
        )

        self.bootstrap()

        existing.refresh_from_db()
        self.assertTrue(existing.is_superuser)
        self.assertTrue(existing.is_staff)

    def test_invalid_encryption_key_rejected(self):
        with patch.dict(
            os.environ,
            {"BIMS_MFA_ENCRYPTION_KEY": "invalid"},
        ):
            with self.assertRaises(CommandError):
                self.bootstrap()

        self.assert_no_bootstrap()
