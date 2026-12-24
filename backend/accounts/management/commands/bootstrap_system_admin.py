"""Provision the first managed System Administrator."""

import sys
from getpass import getpass

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.views.decorators.debug import sensitive_variables

from accounts.admin_services import (
    _lock_administration,
    administrator_is_ready,
)
from accounts.capabilities import Role
from accounts.models import AccountAuthorization, User
from accounts.staff_identities import validate_identity_text
from accounts.mfa import (
    MFAUnavailable,
    encrypt_secret,
    generate_secret,
    enroll_administrator,
)
from audit.services import record_event


class Command(BaseCommand):
    help = "Provision the first System Administrator through a trusted operator."

    @sensitive_variables()
    def handle(self, *args, **options):
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise CommandError("A private interactive terminal is required.")

        if AccountAuthorization.objects.filter(
            role=Role.SYSTEM_ADMIN
        ).exists():
            raise CommandError("A System Administrator already exists.")

        try:
            username = validate_identity_text(
                input("Administrator username: ").strip(),
                username=True,
            )
            display_name = validate_identity_text(
                input("Administrator display name: ").strip()
            )
            reference = input("Operator authorization reference: ").strip()

            if not 10 <= len(reference) <= 150:
                raise CommandError("Invalid authorization reference.")

            if any(ord(c) < 32 or ord(c) == 127 for c in reference):
                raise CommandError("Invalid authorization reference.")

            password = getpass("New administrator password: ")
            confirmation = getpass("Confirm password: ")

            if password != confirmation:
                raise CommandError("Passwords do not match.")

            user = User(
                username=username,
                first_name=display_name,
                is_active=True,
                is_staff=False,
                is_superuser=False,
            )

            validate_password(password, user=user)
            user.set_password(password)
            user.full_clean()

            secret = generate_secret()
            encrypt_secret(0, secret)

            self.stdout.write("Configure your authenticator privately:")
            self.stdout.write("Issuer: BIMS")
            self.stdout.write(f"Account: {username}")
            self.stdout.write("Algorithm: SHA1")
            self.stdout.write("Digits: 6")
            self.stdout.write("Period: 30 seconds")
            self.stdout.write(f"Secret: {secret}")
            self.stdout.write("Never share this secret.")

            code = getpass("Authenticator confirmation code: ").strip()

            expected = f"BOOTSTRAP {username}"
            if input(f"Type {expected} to confirm: ") != expected:
                raise CommandError("Bootstrap cancelled.")

            with transaction.atomic():
                _lock_administration()

                if AccountAuthorization.objects.filter(
                    role=Role.SYSTEM_ADMIN
                ).exists():
                    raise CommandError(
                        "A System Administrator already exists."
                    )

                if User.objects.filter(
                    username__iexact=username
                ).exists():
                    raise CommandError("Username unavailable.")

                user.save()

                state = AccountAuthorization.objects.create(
                    account=user,
                    role=Role.SYSTEM_ADMIN,
                    provisioning_origin="existing",
                    initial_activation_pending=False,
                )

                if not enroll_administrator(
                    account_id=user.pk,
                    expected_revision=state.revision,
                    secret=secret,
                    code=code,
                ):
                    raise CommandError(
                        "MFA confirmation failed. Bootstrap rolled back."
                    )

                state.refresh_from_db()

                if not administrator_is_ready(user, state):
                    raise CommandError(
                        "Administrator readiness check failed."
                    )

                record_event(
                    action="accounts.admin.bootstrap",
                    target=user,
                    metadata={
                        "method": "trusted_operator",
                        "operator_reference": reference,
                        "outcome": "success",
                        "revision": str(state.revision),
                    },
                )

        except (EOFError, KeyboardInterrupt):
            raise CommandError("Bootstrap cancelled.") from None
        except ValidationError:
            raise CommandError(
                "Identity or password validation failed."
            ) from None
        except MFAUnavailable:
            raise CommandError(
                "MFA encryption unavailable."
            ) from None

        self.stdout.write(
            self.style.SUCCESS(
                "First System Administrator provisioned successfully."
            )
        )
