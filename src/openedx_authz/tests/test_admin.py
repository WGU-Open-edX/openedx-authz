"""Tests for the read-only admin of the custom role audit trail (ADR 0037)."""

import uuid
from unittest.mock import patch

from django.contrib.admin.sites import AdminSite
from django.test import RequestFactory, TestCase
from django.utils import timezone

from openedx_authz.admin import RoleDefinitionAuditAdmin
from openedx_authz.constants import DefinitionKind
from openedx_authz.models.core import RoleDefinitionAudit
from openedx_authz.models.schema import AuthzRoleDefinition


class TestRoleDefinitionAuditAdmin(TestCase):
    """The admin shows each record with the role's display name and links to the assignments it changed."""

    def setUp(self):
        super().setUp()
        self.model_admin = RoleDefinitionAuditAdmin(RoleDefinitionAudit, AdminSite())
        self.request = RequestFactory().get("/")

    @staticmethod
    def create_record(role: str, operation: str = RoleDefinitionAudit.OPERATIONS.deleted) -> RoleDefinitionAudit:
        """Store one audit record for the role key."""
        return RoleDefinitionAudit.objects.create(
            operation=operation,
            change_id=uuid.uuid4(),
            role=role,
            changes={"permissions_removed": ["courses.view_course"]},
            timestamp=timezone.now(),
        )

    def listed(self, record: RoleDefinitionAudit) -> RoleDefinitionAudit:
        """The record as the admin changelist loads it."""
        return self.model_admin.get_queryset(self.request).get(pk=record.pk)

    def test_shows_the_display_name_of_a_removed_role(self):
        """A removed custom role keeps its row, so its record still shows its name."""
        AuthzRoleDefinition.objects.create(
            role_id="custom_designer",
            display_name="Designer",
            scopes=["lib"],
            definition_kind=DefinitionKind.USER_DEFINED.value,
            removed_at=timezone.now(),
        )
        record = self.create_record("role^custom_designer")

        self.assertEqual(self.model_admin.role_display_name(self.listed(record)), "Designer")
        self.assertEqual(self.model_admin.display_role(record), "custom_designer")

    def test_role_without_a_definition_shows_a_dash(self):
        """A record whose role has no definition row still renders."""
        record = self.create_record("role^custom_unknown")

        self.assertEqual(self.model_admin.role_display_name(self.listed(record)), "-")

    def test_changes_are_shown_as_formatted_json(self):
        """The changes are shown indented, inside a ``pre`` block."""
        record = self.create_record("role^custom_designer")

        rendered = self.model_admin.pretty_changes(record)

        self.assertIn("<pre>", rendered)
        self.assertIn("permissions_removed", rendered)

    def test_links_to_the_assignment_changes_of_the_same_change(self):
        """The link filters the assignment audit by this record's change ID."""
        record = self.create_record("role^custom_designer")

        with patch("openedx_authz.admin.reverse", return_value="/admin/assignments/"):
            link = self.model_admin.assignment_changes(record)

        self.assertIn(f'href="/admin/assignments/?role_change_id={record.change_id}"', link)

    def test_records_are_read_only(self):
        """Nobody can add, change or delete records through the admin."""
        record = self.create_record("role^custom_designer")

        self.assertFalse(self.model_admin.has_add_permission(self.request))
        self.assertFalse(self.model_admin.has_change_permission(self.request, record))
        self.assertFalse(self.model_admin.has_delete_permission(self.request, record))
