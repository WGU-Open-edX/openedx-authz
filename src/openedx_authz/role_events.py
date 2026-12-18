"""
Build and send the custom role events of ADR 0037.

Each change to a custom role sends one ``ROLE_DEFINITION_*`` event once its transaction commits,
and the audit handler records it. The custom role API and schema deployments both send them
through :class:`RoleChange`, so the change ID, the actor and the role key are set in one place.
"""

import uuid
from collections.abc import Iterable, Sequence

from crum import get_current_user
from django.db import transaction
from openedx_events.authz.data import RoleDefinitionChangeData as RoleDefinitionChangeEventData
from openedx_events.authz.data import RoleDefinitionData as RoleDefinitionEventData
from openedx_events.authz.data import RoleDescriptionChangeData as RoleDescriptionChangeEventData
from openedx_events.authz.signals import ROLE_DEFINITION_CREATED, ROLE_DEFINITION_DELETED, ROLE_DEFINITION_UPDATED
from openedx_events.tooling import OpenEdxPublicSignal

from openedx_authz.data import AUTHZ_POLICY_ATTRIBUTES_SEPARATOR, ROLE_NAMESPACE
from openedx_authz.models.schema import AuthzRoleDefinition, AuthzRolePermission

__all__ = ["RoleChange", "sorted_permission_ids"]


class RoleChange:
    """
    One change to a custom role, identified before any write (ADR 0037).

    The change ID and the actor are taken when the change starts, so the role event and every
    assignment event the change causes carry the same ``change_id``, whatever order the handlers
    run in. Each ``send_*`` method builds the payload when it is called and sends it once the
    transaction commits, so a rolled-back change sends nothing.
    """

    def __init__(self) -> None:
        """Take a new change ID and the current user as the actor (``None`` outside a request)."""
        self.change_id = str(uuid.uuid4())
        self.actor_id = getattr(get_current_user(), "id", None)

    def send_created(self, role: AuthzRoleDefinition) -> None:
        """Send ``ROLE_DEFINITION_CREATED`` with the full role, as created."""
        # .. event_implemented_name: ROLE_DEFINITION_CREATED
        # .. event_type: org.openedx.authz.role_definition.created
        self._send_on_commit(ROLE_DEFINITION_CREATED, self._full_role(role))

    def send_updated(
        self,
        role: AuthzRoleDefinition,
        *,
        description: RoleDescriptionChangeEventData | None = None,
        permissions_added: Sequence[str] = (),
        permissions_removed: Sequence[str] = (),
    ) -> None:
        """
        Send ``ROLE_DEFINITION_UPDATED`` with only the parts of the role that changed.

        Args:
            role (AuthzRoleDefinition): The role that changed.
            description (RoleDescriptionChangeEventData | None): The old and new description, or
                ``None`` if it did not change.
            permissions_added (Sequence[str]): The sorted IDs of the permissions the role now grants.
            permissions_removed (Sequence[str]): The sorted IDs of the permissions it no longer grants.
        """
        # .. event_implemented_name: ROLE_DEFINITION_UPDATED
        # .. event_type: org.openedx.authz.role_definition.updated
        self._send_on_commit(
            ROLE_DEFINITION_UPDATED,
            RoleDefinitionChangeEventData(
                change_id=self.change_id,
                role=_role_key(role),
                description=description,
                permissions_added=list(permissions_added),
                permissions_removed=list(permissions_removed),
                actor_id=self.actor_id,
            ),
        )

    def send_deleted(self, role: AuthzRoleDefinition, grants: Iterable[AuthzRolePermission]) -> None:
        """
        Send ``ROLE_DEFINITION_DELETED`` with the full role, as it was before its removal.

        Args:
            role (AuthzRoleDefinition): The removed role.
            grants (Iterable[AuthzRolePermission]): The grants the role held before its removal,
                since they are already deleted when the event is sent.
        """
        # .. event_implemented_name: ROLE_DEFINITION_DELETED
        # .. event_type: org.openedx.authz.role_definition.deleted
        self._send_on_commit(ROLE_DEFINITION_DELETED, self._full_role(role, grants))

    def _full_role(
        self, role: AuthzRoleDefinition, grants: Iterable[AuthzRolePermission] | None = None
    ) -> RoleDefinitionEventData:
        """
        Return the full role as the payload of a creation or removal.

        The permissions include every grant the role holds, including hidden permissions it kept
        (ADR 0038), so the event shows what the role actually granted. ``grants`` defaults to the
        role's current grants.
        """
        if grants is None:
            grants = role.role_permissions.select_related("permission")
        return RoleDefinitionEventData(
            change_id=self.change_id,
            role=_role_key(role),
            display_name=role.display_name,
            description=role.description,
            scope_types=list(role.scopes),
            permissions=sorted_permission_ids(grants),
            actor_id=self.actor_id,
        )

    @staticmethod
    def _send_on_commit(
        signal: OpenEdxPublicSignal, payload: RoleDefinitionEventData | RoleDefinitionChangeEventData
    ) -> None:
        """Send the event once the transaction commits."""
        transaction.on_commit(lambda: signal.send_event(role_definition=payload))


def sorted_permission_ids(grants: Iterable[AuthzRolePermission]) -> list[str]:
    """Return the sorted, distinct permission IDs of the grants."""
    return sorted({grant.permission.identifier for grant in grants})


def _role_key(role: AuthzRoleDefinition) -> str:
    """Return the namespaced key of the role, as the events and audit records store it."""
    return f"{ROLE_NAMESPACE}{AUTHZ_POLICY_ATTRIBUTES_SEPARATOR}{role.role_id}"
