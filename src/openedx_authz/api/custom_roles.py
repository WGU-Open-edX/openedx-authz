"""Create, edit and remove custom roles (ADR 0035).

A custom role is stored like a static one: a row in the role definition table, one row per granted
permission, and the matching Casbin ``p`` rows. Every change updates those three together in one
transaction, under the same lock as schema deployments, and takes effect for every holder of the
role as soon as the policy cache is invalidated.

Every change also sends a ``ROLE_DEFINITION_*`` event once the transaction commits, which the audit
handler records (ADR 0037). Who may call this module and the REST contract are decided elsewhere.
"""

import re
import unicodedata
import uuid
from collections.abc import Collection, Iterable, Iterator, Sequence
from contextlib import contextmanager

from crum import get_current_user
from django.db import transaction
from django.utils import timezone
from openedx_events.authz.data import RoleDefinitionChangeData as RoleDefinitionChangeEventData
from openedx_events.authz.data import RoleDefinitionData as RoleDefinitionEventData
from openedx_events.authz.data import RoleDescriptionChangeData as RoleDescriptionChangeEventData
from openedx_events.authz.signals import ROLE_DEFINITION_CREATED, ROLE_DEFINITION_DELETED, ROLE_DEFINITION_UPDATED
from openedx_events.tooling import OpenEdxPublicSignal

from openedx_authz.api.data import RoleData
from openedx_authz.api.exceptions import (
    CustomRoleError,
    CustomRoleHasAssignmentsError,
    CustomRoleNameTakenError,
    CustomRoleNotFoundError,
    InvalidCustomRoleError,
    MissingPermissionDependenciesError,
    StaticRoleError,
)
from openedx_authz.api.roles import get_role_assignments, unassign_role_from_subject_in_scope
from openedx_authz.constants import (
    CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH,
    CUSTOM_ROLE_ID_MAX_LENGTH,
    CUSTOM_ROLE_ID_PREFIX,
    DefinitionKind,
)
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.engine.policy import PolicyRow, PolicyStore, serialized_policy_update
from openedx_authz.engine.schema.dependencies import missing_dependencies
from openedx_authz.models.schema import (
    AuthzPermissionDefinition,
    AuthzPermissionDependency,
    AuthzRoleDefinition,
    AuthzRolePermission,
)

__all__ = [
    "create_custom_role",
    "remove_custom_role",
    "update_custom_role",
    "validate_custom_role_name",
]

FALLBACK_ROLE_SLUG = "role"
DISPLAY_NAME_MAX_LENGTH = AuthzRoleDefinition._meta.get_field("display_name").max_length
# Control, format and separator characters draw nothing on their own, so a name made only of them
# looks blank even though ``str.strip`` keeps some of them, such as U+200B.
INVISIBLE_CHARACTER_CATEGORIES = frozenset({"Cc", "Cf", "Zs", "Zl", "Zp"})
# Zero-width characters that no language needs to write a name. They would let two names that
# look the same both be stored. ZWJ and ZWNJ are not listed because emoji and some languages,
# such as Persian, need them to write a word correctly.
ZERO_WIDTH_CHARACTERS = frozenset({"\u200b", "\u2060", "\ufeff"})


def slugify_role_name(display_name: str) -> str:
    """Convert a display name to the lowercase letters, digits and underscores of a role ID.

    Accents are dropped by decomposing the name and discarding what is not ASCII, so no
    transliteration dependency is needed. A name written only in a non-Latin script gives an
    empty result.

    Args:
        display_name (str): The name as the administrator entered it.

    Returns:
        str: The converted name, without leading or trailing underscores.
    """
    ascii_name = unicodedata.normalize("NFKD", display_name).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "_", ascii_name.lower()).strip("_")


def build_custom_role_id(display_name: str, taken_ids: Collection[str]) -> str:
    """Return the first free custom role ID for a display name.

    The ID is the reserved prefix followed by the converted name. When it is taken, a numeric
    suffix starting at 2 is added. The converted name is cut so the whole ID, suffix included,
    fits the maximum length, and underscores left at the end of the cut are dropped.

    Args:
        display_name (str): The name as the administrator entered it.
        taken_ids (Collection[str]): Every ID that cannot be reused, including removed roles.

    Returns:
        str: An ID that is not in ``taken_ids``.
    """
    base = f"{CUSTOM_ROLE_ID_PREFIX}{slugify_role_name(display_name) or FALLBACK_ROLE_SLUG}"
    candidate = base[:CUSTOM_ROLE_ID_MAX_LENGTH].rstrip("_")
    number = 1
    while candidate in taken_ids:
        number += 1
        suffix = f"_{number}"
        candidate = f"{base[: CUSTOM_ROLE_ID_MAX_LENGTH - len(suffix)].rstrip('_')}{suffix}"
    return candidate


def create_custom_role(
    display_name: str,
    description: str,
    scope_type: str,
    permissions: Sequence[str],
) -> AuthzRoleDefinition:
    """Create a custom role that grants the given permissions in one scope type.

    Args:
        display_name (str): The name shown to administrators. It is stored without surrounding
            whitespace, so names that differ only in it count as the same name.
        description (str): Free text of at most 500 characters, which may be empty.
        scope_type (str): The resource type the role applies to (e.g., ``course-v1`` or ``lib``).
        permissions (Sequence[str]): Complete IDs of the permissions the role grants. Each must
            exist and support the scope type.

    Returns:
        AuthzRoleDefinition: The new role, with an ID derived from the display name.

    Raises:
        InvalidCustomRoleError: If an argument has the wrong type, the name is blank or too long,
            the description is too long, or the permissions are empty, unknown, hidden or do not
            support the scope type.
        MissingPermissionDependenciesError: If the permissions leave out a direct or indirect
            dependency of another permission in the list.
        CustomRoleNameTakenError: If another role that has not been removed uses the name.
    """
    _validate_description(description)
    _validate_text("scope type", scope_type)
    display_name = _clean_display_name(display_name)
    change = _RoleChange()
    with _writing_custom_roles() as policy_store:
        _check_display_name_is_free(display_name)
        resolved = _resolve_permissions(permissions, [scope_type])
        _check_dependencies(resolved)
        role = AuthzRoleDefinition.objects.create(
            role_id=build_custom_role_id(display_name, _taken_role_ids()),
            display_name=display_name,
            description=description,
            scopes=[scope_type],
            definition_kind=DefinitionKind.USER_DEFINED.value,
        )
        _add_grants(policy_store, role, resolved)
        # .. event_implemented_name: ROLE_DEFINITION_CREATED
        # .. event_type: org.openedx.authz.role_definition.created
        change.send_on_commit(ROLE_DEFINITION_CREATED, change.definition(role))
    return role


def validate_custom_role_name(display_name: str) -> str:
    """Check that a new custom role could use a display name, without creating anything.

    Lets a client report a bad name before it collects the rest of the role. The check runs
    outside the custom role lock, so another role can still take the name before the role is
    created; ``create_custom_role`` checks it again.

    Args:
        display_name (str): The name as the administrator entered it.

    Returns:
        str: The name as it would be stored, without surrounding whitespace.

    Raises:
        InvalidCustomRoleError: If the name is not a string, is blank or is too long.
        CustomRoleNameTakenError: If another role that has not been removed uses the name.
    """
    display_name = _clean_display_name(display_name)
    _check_display_name_is_free(display_name)
    return display_name


def update_custom_role(
    role_id: str,
    *,
    description: str | None = None,
    permissions: Sequence[str] | None = None,
) -> AuthzRoleDefinition:
    """Change the description or the permissions of a custom role.

    The role ID, name and scope type stay as they were. Permissions that are added or dropped
    reach every holder of the role right away. Permissions hidden after the role granted them stay
    granted, since clients cannot see or send them (ADR 0038). An edit that changes the
    description or the permissions, including a permissions-only one, sets the role's
    ``updated_at`` and sends ``ROLE_DEFINITION_UPDATED`` once it commits. An edit that changes
    nothing leaves the role as it was: ``updated_at`` stays (ADR 0036 §3) and no event is sent
    (ADR 0037).

    Args:
        role_id (str): The ID of the custom role.
        description (str | None): The new description of at most 500 characters, or ``None`` to
            keep the current one.
        permissions (Sequence[str] | None): The complete new list of visible permission IDs, or
            ``None`` to keep the current ones.

    Returns:
        AuthzRoleDefinition: The updated role.

    Raises:
        CustomRoleNotFoundError: If there is no such custom role, or it was removed.
        StaticRoleError: If the role is a static role.
        InvalidCustomRoleError: If nothing is given to change, an argument has the wrong type, the
            description is too long, or the permissions are empty, unknown, hidden or unsupported
            by the role.
        MissingPermissionDependenciesError: If the permissions leave out a direct or indirect
            dependency of another permission in the list. Hidden permissions the role keeps count
            as granted.
    """
    if description is None and permissions is None:
        raise InvalidCustomRoleError("Give a description or permissions to change.")
    if description is not None:
        _validate_description(description)
    change = _RoleChange()
    with _writing_custom_roles() as policy_store:
        role = _get_active_custom_role(role_id)
        description_change = None
        if description is not None and description != role.description:
            description_change = RoleDescriptionChangeEventData(old=role.description, new=description)
        added, removed = [], []
        if permissions is not None:
            resolved = _resolve_permissions(permissions, role.scopes)
            _check_dependencies(resolved, kept_hidden=_hidden_grants(role))
            added, removed = _replace_grants(policy_store, role, resolved)
        # An edit that changes nothing keeps updated_at and sends no event, so it leaves no record.
        if description_change or added or removed:
            if description_change:
                role.description = description
            role.save(update_fields=["description", "updated_at"])
            # .. event_implemented_name: ROLE_DEFINITION_UPDATED
            # .. event_type: org.openedx.authz.role_definition.updated
            change.send_on_commit(
                ROLE_DEFINITION_UPDATED,
                RoleDefinitionChangeEventData(
                    change_id=change.change_id,
                    role=_role_key(role),
                    description=description_change,
                    permissions_added=added,
                    permissions_removed=removed,
                    actor_id=change.actor_id,
                ),
            )
    return role


def remove_custom_role(role_id: str, *, delete_assignments: bool = False) -> None:
    """Remove a custom role, its grants and its assignments.

    The role definition stays in the table, marked as removed, so its ID is never reused and
    audit records can still name it. The role no longer grants any access.

    Args:
        role_id (str): The ID of the custom role.
        delete_assignments (bool): Must be true to remove a role that still has assignments.

    Raises:
        CustomRoleNotFoundError: If there is no such custom role, or it was removed already.
        StaticRoleError: If the role is a static role.
        CustomRoleHasAssignmentsError: If the role has assignments and ``delete_assignments`` is false.
    """
    change = _RoleChange()
    with _writing_custom_roles() as policy_store:
        role = _get_active_custom_role(role_id)
        assignments = get_role_assignments(role=RoleData(external_key=role_id))
        if assignments and not delete_assignments:
            raise CustomRoleHasAssignmentsError(role_id, len(assignments))
        snapshot = change.definition(role)
        for assignment in assignments:
            unassign_role_from_subject_in_scope(
                assignment.subject, assignment.roles[0], assignment.scope, role_change_id=change.change_id
            )
        _remove_grants(policy_store, role, list(role.role_permissions.select_related("permission")))
        role.removed_at = timezone.now()
        role.save(update_fields=["removed_at", "updated_at"])
        # .. event_implemented_name: ROLE_DEFINITION_DELETED
        # .. event_type: org.openedx.authz.role_definition.deleted
        change.send_on_commit(ROLE_DEFINITION_DELETED, snapshot)


@contextmanager
def _writing_custom_roles() -> Iterator[PolicyStore]:
    """Run a custom role change under the policy write lock and publish it on success.

    Yields the policy store the change writes its ``p`` rows through.

    The cache is invalidated inside the transaction, so the new version commits together with the
    rows. If the change fails for any other reason than an invalid request, the in-memory policy
    may already hold rows the database rolled back, so the cache is invalidated again after the
    rollback to force a reload (ADR 0018 §5).
    """
    policy_store = PolicyStore()
    try:
        with serialized_policy_update(policy_store):
            yield policy_store
            AuthzEnforcer.invalidate_policy_cache()
    except CustomRoleError:
        raise
    except Exception:
        AuthzEnforcer.invalidate_policy_cache()
        raise


class _RoleChange:
    """One change to a custom role, identified before any write (ADR 0037).

    The change ID and the actor are taken when the change starts, so the role event and every
    assignment event the change causes carry the same ``change_id``, whatever order the handlers
    run in.
    """

    def __init__(self) -> None:
        self.change_id = str(uuid.uuid4())
        self.actor_id = getattr(get_current_user(), "id", None)

    def definition(self, role: AuthzRoleDefinition) -> RoleDefinitionEventData:
        """Return the full role, as sent when it is created or removed.

        The permissions include every grant the role holds, including hidden permissions it kept
        (ADR 0038), so the event shows what the role actually granted. Call it before removing
        the grants of a role that is being removed.
        """
        return RoleDefinitionEventData(
            change_id=self.change_id,
            role=_role_key(role),
            display_name=role.display_name,
            description=role.description,
            scope_types=list(role.scopes),
            permissions=_permission_ids(role.role_permissions.select_related("permission")),
            actor_id=self.actor_id,
        )

    @staticmethod
    def send_on_commit(
        signal: OpenEdxPublicSignal, event: RoleDefinitionEventData | RoleDefinitionChangeEventData
    ) -> None:
        """Send the role event once the transaction commits, so a rolled-back change sends nothing."""
        transaction.on_commit(lambda: signal.send_event(role_definition=event))


def _role_key(role: AuthzRoleDefinition) -> str:
    """Return the namespaced key of the role, as the events and audit records store it."""
    return RoleData(external_key=role.role_id).namespaced_key


def _permission_ids(grants: Iterable[AuthzRolePermission]) -> list[str]:
    """Return the sorted, distinct permission IDs of the grants."""
    return sorted({grant.permission.identifier for grant in grants})


def _validate_text(field: str, value: object) -> None:
    """Reject a value that is not a string, so a missing field is reported instead of failing in the database."""
    if not isinstance(value, str):
        raise InvalidCustomRoleError(f"The {field} must be a string.")


def _validate_description(description: object) -> None:
    """Reject a description that is not a string or is longer than the custom role limit."""
    _validate_text("description", description)
    if len(description) > CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH:
        raise InvalidCustomRoleError(
            f"The description cannot be longer than {CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH} characters."
        )


def _validate_permission_ids(permission_ids: object) -> None:
    """Reject anything but a sequence of permission ID strings.

    A single string is rejected too, since iterating it would treat each character as an ID.
    """
    if (
        isinstance(permission_ids, str)
        or not isinstance(permission_ids, Sequence)
        or not all(isinstance(permission_id, str) for permission_id in permission_ids)
    ):
        raise InvalidCustomRoleError("The permissions must be a list of permission ID strings.")


def _clean_display_name(display_name: object) -> str:
    """Return the display name in NFC form without surrounding whitespace, if it is a valid name.

    NFC makes a name typed with composed or decomposed accents the same stored name, so the
    uniqueness check compares what the administrator sees.
    """
    _validate_text("display name", display_name)
    display_name = unicodedata.normalize("NFC", display_name).strip()
    _validate_display_name(display_name)
    return display_name


def _validate_display_name(display_name: str) -> None:
    """Reject a display name that is blank, has zero-width characters or is longer than its column."""
    if all(unicodedata.category(character) in INVISIBLE_CHARACTER_CATEGORIES for character in display_name):
        raise InvalidCustomRoleError("The display name cannot be blank.")
    if ZERO_WIDTH_CHARACTERS.intersection(display_name):
        raise InvalidCustomRoleError("The display name cannot contain zero-width spaces.")
    if len(display_name) > DISPLAY_NAME_MAX_LENGTH:
        raise InvalidCustomRoleError(f"The display name cannot be longer than {DISPLAY_NAME_MAX_LENGTH} characters.")


def _check_display_name_is_free(display_name: str) -> None:
    """Reject a display name used by another role that has not been removed, static or custom.

    Names are compared ignoring case. A static role is compared by its stored name, not its
    translation.
    """
    if AuthzRoleDefinition.objects.active().filter(display_name__iexact=display_name).exists():
        raise CustomRoleNameTakenError(f"A role named {display_name!r} already exists.")


def _taken_role_ids() -> set[str]:
    """Return every custom role ID in use, including removed roles, whose IDs stay reserved."""
    return set(AuthzRoleDefinition.objects.user_defined().values_list("role_id", flat=True))


def _get_active_custom_role(role_id: str) -> AuthzRoleDefinition:
    """Return a custom role that has not been removed, or explain why there is none.

    The database may match the ID ignoring case or accents (MySQL collation), while Casbin matches
    it exactly, so a role found under a different spelling of its ID is treated as not found.
    """
    role = AuthzRoleDefinition.objects.filter(role_id=role_id).first()
    if role is None or role.role_id != role_id or role.removed_at is not None:
        raise CustomRoleNotFoundError(f"There is no custom role {role_id!r}.")
    if role.definition_kind != DefinitionKind.USER_DEFINED.value:
        raise StaticRoleError(f"Role {role_id!r} is a static role and is read-only.")
    return role


def _resolve_permissions(permission_ids: Sequence[str], scope_types: Sequence[str]) -> list[AuthzPermissionDefinition]:
    """Return the permission definitions for the IDs, if each can be granted by a custom role.

    Each permission must exist, be visible and support every scope type. Hidden permissions, and
    permissions in hidden categories, are reserved for static roles. Duplicate IDs are ignored and
    the order of the first occurrence is kept.
    """
    _validate_permission_ids(permission_ids)
    requested = list(dict.fromkeys(permission_ids))
    if not requested:
        raise InvalidCustomRoleError("A custom role must grant at least one permission.")

    found = {
        permission.identifier: permission
        for permission in AuthzPermissionDefinition.objects.with_identifiers(requested)
    }
    unknown = [pid for pid in requested if pid not in found]
    if unknown:
        raise InvalidCustomRoleError(f"Unknown permissions: {', '.join(unknown)}.")

    visible = {
        permission.identifier for permission in AuthzPermissionDefinition.objects.with_identifiers(requested).visible()
    }
    hidden = [pid for pid in requested if pid not in visible]
    if hidden:
        raise InvalidCustomRoleError(f"Hidden permissions cannot be granted by a custom role: {', '.join(hidden)}.")

    unsupported = [pid for pid in requested if not set(scope_types) <= set(found[pid].scopes)]
    if unsupported:
        raise InvalidCustomRoleError(
            f"Permissions that do not support {', '.join(scope_types)}: {', '.join(unsupported)}."
        )
    return [found[pid] for pid in requested]


def _hidden_grants(role: AuthzRoleDefinition) -> set[str]:
    """Return the IDs of the hidden permissions the role grants, which an edit keeps (ADR 0038)."""
    return {
        grant.permission.identifier
        for grant in role.role_permissions.exclude(
            permission__in=AuthzPermissionDefinition.objects.visible()
        ).select_related("permission")
    }


def _check_dependencies(permissions: Sequence[AuthzPermissionDefinition], kept_hidden: Collection[str] = ()) -> None:
    """Reject permissions that leave out a direct or indirect dependency of one of them (ADR 0036 §7).

    The server does not add the missing dependencies. Hidden permissions the role keeps count as
    granted, but their own dependencies are not checked: clients cannot see them, so they could
    not fix the request, and the ``g2`` rows still grant those dependencies.
    """
    requested = {permission.identifier for permission in permissions}
    missing = missing_dependencies(requested | set(kept_hidden), AuthzPermissionDependency.objects.dependency_map())
    missing = {permission_id: absent for permission_id, absent in missing.items() if permission_id in requested}
    if missing:
        raise MissingPermissionDependenciesError(missing)


def _replace_grants(
    policy_store: PolicyStore, role: AuthzRoleDefinition, permissions: Sequence[AuthzPermissionDefinition]
) -> tuple[list[str], list[str]]:
    """Make the role's visible grants match the given permissions, changing only what differs.

    Grants of hidden permissions are kept. Clients cannot see or send hidden permissions, so the
    new list never names them, and hiding must not change permission checks (ADR 0038).

    Returns:
        tuple[list[str], list[str]]: The sorted IDs of the permissions added and removed.
    """
    current = list(
        role.role_permissions.filter(permission__in=AuthzPermissionDefinition.objects.visible()).select_related(
            "permission"
        )
    )
    wanted = {permission.pk for permission in permissions}
    granted = {grant.permission_id for grant in current}
    dropped = [grant for grant in current if grant.permission_id not in wanted]
    new = [permission for permission in permissions if permission.pk not in granted]
    _remove_grants(policy_store, role, dropped)
    _add_grants(policy_store, role, new)
    return sorted({permission.identifier for permission in new}), _permission_ids(dropped)


def _add_grants(
    policy_store: PolicyStore, role: AuthzRoleDefinition, permissions: Sequence[AuthzPermissionDefinition]
) -> None:
    """Store a grant and its ``p`` row for each permission in each of the role's scope types."""
    for permission in permissions:
        for scope_type in role.scopes:
            AuthzRolePermission.objects.create(role=role, permission=permission, scope=scope_type)
            policy_store.add_policy_row(PolicyRow.from_grant(role.role_id, permission.identifier, scope_type))


def _remove_grants(policy_store: PolicyStore, role: AuthzRoleDefinition, grants: Sequence[AuthzRolePermission]) -> None:
    """Delete the grants and their ``p`` rows."""
    for grant in grants:
        policy_store.remove_policy_row(PolicyRow.from_grant(role.role_id, grant.permission.identifier, grant.scope))
        grant.delete()
