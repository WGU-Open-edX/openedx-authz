"""User-related API methods for role assignments and retrievals.

This module provides user-related API methods for assigning roles to users,
unassigning roles from users, and retrieving roles assigned to users within
the Open edX AuthZ framework.

These methods internally namespace user identifiers to ensure consistency
with the role management system, which uses namespaced subjects
(e.g., 'user^john_doe').
"""

import logging
from collections import defaultdict

from django.contrib.auth import get_user_model
from django.db.models import Q

from openedx_authz.api.data import (
    ActionData,
    PermissionData,
    RoleAssignmentData,
    RoleData,
    ScopeData,
    SuperAdminAssignmentData,
    UserAssignments,
    UserData,
)
from openedx_authz.api.permissions import is_subject_allowed
from openedx_authz.api.roles import (
    assign_role_to_subject_in_scope,
    batch_assign_role_to_subjects_in_scope,
    batch_unassign_role_from_subjects_in_scope,
    filter_role_assignments_visible_to_subject,
    get_all_subject_role_assignments_in_scope,
    get_role_assignments,
    get_scopes_for_subject_and_permission,
    get_subject_role_assignments,
    get_subject_role_assignments_for_role_in_scope,
    get_subject_role_assignments_in_scope,
    get_subjects_for_role_in_scope,
    unassign_role_from_subject_in_scope,
    unassign_subject_from_all_roles,
)
from openedx_authz.api.utils import get_user_assignment_map
from openedx_authz.exceptions import raise_backend_errors_as_authz_errors
from openedx_authz.utils import get_user_by_username_or_email, is_user_staff_or_superuser

log = logging.getLogger(__name__)

User = get_user_model()


__all__ = [
    "assign_role_to_user_in_scope",
    "batch_assign_role_to_users_in_scope",
    "unassign_role_from_user",
    "batch_unassign_role_from_users",
    "get_user_role_assignments",
    "get_user_role_assignments_per_scope_type",
    "get_user_role_assignments_in_scope",
    "get_user_role_assignments_for_role_in_scope",
    "get_user_role_assignments_filtered",
    "get_all_user_role_assignments_in_scope",
    "get_visible_role_assignments_for_user",
    "get_visible_role_user_counts",
    "get_visible_user_role_assignments_filtered_by_current_user",
    "is_user_allowed",
    "is_user_allowed_in_any_scope",
    "get_scopes_for_user_and_permission",
    "get_users_for_role_in_scope",
    "unassign_all_roles_from_user",
    "validate_users",
    "get_superadmin_assignments",
]


def assign_role_to_user_in_scope(user_external_key: str, role_external_key: str, scope_external_key: str) -> bool:
    """Assign a role to a user in a specific scope.

    Args:
        user (str): ID of the user (e.g., 'john_doe').
        role_external_key (str): Name of the role to assign.
        scope (str): Scope in which to assign the role.

    Returns:
        bool: True if the role was assigned successfully, False otherwise.
    """
    return assign_role_to_subject_in_scope(
        UserData(external_key=user_external_key),
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )


def batch_assign_role_to_users_in_scope(users: list[str], role_external_key: str, scope_external_key: str):
    """Assign a role to multiple users in a specific scope.

    Args:
        users (list of str): List of user IDs (e.g., ['john_doe', 'jane_smith']).
        role_external_key (str): Name of the role to assign.
        scope (str): Scope in which to assign the role.
    """
    namespaced_users = [UserData(external_key=username) for username in users]
    batch_assign_role_to_subjects_in_scope(
        namespaced_users,
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )


def unassign_role_from_user(user_external_key: str, role_external_key: str, scope_external_key: str):
    """Unassign a role from a user in a specific scope.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').
        role_external_key (str): Name of the role to unassign.
        scope_external_key (str): Scope in which to unassign the role.

    Returns:
        bool: True if the role was unassigned successfully, False otherwise.
    """
    return unassign_role_from_subject_in_scope(
        UserData(external_key=user_external_key),
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )


def batch_unassign_role_from_users(users: list[str], role_external_key: str, scope_external_key: str):
    """Unassign a role from multiple users in a specific scope.

    Args:
        users (list of str): List of user IDs (e.g., ['john_doe', 'jane_smith']).
        role_external_key (str): Name of the role to unassign.
        scope (str): Scope in which to unassign the role.
    """
    namespaced_users = [UserData(external_key=user) for user in users]
    batch_unassign_role_from_subjects_in_scope(
        namespaced_users,
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )


@raise_backend_errors_as_authz_errors
def get_user_role_assignments(user_external_key: str) -> list[RoleAssignmentData]:
    """Get all roles for a user across all scopes.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').

    Returns:
        list[RoleAssignmentData]: A list of role assignments and all their metadata assigned to the user.
    """
    return get_subject_role_assignments(UserData(external_key=user_external_key))


@raise_backend_errors_as_authz_errors
def get_user_role_assignments_per_scope_type(
    user_external_key: str,
    scope_types: tuple[type[ScopeData], ...],
) -> list[RoleAssignmentData]:
    """Get role assignments for a user matching any of the given scope types.

    Casbin policies store full scope keys (e.g., 'course-v1^course-v1:Org+Course+Run'), so there is no
    way to query by scope type directly; filtering happens here after fetching the user's assignments.

    Args:
        user_external_key: ID of the user (e.g., 'john_doe').
        scope_types: ScopeData subclasses (not instances). Assignments matching any of the given types are returned.

    Returns:
        list[RoleAssignmentData]: The user's assignments whose scope is an instance of any of the given scope types.
    """
    return [
        assignment
        for assignment in get_user_role_assignments(user_external_key=user_external_key)
        if isinstance(assignment.scope, scope_types)
    ]


@raise_backend_errors_as_authz_errors
def get_user_role_assignments_in_scope(user_external_key: str, scope_external_key: str) -> list[RoleAssignmentData]:
    """Get the roles assigned to a user in a specific scope.

    Args:
        user (str): ID of the user (e.g., 'john_doe').
        scope (str): Scope in which to retrieve the roles.

    Returns:
        list[RoleAssignmentData]: A list of role assignments assigned to the user in the specified scope.
    """
    return get_subject_role_assignments_in_scope(
        UserData(external_key=user_external_key),
        ScopeData(external_key=scope_external_key),
    )


@raise_backend_errors_as_authz_errors
def get_user_role_assignments_for_role_in_scope(
    role_external_key: str, scope_external_key: str
) -> list[RoleAssignmentData]:
    """Get all users assigned to a specific role across all scopes.

    Args:
        role_external_key (str): Name of the role (e.g., 'instructor').
        scope (str): Scope in which to retrieve the role assignments.

    Returns:
        list[RoleAssignmentData]: List of users assigned to the specified role in the given scope.
    """
    return get_subject_role_assignments_for_role_in_scope(
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )


@raise_backend_errors_as_authz_errors
def get_visible_user_role_assignments_filtered_by_current_user(
    user_external_key: str,
    orgs: list[str] = None,
    roles: list[str] = None,
    allowed_for_user_external_key: str = None,
) -> list[RoleAssignmentData]:
    """
    Get role assignments for a specific user, filtered by orgs and/or roles,
    and only include assignments that the specified user has permission to view.

    Args:
        user_external_key: The user to get assignments for (e.g., 'john_doe').
        orgs: Optional list of orgs to filter by (e.g., ['edX', 'MITx']).
        roles: Optional list of roles to filter by (e.g., ['library_admin']).
        allowed_for_user_external_key: The username to check permissions against (e.g., 'john_doe').

    Returns:
        list[RoleAssignmentData]: A list of role assignments for the user, filtered by orgs/roles and permissions.
    """
    user_role_assignments = get_user_role_assignments(user_external_key=user_external_key)

    if allowed_for_user_external_key:
        user_role_assignments = _filter_allowed_assignments(
            user_external_key=allowed_for_user_external_key,
            assignments=user_role_assignments,
        )

    # Only include assignments whose subject corresponds to an active user,
    # consistent with get_superadmin_assignments which filters by is_active=True.
    active_usernames = set(
        User.objects.filter(
            username__in=[a.subject.username for a in user_role_assignments],
            is_active=True,
        ).values_list("username", flat=True)
    )
    user_role_assignments = [a for a in user_role_assignments if a.subject.username in active_usernames]

    if orgs:
        # Filter by orgs
        user_role_assignments = [a for a in user_role_assignments if getattr(a.scope, "org", None) in orgs]
    if roles:
        # Filter by roles
        user_role_assignments = [
            a for a in user_role_assignments if any(role.external_key in roles for role in a.roles)
        ]
    return user_role_assignments


@raise_backend_errors_as_authz_errors
def get_user_role_assignments_filtered(
    *,
    user_external_key: str | None = None,
    role_external_key: str | None = None,
    scope_external_key: str | None = None,
) -> list[RoleAssignmentData]:
    """Get role assignments filtered by user, role, and/or scope.

    This function provides flexible filtering of role assignments by any combination
    of user, role, and scope. At least one filter parameter should be provided for
    meaningful results.

    Args:
        user_external_key: Optional user ID to filter by (e.g., 'john_doe').
        role_external_key: Optional role name to filter by (e.g., 'library_admin').
        scope_external_key: Optional scope to filter by (e.g., 'lib:DemoX:CSPROB').

    Returns:
        list[RoleAssignmentData]: Filtered role assignments.
    """
    return get_role_assignments(
        subject=UserData(external_key=user_external_key) if user_external_key else None,
        role=RoleData(external_key=role_external_key) if role_external_key else None,
        scope=ScopeData(external_key=scope_external_key) if scope_external_key else None,
    )


@raise_backend_errors_as_authz_errors
def get_all_user_role_assignments_in_scope(
    scope_external_key: str,
) -> list[RoleAssignmentData]:
    """Get all user role assignments in a specific scope.

    Args:
        scope (str): Scope in which to retrieve the user role assignments.

    Returns:
        list[RoleAssignmentData]: A list of user role assignments and all their metadata in the specified scope.
    """
    return get_all_subject_role_assignments_in_scope(ScopeData(external_key=scope_external_key))


def _filter_candidate_assignments_by_params(
    assignments: list[RoleAssignmentData],
    orgs: list[str] | None,
    scopes: list[str] | None,
    roles: list[str] | None,
) -> list[RoleAssignmentData]:
    """Reduce the candidate assignment set using cheap Python filters before authorization.

    Filters by org, scope external key, and role external key. All filters accept lists
    and are applied only when provided. This runs before the scope-based authorization
    pass to avoid paying the DB cost for assignments that would be dropped anyway.

    When filtering by scope, the hierarchy is respected: assignments at higher levels
    (org-level and platform-level globs) that apply to the queried scope are also
    included.  For example, filtering by ``course-v1:OpenedX+DemoX+DemoCourse`` will
    also keep assignments scoped to ``course-v1:OpenedX+*`` and ``course-v1:*``.

    Args:
        assignments: The full assignment list to filter. Each entry has exactly one role
            (one policy line), as produced by get_role_assignments.
        orgs: Optional list of org identifiers to keep (e.g., ['edX', 'MITx']), matched against scope.org.
        scopes: Optional list of scope external keys to keep (e.g., ['lib:DemoX:CSPROB']).
        roles: Optional list of role external keys to keep (e.g., ['library_admin', 'instructor']).

    Returns:
        The filtered assignment list.
    """
    if scopes:
        expanded_scopes = ScopeData.expand_keys_with_ancestors(scopes)
        assignments = [a for a in assignments if a.scope.external_key in expanded_scopes]
    if orgs:
        assignments = [a for a in assignments if getattr(a.scope, "org", None) in orgs]
    if roles:
        # get_role_assignments always produces one role per assignment, so use
        # a.roles[0] check to avoid iterating over the list of roles for every assignment
        assignments = [a for a in assignments if a.roles and a.roles[0].external_key in roles]
    return assignments


def _filter_allowed_assignments(
    assignments: list[RoleAssignmentData], user_external_key: str = None
) -> list[RoleAssignmentData]:
    """Return only the assignments the given viewer is authorized to see.

    Delegates to filter_role_assignments_visible_to_subject, which uses the viewer's
    own role assignments to determine scope visibility without calling Casbin enforce().
    Returns all assignments unchanged when no viewer is specified.

    Args:
        assignments: The candidate assignments to filter.
        user_external_key: Username of the viewer. If None, no filtering is applied.

    Returns:
        The subset of assignments the viewer is allowed to see.
    """
    if not user_external_key:
        # If no user is specified, return all assignments
        return assignments

    # Temporary: the scope-based filter in filter_role_assignments_visible_to_subject uses
    # key_match instead of enforce(), so the enforcer never runs is_admin_or_superuser_check.
    # Staff and superusers must return early here or they lose the access that check would have granted them.
    if is_user_staff_or_superuser(user_external_key):
        return assignments

    return filter_role_assignments_visible_to_subject(UserData(external_key=user_external_key), assignments)


@raise_backend_errors_as_authz_errors
def get_visible_role_assignments_for_user(
    orgs: list[str] = None,
    scopes: list[str] = None,
    roles: list[str] = None,
    allowed_for_user_external_key: str = None,
) -> list[UserAssignments]:
    """
    Get all user role assignments filtered by orgs and/or scopes, and only include
    assignments that the specified user has permission to view.

    Args:
        orgs: Optional list of orgs to filter by (e.g., ['edX', 'MITx']).
        scopes: Optional list of scopes to filter by (e.g., ['lib:DemoX:CSPROB']).
        allowed_for_user_external_key: The username to check permissions against (e.g., 'john_doe').

    Returns:
        list[UserAssignments]: A list of users with their role assignments, filtered by orgs/scopes and permissions.
    """
    user_role_assignments = get_user_role_assignments_filtered()

    user_role_assignments = _filter_candidate_assignments_by_params(
        user_role_assignments, orgs=orgs, scopes=scopes, roles=roles
    )

    if allowed_for_user_external_key:
        user_role_assignments = _filter_allowed_assignments(
            user_external_key=allowed_for_user_external_key,
            assignments=user_role_assignments,
        )

    return get_user_assignment_map(user_role_assignments)


@raise_backend_errors_as_authz_errors
def get_visible_role_user_counts(
    scope_types: list[str],
    allowed_for_user_external_key: str | None = None,
) -> dict[str, int]:
    """Count the distinct active users that hold each role in the given scope types.

    Backs the ``user_count`` of the role catalog. It counts users, not assignments: a
    user with a role in three courses adds 1 to that role. Only the assignments the viewer can see
    count, using the same scope-based visibility as the team members endpoints, and only
    active users count, so deactivated accounts don't inflate the Members column.

    Assignments are Casbin grouping policies whose scope column holds full keys or globs, so they
    can't be grouped by scope type in SQL. They are loaded once and counted in Python, with one
    query for the active users.

    Args:
        scope_types: The scope types to count in (e.g., ``['course-v1', 'lib']``). Org and platform
            globs of a scope type (e.g., ``lib:Org1:*``) count as that scope type.
        allowed_for_user_external_key: The username of the viewer. If None, every assignment counts.

    Returns:
        dict[str, int]: The user count by role external key. Roles without active, visible users
            are left out.
    """
    assignments = [
        assignment
        for assignment in get_role_assignments()
        if isinstance(assignment.subject, UserData) and assignment.scope.NAMESPACE in scope_types
    ]
    assignments = _filter_allowed_assignments(assignments, user_external_key=allowed_for_user_external_key)

    active_usernames = set(
        User.objects.filter(
            username__in={assignment.subject.username for assignment in assignments},
            is_active=True,
        ).values_list("username", flat=True)
    )

    usernames_by_role: dict[str, set[str]] = defaultdict(set)
    for assignment in assignments:
        if assignment.subject.username not in active_usernames:
            continue
        for role in assignment.roles:
            usernames_by_role[role.external_key].add(assignment.subject.username)
    return {role: len(usernames) for role, usernames in usernames_by_role.items()}


@raise_backend_errors_as_authz_errors
def is_user_allowed(
    user_external_key: str,
    action_external_key: str,
    scope_external_key: str,
) -> bool:
    """Check if a user has a specific permission in a given scope.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').
        action_external_key (str): The action to check (e.g., 'view_course').
        scope_external_key (str): The scope in which to check the permission (e.g., 'course-v1:edX+DemoX+2021_T1').

    Returns:
        bool: True if the user has the specified permission in the scope, False otherwise.
    """
    return is_subject_allowed(
        UserData(external_key=user_external_key),
        ActionData(external_key=action_external_key),
        ScopeData(external_key=scope_external_key),
    )


@raise_backend_errors_as_authz_errors
def is_user_allowed_in_any_scope(
    user_external_key: str,
    action_external_key: str,
) -> bool:
    """Check if a user has a specific permission in at least one scope.

    Staff and superusers are always allowed, since they implicitly have every
    permission across all scopes.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').
        action_external_key (str): The action to check (e.g., 'manage_library_team').

    Returns:
        bool: True if the user is staff/superuser or has the specified permission
            in any scope, False otherwise.
    """
    if is_user_staff_or_superuser(user_external_key):
        return True
    return bool(get_scopes_for_user_and_permission(user_external_key, action_external_key))


@raise_backend_errors_as_authz_errors
def get_users_for_role_in_scope(role_external_key: str, scope_external_key: str) -> list[UserData]:
    """Get all the users assigned to a specific role in a specific scope.

    Args:
        role_external_key (str): The role to filter users (e.g., 'library_admin').
        scope_external_key (str): The scope to filter users (e.g., 'lib:DemoX:CSPROB').

    Returns:
        list[UserData]: A list of users assigned to the specified role in the specified scope.
    """
    users = get_subjects_for_role_in_scope(
        RoleData(external_key=role_external_key),
        ScopeData(external_key=scope_external_key),
    )
    return [UserData(namespaced_key=user.namespaced_key) for user in users]


@raise_backend_errors_as_authz_errors
def get_scopes_for_user_and_permission(
    user_external_key: str,
    action_external_key: str,
) -> list[ScopeData]:
    """Get all scopes where a specific user is assigned a specific permission.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').
        action_external_key (str): The action to filter scopes (e.g., 'view', 'edit').

    Returns:
        list[ScopeData]: A list of scopes where the user is assigned the specified permission.
    """
    return get_scopes_for_subject_and_permission(
        UserData(external_key=user_external_key),
        PermissionData(action=ActionData(external_key=action_external_key)),
    )


def unassign_all_roles_from_user(user_external_key: str) -> bool:
    """Unassign all roles from a user across all scopes.

    Args:
        user_external_key (str): ID of the user (e.g., 'john_doe').

    Returns:
        bool: True if any roles were removed, False otherwise.
    """
    return unassign_subject_from_all_roles(UserData(external_key=user_external_key))


@raise_backend_errors_as_authz_errors
def validate_users(user_identifiers: list[str]) -> tuple[list[str], list[str]]:
    """Validate a list of user identifiers.

    Args:
        user_identifiers (list[str]): List of usernames or emails to validate

    Returns:
        tuple: (valid_users, invalid_users) lists
    """
    valid_users = []
    invalid_users = []

    for user_identifier in user_identifiers:
        try:
            user = get_user_by_username_or_email(user_identifier)
            if user.is_active:
                valid_users.append(user_identifier)
            else:
                invalid_users.append(user_identifier)
        except User.DoesNotExist:
            invalid_users.append(user_identifier)

    return valid_users, invalid_users


@raise_backend_errors_as_authz_errors
def get_superadmin_assignments(user_external_keys: list[str] | None = None) -> list[SuperAdminAssignmentData]:
    """Returns all superadmins as SuperAdminAssignmentData.

    A superadmin is a User with a Django staff or superuser role.
    Superadmins automatically are allowed to do any action.

    Args:
        user_external_keys (list[str] or None): To filter by usernames

    Returns:
        list[SuperAdminAssignmentData]: The superadmin data
    """
    superadmin_filter = Q(is_active=True) & (Q(is_staff=True) | Q(is_superuser=True))
    if user_external_keys is not None:
        superadmin_filter &= Q(username__in=user_external_keys)
    requested_users = User.objects.filter(superadmin_filter)

    superadmin_assignments: list[SuperAdminAssignmentData] = []
    for requested_user in requested_users:
        superadmin_assignments.append(
            SuperAdminAssignmentData(
                user=requested_user,
                is_staff=requested_user.is_staff,
                is_superuser=requested_user.is_superuser,
            )
        )
    return superadmin_assignments
