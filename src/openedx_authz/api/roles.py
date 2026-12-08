"""Public API for roles management.

A role is named group of permissions (actions). Instead of assigning permissions to each
subject, permissions can be assigned to a role, and subjects inherit the role's
permissions.

We'll interact with roles through this API, which will use the enforcer
internally to manage the underlying policies and role assignments.
"""

import logging
from collections import defaultdict

from casbin.util import key_match_func
from crum import get_current_user
from django.db import transaction
from openedx_events.authz.data import RoleAssignmentData as RoleAssignmentEventData
from openedx_events.authz.signals import ROLE_ASSIGNMENT_CREATED, ROLE_ASSIGNMENT_DELETED

from openedx_authz.api.data import (
    GroupingPolicyIndex,
    PermissionData,
    PolicyIndex,
    RoleAssignmentData,
    RoleData,
    ScopeData,
    SubjectData,
)
from openedx_authz.api.exceptions import CustomRoleNotFoundError
from openedx_authz.api.permissions import get_permission_from_policy
from openedx_authz.constants import CUSTOM_ROLE_ID_PREFIX
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.engine.policy import policy_write_lock
from openedx_authz.exceptions import AuthzBackendError, raise_backend_errors_as_authz_errors
from openedx_authz.models import ExtendedCasbinRule
from openedx_authz.models.core import RoleAssignmentAudit
from openedx_authz.models.schema import AuthzRoleDefinition

__all__ = [
    "assign_role_to_subject_in_scope",
    "batch_assign_role_to_subjects_in_scope",
    "batch_unassign_role_from_subjects_in_scope",
    "get_all_roles_in_scope",
    "get_all_roles_names",
    "get_subject_role_assignments_in_scope",
    "get_subject_role_assignments_for_role_in_scope",
    "get_all_subject_role_assignments",
    "get_all_subject_role_assignments_in_scope",
    "get_permissions_for_active_roles_in_scope",
    "get_permissions_for_roles",
    "get_permissions_for_single_role",
    "get_role_assignments",
    "get_role_definitions_in_scope",
    "get_scopes_for_subject_and_permission",
    "get_subject_role_assignments",
    "get_subject_role_assignments_for_role_in_scope",
    "get_subject_role_assignments_in_scope",
    "get_all_role_assignments_per_scope_type",
    "unassign_role_from_subject_in_scope",
    "unassign_subject_from_all_roles",
    "filter_role_assignments_visible_to_subject",
]

# TODO: these are the concerns we still have to address:
# 1. should we dependency inject the enforcer to the API functions?
# For now, we create a global enforcer instance for testing purposes
# 2. Where should we call load_filtered_policy? It makes sense to preload
# it based on the scope for enforcement time? What about these API functions?
# I believe they assume the enforcer is already loaded with the relevant policies
# in this case, ALL the policies, but that might not be the case

log = logging.getLogger(__name__)


@raise_backend_errors_as_authz_errors
def get_permissions_for_single_role(
    role: RoleData,
) -> list[PermissionData]:
    """Get the permissions (actions) for a single role.

    Args:
        role: A RoleData object representing the role.

    Returns:
        list[PermissionData]: A list of PermissionData objects associated with the given role.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    policies = enforcer.get_implicit_permissions_for_user(role.namespaced_key)
    return [get_permission_from_policy(policy) for policy in policies]


@raise_backend_errors_as_authz_errors
def get_permissions_for_roles(
    roles: list[RoleData],
) -> dict[str, dict[str, list[PermissionData | str]]]:
    """Get the permissions (actions) for a list of roles.

    Args:
        role_names: A list of role names or a single role name.

    Returns:
        dict[str, list[PermissionData]]: A dictionary mapping role names to their permissions and scopes.
    """
    permissions_by_role = {}

    for role in roles:
        permissions_by_role[role.external_key] = {"permissions": get_permissions_for_single_role(role)}

    return permissions_by_role


@raise_backend_errors_as_authz_errors
def get_permissions_for_active_roles_in_scope(
    scope: ScopeData, role: RoleData | None = None
) -> dict[str, dict[str, list[PermissionData | str]]]:
    """Retrieve all permissions granted by the specified roles within the given scope.

    This function operates on the principle that roles defined in policies are templates
    that become active only when assigned to subjects with specific scopes.

    Role Definition vs Role Assignment:

    - Policy roles define potential permissions with namespace patterns (e.g., 'lib^*')
    - Actual permissions are granted only when roles are assigned to subjects with
      concrete scopes (e.g., 'lib^lib:DemoX:CSPROB')
    - The namespace pattern in the policy ('lib^*') indicates the role is designed
      for resources in that namespace, but doesn't grant blanket access
    - The specific scope at assignment time ('lib^lib:DemoX:CSPROB') determines the exact
      resource the permissions apply to

    Behavior:

    - Returns permissions only for roles that have been assigned to subjects
    - Unassigned roles (those defined in policy but not given to any subject)
      contribute no permissions to the result
    - Scope filtering ensures permissions are returned only for the specified
      resource scope, not for the broader namespace pattern

    Returns:
        dict[str, list[PermissionData]]: A dictionary mapping the role external_key to its
        permissions and scopes.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    filtered_policy = enforcer.get_filtered_grouping_policy(GroupingPolicyIndex.SCOPE.value, scope.namespaced_key)

    if role:
        filtered_policy = [
            policy for policy in filtered_policy if policy[GroupingPolicyIndex.ROLE.value] == role.namespaced_key
        ]

    return get_permissions_for_roles(
        [RoleData(namespaced_key=policy[GroupingPolicyIndex.ROLE.value]) for policy in filtered_policy]
    )


@raise_backend_errors_as_authz_errors
def get_role_definitions_in_scope(scope: ScopeData) -> list[RoleData]:
    """Get all role definitions available in a specific scope.

    See `get_permissions_for_active_roles_in_scope` for explanation of role
    definitions vs assignments.

    Args:
        scope: The scope to filter roles (e.g., 'lib^*' or '*' for global).

    Returns:
        list[Role]: A list of roles.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    policy_filtered = enforcer.get_filtered_policy(PolicyIndex.SCOPE.value, scope.namespaced_key)

    permissions_per_role = defaultdict(
        lambda: {
            "permissions": [],
            "scopes": [],
        }
    )
    for policy in policy_filtered:
        permissions_per_role[policy[PolicyIndex.ROLE.value]]["scopes"].append(
            ScopeData(namespaced_key=policy[PolicyIndex.SCOPE.value])
        )  # TODO: I don't think this actually gets used anywhere
        permissions_per_role[policy[PolicyIndex.ROLE.value]]["permissions"].append(get_permission_from_policy(policy))

    return [
        RoleData(
            namespaced_key=role,
            permissions=permissions["permissions"],
        )
        for role, permissions in permissions_per_role.items()
    ]


@raise_backend_errors_as_authz_errors
def get_all_roles_names() -> list[str]:
    """Get all the available roles names in the current environment.

    Returns:
        list[str]: A list of role names.
    """
    return AuthzEnforcer.get_enforcer().get_all_subjects()


@raise_backend_errors_as_authz_errors
def get_all_roles_in_scope(scope: ScopeData) -> list[list[str]]:
    """Get all the available role grouping policies in a specific scope.

    Args:
        scope: The scope to filter roles (e.g., 'lib^*' or '*' for global).

    Returns:
        list[list[str]]: A list of policies in the specified scope.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    return enforcer.get_filtered_grouping_policy(GroupingPolicyIndex.SCOPE.value, scope.namespaced_key)


def assign_role_to_subject_in_scope(subject: SubjectData, role: RoleData, scope: ScopeData) -> bool:
    """Assign a role to a subject within a specific scope.

    This function creates a role assignment by adding a grouping policy to the enforcer and
    creating an ExtendedCasbinRule for auditing purposes. It also sends a ROLE_ASSIGNMENT_CREATED event
    after the transaction commits.

    A custom role must exist and not be removed (ADR 0035). It is checked and assigned under the
    policy write lock, which removing a custom role also holds, so an assignment cannot slip in
    while the role is being removed.

    Args:
        subject: The ID of the subject.
        role: The role to assign.
        scope: The scope to assign the role to.

    Returns:
        bool: True if the role was assigned successfully, False otherwise.

    Raises:
        CustomRoleNotFoundError: If the role is a custom role that does not exist or was removed.
    """
    if not role.external_key.startswith(CUSTOM_ROLE_ID_PREFIX):
        return _add_role_assignment(subject, role, scope)
    with policy_write_lock():
        _ensure_active_custom_role(role)
        return _add_role_assignment(subject, role, scope)


def _ensure_active_custom_role(role: RoleData) -> None:
    """Reject a custom role that has no definition or has been removed.

    The database may match the ID ignoring case or accents (MySQL collation), while Casbin matches
    it exactly, so the stored ID is compared again to reject a different spelling of it.
    """
    stored_ids = AuthzRoleDefinition.objects.user_defined().active().filter(role_id=role.external_key)
    if role.external_key not in stored_ids.values_list("role_id", flat=True):
        raise CustomRoleNotFoundError(f"There is no custom role {role.external_key!r}.")


def _add_role_assignment(subject: SubjectData, role: RoleData, scope: ScopeData) -> bool:
    """Add the grouping policy and its ExtendedCasbinRule, and send ROLE_ASSIGNMENT_CREATED on commit."""
    enforcer = AuthzEnforcer.get_enforcer()
    adapter = AuthzEnforcer.get_adapter()

    with transaction.atomic():
        role_assignment = enforcer.add_role_for_user_in_domain(
            subject.namespaced_key,
            role.namespaced_key,
            scope.namespaced_key,
        )
        if not role_assignment:
            return False
        extended_rule = ExtendedCasbinRule.create_based_on_policy(
            subject,
            role,
            scope,
            adapter,
        )
        if not extended_rule:
            raise AuthzBackendError("Failed to create ExtendedCasbinRule for the assignment")

    # .. event_implemented_name: ROLE_ASSIGNMENT_CREATED
    # .. event_type: org.openedx.authz.role_assignment.created
    transaction.on_commit(
        lambda: ROLE_ASSIGNMENT_CREATED.send_event(
            role_assignment=RoleAssignmentEventData(
                operation=RoleAssignmentAudit.OPERATIONS.created,
                subject=subject.namespaced_key,
                role=role.namespaced_key,
                scope=scope.namespaced_key,
                actor_id=getattr(get_current_user(), "id", None),
            )
        )
    )

    # Invalidate policy cache to ensure changes are picked up
    AuthzEnforcer.invalidate_policy_cache()
    return True


def batch_assign_role_to_subjects_in_scope(subjects: list[SubjectData], role: RoleData, scope: ScopeData) -> None:
    """Assign a role to a list of subjects.

    Args:
        subjects: A list of subject IDs.
        role: The role to assign.
    """
    for subject in subjects:
        assign_role_to_subject_in_scope(subject, role, scope)


def unassign_role_from_subject_in_scope(subject: SubjectData, role: RoleData, scope: ScopeData) -> bool:
    """Unassign a role from a subject within a specific scope.

    This function removes a role assignment by deleting the corresponding grouping policy from the enforcer and
    deleting the associated ExtendedCasbinRule for auditing purposes. It also sends a ROLE_ASSIGNMENT_DELETED event
    after the transaction commits.

    Args:
        subject: The ID of the subject.
        role: The role to unassign.
        scope: The scope from which to unassign the role.

    Returns:
        bool: True if the role was unassigned successfully, False otherwise.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    success = enforcer.delete_roles_for_user_in_domain(
        subject.namespaced_key, role.namespaced_key, scope.namespaced_key
    )

    # .. event_implemented_name: ROLE_ASSIGNMENT_DELETED
    # .. event_type: org.openedx.authz.role_assignment.deleted
    if success:
        transaction.on_commit(
            lambda: ROLE_ASSIGNMENT_DELETED.send_event(
                role_assignment=RoleAssignmentEventData(
                    operation=RoleAssignmentAudit.OPERATIONS.deleted,
                    subject=subject.namespaced_key,
                    role=role.namespaced_key,
                    scope=scope.namespaced_key,
                    actor_id=getattr(get_current_user(), "id", None),
                )
            )
        )

    # Invalidate policy cache to ensure changes are picked up
    AuthzEnforcer.invalidate_policy_cache()
    return success


def batch_unassign_role_from_subjects_in_scope(subjects: list[SubjectData], role: RoleData, scope: ScopeData) -> None:
    """Unassign a role from a list of subjects.

    Args:
        subjects: A list of subject IDs.
        role_name: The external_key of the role.
        scope: The scope from which to unassign the role.
    """
    for subject in subjects:
        unassign_role_from_subject_in_scope(subject, role, scope)


@raise_backend_errors_as_authz_errors
def get_all_subject_role_assignments() -> list[RoleAssignmentData]:
    """Get all the roles for every subject across all scopes.

    Returns:
        list[RoleAssignmentData]: A list of role assignments for the subject.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    role_assignments = []
    for policy in enforcer.get_grouping_policy():
        subject = SubjectData(namespaced_key=policy[GroupingPolicyIndex.SUBJECT.value])
        role = RoleData(namespaced_key=policy[GroupingPolicyIndex.ROLE.value])
        role.permissions = get_permissions_for_single_role(role)

        role_assignments.append(
            RoleAssignmentData(
                subject=subject,
                roles=[role],
                scope=ScopeData(namespaced_key=policy[GroupingPolicyIndex.SCOPE.value]),
            )
        )
    return role_assignments


@raise_backend_errors_as_authz_errors
def get_subject_role_assignments(subject: SubjectData) -> list[RoleAssignmentData]:
    """Get all the roles for a subject across all scopes.

    Args:
        subject: The SubjectData object representing the subject (e.g., SubjectData(external_key='john_doe')).

    Returns:
        list[RoleAssignmentData]: A list of role assignments for the subject.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    role_assignments = []
    for policy in enforcer.get_filtered_grouping_policy(GroupingPolicyIndex.SUBJECT.value, subject.namespaced_key):
        role = RoleData(namespaced_key=policy[GroupingPolicyIndex.ROLE.value])
        role.permissions = get_permissions_for_single_role(role)

        role_assignments.append(
            RoleAssignmentData(
                subject=subject,
                roles=[role],
                scope=ScopeData(namespaced_key=policy[GroupingPolicyIndex.SCOPE.value]),
            )
        )
    return role_assignments


def _get_field_index_and_values(
    subject: SubjectData | None,
    role: RoleData | None,
    scope: ScopeData | None,
) -> tuple[int, list[str]]:
    """Build field index and values for Casbin's get_filtered_grouping_policy.

    Returns the leftmost non-None field as field_index and a list of consecutive
    values starting from that index. Empty strings serve as wildcards for positions
    between specified values.

    Args:
        subject: Optional subject to filter by.
        role: Optional role to filter by.
        scope: Optional scope to filter by.

    Returns:
        tuple: (field_index, field_values) where field_index is the starting position
            and field_values are the consecutive filter values from that position.

     Examples:
        >>> _get_field_index_and_values(user, None, None)
        (0, ['user^steve'])
        >>> _get_field_index_and_values(user, role, None)
        (0, ['user^steve', 'role^course_admin'])
        >>> _get_field_index_and_values(None, role, scope)
        (1, ['role^course_admin', 'course-v1^course-v1:OpenedX+Demo+Course'])
        >>> _get_field_index_and_values(user, None, scope)
        (0, ['user^steve', '', 'course-v1^course-v1:OpenedX+Demo+Course'])
        >>> _get_field_index_and_values(None, None, scope)
        (2, ['course-v1^course-v1:OpenedX+Demo+Course'])
    """
    fields = [subject, role, scope]
    field_index = 0

    for index, field in enumerate(fields):
        if field is not None:
            field_index = index
            break

    values = [field.namespaced_key if field else "" for field in fields]

    # Take slice from first defined field
    field_values = values[field_index:]

    # Remove trailing wildcards
    while field_values and field_values[-1] == "":
        field_values.pop()

    return field_index, field_values


@raise_backend_errors_as_authz_errors
def get_role_assignments(
    *,
    subject: SubjectData | None = None,
    role: RoleData | None = None,
    scope: ScopeData | None = None,
) -> list[RoleAssignmentData]:
    """Get all the roles for a subject across all scopes filtered by the given filters.

    Args:
        subject: Optional SubjectData object to filter by.
        role: Optional RoleData object to filter by.
        scope: Optional ScopeData object to filter by.

    Returns:
        list[RoleAssignmentData]: A list of RoleAssignmentData objects filtered by the given filters.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    role_assignments = []
    field_index, field_values = _get_field_index_and_values(subject, role, scope)
    policies = enforcer.get_filtered_grouping_policy(field_index, *field_values)

    _perm_cache: dict[str, list[PermissionData]] = {}
    for policy in policies:
        role = RoleData(namespaced_key=policy[GroupingPolicyIndex.ROLE.value])
        if role.namespaced_key not in _perm_cache:
            _perm_cache[role.namespaced_key] = get_permissions_for_single_role(role)
        role.permissions = _perm_cache[role.namespaced_key]
        role_assignments.append(
            RoleAssignmentData(
                subject=SubjectData(namespaced_key=policy[GroupingPolicyIndex.SUBJECT.value]),
                roles=[role],
                scope=ScopeData(namespaced_key=policy[GroupingPolicyIndex.SCOPE.value]),
            )
        )
    return role_assignments


@raise_backend_errors_as_authz_errors
def get_subject_role_assignments_in_scope(subject: SubjectData, scope: ScopeData) -> list[RoleAssignmentData]:
    """Get the roles for a subject in a specific scope.

    Args:
        subject: The SubjectData object representing the subject (e.g., SubjectData(external_key='john_doe')).
        scope: The ScopeData object representing the scope (e.g., ScopeData(external_key='lib:DemoX:CSPROB')).

    Returns:
        list[RoleAssignmentData]: A list of role assignments for the subject in the scope.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    # TODO: we still need to get the remaining data for the role like email, etc
    role_assignments = []
    for namespaced_key in enforcer.get_roles_for_user_in_domain(subject.namespaced_key, scope.namespaced_key):
        role = RoleData(namespaced_key=namespaced_key)
        role_assignments.append(
            RoleAssignmentData(
                subject=subject,
                roles=[
                    RoleData(
                        namespaced_key=namespaced_key,
                        permissions=get_permissions_for_single_role(role),
                    )
                ],
                scope=scope,
            )
        )
    return role_assignments


@raise_backend_errors_as_authz_errors
def get_subject_role_assignments_for_role_in_scope(role: RoleData, scope: ScopeData) -> list[RoleAssignmentData]:
    """Get the subjects assigned to a specific role in a specific scope.

    Args:
        role: The RoleData object representing the role (e.g., RoleData(external_key='library_admin')).
        scope: The ScopeData object representing the scope (e.g., ScopeData(external_key='lib:DemoX:CSPROB')).

    Returns:
        list[RoleAssignmentData]: A list of subjects assigned to the specified role in the specified scope.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    role_assignments = []
    for subject in enforcer.get_users_for_role_in_domain(role.namespaced_key, scope.namespaced_key):
        if subject.startswith(f"{RoleData.NAMESPACE}{RoleData.SEPARATOR}"):
            # Skip roles that are also subjects
            continue

        role_assignments.append(
            RoleAssignmentData(
                subject=SubjectData(namespaced_key=subject),
                roles=[
                    RoleData(
                        namespaced_key=role.namespaced_key,
                        permissions=get_permissions_for_single_role(role),
                    )
                ],
                scope=scope,
            )
        )

    return role_assignments


@raise_backend_errors_as_authz_errors
def get_all_subject_role_assignments_in_scope(
    scope: ScopeData,
) -> list[RoleAssignmentData]:
    """Get all the subjects assigned to any role in a specific scope.

    Args:
        scope: The ScopeData object representing the scope (e.g., ScopeData(external_key='lib:DemoX:CSPROB')).

    Returns:
        list[RoleAssignmentData]: A list of role assignments for all subjects in the specified scope.
    """
    role_assignments_per_subject = {}
    roles_in_scope = get_all_roles_in_scope(scope)

    for policy in roles_in_scope:
        subject = SubjectData(namespaced_key=policy[GroupingPolicyIndex.SUBJECT.value])
        role = RoleData(namespaced_key=policy[GroupingPolicyIndex.ROLE.value])
        role.permissions = get_permissions_for_single_role(role)

        if subject.external_key in role_assignments_per_subject:
            role_assignments_per_subject[subject.external_key].roles.append(role)
            continue

        role_assignments_per_subject[subject.external_key] = RoleAssignmentData(
            subject=subject,
            roles=[role],
            scope=scope,
        )

    return list(role_assignments_per_subject.values())


@raise_backend_errors_as_authz_errors
def get_subjects_for_role_in_scope(role: RoleData, scope: ScopeData) -> list[SubjectData]:
    """Get all the subjects assigned to a specific role in a specific scope.

    Args:
        role (RoleData): The role to filter subjects.
        scope (ScopeData): The scope to filter subjects.

    Returns:
        list[SubjectData]: A list of subjects assigned to the specified role in the specified scope.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    policies = enforcer.get_filtered_grouping_policy(GroupingPolicyIndex.ROLE.value, role.namespaced_key)
    return [
        SubjectData(namespaced_key=policy[GroupingPolicyIndex.SUBJECT.value])
        for policy in policies
        if policy[GroupingPolicyIndex.SCOPE.value] == scope.namespaced_key
    ]


@raise_backend_errors_as_authz_errors
def get_scopes_for_subject_and_permission(
    subject: SubjectData,
    permission: PermissionData,
) -> list[ScopeData]:
    """Get all scopes where a specific subject has been assigned a specific permission via roles.

    Args:
        permission (PermissionData): The permission to filter scopes.
        subject (SubjectData): The subject to filter scopes.

    Returns:
        list[ScopeData]: A list of scopes where the subject is assigned the specified permission.
    """
    roles_for_subject = get_subject_role_assignments(subject)
    scopes = []
    for role_assignment in roles_for_subject:
        for role in role_assignment.roles:
            if permission in role.permissions and role_assignment.scope not in scopes:
                scopes.append(role_assignment.scope)
    return scopes


def unassign_subject_from_all_roles(subject: SubjectData) -> bool:
    """Unassign a subject from all roles across all scopes.

    Args:
        subject: The SubjectData object representing the subject to unassign.

    Returns:
        bool: True if any roles were removed, False otherwise.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    return enforcer.remove_filtered_grouping_policy(GroupingPolicyIndex.SUBJECT.value, subject.namespaced_key)


@raise_backend_errors_as_authz_errors
def get_all_role_assignments_per_scope_type(scope_types: tuple[type[ScopeData], ...]) -> list[RoleAssignmentData]:
    """Get all role assignments matching any of the given scope types.

    Loads all grouping policies from the enforcer and filters in Python. Casbin policies
    store full scope keys (e.g., 'course-v1^course-v1:Org+Course+Run'), so there is no
    way to query by scope type directly so the filtering must happen here.

    Args:
        scope_types: A list of ScopeData subclasses (not instances). Assignments matching
            any of the given types are returned.

    Returns:
        list[RoleAssignmentData]: All assignments whose scope is an instance of any of the given scope types.
    """
    return [
        role_assignment for role_assignment in get_role_assignments() if isinstance(role_assignment.scope, scope_types)
    ]


@raise_backend_errors_as_authz_errors
def filter_role_assignments_visible_to_subject(
    subject: SubjectData,
    candidate_assignments: list[RoleAssignmentData],
) -> list[RoleAssignmentData]:
    """Return only the assignments the given subject has permission to view.

    Looks up the scopes where the subject holds admin-view access (one DB query
    per distinct permission type across all assignments), then filters using
    key_match_func to support glob scope patterns. A viewer with admin-view
    access (ex. VIEW_LIBRARY_TEAM) to ``lib:DemoX:*`` will see all assignments
    whose scope matches that pattern.

    Args:
        subject: The viewer whose role assignments determine what is visible.
        candidate_assignments: The candidate assignments to filter.

    Returns:
        The subset of assignments the subject is allowed to see.
    """
    viewer_scopes_by_permission: dict[str, list[ScopeData]] = {}
    filtered_assignments = []
    for assignment in candidate_assignments:
        try:
            perm = assignment.scope.get_admin_view_permission()
        except NotImplementedError:
            log.warning("Skipping assignment with unsupported scope %r", assignment.scope.external_key)
            continue

        if perm.identifier not in viewer_scopes_by_permission:
            viewer_scopes_by_permission[perm.identifier] = get_scopes_for_subject_and_permission(subject, perm)
        viewer_scopes = viewer_scopes_by_permission[perm.identifier]

        # If any of the viewer's scopes match the assignment's scope, the assignment is visible to the viewer.
        if any(key_match_func(assignment.scope.namespaced_key, vs.namespaced_key) for vs in viewer_scopes):
            filtered_assignments.append(assignment)

    return filtered_assignments
