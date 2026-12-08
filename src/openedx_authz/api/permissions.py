"""Public API for permissions management.

A permission is the authorization granted by a policy. It represents the
allowed actions(s) a subject can perform on an object. In Casbin, permissions
are not explicitly defined, but are inferred from the policy rules.
"""

from openedx_authz.api.data import ActionData, PermissionData, PolicyIndex, ScopeData, SubjectData
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.exceptions import raise_backend_errors_as_authz_errors

__all__ = [
    "get_permission_from_policy",
    "get_all_permissions_in_scope",
    "is_subject_allowed",
]


def get_permission_from_policy(policy: list[str]) -> PermissionData:
    """Convert a Casbin policy list to a PermissionData object.

    Args:
        policy: A list representing a Casbin policy.

    Returns:
        PermissionData: The corresponding PermissionData object.

    Raises:
        ValueError: If ``policy`` has fewer than ``PolicyIndex.required_width()`` elements.
    """
    _role, action, _scope, effect = PolicyIndex.parse(policy)
    return PermissionData(
        action=ActionData(namespaced_key=action),
        effect=effect,
    )


@raise_backend_errors_as_authz_errors
def get_all_permissions_in_scope(scope: ScopeData) -> list[PermissionData]:
    """Retrieve all permissions associated with a specific scope.

    Args:
        scope: The scope to filter permissions by.

    Returns:
        list of PermissionData: A list of PermissionData objects associated with the given scope.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    actions = enforcer.get_filtered_policy(PolicyIndex.SCOPE.value, scope.namespaced_key)
    return [get_permission_from_policy(action) for action in actions]


@raise_backend_errors_as_authz_errors
def is_subject_allowed(
    subject: SubjectData,
    action: ActionData,
    scope: ScopeData,
) -> bool:
    """Check if a subject has a specific permission in a given scope.

    Args:
        subject: The subject to check (e.g., user or service).
        action: The action to check (e.g., 'view_course').
        scope: The scope in which to check the permission (e.g., 'course-v1:edX+DemoX+2021_T1').

    Returns:
        bool: True if the subject has the specified permission in the scope, False otherwise.
    """
    enforcer = AuthzEnforcer.get_enforcer()
    return enforcer.enforce(subject.namespaced_key, action.namespaced_key, scope.namespaced_key)
