"""Errors raised by the role catalog and the custom role API (ADR 0035).

They live in their own module because the catalog, the custom role operations and the role
assignment API raise them, and the custom role operations already depend on the assignment API.

The base types from ``openedx_authz.exceptions`` are re-exported here so callers of the public
API can import every error from ``openedx_authz.api``.
"""

from openedx_authz.exceptions import AuthzBackendError, AuthzError, AuthzValidationError

__all__ = [
    "AuthzBackendError",
    "AuthzError",
    "AuthzValidationError",
    "CustomRoleError",
    "CustomRoleHasAssignmentsError",
    "CustomRoleNameTakenError",
    "CustomRoleNotFoundError",
    "InvalidCustomRoleError",
    "MissingPermissionDependenciesError",
    "RoleNotFoundError",
    "StaticRoleError",
]


class RoleNotFoundError(AuthzError):
    """No visible role, static or custom, has this ID."""


class CustomRoleError(AuthzError):
    """Base class for the errors raised when changing or assigning custom roles."""


class CustomRoleNotFoundError(CustomRoleError):
    """No custom role with this ID exists, or it has been removed."""


class StaticRoleError(CustomRoleError):
    """The role is a static role, which cannot be edited or removed through custom role operations."""


class InvalidCustomRoleError(CustomRoleError):
    """The requested name or permissions cannot make a valid custom role."""


class MissingPermissionDependenciesError(InvalidCustomRoleError):
    """The permissions leave out a direct or indirect dependency of another permission in the set (ADR 0036 §7)."""

    def __init__(self, missing: dict[str, tuple[str, ...]]) -> None:
        """Keep the missing dependencies so callers can report which permissions need which.

        Args:
            missing (dict[str, tuple[str, ...]]): Each permission with missing dependencies,
                mapped to the IDs of the dependencies it is missing.
        """
        details = "; ".join(f"{permission_id} needs {', '.join(absent)}" for permission_id, absent in missing.items())
        super().__init__(f"Permissions are missing their dependencies: {details}.")
        self.missing = missing


class CustomRoleNameTakenError(CustomRoleError):
    """Another role that has not been removed already uses the display name, ignoring case."""


class CustomRoleHasAssignmentsError(CustomRoleError):
    """The role still has assignments and the caller did not ask to delete them."""

    def __init__(self, role_id: str, assignment_count: int) -> None:
        """Keep the role and its number of assignments so callers can report them.

        Args:
            role_id (str): The ID of the custom role that was not removed.
            assignment_count (int): How many assignments the role still has.
        """
        super().__init__(
            f"Custom role {role_id!r} has {assignment_count} assignment(s); "
            "removing it requires explicitly deleting them."
        )
        self.role_id = role_id
        self.assignment_count = assignment_count
