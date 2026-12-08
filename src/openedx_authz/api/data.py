"""Data classes and enums for representing roles, permissions, and policies."""

from __future__ import annotations

import re
from abc import abstractmethod
from enum import Enum
from functools import cached_property
from typing import Any, ClassVar, Type

from attrs import define
from opaque_keys import InvalidKeyError
from opaque_keys.edx.keys import CourseKey
from opaque_keys.edx.locator import LibraryLocatorV2
from organizations.models import Organization

from openedx_authz.authz import (
    COURSES_MANAGE_COURSE_TEAM,
    COURSES_VIEW_COURSE_TEAM,
    MANAGE_LIBRARY_TEAM,
    VIEW_LIBRARY_TEAM,
)
from openedx_authz.constants import DefinitionKind
from openedx_authz.data import (
    AUTHZ_POLICY_ATTRIBUTES_SEPARATOR,
    ActionData,
    AuthzBaseClass,
    AuthZData,
    GroupingPolicyIndex,
    PermissionData,
    PolicyIndex,
    RoleData,
)
from openedx_authz.exceptions import AuthzValidationError
from openedx_authz.models.scopes import get_content_library_model, get_course_overview_model

ContentLibrary = get_content_library_model()
CourseOverview = get_course_overview_model()

__all__ = [
    "ActionData",
    "AuthZData",
    "AuthzBaseClass",
    "ContentLibraryData",
    "CourseOverviewData",
    "DefinitionKind",
    "GroupingPolicyIndex",
    "OrgCourseOverviewGlobData",
    "OrgGlobData",
    "OrgContentLibraryGlobData",
    "PermissionData",
    "PlatformContentLibraryGlobData",
    "PlatformCourseOverviewGlobData",
    "PlatformGlobData",
    "PolicyIndex",
    "RoleAssignmentData",
    "RoleData",
    "ScopeData",
    "SubjectData",
    "SuperAdminAssignmentData",
    "UserAssignmentData",
    "UserData",
]

EXTERNAL_KEY_SEPARATOR = ":"
GLOBAL_SCOPE_WILDCARD = "*"
NAMESPACED_KEY_PATTERN = rf"^.+{re.escape(AUTHZ_POLICY_ATTRIBUTES_SEPARATOR)}.+$"


class ScopeMeta(type):
    """Metaclass for ScopeData to handle dynamic subclass instantiation based on namespace."""

    scope_registry: ClassVar[dict[str, Type["ScopeData"]]] = {}
    org_glob_registry: ClassVar[dict[str, Type["ScopeData"]]] = {}
    platform_glob_registry: ClassVar[dict[str, Type["ScopeData"]]] = {}

    def __init__(cls, name, bases, attrs):
        super().__init__(name, bases, attrs)

        if cls.IS_PLATFORM_GLOB and cls.NAMESPACE:
            cls.platform_glob_registry[cls.NAMESPACE] = cls
        elif cls.IS_ORG_GLOB and cls.NAMESPACE:
            cls.org_glob_registry[cls.NAMESPACE] = cls
        else:
            cls.scope_registry[cls.NAMESPACE] = cls

    def __call__(cls, *args, **kwargs):
        """Instantiate the appropriate ScopeData subclass dynamically.

        This metaclass enables polymorphic instantiation based on either the external_key
        format or the namespaced_key prefix, automatically returning the correct subclass.

        Instantiation modes:
            1. external_key: Determines subclass from the key format. The namespace prefix
               before the first ':' is used to look up the appropriate subclass.
               Example: ScopeData(external_key='lib:DemoX:CSPROB') → ContentLibraryData
               Example: ScopeData(external_key='lib:DemoX:*') → OrgContentLibraryGlobData

            2. namespaced_key: Determines subclass from the namespace prefix before '^'.
               Example: ScopeData(namespaced_key='lib^lib:DemoX:CSPROB') → ContentLibraryData
               Example: ScopeData(namespaced_key='lib^lib:DemoX:*') → OrgContentLibraryGlobData

        Usage patterns:
            - namespaced_key: Used when retrieving objects from the policy store
            - external_key: Used when initializing from user input or API calls

        Examples:
            >>> # From external key (e.g., API input)
            >>> scope = ScopeData(external_key='lib:DemoX:CSPROB')
            >>> isinstance(scope, ContentLibraryData)
            True
            >>> # From glob external key
            >>> scope = ScopeData(external_key='lib:DemoX:*')
            >>> isinstance(scope, OrgContentLibraryGlobData)
            True
            >>> # From namespaced key (e.g., policy store)
            >>> scope = ScopeData(namespaced_key='lib^lib:DemoX:CSPROB')
            >>> isinstance(scope, ContentLibraryData)
            True
        """
        if cls is not ScopeData:
            return super().__call__(*args, **kwargs)

        # The bare global wildcard '*' (which maps to 'global^*') is not a valid scope
        # type. Reject it early so callers get a clear AuthzValidationError. Namespaced wildcards
        # such as ScopeData(namespaced_key='lib^*') are still allowed because they carry
        # a meaningful namespace prefix.
        if kwargs.get("external_key") == GLOBAL_SCOPE_WILDCARD:
            raise AuthzValidationError(
                "Global scope wildcard '*' is not a valid scope. Use a specific scope key or a namespaced wildcard."
            )

        if "namespaced_key" in kwargs:
            scope_cls = cls.get_subclass_by_namespaced_key(kwargs["namespaced_key"])
            return super(ScopeMeta, scope_cls).__call__(*args, **kwargs)

        if "external_key" in kwargs:
            scope_cls = cls.get_subclass_by_external_key(kwargs["external_key"])
            return super(ScopeMeta, scope_cls).__call__(*args, **kwargs)

        return super().__call__(*args, **kwargs)

    @staticmethod
    def _is_platform_glob(external_key: str, namespace: str) -> bool:
        """Validate if the external key is a platform glob.

        Platform globs match the exact pattern: namespace:*
        Examples: 'lib:*', 'course-v1:*'

        Args:
            external_key (str): The external key to check.
            namespace (str): The namespace prefix.

        Returns:
            bool: True if the key is a platform-level glob pattern.
        """
        return external_key == f"{namespace}{EXTERNAL_KEY_SEPARATOR}{GLOBAL_SCOPE_WILDCARD}"

    @staticmethod
    def _is_org_glob(external_key: str, namespace: str) -> bool:
        """Validate if the external key is an organization-level glob.

        Org globs match patterns of the form: namespace:ORG{separator}*
        where ORG is a non-empty organization identifier and {separator} is
        namespace-specific (e.g., ':' for libraries, '+' for courses).
        Examples: 'lib:DemoX:*', 'course-v1:OpenedX+*'

        This method must be called after confirming the key is not a platform
        glob (i.e., _is_platform_glob returned False).

        Args:
            external_key (str): The external key to check.
            namespace (str): The namespace prefix.

        Returns:
            bool: True if the key is an organization-level glob pattern, False otherwise.
        """
        prefix = f"{namespace}{EXTERNAL_KEY_SEPARATOR}"

        if not external_key.startswith(prefix):
            return False

        if not external_key.endswith(GLOBAL_SCOPE_WILDCARD):
            return False
        # Extract the portion between the namespace prefix and the trailing wildcard.
        # For 'lib:DemoX:*'          → middle = 'DemoX:'
        # For 'course-v1:OpenedX+*'  → middle = 'OpenedX+'
        middle = external_key[len(prefix) : -len(GLOBAL_SCOPE_WILDCARD)]
        # Require at least 2 chars: one for the org identifier and one for the separator.
        return len(middle) >= 2

    @classmethod
    def get_subclass_by_namespaced_key(mcs, namespaced_key: str) -> Type["ScopeData"]:
        """Get the appropriate ScopeData subclass from the namespaced key.

        Extracts the namespace prefix (before '^') and returns the registered subclass.
        If the key contains a wildcard, returns the appropriate glob subclass.

        Args:
            namespaced_key: The namespaced key (e.g., 'lib^lib:DemoX:CSPROB', 'lib^lib:DemoX:*', 'global^generic').

        Returns:
            The ScopeData subclass for the namespace. Namespace wildcards (e.g.
            ``lib^*``, ``course-v1^*``) return ScopeData. Unregistered non-glob
            namespaces raise AuthzValidationError.

        Examples:
            >>> ScopeMeta.get_subclass_by_namespaced_key('course-v1^course-v1:WGU+CS002+2025_T1')
            <class 'CourseOverviewData'>
            >>> ScopeMeta.get_subclass_by_namespaced_key('lib^lib:DemoX:CSPROB')
            <class 'ContentLibraryData'>
            >>> ScopeMeta.get_subclass_by_namespaced_key('course-v1^course-v1:WGU+*')
            <class 'OrgCourseOverviewGlobData'>
            >>> ScopeMeta.get_subclass_by_namespaced_key('lib^lib:DemoX:*')
            <class 'OrgContentLibraryGlobData'>
            >>> ScopeMeta.get_subclass_by_namespaced_key('lib^*')
            <class 'ScopeData'>
            >>> ScopeMeta.get_subclass_by_namespaced_key('course-v1^*')
            <class 'ScopeData'>
        """
        # TODO: Default separator, can't access directly from class so made it a constant
        if not re.match(NAMESPACED_KEY_PATTERN, namespaced_key):
            raise AuthzValidationError(f"Invalid namespaced_key format: {namespaced_key}")

        namespace, external_key = namespaced_key.split(AUTHZ_POLICY_ATTRIBUTES_SEPARATOR, 1)

        # Check if this is a glob pattern (contains wildcard)
        is_glob = GLOBAL_SCOPE_WILDCARD in external_key

        if is_glob:
            # Check if this is a platform glob pattern first
            if mcs._is_platform_glob(external_key, namespace):
                platform_subclass = mcs.platform_glob_registry.get(namespace)
                if not platform_subclass:
                    raise AuthzValidationError(
                        f"Unknown platform glob scope: {namespace} for namespaced_key: {namespaced_key}"
                    )
                return platform_subclass

            # Check if it's an org glob pattern next
            if mcs._is_org_glob(external_key, namespace):
                org_subclass = mcs.org_glob_registry.get(namespace)
                if not org_subclass:
                    raise AuthzValidationError(
                        f"Unknown org glob scope: {namespace} for namespaced_key: {namespaced_key}"
                    )
                return org_subclass

            # The bare global wildcard has no namespace context and
            # breaks permission checks, so it is rejected.
            if namespace == ScopeData.NAMESPACE:
                raise AuthzValidationError(
                    f"Global scope wildcard '{namespaced_key}' is not a valid scope. "
                    "Use a specific scope key or a namespaced wildcard."
                )

            # Namespace wildcards (e.g. 'lib^*', 'course-v1^*') are allowed and used internally by the policy store.
            if external_key == GLOBAL_SCOPE_WILDCARD:
                if namespace not in mcs.scope_registry:
                    raise AuthzValidationError(f"Unknown scope: {namespace} for namespaced_key: {namespaced_key}")
                return ScopeData

            raise AuthzValidationError(
                f"Unknown glob pattern: '{namespaced_key}' is not a valid platform or org-level glob"
            )

        # If not a glob, return the standard scope class.
        scope_subclass = mcs.scope_registry.get(namespace)
        if not scope_subclass:
            raise AuthzValidationError(f"Unknown scope: {namespace} for namespaced_key: {namespaced_key}")
        return scope_subclass

    @classmethod
    def get_subclass_by_external_key(mcs, external_key: str) -> Type["ScopeData"]:
        """Get the appropriate ScopeData subclass from the external key format.

        Extracts the namespace from the external key (before the first ':') and validates
        the key format using the subclass's validate_external_key method.

        This method now also handles glob patterns by detecting wildcards and returning
        the appropriate glob subclass instead of the standard scope class.

        Args:
            external_key: The external key (e.g., 'lib:DemoX:CSPROB', 'lib:DemoX:*', 'global:generic').

        Returns:
            The ScopeData subclass corresponding to the namespace.
            If the key contains a wildcard, returns the corresponding glob subclass.

        Raises:
            AuthzValidationError: If the external_key format is invalid or namespace is not recognized.

        Examples:
            >>> ScopeMeta.get_subclass_by_external_key('lib:DemoX:CSPROB')
            <class 'ContentLibraryData'>
            >>> ScopeMeta.get_subclass_by_external_key('course-v1:OpenedX+CS101+2024')
            <class 'CourseOverviewData'>
            >>> ScopeMeta.get_subclass_by_external_key('lib:DemoX:*')
            <class 'OrgContentLibraryGlobData'>
            >>> ScopeMeta.get_subclass_by_external_key('course-v1:OpenedX+*')
            <class 'OrgCourseOverviewGlobData'>

        Notes:
            - The external_key format should be 'namespace:some-identifier' (e.g., 'lib:DemoX:CSPROB').
            - The namespace prefix before ':' is used to determine the subclass.
            - If a wildcard is detected, the platform_glob_registry or org_glob_registry is consulted first.
            - Each subclass must implement validate_external_key() to verify the full key format.
            - This won't work for org scopes that don't have explicit namespace prefixes.
              TODO: Handle org scopes differently.
        """
        if EXTERNAL_KEY_SEPARATOR not in external_key:
            raise AuthzValidationError(f"Invalid external_key format: {external_key}")

        namespace = external_key.split(EXTERNAL_KEY_SEPARATOR, 1)[0]

        # Check if this is a glob pattern (contains wildcard)
        is_glob = GLOBAL_SCOPE_WILDCARD in external_key

        if is_glob:
            if mcs._is_platform_glob(external_key, namespace):
                platform_subclass = mcs.platform_glob_registry.get(namespace)

                if not platform_subclass:
                    raise AuthzValidationError(
                        f"Unknown platform glob scope: {namespace} for external_key: {external_key}"
                    )
                if not platform_subclass.validate_external_key(external_key):
                    raise AuthzValidationError(f"Invalid external_key format for platform glob scope: {external_key}")

                return platform_subclass

            if mcs._is_org_glob(external_key, namespace):
                org_subclass = mcs.org_glob_registry.get(namespace)

                if not org_subclass:
                    raise AuthzValidationError(f"Unknown org glob scope: {namespace} for external_key: {external_key}")
                if not org_subclass.validate_external_key(external_key):
                    raise AuthzValidationError(f"Invalid external_key format for org glob scope: {external_key}")

                return org_subclass

            raise AuthzValidationError(
                f"Invalid glob pattern: '{external_key}' is not a valid platform or org-level glob"
            )

        scope_subclass = mcs.scope_registry.get(namespace)

        if not scope_subclass:
            raise AuthzValidationError(f"Unknown scope: {namespace} for external_key: {external_key}")
        if not scope_subclass.validate_external_key(external_key):
            raise AuthzValidationError(f"Invalid external_key format: {external_key}")

        return scope_subclass

    @classmethod
    def get_all_namespaces(mcs) -> dict[str, Type["ScopeData"]]:
        """Get all registered scope namespaces.

        Returns:
            dict[str, Type["ScopeData"]]: A dictionary of all namespace prefixes
                registered in the scope registry. Each namespace corresponds to
                a ScopeData subclass (e.g., 'lib', 'global').

        Examples:
            >>> ScopeMeta.get_all_namespaces()
            {'global': ScopeData, 'lib': ContentLibraryData, 'org': OrganizationData}
        """
        return mcs.scope_registry

    @classmethod
    def get_all_org_glob_namespaces(mcs) -> dict[str, Type["ScopeData"]]:
        """Get all registered organization-level glob scope namespaces.

        Returns:
            dict[str, Type["ScopeData"]]: A dictionary of all namespace prefixes
                registered in the organization glob registry. Each namespace corresponds
                to an org-level glob ScopeData subclass (e.g., 'course-v1', 'lib').

        Examples:
            >>> ScopeMeta.get_all_org_glob_namespaces()
            {'course-v1': OrgCourseOverviewGlobData, 'lib': OrgContentLibraryGlobData}
        """
        return mcs.org_glob_registry

    @classmethod
    def get_all_platform_glob_namespaces(mcs) -> dict[str, Type["ScopeData"]]:
        """Get all registered platform-level glob scope namespaces.

        Returns:
            dict[str, Type["ScopeData"]]: A dictionary of all namespace prefixes
                registered in the platform glob registry. Each namespace corresponds
                to a platform-level glob ScopeData subclass (e.g., 'course-v1', 'lib').

        Examples:
            >>> ScopeMeta.get_all_platform_glob_namespaces()
            {'course-v1': PlatformCourseOverviewGlobData, 'lib': PlatformContentLibraryGlobData}
        """
        return mcs.platform_glob_registry

    @classmethod
    def get_all_registered_scopes(mcs) -> list[Type["ScopeData"]]:
        """Get all registered scope subclasses across all registries.

        Returns:
            list[Type["ScopeData"]]: A unique list of all ScopeData subclasses registered in the standard,
                organization glob, and platform glob registries.

        Examples:
            >>> ScopeMeta.get_all_registered_scopes()
            [
                ScopeData,
                ContentLibraryData,
                OrgCourseOverviewGlobData,
                PlatformContentLibraryGlobData,
                PlatformCourseOverviewGlobData,
            ]
        """
        return list(
            {
                *mcs.scope_registry.values(),
                *mcs.org_glob_registry.values(),
                *mcs.platform_glob_registry.values(),
            }
        )

    @classmethod
    def validate_external_key(mcs, external_key: str) -> bool:
        """Validate the external_key format for the subclass.

        Args:
            external_key: The external key to validate.

        Returns:
            bool: True if valid, False otherwise.
        """
        raise NotImplementedError("Subclasses must implement validate_external_key method.")


@define
class ScopeData(AuthZData, metaclass=ScopeMeta):
    """A scope is a context in which roles and permissions are assigned.

    This is the base class for scope types. Specific scope types (like ContentLibraryData)
    are subclasses with their own namespace prefixes. This class is supposed to be generic
    and not tied to any specific scope type, holding attributes common to all scopes.

    Attributes:
        NAMESPACE: 'global' for generic scopes.
        external_key: The scope identifier without namespace (e.g., 'generic_scope').
        namespaced_key: The scope identifier with namespace (e.g., 'global^generic_scope').

    Examples:
        >>> scope = ScopeData(external_key='generic_scope')
        >>> scope.namespaced_key
        'global^generic_scope'
    """

    # The 'global' namespace is used for scopes that aren't tied to a specific resource type.
    # Custom global scopes that don't map to specific domain objects (e.g., 'global:some_scope')
    # are supported. Subclasses like ContentLibraryData ('lib') and CourseOverviewData ('course-v1')
    # represent concrete resource types with their own namespaces.
    # Note: the bare wildcard '*' (global^*) is NOT a valid scope and will raise AuthzValidationError.
    NAMESPACE: ClassVar[str] = "global"
    IS_ORG_GLOB: ClassVar[bool] = False
    IS_PLATFORM_GLOB: ClassVar[bool] = False

    @property
    def IS_GLOB(self) -> bool:
        """Whether this scope represents a glob pattern (org- or platform-level)."""
        return self.IS_ORG_GLOB or self.IS_PLATFORM_GLOB

    @property
    def ancestors(self) -> set[str]:
        """External keys of the scopes that hierarchically contain this one.

        The scope hierarchy is::

            specific resource  ->  organization glob  ->  platform glob

        A concrete scope is contained by the org-level glob of its organization and by
        the platform-level glob of its namespace. Subclasses that already sit higher in
        the hierarchy override this property to report their own ancestors.

        Returns:
            set[str]: The external keys of the scopes containing this one. Empty when the
                scope has no ancestors.

        Examples:
            >>> ScopeData(external_key='course-v1:DemoX+CS101+2024').ancestors
            {'course-v1:DemoX+*', 'course-v1:*'}
            >>> ScopeData(external_key='lib:DemoX:CSPROB').ancestors
            {'lib:DemoX:*', 'lib:*'}
        """
        namespace = type(self).NAMESPACE
        ancestor_keys: set[str] = set()

        # The base ScopeData has no 'org'; only concrete resource scopes derive one.
        org = getattr(self, "org", None)
        if org:  # pragma: no branch
            org_glob_cls = type(self).org_glob_registry.get(namespace)
            if org_glob_cls:
                ancestor_keys.add(org_glob_cls.build_external_key(org))

        platform_glob_cls = type(self).platform_glob_registry.get(namespace)
        if platform_glob_cls:  # pragma: no branch
            ancestor_keys.add(platform_glob_cls.build_external_key())

        return ancestor_keys

    @classmethod
    def expand_keys_with_ancestors(cls, external_keys: list[str]) -> set[str]:
        """Expand scope external keys to include their hierarchical ancestors.

        For each key, the org-level and platform-level ancestor scopes that also apply
        according to the scope hierarchy are added to the result. Keys that cannot be
        resolved to a registered scope type are kept as-is and not expanded, preserving
        exact-match behaviour for unknown keys.

        Args:
            external_keys (list[str]): The scope external keys to expand.

        Returns:
            set[str]: The original keys plus all applicable ancestors.

        Examples:
            >>> ScopeData.expand_keys_with_ancestors(['course-v1:DemoX+CS101+2024'])
            {'course-v1:DemoX+CS101+2024', 'course-v1:DemoX+*', 'course-v1:*'}
        """
        expanded: set[str] = set(external_keys)

        for external_key in external_keys:
            try:
                scope = ScopeData(external_key=external_key)
            except ValueError:
                # Unrecognised scope format - keep the original, skip expansion.
                continue
            expanded |= scope.ancestors

        return expanded

    @classmethod
    def validate_external_key(cls, _: str) -> bool:
        """Validate the external_key format for ScopeData.

        For the base ScopeData class, we accept any external_key works. This
        is only implemented for the sake of completeness. Subclasses should
        implement their own validation logic.

        Args:
            external_key: The external key to validate.

        Returns:
            bool: True if valid, False otherwise.
        """
        return True

    @classmethod
    @abstractmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        This method should be implemented on every ScopeData subclass to define
        which permission to check against when a user tries to see assignations
        related to this scope in the Admin Console.

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_view_permission method.")

    @classmethod
    @abstractmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        This method should be implemented on every ScopeData subclass to define
        which permission to check against when a user tries to manage assignations
        related to this scope in the Admin Console.

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_manage_permission method.")

    @abstractmethod
    def get_object(self) -> Any | None:
        """Retrieve the underlying domain object that this scope represents.

        This method fetches the actual Open edX object (e.g., ContentLibrary, Organization)
        associated with this scope's external_key. Subclasses should implement this to return
        their specific object types.

        Returns:
            Any | None: The domain object associated with this scope, or None if the object
                does not exist or cannot be retrieved.
        """
        raise NotImplementedError("Subclasses must implement get_object method.")

    @abstractmethod
    def exists(self) -> bool:
        """Check if the scope exists.

        Returns:
            bool: True if the scope exists, False otherwise.
        """
        raise NotImplementedError("Subclasses must implement exists method.")


@define
class ContentLibraryData(ScopeData):
    """A content library scope for authorization in the Open edX platform.

    Content libraries use the LibraryLocatorV2 format for identification.

    Attributes:
        NAMESPACE (str): 'lib' for content library scopes.
        ID_SEPARATOR (str): ':' for content library scopes.
        external_key (str): The content library identifier (e.g., 'lib:DemoX:CSPROB').
            Must be a valid LibraryLocatorV2 format.
        namespaced_key (str): The library identifier with namespace (e.g., 'lib^lib:DemoX:CSPROB').
        library_id (str): Property alias for external_key.

    Examples:
        >>> library = ContentLibraryData(external_key='lib:DemoX:CSPROB')
        >>> library.namespaced_key
        'lib^lib:DemoX:CSPROB'
        >>> library.library_id
        'lib:DemoX:CSPROB'

    Note:
        TODO: this class should live alongside library definitions and not here.
    """

    NAMESPACE: ClassVar[str] = "lib"
    ID_SEPARATOR: ClassVar[str] = ":"

    @property
    def org(self) -> str:
        """Get the organization name from the library key.

        Returns:
            str: The organization name (e.g., ``DemoX`` from ``lib:DemoX:CSPROB``).
        """
        return self.library_key.org

    @property
    def library_id(self) -> str:
        """The library identifier as used in Open edX (e.g., 'lib:DemoX:CSPROB').

        This is an alias for external_key that represents the library ID without the namespace prefix.

        Returns:
            str: The library identifier without namespace.
        """
        return self.external_key

    @cached_property
    def library_key(self) -> LibraryLocatorV2:
        """The LibraryLocatorV2 object for the content library.

        Returns:
            LibraryLocatorV2: The library locator object.
        """
        return LibraryLocatorV2.from_string(self.library_id)

    @classmethod
    def validate_external_key(cls, external_key: str) -> bool:
        """Validate the external_key format for ContentLibraryData.

        Args:
            external_key: The external key to validate.

        Returns:
            bool: True if valid, False otherwise.
        """
        try:
            LibraryLocatorV2.from_string(external_key)
            return True
        except InvalidKeyError:
            return False

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return VIEW_LIBRARY_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return MANAGE_LIBRARY_TEAM

    def get_object(self) -> ContentLibrary | None:
        """Retrieve the ContentLibrary instance associated with this scope.

        This method converts the library_id to a LibraryLocatorV2 key and queries the
        database to fetch the corresponding ContentLibrary object.

        Returns:
            ContentLibrary | None: The ContentLibrary instance if found in the database,
                or None if the library does not exist or has an invalid key format.

        Examples:
            >>> library_scope = ContentLibraryData(external_key='lib:DemoX:CSPROB')
            >>> library_obj = library_scope.get_object() # ContentLibrary object
        """
        try:
            library_obj = ContentLibrary.objects.get_by_key(self.library_key)
            # Validate canonical key: get_by_key is case-insensitive, but we require exact match
            # This ensures authorization uses canonical library IDs consistently
            if library_obj.library_key != self.library_key:
                raise ContentLibrary.DoesNotExist
        except (InvalidKeyError, ContentLibrary.DoesNotExist):
            return None

        return library_obj

    def exists(self) -> bool:
        """Check if the content library exists.

        Returns:
            bool: True if the content library exists, False otherwise.
        """
        return self.get_object() is not None

    def __str__(self):
        """Human readable string representation of the content library."""
        return self.library_id

    def __repr__(self):
        """Developer friendly string representation of the content library."""
        return self.namespaced_key


@define
class CourseOverviewData(ScopeData):
    """A course scope for authorization in the Open edX platform.

    Courses uses the CourseKey format for identification.

    Attributes:
        NAMESPACE (str): 'course-v1' for course scopes.
        ID_SEPARATOR (str): '+' for course scopes.
        external_key (str): The course identifier (e.g., 'course-v1:TestOrg+TestCourse+2024_T1').
            Must be a valid CourseKey format.
        namespaced_key (str): The course identifier with namespace
            (e.g., 'course-v1^course-v1:TestOrg+TestCourse+2024_T1').
        course_id (str): Property alias for external_key.

    Examples:
        >>> course = CourseOverviewData(external_key='course-v1:TestOrg+TestCourse+2024_T1')
        >>> course.namespaced_key
        'course-v1^course-v1:TestOrg+TestCourse+2024_T1'
        >>> course.course_id
        'course-v1:TestOrg+TestCourse+2024_T1'
    """

    NAMESPACE: ClassVar[str] = "course-v1"
    ID_SEPARATOR: ClassVar[str] = "+"

    @property
    def org(self) -> str:
        """Get the organization name from the course key.

        Returns:
            str: The organization name (e.g., ``DemoX`` from ``course-v1:DemoX+TestCourse+2024_T1``).
        """
        return self.course_key.org

    @property
    def course_id(self) -> str:
        """The course identifier as used in Open edX (e.g., 'course-v1:TestOrg+TestCourse+2024_T1').

        This is an alias for external_key that represents the course ID without the namespace prefix.

        Returns:
            str: The course identifier without namespace.
        """
        return self.external_key

    @cached_property
    def course_key(self) -> CourseKey:
        """The CourseKey object for the course.

        Returns:
            CourseKey: The course key object.
        """
        return CourseKey.from_string(self.course_id)

    @classmethod
    def validate_external_key(cls, external_key: str) -> bool:
        """Validate the external_key format for CourseOverviewData.

        Args:
            external_key: The external key to validate.

        Returns:
            bool: True if valid, False otherwise.
        """
        try:
            CourseKey.from_string(external_key)
            return True
        except InvalidKeyError:
            return False

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return COURSES_VIEW_COURSE_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return COURSES_MANAGE_COURSE_TEAM

    def get_object(self) -> CourseOverview | None:
        """Retrieve the CourseOverview instance associated with this scope.

        This method converts the course_id to a CourseKey and queries the
        database to fetch the corresponding CourseOverview object.

        Returns:
            CourseOverview | None: The CourseOverview instance if found in the database,
                or None if the course does not exist or has an invalid key format.

        Examples:
            >>> course_scope = CourseOverviewData(external_key='course-v1:TestOrg+TestCourse+2024_T1')
            >>> course_obj = course_scope.get_object() # CourseOverview object
        """
        try:
            course_obj = CourseOverview.get_from_id(self.course_key)
            # Validate canonical key: get_by_key is case-insensitive, but we require exact match
            # This ensures authorization uses canonical course IDs consistently
            if course_obj.id != self.course_key:
                raise CourseOverview.DoesNotExist
        except (InvalidKeyError, CourseOverview.DoesNotExist):
            return None

        return course_obj

    def exists(self) -> bool:
        """Check if the course overview exists.

        Returns:
            bool: True if the course overview exists, False otherwise.
        """
        return self.get_object() is not None

    def __str__(self):
        """Human readable string representation of the course overview."""
        return self.course_id

    def __repr__(self):
        """Developer friendly string representation of the course overview."""
        return self.namespaced_key


@define
class OrgGlobData(ScopeData):
    """Base class for organization-scoped *glob* scope keys.

    This represents an *organization-wide* pattern: it matches "all resources within an
    organization" for a given namespace, rather than a single concrete object. The pattern is
    stored in :attr:`external_key` and **must** end with the global wildcard (``*``).

    The expected shape is::

        {NAMESPACE}{EXTERNAL_KEY_SEPARATOR}{org}{ID_SEPARATOR}*

    where ``{org}`` is the organization identifier (e.g., ``DemoX``) and ``ID_SEPARATOR`` is
    namespace-specific (subclasses must define it to match their key format).

    Attributes:
        NAMESPACE (str): The namespace prefix for organization-level glob patterns (e.g., ``org``).
        IS_ORG_GLOB (bool): Always True for organization-level glob patterns.
        ID_SEPARATOR (str): Separator used right before the wildcard (e.g., ``:`` or ``+``).
        ORG_NAME_VALID_PATTERN (re.Pattern | str): Regex used to validate the organization
            identifier extracted from :attr:`external_key`.

    Examples:
        - ``lib:DemoX:*`` (all libraries in org ``DemoX``)
        - ``course-v1:DemoX+*`` (all courses in org ``DemoX``)
    """

    NAMESPACE: ClassVar[str] = "org"
    IS_ORG_GLOB: ClassVar[bool] = True
    ID_SEPARATOR: ClassVar[str]
    ORG_NAME_VALID_PATTERN: ClassVar[re.Pattern] = r"^[a-zA-Z0-9._-]*$"

    @property
    def org(self) -> str | None:
        """Get the organization identifier from the glob pattern.

        Returns:
            str: The organization identifier (e.g., ``DemoX`` from ``lib:DemoX:*``), None otherwise.
        """
        return self.get_org(self.external_key)

    @property
    def ancestors(self) -> set[str]:
        """External keys of the scopes that hierarchically contain this one.

        An organization-level glob is contained only by the platform-level glob of its
        namespace (e.g., ``lib:DemoX:*`` is contained by ``lib:*``).

        Returns:
            set[str]: The platform-level glob external key, or an empty set when the
                namespace has no registered platform-level glob.
        """
        platform_glob_cls = type(self).platform_glob_registry.get(type(self).NAMESPACE)
        return {platform_glob_cls.build_external_key()} if platform_glob_cls else set()

    @classmethod
    def validate_external_key(cls, external_key: str) -> bool:
        """Validate the external_key format for organization-level glob patterns.

        Args:
            external_key (str): The external key to validate (e.g., ``lib:DemoX:*`` or ``course-v1:DemoX+*``).

        Returns:
            bool: True if the format is valid, False otherwise.
        """
        if not external_key.startswith(cls.NAMESPACE + EXTERNAL_KEY_SEPARATOR):
            return False

        org = cls.get_org(external_key)
        if org is None:
            return False

        if not re.match(cls.ORG_NAME_VALID_PATTERN, org):
            return False

        return True

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_view_permission method.")

    @classmethod
    def build_external_key(cls, org: str) -> str:
        """Build the external key for all resources within the given organization.

        Args:
            org (str): The organization identifier (e.g., ``DemoX``).

        Returns:
            str: The external key for the org-level glob (e.g., ``course-v1:DemoX+*``).

        Examples:
            >>> OrgCourseOverviewGlobData.build_external_key('DemoX')
            'course-v1:DemoX+*'
            >>> OrgContentLibraryGlobData.build_external_key('DemoX')
            'lib:DemoX:*'
        """
        return f"{cls.NAMESPACE}{EXTERNAL_KEY_SEPARATOR}{org}{cls.ID_SEPARATOR}{GLOBAL_SCOPE_WILDCARD}"

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_manage_permission method.")

    @classmethod
    def get_org(cls, external_key: str) -> str | None:
        """Extract the organization identifier from the glob pattern.

        Args:
            external_key (str): The external key to extract the organization identifier from.

        Returns:
            str: The organization identifier (e.g., ``DemoX`` from ``lib:DemoX:*``), None otherwise.
        """
        if not hasattr(cls, "ID_SEPARATOR"):
            raise NotImplementedError("OrgGlobBaseClass requires subclasses to define ID_SEPARATOR.")

        suffix = cls.ID_SEPARATOR + GLOBAL_SCOPE_WILDCARD
        if not external_key.endswith(suffix):
            return None

        # Remove the suffix from the external key
        # lib:DemoX:* -> lib:DemoX | course-v1:DemoX+* -> course-v1:DemoX
        scope_prefix = external_key[: -len(suffix)]
        # Split the scope prefix by the separator
        # lib:DemoX -> ['lib', 'DemoX'] | course-v1:DemoX -> ['course-v1', 'DemoX']
        _namespace, org = scope_prefix.split(EXTERNAL_KEY_SEPARATOR, 1)

        return org

    def get_object(self) -> Organization | None:
        """Retrieve the Organization instance associated with this scope.

        Returns:
            Organization | None: The Organization instance if found,
                or None if the organization does not exist.
        """
        try:
            org_obj = Organization.objects.get(short_name=self.org)
            if org_obj.short_name != self.org:
                raise Organization.DoesNotExist
            return org_obj
        except Organization.DoesNotExist:
            return None

    def exists(self) -> bool:
        """Check if the organization exists.

        Returns:
            bool: True if the organization exists, False otherwise.
        """
        return self.get_object() is not None


@define
class OrgContentLibraryGlobData(OrgGlobData):
    """Organization-level glob pattern for content libraries.

    This class represents glob patterns that match multiple libraries within an organization.
    Format: ``lib:ORG:*`` where ORG is a valid organization identifier.

    The glob pattern allows granting permissions to all libraries within a specific organization
    without needing to specify each library individually.

    Attributes:
        NAMESPACE (str): 'lib' for content library scopes.
        ID_SEPARATOR (str): ':' for content library scopes.
        IS_ORG_GLOB (bool): True for scope data that represents an organization-level glob pattern.
        external_key (str): The glob pattern (e.g., ``lib:DemoX:*``).
        namespaced_key (str): The pattern with namespace (e.g., ``lib^lib:DemoX:*``).

    Validation Rules:
        - Must end with GLOBAL_SCOPE_WILDCARD (``*``)
        - Must have format ``lib:ORG:*`` (exactly one organization identifier)
        - The organization must exist
        - Wildcard can only appear at the end after org identifier
        - Cannot have wildcards at slug level (``lib:ORG:SLUG*`` is invalid)

    Examples:
        >>> glob = OrgContentLibraryGlobData(external_key='lib:DemoX:*')
        >>> glob.org
        'DemoX'
        >>> glob.get_object()
        <Organization: DemoX>

    Note:
        This class is automatically instantiated by the ScopeMeta metaclass when
        a library scope with a wildcard is created.
    """

    NAMESPACE: ClassVar[str] = "lib"
    ID_SEPARATOR: ClassVar[str] = ":"

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return VIEW_LIBRARY_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return MANAGE_LIBRARY_TEAM


@define
class OrgCourseOverviewGlobData(OrgGlobData):
    """Organization-level glob pattern for courses.

    This class represents glob patterns that match multiple courses within an organization.
    Format: 'course-v1:ORG+*' where ORG is a valid organization identifier.

    The glob pattern allows granting permissions to all courses within a specific organization
    without needing to specify each course individually.

    Attributes:
        NAMESPACE (str): 'course-v1' for course scopes.
        ID_SEPARATOR (str): '+' for course scopes.
        IS_ORG_GLOB (bool): True for scope data that represents an organization-level glob pattern.
        external_key (str): The glob pattern (e.g., 'course-v1:OpenedX+*').
        namespaced_key (str): The pattern with namespace (e.g., 'course-v1^course-v1:OpenedX+*').

    Validation Rules:
        - Must end with GLOBAL_SCOPE_WILDCARD (``*``)
        - Must have format 'course-v1:ORG+*' (exactly one organization identifier)
        - The organization must exist
        - Wildcard can only appear at the end after org identifier
        - Cannot have wildcards at course or run level (course-v1:ORG+COURSE* is invalid)

    Examples:
        >>> glob = OrgCourseOverviewGlobData(external_key='course-v1:OpenedX+*')
        >>> glob.org
        'OpenedX'
        >>> glob.get_object()
        <Organization: OpenedX>

    Note:
        This class is automatically instantiated by the ScopeMeta metaclass when
        a course scope with a wildcard is created.
    """

    NAMESPACE: ClassVar[str] = "course-v1"
    ID_SEPARATOR: ClassVar[str] = "+"

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return COURSES_VIEW_COURSE_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return COURSES_MANAGE_COURSE_TEAM


@define
class PlatformGlobData(ScopeData):
    """Base class for platform-level glob scope keys.

    This represents a platform-wide pattern: it matches "all resources in the platform"
    for a given namespace, rather than being limited to a specific organization or concrete
    object. The pattern is stored in :attr:`external_key` and **must** consist only of
    the namespace followed by the global wildcard (``*``).

    The expected shape is::

        {NAMESPACE}{EXTERNAL_KEY_SEPARATOR}*

    where ``{NAMESPACE}`` is the resource type namespace (e.g., ``course-v1`` or ``lib``).

    Attributes:
        IS_PLATFORM_GLOB (bool): Always True for platform-level glob patterns.
        NAMESPACE (str): Must be defined by subclasses (e.g., 'course-v1', 'lib').

    Examples:
        - ``course-v1:*`` (all courses in the platform)
        - ``lib:*`` (all libraries in the platform)

    Note:
        Subclasses must override NAMESPACE and implement the required abstract methods.
    """

    NAMESPACE: ClassVar[str] = "platform"
    IS_PLATFORM_GLOB: ClassVar[bool] = True

    @property
    def ancestors(self) -> set[str]:
        """External keys of the scopes that hierarchically contain this one.

        Platform-level globs sit at the top of the hierarchy, so they have no ancestors.

        Returns:
            set[str]: Always an empty set.
        """
        return set()

    @classmethod
    def validate_external_key(cls, external_key: str) -> bool:
        """Validate the external_key format for platform-level glob patterns.

        Args:
            external_key (str): The external key to validate (e.g., ``course-v1:*`` or ``lib:*``).

        Returns:
            bool: True if the format is valid, False otherwise.
        """
        return cls.build_external_key() == external_key

    @classmethod
    @abstractmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope.

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_view_permission method.")

    @classmethod
    @abstractmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope.

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        raise NotImplementedError("Subclasses must implement get_admin_manage_permission method.")

    @classmethod
    def build_external_key(cls) -> str:
        """Build the external key for all resources in the platform.

        Returns:
            str: The external key for the platform-level glob (e.g., ``course-v1:*``).

        Examples:
            >>> PlatformCourseOverviewGlobData.build_external_key()
            'course-v1:*'
        """
        return f"{cls.NAMESPACE}{EXTERNAL_KEY_SEPARATOR}{GLOBAL_SCOPE_WILDCARD}"

    def get_object(self) -> None:
        """Platform-level glob scopes do not map to a concrete domain object.

        Returns:
            None: Always returns None.
        """
        return None

    def exists(self) -> bool:
        """Platform-level glob scopes always exist.

        Returns:
            bool: Always True.
        """
        return True


@define
class PlatformCourseOverviewGlobData(PlatformGlobData):
    """Platform-level glob pattern for courses.

    This class represents glob patterns that match all courses in the platform,
    Format: ``course-v1:*``

    The glob pattern allows granting permissions to all courses across the entire
    platform without needing to specify organizations or individual courses.

    Attributes:
        NAMESPACE (str): 'course-v1' for course scopes.
        IS_PLATFORM_GLOB (bool): True for scope data that represents a platform-level glob pattern.
        external_key (str): The glob pattern (always ``course-v1:*``).
        namespaced_key (str): The pattern with namespace (``course-v1^course-v1:*``).

    Validation Rules:
        - Must be exactly ``course-v1:*``
        - Applies to all existing and future courses in the platform
        - Does not grant access to other resource types

    Examples:
        >>> glob = PlatformCourseOverviewGlobData(external_key='course-v1:*')
        >>> glob.exists()
        True
        >>> glob.namespaced_key
        'course-v1^course-v1:*'

    Note:
        This class is automatically instantiated by the ScopeMeta metaclass when
        a course scope with the platform wildcard is created.
    """

    NAMESPACE: ClassVar[str] = "course-v1"

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope.

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return COURSES_VIEW_COURSE_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope.

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return COURSES_MANAGE_COURSE_TEAM


@define
class PlatformContentLibraryGlobData(PlatformGlobData):
    """Platform-level glob pattern for content libraries.

    This class represents glob patterns that match all content libraries in the platform.
    Format: ``lib:*``

    The glob pattern allows granting permissions to all libraries across the entire
    platform without needing to specify organizations or individual libraries.

    Attributes:
        NAMESPACE (str): 'lib' for content library scopes.
        IS_PLATFORM_GLOB (bool): True for scope data that represents a platform-level glob pattern.
        external_key (str): The glob pattern (always ``lib:*``).
        namespaced_key (str): The pattern with namespace (``lib^lib:*``).

    Validation Rules:
        - Must be exactly ``lib:*``
        - Applies to all existing and future libraries in the platform
        - Does not grant access to other resource types

    Examples:
        >>> glob = PlatformContentLibraryGlobData(external_key='lib:*')
        >>> glob.exists()
        True
        >>> glob.namespaced_key
        'lib^lib:*'

    Note:
        This class is automatically instantiated by the ScopeMeta metaclass when
        a library scope with the platform wildcard is created.
    """

    NAMESPACE: ClassVar[str] = "lib"

    @classmethod
    def get_admin_view_permission(cls) -> PermissionData:
        """Get the permission required to view this scope.

        Returns:
            PermissionData: The permission required to view this scope in the admin console.
        """
        return VIEW_LIBRARY_TEAM

    @classmethod
    def get_admin_manage_permission(cls) -> PermissionData:
        """Get the permission required to manage this scope.

        Returns:
            PermissionData: The permission required to manage this scope in the admin console.
        """
        return MANAGE_LIBRARY_TEAM


class CCXCourseOverviewData(CourseOverviewData):
    """CCX course scope for authorization in the Open edX platform.

    Inherits from CourseOverviewData as CCXs are courses, just in a different namespace.

    Attributes:
        NAMESPACE: 'ccx-v1' for course scopes.
        external_key: The course identifier (e.g., 'ccx-v1:OpenedX+DemoX+DemoCourse+ccx@1').
            Must be a valid CourseKey format.
        namespaced_key: The course identifier with namespace (e.g., 'ccx-v1^ccx-v1:OpenedX+DemoX+DemoCourse+ccx@1').
        course_id: Property alias for external_key.

    Examples:
        >>> course = CCXCourseOverviewData(external_key='ccx-v1:OpenedX+DemoX+DemoCourse+ccx@1')
        >>> course.namespaced_key
        'ccx-v1^ccx-v1:OpenedX+DemoX+DemoCourse+ccx@1'
        >>> course.course_id
        'ccx-v1:OpenedX+DemoX+DemoCourse+ccx@1'

    """

    NAMESPACE: ClassVar[str] = "ccx-v1"


class SubjectMeta(type):
    """Metaclass for SubjectData to handle dynamic subclass instantiation based on namespace."""

    subject_registry: ClassVar[dict[str, Type["SubjectData"]]] = {}

    def __init__(cls, name, bases, attrs):
        """Initialize the metaclass and register subclasses."""
        super().__init__(name, bases, attrs)
        if not hasattr(cls, "subject_registry"):
            cls.subject_registry = {}
        cls.subject_registry[cls.NAMESPACE] = cls

    def __call__(cls, *args, **kwargs):
        """Instantiate the appropriate SubjectData subclass dynamically.

        This metaclass enables polymorphic instantiation based on the namespaced_key prefix,
        automatically returning the correct subclass.

        Instantiation mode:
            - namespaced_key: Determines subclass from the namespace prefix before '^'.
              Example: SubjectData(namespaced_key='user^john_doe') → UserData

        Examples:
            >>> subject = SubjectData(namespaced_key='user^alice')
            >>> isinstance(subject, UserData)
            True
            >>> subject = SubjectData(namespaced_key='sub^generic')
            >>> isinstance(subject, SubjectData)
            True

        Note:
            Currently, we cannot instantiate by external_key alone because we don't have
            a way to determine the subclass from the external_key format. Use the specific
            subclass directly (e.g., UserData(external_key='alice')) when needed.
        """
        if cls is SubjectData and "namespaced_key" in kwargs:
            subject_cls = cls.get_subclass_by_namespaced_key(kwargs["namespaced_key"])
            return super(SubjectMeta, subject_cls).__call__(*args, **kwargs)

        return super().__call__(*args, **kwargs)

    @classmethod
    def get_subclass_by_namespaced_key(mcs, namespaced_key: str) -> Type["SubjectData"]:
        """Get the appropriate SubjectData subclass from the namespaced key.

        Extracts the namespace prefix (before '^') and returns the registered subclass.

        Args:
            namespaced_key: The namespaced key (e.g., 'user^alice', 'sub^generic').

        Returns:
            The SubjectData subclass for the namespace, or SubjectData if namespace not recognized.

        Examples:
            >>> SubjectMeta.get_subclass_by_namespaced_key('user^alice')
            <class 'UserData'>
            >>> SubjectMeta.get_subclass_by_namespaced_key('sub^generic')
            <class 'SubjectData'>
        """
        namespace = namespaced_key.split(AUTHZ_POLICY_ATTRIBUTES_SEPARATOR, 1)[0]
        return mcs.subject_registry.get(namespace, SubjectData)


@define
class SubjectData(AuthZData, metaclass=SubjectMeta):
    """A subject is an entity that can be assigned roles and permissions.

    This is the base class for subject types. Specific subject types (like UserData)
    are subclasses with their own namespace prefixes.

    Attributes:
        NAMESPACE: 'sub' for generic subjects.
        external_key: The subject identifier without namespace (e.g., 'generic').
        namespaced_key: The subject identifier with namespace (e.g., 'sub^generic').

    Examples:
        >>> subject = SubjectData(external_key='generic')
        >>> subject.namespaced_key
        'sub^generic'
    """

    NAMESPACE: ClassVar[str] = "sub"


@define
class UserData(SubjectData):
    """A user subject for authorization in the Open edX platform.

    This class represents individual users who can be assigned roles and permissions.
    Can be initialized with either external_key or namespaced_key parameter.

    Attributes:
        NAMESPACE: 'user' for user subjects.
        external_key: The username (e.g., 'john_doe').
        namespaced_key: The username with namespace prefix (e.g., 'user^john_doe').
        username: Property alias for external_key.

    Examples:
        >>> user = UserData(external_key='john_doe')
        >>> user.namespaced_key
        'user^john_doe'
        >>> user.username
        'john_doe'
        >>> user2 = UserData(namespaced_key='user^jane_smith')
        >>> user2.username
        'jane_smith'
    """

    NAMESPACE: ClassVar[str] = "user"

    @property
    def username(self) -> str:
        """The username for the user (e.g., 'john_doe').

        This is an alias for external_key that represents the username without the namespace prefix.

        Returns:
            str: The username without namespace.
        """
        return self.external_key

    def __str__(self):
        """Human readable string representation of the user."""
        return self.username

    def __repr__(self):
        """Developer friendly string representation of the user."""
        return self.namespaced_key


@define
class RoleAssignmentData:
    """A role assignment links a subject, roles, and a scope together.

    Role assignments represent the authorization grants in the system. They specify
    that a particular subject (e.g., a user) has certain roles within a specific scope
    (e.g., a content library).

    Attributes:
        subject: The subject (e.g., UserData) to whom roles are assigned.
        roles: A list of RoleData instances being assigned to the subject.
        scope: The scope (e.g., ContentLibraryData) in which the roles apply.

    Examples:
        >>> user = UserData(external_key='john_doe')
        >>> role = RoleData(external_key='instructor')
        >>> library = ContentLibraryData(external_key='lib:DemoX:CSPROB')
        >>> assignment = RoleAssignmentData(subject=user, roles=[role], scope=library)
        >>> str(assignment)
        'john_doe => Instructor @ lib:DemoX:CSPROB'
        >>> repr(assignment)
        'user^john_doe => [role^instructor] @ lib^lib:DemoX:CSPROB'
    """

    subject: SubjectData = None  # Needs defaults to avoid value error from attrs
    roles: list[RoleData] = []
    scope: ScopeData = None

    def __str__(self):
        """Human readable string representation of the role assignment."""
        role_names = ", ".join(role.name for role in self.roles)
        return f"{self.subject} => {role_names} @ {self.scope}"

    def __repr__(self):
        """Developer friendly string representation of the role assignment."""
        role_keys = ", ".join(role.namespaced_key for role in self.roles)
        return f"{self.subject.namespaced_key} => [{role_keys}] @ {self.scope.namespaced_key}"

    @staticmethod
    def filter_platform_glob_assignments(
        assignments: list["RoleAssignmentData"],
    ) -> list["RoleAssignmentData"]:
        """Filter a list of role assignments down to those in a platform-level glob scope.

        Args:
            assignments: Role assignments to filter.

        Returns:
            list[RoleAssignmentData]: The assignments whose scope is a platform-level glob
                (e.g., PlatformCourseOverviewGlobData, PlatformContentLibraryGlobData).
        """
        platform_glob_scopes = tuple(ScopeData.get_all_platform_glob_namespaces().values())
        return [assignment for assignment in assignments if isinstance(assignment.scope, platform_glob_scopes)]


@define
class SuperAdminAssignmentData:
    """Represents a superadmin entry in a team member assignment list.

    Used alongside RoleAssignmentData in serializer contexts where a user is a
    staff/superuser and their access is not derived from a specific role assignment.
    """

    user: "User" | None = None
    is_staff: bool = False
    is_superuser: bool = False


@define
class UserAssignmentData(RoleAssignmentData):
    """Represents a user entry in a team member assignment list.

    Used alongside SuperAdminAssignmentData in serializer contexts where individual
    assignment along with its assigned user information is needed.
    """

    user: "User" | None = None


@define
class UserAssignments:
    """A user with their role assignments

    Used in serializer context where a user is grouped with their assignments.

    This is different to UserAssignmentData because here we are grouping multiple assignments to an individual user.
    """

    user: "User"
    assignments: list[RoleAssignmentData]


class UserAssignmentsFilter(Enum):
    """Enum for the filters that can be applied over UserAssignments."""

    SCOPES = "scopes"
    ORGS = "orgs"
    ROLES = "roles"
