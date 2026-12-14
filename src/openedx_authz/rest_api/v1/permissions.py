"""Permissions for the Open edX AuthZ REST API."""

from abc import abstractmethod
from typing import ClassVar

from rest_framework.permissions import SAFE_METHODS, BasePermission

from openedx_authz import api
from openedx_authz.authz import COURSES_VIEW_COURSE_TEAM, VIEW_LIBRARY_TEAM
from openedx_authz.rest_api.data import ScopesTypeField
from openedx_authz.rest_api.utils import parse_scope_types


class PermissionMeta(type(BasePermission)):
    """Metaclass that automatically registers permission classes by namespace.

    This metaclass maintains a registry of permission classes indexed by their NAMESPACE
    attribute. When a permission class is defined with a NAMESPACE, it is automatically
    registered in the permission_registry for later retrieval.
    """

    permission_registry: dict[str, type["BaseScopePermission"]] = {}

    def __init__(cls, name, bases, attrs):
        """Initialize the metaclass and register subclasses."""
        super().__init__(name, bases, attrs)
        namespace = getattr(cls, "NAMESPACE", None)
        if namespace:
            cls.permission_registry[namespace] = cls

    @classmethod
    def get_permission_class(mcs, namespace: str) -> type["BaseScopePermission"]:
        """Retrieve the permission class for the given namespace.

        Args:
            namespace: The namespace identifier (e.g., 'lib', 'global').

        Returns:
            type["BaseScopePermission"]: The permission class for the namespace,
                or BaseScopePermission if the namespace is not registered.

        Examples:
            >>> PermissionMeta.get_permission_class("lib")
            <class 'ContentLibraryPermission'>
            >>> PermissionMeta.get_permission_class("unknown")
            <class 'BaseScopePermission'>
        """
        return mcs.permission_registry.get(namespace, BaseScopePermission)


class BaseScopePermission(BasePermission, metaclass=PermissionMeta):
    """Base permission class for all scope-based permissions.

    This class provides the foundation for implementing scope-based authorization checks
    in the REST API. It extracts scope information from requests and provides hooks for
    permission validation. Subclasses should override the permission methods to implement
    specific authorization logic for their scope types.
    """

    NAMESPACE: ClassVar[str] = "global"
    """The namespace identifier for this permission class. Default ``global`` for generic scopes."""

    def get_scope_value(self, request) -> str | None:
        """Extract the scope value from the request.

        When a ``scopes`` list is provided, returns only the first element.
        This is intentional: bulk requests are expected to be homogeneous
        (all scopes must share the same namespace). Actual per-scope permission
        validation for bulk requests is handled in ``DynamicScopePermission``.

        Args:
            request: The Django REST framework request object.

        Returns:
            str | None: The scope value if found (e.g., 'lib:DemoX:CSPROB'), or None if not present.
        """
        scope = request.data.get("scope") or request.query_params.get("scope")
        if not scope:
            scopes = request.data.get("scopes")
            if scopes and isinstance(scopes, list):
                scope = scopes[0]
        return scope

    def get_scope_namespace(self, request) -> str:
        """Derive the namespace from the request scope value.

        Attempts to parse the scope value and extract its namespace. If the scope value
        is invalid or missing, falls back to this class's NAMESPACE.

        Args:
            request: The Django REST framework request object.

        Returns:
            str: The scope namespace (e.g., 'lib', 'global').

        Examples:
            >>> request.data = {"scope": "lib:DemoX:CSPROB"}
            >>> permission.get_scope_namespace(request)
            'lib'
            >>> request.data = {}
            >>> permission.get_scope_namespace(request)
            'global'
        """
        scopes_list = request.data.get("scopes")
        if scopes_list and isinstance(scopes_list, list):
            if not self._scopes_have_homogeneous_namespaces(scopes_list):
                raise ValueError(f"Mixed scope namespaces in bulk request are not allowed: {scopes_list}")
        scope_value = self.get_scope_value(request)
        if not scope_value:
            return self.NAMESPACE
        try:
            return api.ScopeData(external_key=scope_value).NAMESPACE
        except ValueError:
            return self.NAMESPACE

    def _scopes_have_homogeneous_namespaces(self, scopes_list: list[str]) -> bool:
        """Check that all scopes in the list share the same namespace.

        Args:
            scopes_list: List of scope values to check.
        Returns:
            bool: True if all scopes share the same namespace, False otherwise.
        """
        namespaces = set()
        for scope in scopes_list:
            try:
                namespaces.add(api.ScopeData(external_key=scope).NAMESPACE)
            except ValueError:
                pass
        return len(namespaces) <= 1

    def has_permission(self, request, view) -> bool:
        """Fallback permission check (deny by default).

        Subclasses should override this method to implement their specific permission logic.

        Returns:
            bool: False (deny access by default).
        """
        return False

    def has_object_permission(self, request, view, obj) -> bool:
        """Fallback object-level permission check (deny by default).

        Subclasses should override this method to implement their specific object-level
        permission logic.

        Returns:
            bool: False (deny access by default).
        """
        return False


class DynamicScopePermission(BaseScopePermission):
    """Dispatcher permission class that delegates permission checks to scope-specific handlers.

    This class acts as a dispatcher that automatically selects and delegates to the appropriate
    permission class based on the request's scope namespace. It also provides special handling
    for superusers and staff members.

    Permission Flow:
        1. Check if user is superuser or staff (automatic approval).
        2. Extract the scope namespace from the request.
        3. Look up the appropriate permission class for that namespace.
        4. Delegate the permission check to that class.

    Examples:
        >>> permission = ScopePermission()
        >>> # For a library scope request, this will delegate to ContentLibraryPermission
        >>> request.data = {"scope": "lib:DemoX:CSPROB"}
        >>> ContentLibraryPermission.has_permission(request, view)
        >>> # For a generic scope request, this will delegate to BaseScopePermission
        >>> request.data = {"scope": "global:generic"}
        >>> BaseScopePermission.has_permission(request, view)

    Note:
        Superusers and staff members always have permission regardless of scope.
        Bulk requests (``scopes`` list) must be homogeneous — all scopes must share
        the same namespace (e.g., all ``course-v1:`` or all ``lib:``). Mixed namespaces
        will raise a ``ValueError`` during namespace resolution.
    """

    NAMESPACE: ClassVar[None] = None
    """This is a dispatcher, not tied to a specific namespace."""

    def _get_permission_instance(self, request) -> BaseScopePermission:
        """Instantiate the permission class for the request scope.

        Determines the appropriate permission class based on the scope namespace
        extracted from the request and returns an instance of that class.

        Args:
            request: The Django REST framework request object.

        Returns:
            BaseScopePermission: An instance of the permission class appropriate
                for the request's scope namespace.

        Examples:
            >>> request.data = {"scope": "lib:DemoX:CSPROB"}
            >>> permission._get_permission_instance(request)
            >>> ContentLibraryPermission
        """
        scope_namespace = self.get_scope_namespace(request)
        perm_class = PermissionMeta.get_permission_class(scope_namespace)
        return perm_class()

    def _has_bulk_permission(self, request, view, scopes_list: list[str]) -> bool:
        """Check permissions for a bulk request carrying multiple scopes.

        Bulk operations are only supported for endpoints decorated with
        ``@authz_permissions``. A handler that does not use the decorator (i.e. does
        not mix in ``MethodPermissionMixin``) has no declared permissions to evaluate
        per-scope, so bulk access is denied outright.

        Every scope in ``scopes_list`` must pass at least one of the required
        permissions declared by the decorator (OR logic per permission, AND logic
        across scopes).

        Args:
            request: The Django REST framework request object.
            view: The view being accessed.
            scopes_list: The list of scope values from ``request.data["scopes"]``.

        Returns:
            bool: True only if every scope passes at least one required permission.
        """
        perm_instance = self._get_permission_instance(request)  # namespace resolved from scopes[0]
        # Bulk without @authz_permissions decorator is not supported: there are no
        # per-method permissions to iterate over, so we cannot safely grant access.
        if not isinstance(perm_instance, MethodPermissionMixin):
            return False
        required = perm_instance.get_required_permissions(request, view)
        if not required:
            return False
        return all(perm_instance.validate_permissions(request, required, sv) for sv in scopes_list)

    def has_permission(self, request, view) -> bool:
        """Delegate permission check to the appropriate scope-specific permission class.

        Superusers and staff members are automatically granted permission. For other
        users, the permission check is delegated to the permission class registered
        for the request's scope namespace.

        For bulk requests that carry a ``scopes`` list, delegates to
        ``_has_bulk_permission``: every scope must pass at least one of the required
        permissions (OR logic per permission, AND logic across scopes).

        Examples:
            >>> # Regular user gets scope-specific check
            >>> request.data = {"scope": "lib:DemoX:CSPROB"}
            >>> permission.has_permission(request, view)  # Delegates to ContentLibraryPermission
        """
        if request.user.is_superuser or request.user.is_staff:
            return True
        scopes_list = request.data.get("scopes")
        if scopes_list and isinstance(scopes_list, list):
            return self._has_bulk_permission(request, view, scopes_list)
        return self._get_permission_instance(request).has_permission(request, view)

    def has_object_permission(self, request, view, obj) -> bool:
        """Delegate object-level permission check to the appropriate scope-specific permission class.

        Superusers and staff members are automatically granted permission. For other
        users, the object-level permission check is delegated to the permission class
        registered for the request's scope namespace.

        Examples:
            >>> # Regular user gets scope-specific check
            >>> request.data = {"scope": "lib:DemoX:CSPROB"}
            >>> permission.has_object_permission(request, view, obj)  # Delegates to ContentLibraryPermission
        """
        if request.user.is_superuser or request.user.is_staff:
            return True
        return self._get_permission_instance(request).has_object_permission(request, view, obj)


class MethodPermissionMixin:
    """Mixin that validates permissions defined via @authz_permissions decorator.

    This mixin reads the required_permissions attribute set by the @authz_permissions
    decorator and validates each permission using ``is_user_allowed``. All permissions
    must be satisfied for the check to pass.

    Usage:
        Combine this mixin with BaseScopePermission to create permission classes
        that use method-level permission declarations:

        >>> class MyPermission(MethodPermissionMixin, BaseScopePermission):
        ...     NAMESPACE = "lib"
        ...
        >>> class MyView(APIView):
        ...     permission_classes = [MyPermission]
        ...
        ...     @authz_permissions(["content_libraries.view_library_team"])
        ...     def get(self, request):
        ...         pass
    """

    def get_required_permissions(self, request, view) -> list[str]:
        """Extract required permissions from the view method.

        Args:
            request: The Django REST framework request object.
            view: The view being accessed.

        Returns:
            list[str]: List of permission identifiers, or empty list if not defined.
        """
        method = request.method.lower()
        handler = getattr(view, method, None)
        if handler and hasattr(handler, "required_permissions"):
            return handler.required_permissions
        return []

    def validate_permissions(self, request, permissions: list[str], scope_value: str) -> bool:
        """Validate that the user has at least one of the required permissions for the scope.

        Args:
            request: The Django REST framework request object.
            permissions: List of permission identifiers to check (OR logic — any one suffices).
            scope_value: The scope to check permissions against.

        Returns:
            bool: True if user has at least one required permission, False otherwise.
        """
        if not permissions:
            return False
        return any(api.is_user_allowed(request.user.username, permission, scope_value) for permission in permissions)


class UserScopesPermission(BasePermission):
    """Base permission handler for endpoints checked against the user's scopes.

    Superusers and staff are always granted access. For other users, the decision is
    delegated to ``has_scoped_permission``, which subclasses must implement.
    """

    def has_permission(self, request, view) -> bool:
        """Grant access to superusers and staff, otherwise delegate to ``has_scoped_permission``.

        Returns:
            bool: True if the user is privileged or passes the scoped check.
        """
        if self.is_privileged(request.user):
            return True
        return self.has_scoped_permission(request, view)

    @staticmethod
    def is_privileged(user) -> bool:
        """Return True if the user bypasses scope checks (superuser or staff)."""
        return user.is_superuser or user.is_staff

    @staticmethod
    def has_permission_in_any_scope(user, permission: str) -> bool:
        """Return True if the user holds ``permission`` in at least one scope of any kind."""
        return bool(api.get_scopes_for_user_and_permission(user.username, permission))

    @abstractmethod
    def has_scoped_permission(self, request, view) -> bool:
        """Decide access for non-privileged users."""


class AnyScopePermission(MethodPermissionMixin, UserScopesPermission):
    """Permission handler for endpoints that are not tied to a specific scope.

    Grants access if the user has at least one of the required permissions in any scope.
    """

    def has_scoped_permission(self, request, view) -> bool:
        """Check if the user has any of the required permissions across all scopes.

        Returns:
            bool: True if the user has at least one required permission in any scope.
        """
        required = self.get_required_permissions(request, view)
        if not required:
            return False
        return any(self.has_permission_in_any_scope(request.user, permission) for permission in required)


class ScopeTypePermission(UserScopesPermission):
    """Permission handler for endpoints queried by ``scope_types`` instead of a concrete scope.

    The permission required depends on the requested ``scope_types``. For each requested scope type
    the user must hold its permission in at least one scope of any kind (a specific scope, or an
    org or platform glob), like ``AnyScopePermission``, but only the permission mapped to that
    type counts.

    A missing or unsupported ``scope_types`` is denied, so only privileged users reach the view
    serializer, which answers 400.
    """

    SCOPE_TYPE_PERMISSIONS: ClassVar[dict[str, str]] = {
        ScopesTypeField.COURSE: COURSES_VIEW_COURSE_TEAM.identifier,
        ScopesTypeField.LIBRARY: VIEW_LIBRARY_TEAM.identifier,
    }
    """Permission required to read the catalog of each scope type."""

    def has_scoped_permission(self, request, view) -> bool:
        """Check if the user holds the permission of each requested scope type in any scope.

        Returns:
            bool: True if the user may read every requested scope type; False if ``scope_types`` is
                missing or unsupported.
        """
        scope_types = parse_scope_types(request.query_params.get("scope_types"))
        if scope_types is None:
            return False
        return all(self.has_scope_type_permission(request.user, scope_type) for scope_type in scope_types)

    def has_scope_type_permission(self, user, scope_type: str) -> bool:
        """Return True if the user holds the permission of ``scope_type`` in at least one scope.

        A scope type with no mapped permission is denied, so a role of a new scope type stays
        readable only by privileged users until its permission is mapped.
        """
        permission = self.SCOPE_TYPE_PERMISSIONS.get(scope_type)
        return permission is not None and self.has_permission_in_any_scope(user, permission)


class OptionalScopeTypePermission(ScopeTypePermission):
    """Permission handler for endpoints whose ``scope_types`` is optional.

    With ``scope_types``, it checks the same as ``ScopeTypePermission``. Without it, the user must
    hold the permission of at least one scope type, and the view lists only the scope types returned
    by :meth:`get_viewable_scope_types`. An empty ``scope_types`` counts as missing, as the view
    serializer treats it. Superusers and staff are always granted access.
    """

    VIEWABLE_SCOPE_TYPES_ATTR: ClassVar[str] = "authz_viewable_scope_types"
    """Request attribute that caches :meth:`get_viewable_scope_types` for the request."""

    def has_scoped_permission(self, request, view) -> bool:
        """Check the requested scope types, or that the user may read at least one scope type.

        Returns:
            bool: True if the user may read every requested scope type or, when none is requested,
                at least one scope type.
        """
        if request.query_params.get("scope_types"):
            return super().has_scoped_permission(request, view)
        return bool(self.get_viewable_scope_types(request))

    def get_viewable_scope_types(self, request) -> list[str]:
        """Return the supported scope types the requesting user may read, in ``ScopesTypeField`` order.

        Superusers and staff may read every supported scope type. The result is cached on the
        request, so the view can call this after the permission check without repeating the
        permission lookups.
        """
        cached = getattr(request, self.VIEWABLE_SCOPE_TYPES_ATTR, None)
        if cached is not None:
            return cached
        user = request.user
        scope_types = ScopesTypeField.values()
        if not self.is_privileged(user):
            scope_types = [scope_type for scope_type in scope_types if self.has_scope_type_permission(user, scope_type)]
        setattr(request, self.VIEWABLE_SCOPE_TYPES_ATTR, scope_types)
        return scope_types


class RoleScopeTypePermission(ScopeTypePermission):
    """Permission handler for endpoints about one role, checked against the role the view loads.

    The user needs the permission of ``ScopeTypePermission`` for one of the scope types the role
    supports, because the role is listed in the catalog of each of them (ADR 0036). Superusers and
    staff are always granted access.

    The check runs in ``has_object_permission`` against the catalog entry the view already loads,
    so a read loads the role once instead of once here and once in the view. DRF does not call it
    on its own for an ``APIView``: every handler that uses this class must load the entry and call
    ``self.check_object_permissions(request, role_entry)`` before responding. A handler that skips
    the call allows every authenticated user.

    Use it with ``PrivilegedWritePermission``, which limits writes to staff and superusers.
    """

    def has_scoped_permission(self, request, view) -> bool:
        """Leave the check to ``has_object_permission``, which needs the role the view loads.

        This allows every request on its own. The handler must call ``check_object_permissions``.

        Returns:
            bool: Always True.
        """
        return True

    def has_object_permission(self, request, view, obj) -> bool:
        """Check if the user may read the roles of one of the scope types of the role.

        Args:
            obj (dict): The catalog entry of the role.

        Returns:
            bool: True if the user is privileged or may read one of the role's scope types.
        """
        if self.is_privileged(request.user):
            return True
        return any(self.has_scope_type_permission(request.user, scope_type) for scope_type in obj["scope_types"])


class PrivilegedWritePermission(UserScopesPermission):
    """Permission handler that limits writes to superusers and staff.

    Reads are left to the other permission classes of the view. Used where a write has no scope to
    check against, such as defining a custom role (ADR 0036).
    """

    def has_scoped_permission(self, request, view) -> bool:
        """Allow non-privileged users to read only.

        Returns:
            bool: True if the request method is safe.
        """
        return request.method in SAFE_METHODS


class CoursePermission(MethodPermissionMixin, BaseScopePermission):
    """Permission handler for course scopes.

    This class implements permission checks specific to course operations.
    It uses the authz API to verify whether a user has the necessary permissions
    to perform actions on course team members or course resources.
    """

    NAMESPACE: ClassVar[str] = "course-v1"
    """``course-v1`` for course scopes."""

    def has_permission(self, request, view) -> bool:
        """Check if the user has permission to perform the requested action.

        First checks if the view method has @authz_permissions decorator.
        If present, validates all required permissions. If not present,
        allows access by default.

        Returns:
            bool: True if the user has the required permission, False otherwise.
                Also returns False if no scope value is provided in the request.
        """
        scope_value = self.get_scope_value(request)
        if not scope_value:
            return False
        permissions = self.get_required_permissions(request, view)
        if permissions:
            return self.validate_permissions(request, permissions, scope_value)
        return True


class ContentLibraryPermission(MethodPermissionMixin, BaseScopePermission):
    """Permission handler for content library scopes.

    This class implements permission checks specific to content library operations.
    It uses the authz API to verify whether a user has the necessary permissions
    to perform actions on library team members.
    """

    NAMESPACE: ClassVar[str] = "lib"
    """``lib`` for content library scopes."""

    def has_permission(self, request, view) -> bool:
        """Check if the user has permission to perform the requested action.

        First checks if the view method has @authz_permissions decorator.
        If present, validates all required permissions. If not present,
        allows access by default.

        Returns:
            bool: True if the user has the required permission, False otherwise.
                Also returns False if no scope value is provided in the request.
        """
        scope_value = self.get_scope_value(request)
        if not scope_value:
            return False

        permissions = self.get_required_permissions(request, view)
        if permissions:
            return self.validate_permissions(request, permissions, scope_value)

        return True
