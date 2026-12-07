"""
REST API views for Open edX Authorization (AuthZ) system.

This module provides Django REST Framework views for managing authorization
permissions, roles, and user assignments within Open edX platform.

These endpoints are generic to Authorization. Any consumer can call them as-is, with
no assumptions about which application is calling.
"""

import logging

import edx_api_doc_tools as apidocs
from django.contrib.auth import get_user_model
from django.http import HttpRequest
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from openedx_authz import api
from openedx_authz.api.utils import get_user_map
from openedx_authz.authz import (
    COURSE_ADMIN,
    COURSES_MANAGE_COURSE_TEAM,
    COURSES_VIEW_COURSE_TEAM,
    LIBRARY_ADMIN,
    MANAGE_LIBRARY_TEAM,
    VIEW_LIBRARY,
)
from openedx_authz.filters import PermissionValidationRequested, RoleAssignmentRequested, RoleRemovalRequested
from openedx_authz.rest_api.data import (
    RoleNameUnavailableReason,
    RoleOperationError,
    RoleOperationStatus,
    RoleRemovalAssignmentsAction,
)
from openedx_authz.rest_api.decorators import authz_permissions, view_auth_classes
from openedx_authz.rest_api.utils import filter_users, sort_users
from openedx_authz.rest_api.v1.admin_console.filters import RoleOrderingFilter, RoleSearchFilter
from openedx_authz.rest_api.v1.paginators import AuthZAPIViewPagination
from openedx_authz.rest_api.v1.permissions import (
    AnyScopePermission,
    DynamicScopePermission,
    PrivilegedWritePermission,
    RoleScopeTypePermission,
    ScopeTypePermission,
)
from openedx_authz.rest_api.v1.serializers import (
    AddUsersToRoleWithScopeSerializer,
    CreateCustomRoleSerializer,
    ListRolesQuerySerializer,
    ListUsersInRoleWithScopeSerializer,
    PermissionValidationResponseSerializer,
    PermissionValidationSerializer,
    RemoveCustomRoleQuerySerializer,
    RemoveUsersFromRoleWithScopeSerializer,
    RoleCatalogMetaSerializer,
    RoleCatalogResponseSerializer,
    RoleCatalogRoleSerializer,
    RoleNameValidationResponseSerializer,
    RoleNameValidationSerializer,
    UpdateCustomRoleSerializer,
    UserRoleAssignmentSerializer,
    UserValidationAPIViewResponseSerializer,
    UserValidationAPIViewSerializer,
)
from openedx_authz.utils import get_user_by_username_or_email

logger = logging.getLogger(__name__)

User = get_user_model()

# Admin roles a user may not remove from itself, so a scope is not left without an
# admin by accident. Another user who can manage the team can still revoke them.
SELF_PROTECTED_ROLES = (LIBRARY_ADMIN.external_key, COURSE_ADMIN.external_key)


def get_role_entry(role_id: str, username: str) -> dict:
    """Return one role in the format of a role list item, as the role endpoints respond with it.

    Args:
        role_id (str): The role identifier.
        username (str): The caller, whose visible assignments make up ``user_count``.

    Returns:
        dict: The catalog entry of the role with its ``user_count``.
    """
    return add_user_count(api.get_role_catalog_entry(role_id), username)


def add_user_count(role_entry: dict, username: str) -> dict:
    """Return the catalog entry of a role with the ``user_count`` the caller can view.

    Args:
        role_entry (dict): The catalog entry of the role.
        username (str): The caller, whose visible assignments make up ``user_count``.

    Returns:
        dict: A copy of the entry with its ``user_count``.
    """
    user_counts = api.get_visible_role_user_counts(role_entry["scope_types"], username)
    return {**role_entry, "user_count": user_counts.get(role_entry["role"], 0)}


def missing_dependencies_response(exc: api.MissingPermissionDependenciesError) -> Response:
    """Return the 400 for a permission set that leaves out dependencies (ADR 0036 §7).

    Next to the message, ``missing_dependencies`` maps each permission to the dependencies it is
    missing, so a client can point at the permissions to add without parsing the message.

    Args:
        exc (MissingPermissionDependenciesError): The error raised by the custom role API.

    Returns:
        Response: The 400 response.
    """
    return Response(
        data={
            "message": str(exc),
            "missing_dependencies": {permission_id: list(absent) for permission_id, absent in exc.missing.items()},
        },
        status=status.HTTP_400_BAD_REQUEST,
    )


@view_auth_classes()
class PermissionValidationMeView(APIView):
    """
    API view for validating user permissions against authorization policies.

    This view enables authenticated users to verify their permissions for specific
    actions and scopes within the Open edX authorization system. It supports batch
    validation of multiple permissions in a single request.

    **Endpoints**

    - POST: Validate one or more permissions for the authenticated user

    **Request Format**

    Expects a list of permission objects, each containing:

    - action: The action to validate (e.g., 'content_libraries.edit_library_content')
    - scope (Optional): The authorization scope (e.g., 'lib:DemoX:CSPROB'). When omitted,
      the permission is validated across any scope (the user is allowed if they have the
      permission in at least one scope).

    **Response Format**

    Returns a list of validation results, each containing:

    - action: The requested action
    - scope: The requested scope (only present when a scope was provided in the request)
    - allowed: Boolean indicating if the user has the permission

    **Authentication and Permissions**

    - Requires authenticated user.

    **Example Request**

    POST /api/authz/v1/permissions/validate/me::

        [
            {"action": "edit_library", "scope": "lib:DemoX:CSPROB"},
            {"action": "delete_library_content", "scope": "lib:OpenedX:CS50"}
        ]

    **Example Response**::

        [
            {"action": "edit_library", "scope": "lib:DemoX:CSPROB", "allowed": true},
            {"action": "delete_library_content", "scope": "lib:OpenedX:CS50", "allowed": false}
        ]

    **Example Request (without scope)**

    POST /api/authz/v1/permissions/validate/me::

        [
            {"action": "content_libraries.manage_library_team"},
            {"action": "courses.manage_course_team"}
        ]

    **Example Response (without scope)**::

        [
            {"action": "content_libraries.manage_library_team", "allowed": true},
            {"action": "courses.manage_course_team", "allowed": false}
        ]
    """

    @apidocs.schema(
        body=PermissionValidationSerializer(help_text="The permissions to validate", many=True),
        responses={
            status.HTTP_200_OK: PermissionValidationResponseSerializer,
            status.HTTP_400_BAD_REQUEST: "The request data is invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
        },
    )
    def post(self, request: HttpRequest) -> Response:
        """Validate one or more permissions for the authenticated user."""

        serializer = PermissionValidationSerializer(data=request.data, many=True)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        username = request.user.username
        response_data = []
        for permission in data:
            try:
                action = permission["action"]
                scope = permission.get("scope")
                if scope:
                    allowed = api.is_user_allowed(username, action, scope)
                    response_data.append({"action": action, "scope": scope, "allowed": allowed})
                else:
                    allowed = api.is_user_allowed_in_any_scope(username, action)
                    response_data.append({"action": action, "allowed": allowed})
            except ValueError as e:
                logger.error(f"Error validating permission for user {username}: {e}")
                return Response(data={"message": "Invalid scope format"}, status=status.HTTP_400_BAD_REQUEST)
            except Exception as e:  # pylint: disable=broad-exception-caught
                logger.error(f"Error validating permission for user {username}: {e}")
                return Response(
                    data={"message": "An error occurred while validating permissions"},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

        response_data, _ = PermissionValidationRequested.run_filter(items=response_data)
        serializer = PermissionValidationResponseSerializer(response_data, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)


@view_auth_classes()
class RoleUserAPIView(APIView):
    """
    API view for managing user-role assignments within specific authorization scopes.

    This view provides comprehensive role management capabilities, allowing administrators
    to view, assign, and remove role assignments for users within a given scope. It supports
    bulk operations for adding and removing multiple users, along with filtering, searching,
    sorting, and pagination of results.

    **Endpoints**

    - GET: Retrieve all users with their role assignments in a scope
    - PUT: Assign multiple users to a specific role within a scope
    - DELETE: Remove multiple users from a specific role within a scope

    **Query Parameters (GET)**

    - scope (Required): The authorization scope to query (e.g., 'lib:DemoX:CSPROB')
    - search (Optional): Search term to filter users by username, email or full name
    - roles (Optional): Filter by comma-separated list of specific role names
    - page (Optional): Page number for pagination
    - page_size (Optional): Number of items per page
    - sort_by (Optional): Field to sort by (e.g., 'username', 'email', 'full_name')
    - order (Optional): Sort order ('asc' or 'desc')

    **Request Format (PUT)**

    - users: List of user identifiers (username or email)
    - role: The role to add users to
    - scope: The scope to add users to

    **Request Format (DELETE)**

    Query parameters:

    - users: Comma-separated list of user identifiers (username or email)
    - role: The role to remove users from
    - scope: The scope to remove users from

    **Response Format (GET)**

    Returns HTTP 200 OK with::

        {
            "count": 2,
            "next": null,
            "previous": null,
            "results": [
                {
                    "username": "john_doe",
                    "email": "john_doe@example.com",
                    "full_name": "John Doe"
                    "roles": ["library_admin", "library_user"]
                },
                {
                    "username": "jane_doe",
                    "email": "jane_doe@example.com",
                    "full_name": "Jane Doe"
                    "roles": ["library_user"]
                }
            ]
        }

    **Response Format (PUT)**

    Returns HTTP 207 Multi-Status with::

        {
            "completed": [{"user_identifier": "john_doe", "status": "role_added"}],
            "errors": [{"user_identifier": "jane_doe", "error": "user_already_has_role"}]
        }

    **Response Format (DELETE)**

    Returns HTTP 207 Multi-Status with::

        {
            "completed": [{"user_identifier": "john_doe", "status": "role_removed"}],
            "errors": [{"user_identifier": "jane_doe", "error": "user_does_not_have_role"}]
        }

    A user cannot remove its own ``library_admin`` or ``course_admin`` role; that user is
    reported in ``errors`` with ``cannot_remove_own_admin_role`` and keeps the role.

    **Authentication and Permissions**

    - Requires authenticated user.

    - GET: Requires ``view_library_team`` or ``view_course_team`` permission according to the scope.
    - PUT and DELETE: Requires ``manage_library_team`` or ``manage_course_team`` permission according to the scope.

    **Example Request**

    GET /api/authz/v1/roles/users/?scope=lib:DemoX:CSPROB&search=john&roles=library_admin

    PUT /api/authz/v1/roles/users/ ::

        {
            "role": "library_admin",
            "scope": "lib:DemoX:CSPROB",
            "users": ["user1@example.com", "username2"]
        }

    DELETE /api/authz/v1/roles/users/?role=library_admin&scope=lib:DemoX:CSPROB&users=user1@example.com,username2
    """

    pagination_class = AuthZAPIViewPagination
    permission_classes = [DynamicScopePermission]

    @apidocs.schema(
        parameters=[
            apidocs.query_parameter("scope", str, description="The authorization scope for the role"),
            apidocs.query_parameter("search", str, description="The search query to filter users by"),
            apidocs.query_parameter("roles", str, description="The names of the roles to query"),
            apidocs.query_parameter("page", int, description="Page number for pagination"),
            apidocs.query_parameter("page_size", int, description="Number of items per page"),
            apidocs.query_parameter("sort_by", str, description="The field to sort by"),
            apidocs.query_parameter("order", str, description="The order to sort by"),
        ],
        responses={
            status.HTTP_200_OK: "The users were retrieved successfully",
            status.HTTP_400_BAD_REQUEST: "The request parameters are invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated or does not have the required permissions",
        },
    )
    @authz_permissions([VIEW_LIBRARY.identifier, COURSES_VIEW_COURSE_TEAM.identifier])
    def get(self, request: HttpRequest) -> Response:
        """Retrieve all users with role assignments within a specific scope."""
        serializer = ListUsersInRoleWithScopeSerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        query_params = serializer.validated_data

        user_role_assignments = api.get_all_user_role_assignments_in_scope(query_params["scope"])
        usernames = {assignment.subject.username for assignment in user_role_assignments}
        context = {"user_map": get_user_map(usernames)}
        serialized_data = UserRoleAssignmentSerializer(user_role_assignments, many=True, context=context)

        filtered_users = filter_users(serialized_data.data, query_params["search"], query_params["roles"])
        user_role_assignments = sort_users(filtered_users, query_params["sort_by"], query_params["order"])

        paginator = self.pagination_class()
        paginated_response_data = paginator.paginate_queryset(user_role_assignments, request)
        return paginator.get_paginated_response(paginated_response_data)

    @apidocs.schema(
        body=AddUsersToRoleWithScopeSerializer,
        responses={
            status.HTTP_207_MULTI_STATUS: "The users were added to the role",
            status.HTTP_400_BAD_REQUEST: "The request data is invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated or does not have the required permissions",
        },
    )
    @authz_permissions([MANAGE_LIBRARY_TEAM.identifier, COURSES_MANAGE_COURSE_TEAM.identifier])
    def put(self, request: HttpRequest) -> Response:
        """Assign multiple users to a specific role within one or more scopes."""
        serializer = AddUsersToRoleWithScopeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        data, errors = RoleAssignmentRequested.run_filter(items=data)
        completed = []
        for scope_value in data["scopes"]:
            for user_identifier in data["users"]:
                response_dict = {"user_identifier": user_identifier, "scope": scope_value}
                try:
                    user = get_user_by_username_or_email(user_identifier)
                    result = api.assign_role_to_user_in_scope(user.username, data["role"], scope_value)
                    if result:
                        response_dict["status"] = RoleOperationStatus.ROLE_ADDED
                        completed.append(response_dict)
                    else:
                        response_dict["error"] = RoleOperationError.USER_ALREADY_HAS_ROLE
                        errors.append(response_dict)
                except User.DoesNotExist:
                    response_dict["error"] = RoleOperationError.USER_NOT_FOUND
                    errors.append(response_dict)
                except Exception as e:  # pylint: disable=broad-exception-caught
                    logger.error(f"Error assigning role to user {user_identifier} in scope {scope_value}: {e}")
                    response_dict["error"] = RoleOperationError.ROLE_ASSIGNMENT_ERROR
                    errors.append(response_dict)

        response_data = {"completed": completed, "errors": errors}
        return Response(response_data, status=status.HTTP_207_MULTI_STATUS)

    @apidocs.schema(
        parameters=[
            apidocs.query_parameter(
                "users",
                str,
                description="List of user identifiers (username or email) separated by a comma",
            ),
            apidocs.query_parameter("role", str, description="The role to remove the users from"),
            apidocs.query_parameter("scope", str, description="The scope to remove the users from"),
        ],
        responses={
            status.HTTP_207_MULTI_STATUS: "The users were removed from the role",
            status.HTTP_400_BAD_REQUEST: "The request parameters are invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated or does not have the required permissions",
        },
    )
    @authz_permissions([MANAGE_LIBRARY_TEAM.identifier, COURSES_MANAGE_COURSE_TEAM.identifier])
    def delete(self, request: HttpRequest) -> Response:
        """Remove multiple users from a specific role within a scope."""
        serializer = RemoveUsersFromRoleWithScopeSerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        data, errors = RoleRemovalRequested.run_filter(items=data)
        completed = []
        for user_identifier in data["users"]:
            response_dict = {"user_identifier": user_identifier}
            try:
                user = get_user_by_username_or_email(user_identifier)
                if user.pk == request.user.pk and data["role"] in SELF_PROTECTED_ROLES:
                    response_dict["error"] = RoleOperationError.CANNOT_REMOVE_OWN_ADMIN_ROLE
                    errors.append(response_dict)
                    continue
                result = api.unassign_role_from_user(user.username, data["role"], data["scope"])
                if result:
                    response_dict["status"] = RoleOperationStatus.ROLE_REMOVED
                    completed.append(response_dict)
                else:
                    response_dict["error"] = RoleOperationError.USER_DOES_NOT_HAVE_ROLE
                    errors.append(response_dict)
            except User.DoesNotExist:
                response_dict["error"] = RoleOperationError.USER_NOT_FOUND
                errors.append(response_dict)
            except Exception as e:  # pylint: disable=broad-exception-caught
                logger.error(f"Error removing role from user {user_identifier}: {e}")
                response_dict["error"] = RoleOperationError.ROLE_REMOVAL_ERROR
                errors.append(response_dict)

        response_data = {"completed": completed, "errors": errors}
        return Response(response_data, status=status.HTTP_207_MULTI_STATUS)


@view_auth_classes()
class RoleListView(APIView):
    """API view for retrieving the roles, permissions and categories of one or more scope types.

    Returns a catalog that lets the Admin Console build its roles and permissions matrix from a
    single request (ADR 0028). The roles are paginated; the ``categories`` and ``permissions``
    catalogs are complete in every page.

    **Endpoints**

    - GET: Retrieve the catalog for one or more scope types
    - POST: Create a custom role (ADR 0036)

    **Query Parameters**

    - scope_types (Required): Comma-separated list of scope types to query, with at least one value.
      Each one is ``course-v1`` or ``lib``.
    - search (Optional): Case-insensitive search on the role display name
    - definition_kind (Optional): Only list roles of this kind: ``static`` or ``user_defined``
    - sort_by (Optional): Field to sort by. Options: display_name, scope_type, user_count, updated_at.
      Defaults to display_name. Roles without ``updated_at`` go last; ties are broken by role.
    - order (Optional): Sort order, 'asc' or 'desc'. Defaults to asc
    - page (Optional): Page number for pagination of the roles
    - page_size (Optional): Number of roles per page

    **Response Format**

    - count, next, previous: Pagination of the roles, after search and filtering
    - scope_types: The requested scope types (``course-v1``, ``lib``)
    - categories: Categories used by the permissions (id, display_name, description, icon)
    - permissions: Permissions of the scope types (id, display_name, description, icon, category_id, scope_types,
      depends_on and all_depends_on). ``depends_on`` lists the ids of its direct dependencies and ``all_depends_on``
      the ids of its direct and indirect dependencies, both sorted
    - results: Roles, each with role, display_name, description, icon, definition_kind, permissions
      (ids of entries of ``permissions``), scope_types (requested scope types in which the role has grants),
      user_count (distinct active users with the role in the scopes of those types the caller can view)
      and updated_at (when a custom role last changed; null for static roles)

    **Request Body (POST)**

    - display_name (Required): Unique among the roles that have not been removed, ignoring case
    - description (Optional): Free text of at most 500 characters, which may be empty
    - scope_types (Required): The role's resource type, as a one-item list: ``["course-v1"]`` or ``["lib"]``
    - permissions (Required): Ids of at least one permission that supports the resource type,
      including every direct and indirect dependency of each one (``all_depends_on``)

    POST returns 201 with the new role, in the format of an item of ``results``. A taken display
    name returns 409; any other invalid request returns 400. When permissions leave out
    dependencies, the 400 adds ``missing_dependencies``, which maps each permission to the sorted
    ids of the dependencies it is missing. The server does not add them.

    **Authentication and Permissions**

    - Requires authenticated user.
    - POST requires a staff user or a superuser.
    - ``course-v1`` requires ``courses.view_course_team`` in any scope.
    - ``lib`` requires ``content_libraries.view_library_team`` in any scope.
    - The user must hold the permission of each requested scope type.

    **Example Request**

    GET /api/authz/v1/roles/?scope_types=course-v1&page=1&page_size=10

    GET /api/authz/v1/roles/?scope_types=course-v1,lib&search=admin&sort_by=user_count&order=desc

    POST /api/authz/v1/roles/ {"display_name": "Course Designer", "scope_types": ["course-v1"],
    "permissions": ["courses.view_course"]}
    """

    pagination_class = AuthZAPIViewPagination
    filter_backends = [RoleSearchFilter, RoleOrderingFilter]
    permission_classes = [ScopeTypePermission, PrivilegedWritePermission]
    # Set by ``get`` from ``ListRolesQuerySerializer`` and read by the filter backends.
    validated_query_params: dict | None = None

    @apidocs.schema(
        parameters=[
            apidocs.query_parameter(
                "scope_types", str, description="Comma-separated scope types to query: `course-v1` and/or `lib`"
            ),
            apidocs.query_parameter("search", str, description="Search roles by display name"),
            apidocs.query_parameter(
                "definition_kind", str, description="Only list roles of this kind: `static` or `user_defined`"
            ),
            apidocs.query_parameter(
                "sort_by",
                str,
                description="The field to sort by. Options: display_name, scope_type, user_count, updated_at. "
                "Defaults to display_name",
            ),
            apidocs.query_parameter(
                "order", str, description="The order to sort by. Options: asc, desc. Defaults to asc"
            ),
            apidocs.query_parameter("page", int, description="Page number for pagination"),
            apidocs.query_parameter("page_size", int, description="Number of roles per page"),
        ],
        responses={
            status.HTTP_200_OK: RoleCatalogResponseSerializer,
            status.HTTP_400_BAD_REQUEST: "The request parameters are invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user does not have the required permissions",
        },
    )
    def get(self, request: HttpRequest) -> Response:
        """Retrieve the roles, permissions and categories available for one or more scope types."""
        query_serializer = ListRolesQuerySerializer(data=request.query_params)
        query_serializer.is_valid(raise_exception=True)
        # The filter backends read the validated values, so the serializer is the only parser.
        self.validated_query_params = query_serializer.validated_data
        scope_types = self.validated_query_params["scope_types"]

        permission_catalog = api.get_permission_catalog(scope_types)
        role_catalog = api.get_role_catalog(scope_types)
        user_counts = api.get_visible_role_user_counts(scope_types, request.user.username)
        for role in role_catalog:
            role["user_count"] = user_counts.get(role["role"], 0)
        for backend in self.filter_backends:
            role_catalog = backend().filter_queryset(request, role_catalog, self)

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(role_catalog, request)
        response = paginator.get_paginated_response(RoleCatalogRoleSerializer(page, many=True).data)
        response.data.update(
            RoleCatalogMetaSerializer(
                {
                    "scope_types": scope_types,
                    "categories": api.get_category_catalog(permission_catalog),
                    "permissions": permission_catalog,
                }
            ).data
        )
        return response

    @apidocs.schema(
        body=CreateCustomRoleSerializer,
        responses={
            status.HTTP_201_CREATED: RoleCatalogRoleSerializer,
            status.HTTP_400_BAD_REQUEST: "The request data is invalid, or the permissions leave out dependencies",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user is neither staff nor a superuser",
            status.HTTP_409_CONFLICT: "Another role already uses the display name",
        },
    )
    def post(self, request: HttpRequest) -> Response:
        """Create a custom role that grants existing permissions in one resource type (ADR 0036)."""
        serializer = CreateCustomRoleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            role = api.create_custom_role(
                display_name=serializer.validated_data["display_name"],
                description=serializer.validated_data["description"],
                scope_type=serializer.validated_data["scope_types"][0],
                permissions=serializer.validated_data["permissions"],
            )
        except api.MissingPermissionDependenciesError as exc:
            return missing_dependencies_response(exc)
        except api.InvalidCustomRoleError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except api.CustomRoleNameTakenError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_409_CONFLICT)
        role_entry = get_role_entry(role.role_id, request.user.username)
        return Response(RoleCatalogRoleSerializer(role_entry).data, status=status.HTTP_201_CREATED)


@view_auth_classes()
class RoleDetailView(APIView):
    """API view for reading one role, and editing or removing one custom role (ADR 0036).

    **Endpoints**

    - GET: Retrieve one role, static or custom
    - PATCH: Change the description or the permissions of a custom role
    - DELETE: Remove a custom role

    **Path Parameters**

    - role_id (Required): The ``role`` field of the role, e.g. ``custom_library_designer``

    **Request Body (PATCH)**

    - description (Optional): Free text of at most 500 characters, which may be empty
    - permissions (Optional): Ids of at least one permission that supports the role's resource type.
      Replaces the visible permissions. Hidden permissions the role already grants are kept, and
      count as granted when dependencies are checked.

    At least one of the fields is required. ``display_name`` and ``scope_types`` cannot change, and
    a request that sends either one returns 400. Permissions that leave out a direct or indirect
    dependency return 400 with ``missing_dependencies``, as for ``POST /api/authz/v1/roles/``.

    **Query Parameters (DELETE)**

    - assignments (Optional): ``revoke`` to delete the assignments of the role with it. Required
      when the role has assignments; without it, such a role is not removed and the response is 409.

    **Response Format**

    GET and PATCH return the role, in the format of an item of the ``results`` of
    ``GET /api/authz/v1/roles/``. DELETE returns no content.

    **Authentication and Permissions**

    - Requires authenticated user.
    - GET requires the permission to list the roles of one of the role's resource types
      (``courses.view_course_team`` or ``content_libraries.view_library_team``), as for
      ``GET /api/authz/v1/roles/``.
    - PATCH and DELETE require a staff user or a superuser.

    **Example Requests**

    GET /api/authz/v1/roles/custom_library_designer/

    PATCH /api/authz/v1/roles/custom_library_designer/ {"permissions": ["content_libraries.view_library"]}

    DELETE /api/authz/v1/roles/custom_library_designer/?assignments=revoke
    """

    permission_classes = [PrivilegedWritePermission, RoleScopeTypePermission]

    @apidocs.schema(
        responses={
            status.HTTP_200_OK: RoleCatalogRoleSerializer,
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user cannot list the roles of the role's resource type",
            status.HTTP_404_NOT_FOUND: "There is no such role, or it was removed",
        },
    )
    def get(self, request: HttpRequest, role_id: str) -> Response:
        """Retrieve one role, static or custom."""
        try:
            role_entry = api.get_role_catalog_entry(role_id)
        except api.RoleNotFoundError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        self.check_object_permissions(request, role_entry)
        role_entry = add_user_count(role_entry, request.user.username)
        return Response(RoleCatalogRoleSerializer(role_entry).data, status=status.HTTP_200_OK)

    @apidocs.schema(
        body=UpdateCustomRoleSerializer,
        responses={
            status.HTTP_200_OK: RoleCatalogRoleSerializer,
            status.HTTP_400_BAD_REQUEST: "The request data is invalid, the permissions leave out dependencies, "
            "or the role is a static role",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user is neither staff nor a superuser",
            status.HTTP_404_NOT_FOUND: "There is no such role, or it was removed",
        },
    )
    def patch(self, request: HttpRequest, role_id: str) -> Response:
        """Change the description or the permissions of a custom role."""
        serializer = UpdateCustomRoleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            api.update_custom_role(role_id, **serializer.validated_data)
        except api.CustomRoleNotFoundError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except api.MissingPermissionDependenciesError as exc:
            return missing_dependencies_response(exc)
        except (api.InvalidCustomRoleError, api.StaticRoleError) as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        role_entry = get_role_entry(role_id, request.user.username)
        return Response(RoleCatalogRoleSerializer(role_entry).data, status=status.HTTP_200_OK)

    @apidocs.schema(
        parameters=[
            apidocs.query_parameter(
                "assignments",
                str,
                description="`revoke` to delete the assignments of the role with it. Required when the role "
                "has assignments",
            ),
        ],
        responses={
            status.HTTP_204_NO_CONTENT: "The role was removed",
            status.HTTP_400_BAD_REQUEST: "The query parameters are invalid, or the role is a static role",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user is neither staff nor a superuser",
            status.HTTP_404_NOT_FOUND: "There is no such role, or it was removed",
            status.HTTP_409_CONFLICT: "The role has assignments and `assignments=revoke` was not given",
        },
    )
    def delete(self, request: HttpRequest, role_id: str) -> Response:
        """Remove a custom role, and its assignments if the request confirms it."""
        query_serializer = RemoveCustomRoleQuerySerializer(data=request.query_params)
        query_serializer.is_valid(raise_exception=True)
        delete_assignments = query_serializer.validated_data["assignments"] == RoleRemovalAssignmentsAction.REVOKE
        try:
            api.remove_custom_role(role_id, delete_assignments=delete_assignments)
        except api.CustomRoleNotFoundError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except api.StaticRoleError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except api.CustomRoleHasAssignmentsError as exc:
            return Response(data={"message": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(status=status.HTTP_204_NO_CONTENT)


@view_auth_classes()
class RoleNameValidationView(APIView):
    """API view for checking whether a new custom role can use a display name (ADR 0036).

    Lets the create wizard report a taken or invalid name on its first step, before the
    administrator picks permissions. The answer is not a reservation: another role can take the
    name before the create request, which then returns 409.

    **Endpoints**

    - POST: Check one display name

    **Request Body (POST)**

    - display_name (Required): The name to check. It is compared like
      ``POST /api/authz/v1/roles/`` compares it: without surrounding whitespace and ignoring case,
      against every role that has not been removed, static or custom.

    **Response Format (POST)**

    Returns HTTP 200 OK with::

        {
            "display_name": "Library Designer",
            "available": false,
            "reason": "taken",
            "message": "A role named 'Library Designer' already exists."
        }

    ``reason`` is ``taken`` when another role uses the name, ``invalid`` when the name is blank or
    too long, and ``null`` when the name is available.

    **Authentication and Permissions**

    - Requires authenticated user.
    - Requires a staff user or a superuser, as for creating a custom role.

    **Example Request**

    POST /api/authz/v1/roles/validate-name/ {"display_name": "Library Designer"}
    """

    permission_classes = [PrivilegedWritePermission]

    @apidocs.schema(
        body=RoleNameValidationSerializer,
        responses={
            status.HTTP_200_OK: RoleNameValidationResponseSerializer,
            status.HTTP_400_BAD_REQUEST: "The request data is invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user is neither staff nor a superuser",
        },
    )
    def post(self, request: HttpRequest) -> Response:
        """Report whether a new custom role can use the display name, and why not."""
        serializer = RoleNameValidationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        display_name = serializer.validated_data["display_name"]
        reason, message = None, None
        try:
            api.validate_custom_role_name(display_name)
        except api.CustomRoleNameTakenError as exc:
            reason, message = RoleNameUnavailableReason.TAKEN, str(exc)
        except api.InvalidCustomRoleError as exc:
            reason, message = RoleNameUnavailableReason.INVALID, str(exc)
        response_data = {
            "display_name": display_name,
            "available": reason is None,
            "reason": reason,
            "message": message,
        }
        return Response(RoleNameValidationResponseSerializer(response_data).data, status=status.HTTP_200_OK)


@view_auth_classes()
class UserValidationAPIView(APIView):
    """API view for validating that provided user identifiers correspond to existing users.

    This view allows clients to verify that a list of user identifiers (usernames or emails)
    correspond to valid users in the system. It is designed to support bulk validation of multiple
    user identifiers in a single request, providing a convenient way to check the validity of users before
    performing operations such as role assignments.

    **Endpoints**
    - POST: Validate that the provided list of usernames or emails correspond to existing users

    **Request Format (POST)**
    - users: List of user identifiers (username or email)

    **Response Format (POST)**

    Returns HTTP 200 OK with::

        {
            "valid_users": ["john_doe", "jane@example.com"],
            "invalid_users": ["nonexistent_user"],
            "summary": {
                "total": 3,
                "valid_count": 2,
                "invalid_count": 1
            }
        }

    **Authentication and Permissions**

    - Requires authenticated user.
    - Requires ``manage_library_team`` or ``manage_course_team`` permission in any scope.

    **Example Request**

    POST /api/authz/v1/users/validate/ ::

        {
            "users": ["john_doe", "jane@example.com", "nonexistent_user"]
        }
    """

    permission_classes = [AnyScopePermission]

    @apidocs.schema(
        body=UserValidationAPIViewSerializer,
        responses={
            status.HTTP_200_OK: UserValidationAPIViewResponseSerializer,
            status.HTTP_400_BAD_REQUEST: "The request data is invalid",
            status.HTTP_401_UNAUTHORIZED: "The user is not authenticated",
            status.HTTP_403_FORBIDDEN: "The user does not have the required permissions",
            status.HTTP_500_INTERNAL_SERVER_ERROR: "An unexpected error occurred while validating users",
        },
    )
    @authz_permissions([MANAGE_LIBRARY_TEAM.identifier, COURSES_MANAGE_COURSE_TEAM.identifier])
    def post(self, request: HttpRequest) -> Response:
        """Validates the provided usernames or emails correspond to existing users."""
        request_serializer = UserValidationAPIViewSerializer(data=request.data)
        request_serializer.is_valid(raise_exception=True)
        serialized_request_users = request_serializer.validated_data["users"]
        try:
            valid_users, invalid_users = api.validate_users(serialized_request_users)
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error(f"Error validating users: {e}")
            return Response(
                data={"message": "An error occurred while validating users"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        response_data = {
            "valid_users": valid_users,
            "invalid_users": invalid_users,
            "summary": {
                "total": len(serialized_request_users),
                "valid_count": len(valid_users),
                "invalid_count": len(invalid_users),
            },
        }
        response_serializer = UserValidationAPIViewResponseSerializer(response_data)
        return Response(response_serializer.data, status=status.HTTP_200_OK)
