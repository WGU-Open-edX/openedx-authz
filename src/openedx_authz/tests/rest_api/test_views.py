"""
Unit tests for the Open edX AuthZ REST API views.

This test suite validates the functionality of the authorization REST API endpoints,
including permission validation, user-role management, and role listing capabilities.
"""

from unittest.mock import patch
from urllib.parse import urlencode

from ddt import data, ddt, unpack
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework import status
from rest_framework.fields import DateTimeField
from rest_framework.response import Response

from openedx_authz import api
from openedx_authz.api.data import (
    CourseOverviewData,
    OrgContentLibraryGlobData,
    OrgCourseOverviewGlobData,
    PlatformContentLibraryGlobData,
    PlatformCourseOverviewGlobData,
    RoleData,
)
from openedx_authz.api.users import assign_role_to_user_in_scope
from openedx_authz.authz import (
    COURSE_ADMIN,
    COURSE_AUDITOR,
    COURSE_EDITOR,
    COURSE_STAFF,
    COURSES_LEGACY_BETA_TESTER_PERMISSIONS,
    COURSES_MANAGE_COURSE_TEAM,
    COURSES_VIEW_COURSE,
    DELETE_LIBRARY,
    EDIT_LIBRARY_CONTENT,
    LIBRARY_ADMIN,
    LIBRARY_AUTHOR,
    LIBRARY_CONTRIBUTOR,
    LIBRARY_USER,
    MANAGE_LIBRARY_TEAM,
    VIEW_LIBRARY,
    VIEW_LIBRARY_TEAM,
)
from openedx_authz.constants import CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH, DefinitionKind
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.models.schema import (
    AuthzPermissionCategory,
    AuthzPermissionDefinition,
    AuthzPermissionDependency,
    AuthzRoleDefinition,
    AuthzRolePermission,
)
from openedx_authz.rest_api.data import RoleOperationError, RoleOperationStatus
from openedx_authz.rest_api.v1.permissions import AnyScopePermission, DynamicScopePermission
from openedx_authz.rest_api.v1.views import UserValidationAPIView
from openedx_authz.tests.rest_api.mixins import CustomRoleViewTestMixin, ViewTestMixin
from openedx_authz.tests.role_permissions import LIBRARY_ADMIN_PERMISSIONS
from openedx_authz.tests.test_utils import (
    make_action_key,
    make_role_key,
    make_wildcard_key,
    role_ids_matched_ignoring_case,
)

User = get_user_model()

COURSE_SCOPE_ORG1 = "course-v1:Org1+COURSE1+2024"
COURSE_ORG1_GLOB = OrgCourseOverviewGlobData.build_external_key(CourseOverviewData(external_key=COURSE_SCOPE_ORG1).org)
PLATFORM_COURSE_GLOB = PlatformCourseOverviewGlobData.build_external_key()
LIB_SCOPE_ORG1 = "lib:Org1:LIB1"
LIB_ORG1_GLOB = OrgContentLibraryGlobData.build_external_key("Org1")
PLATFORM_LIBRARY_GLOB = PlatformContentLibraryGlobData.build_external_key()


@ddt
class TestPermissionValidationMeView(ViewTestMixin):
    """Test suite for PermissionValidationMeView."""

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:permission-validation-me")

    @data(
        # Single permission - allowed
        ([{"action": VIEW_LIBRARY.identifier, "scope": "lib:Org1:LIB1"}], [True]),
        # Single permission - denied (scope not assigned to user)
        ([{"action": VIEW_LIBRARY.identifier, "scope": "lib:Org2:LIB2"}], [False]),
        # Single permission - denied (action not assigned to user)
        ([{"action": "content_libraries.edit_library", "scope": "lib:Org1:LIB1"}], [False]),
        # Multiple permissions - mixed results
        (
            [
                {"action": VIEW_LIBRARY.identifier, "scope": "lib:Org1:LIB1"},
                {"action": VIEW_LIBRARY.identifier, "scope": "lib:Org2:LIB2"},
                {"action": "content_libraries.edit_library", "scope": "lib:Org1:LIB1"},
            ],
            [True, False, False],
        ),
    )
    @unpack
    def test_permission_validation_success(self, request_data: list[dict], permission_map: list[bool]):
        """Test successful permission validation requests.

        Expected result:
            - Returns 200 OK status
            - Returns correct permission validation results
        """
        self.client.force_authenticate(user=self.regular_user)
        expected_response = request_data.copy()
        for idx, perm in enumerate(permission_map):
            expected_response[idx]["allowed"] = perm

        response = self.client.post(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data, expected_response)

    @data(
        ("lib:AnyOrg1:ANYLIB1", True),
        ("lib:AnyOrg2:ANYLIB2", True),
        ("lib:AnyOrg3:ANYLIB3", True),
        ("global:AnyScope1", False),
    )
    @unpack
    def test_permission_validation_staff_superuser_access(self, scope: str, expected_result: bool):
        """Test that staff/superuser users have guaranteed permissions for ContentLibrary scopes.

        Test cases:
            - ContentLibrary scopes (lib:*): Staff/superuser automatically allowed
            - Generic scopes (global:*): No automatic access granted

        Expected result:
            - Returns 200 OK status
            - For library scopes: All permissions are allowed (True)
            - For non-library scopes: Permissions follow normal authorization (False)
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = [{"action": perm.identifier, "scope": scope} for perm in LIBRARY_ADMIN_PERMISSIONS]
        expected_response = request_data.copy()
        for item in expected_response:
            item["allowed"] = expected_result

        response = self.client.post(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data, expected_response)

    @data(
        # Single permission
        [{"scope": "lib:Org1:LIB1"}],
        [{"action": "edit_library", "scope": ""}],
        [{"action": "edit_library", "scope": "s" * 256}],
        [{"action": "", "scope": "lib:Org1:LIB1"}],
        [{"action": "a" * 256, "scope": "lib:Org1:LIB1"}],
        # Multiple permissions
        [{}, {}],
        [{}, {"action": "edit_library", "scope": "lib:Org1:LIB1"}],
        [{"action": "edit_library", "scope": "lib:Org1:LIB1"}, {}],
        [
            {"action": "edit_library", "scope": "lib:Org1:LIB1"},
            {"action": "", "scope": "lib:Org1:LIB1"},
        ],
        [
            {"action": "edit_library", "scope": "lib:Org1:LIB1"},
            {"action": "edit_library", "scope": ""},
        ],
        [
            {"action": "edit_library", "scope": "lib:Org1:LIB1"},
            {"scope": "lib:Org1:LIB1"},
        ],
    )
    def test_permission_validation_invalid_data(self, invalid_data: list[dict]):
        """Test permission validation with invalid request data.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        response = self.client.post(self.url, data=invalid_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Single action the user has in some scope (LIBRARY_USER on lib:Org1:LIB1) - allowed
        ([{"action": VIEW_LIBRARY.identifier}], [True]),
        # Single action the user has in no scope - denied
        ([{"action": MANAGE_LIBRARY_TEAM.identifier}], [False]),
        # Multiple actions - mixed results
        (
            [
                {"action": VIEW_LIBRARY.identifier},
                {"action": MANAGE_LIBRARY_TEAM.identifier},
                {"action": COURSES_MANAGE_COURSE_TEAM.identifier},
            ],
            [True, False, False],
        ),
    )
    @unpack
    def test_permission_validation_any_scope_success(self, request_data: list[dict], permission_map: list[bool]):
        """Test permission validation without a scope (any-scope check).

        When the scope is omitted, the permission is validated across any scope: the user
        is allowed if they hold the permission in at least one scope.

        Expected result:
            - Returns 200 OK status
            - Response omits the scope key and reports the any-scope result
        """
        self.client.force_authenticate(user=self.regular_user)
        expected_response = [
            {"action": perm["action"], "allowed": allowed} for perm, allowed in zip(request_data, permission_map)
        ]

        response = self.client.post(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data, expected_response)

    def test_permission_validation_any_scope_staff_always_allowed(self):
        """Staff/superusers are allowed for any action when no scope is provided.

        Expected result:
            - Returns 200 OK status
            - Every action is allowed regardless of explicit assignments
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = [
            {"action": MANAGE_LIBRARY_TEAM.identifier},
            {"action": COURSES_MANAGE_COURSE_TEAM.identifier},
        ]
        expected_response = [{"action": perm["action"], "allowed": True} for perm in request_data]

        response = self.client.post(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data, expected_response)

    def test_permission_validation_unauthenticated(self):
        """Test permission validation without authentication.

        Expected result:
            - Returns 401 UNAUTHORIZED status
        """
        action = "edit_library"
        scope = "lib:Org1:LIB1"
        self.client.force_authenticate(user=None)

        response = self.client.post(self.url, data=[{"action": action, "scope": scope}], format="json")

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    @data(
        (
            Exception(),
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "An error occurred while validating permissions",
        ),
        (ValueError(), status.HTTP_400_BAD_REQUEST, "Invalid scope format"),
    )
    @unpack
    def test_permission_validation_exception_handling(self, exception: Exception, status_code: int, message: str):
        """Test permission validation exception handling for different error types.

        Expected result:
            - Generic Exception: Returns 500 INTERNAL SERVER ERROR with appropriate message
            - ValueError: Returns 400 BAD REQUEST with scope format error message
        """
        with patch.object(api, "is_user_allowed", side_effect=exception):
            response = self.client.post(
                self.url,
                data=[{"action": "edit_library", "scope": "lib:Org1:LIB1"}],
                format="json",
            )

            self.assertEqual(response.status_code, status_code)
            self.assertEqual(response.data, {"message": message})

    @override_settings(
        OPEN_EDX_FILTERS_CONFIG={
            "org.openedx.authz.permission_validation.requested.v1": {
                "pipeline": [
                    "openedx_authz.rest_api.v1.course_authoring.pipeline.CourseAuthoringPermissionValidationFilter",
                ],
                "fail_silently": False,
            },
        },
    )
    def test_permission_validation_marks_hidden_course_scope_as_disallowed(self):
        """Test PermissionValidationMeView with the real course-authoring pipeline step configured.

        Expected result:
            - Returns 200 OK status
            - The course item is marked allowed=False, since the flag is disabled for its scope
            - The library item is unaffected, since course-authoring visibility never gates it
        """
        self.client.force_authenticate(user=self.regular_user)
        assign_role_to_user_in_scope(
            user_external_key=self.regular_user.username,
            role_external_key=COURSE_STAFF.external_key,
            scope_external_key=COURSE_SCOPE_ORG1,
        )
        request_data = [
            {"action": COURSES_VIEW_COURSE.identifier, "scope": COURSE_SCOPE_ORG1},
            {"action": VIEW_LIBRARY.identifier, "scope": LIB_SCOPE_ORG1},
        ]

        with patch(
            "openedx_authz.rest_api.v1.course_authoring.pipeline.enable_authz_course_authoring",
            return_value=False,
        ):
            response = self.client.post(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertFalse(response.data[0]["allowed"])
        self.assertTrue(response.data[1]["allowed"])


@ddt
class TestRoleUserAPIView(ViewTestMixin):
    """Test suite for RoleUserAPIView."""

    _COURSE_ASSIGNMENTS = [
        {
            "subject_name": "course_admin",
            "role_name": COURSE_ADMIN.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "course_editor",
            "role_name": COURSE_EDITOR.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "course_auditor",
            "role_name": COURSE_AUDITOR.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
    ]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._assign_roles_to_users(assignments=cls._COURSE_ASSIGNMENTS)

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.client.force_authenticate(user=self.admin_user)
        self.url = reverse("openedx_authz:role-user-list")

    @data(
        # All users
        ({}, 3),
        # Search by username
        ({"search": "regular_1"}, 1),
        ({"search": "regular"}, 2),
        ({"search": "nonexistent"}, 0),
        # Search by email
        ({"search": "regular_1@example.com"}, 1),
        ({"search": "@example.com"}, 3),
        ({"search": "nonexistent@example.com"}, 0),
        # Search by single role
        ({"roles": LIBRARY_ADMIN.external_key}, 1),
        ({"roles": LIBRARY_AUTHOR.external_key}, 0),
        ({"roles": LIBRARY_USER.external_key}, 2),
        # Search by multiple roles
        ({"roles": "library_admin,library_author"}, 1),
        ({"roles": "library_author,library_user"}, 2),
        ({"roles": "library_user,library_admin"}, 3),
        ({"roles": "library_admin,library_author,library_user"}, 3),
        # Search by role and username
        ({"search": "admin_1", "roles": LIBRARY_ADMIN.external_key}, 1),
        ({"search": "regular_1", "roles": LIBRARY_USER.external_key}, 1),
        ({"search": "regular_1", "roles": LIBRARY_ADMIN.external_key}, 0),
        # Search by role and email
        ({"search": "admin_1@example.com", "roles": LIBRARY_ADMIN.external_key}, 1),
        ({"search": "@example.com", "roles": LIBRARY_ADMIN.external_key}, 1),
        ({"search": "@example.com", "roles": LIBRARY_USER.external_key}, 2),
        ({"search": "regular_1@example.com", "roles": LIBRARY_ADMIN.external_key}, 0),
    )
    @unpack
    def test_get_users_by_scope_success(self, query_params: dict, expected_count: int):
        """Test retrieving users with their role assignments in a scope.

        Expected result:
            - Returns 200 OK status
            - Returns correct user role assignments
        """
        query_params["scope"] = "lib:Org1:LIB1"

        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("results", response.data)
        self.assertIn("count", response.data)
        self.assertEqual(len(response.data["results"]), expected_count)
        self.assertEqual(response.data["count"], expected_count)

    @data(
        {},
        {"scope": ""},
        {"scope": "a" * 256},
        {"scope": "lib:Org1:LIB1", "sort_by": "invalid"},
        {"scope": "lib:Org1:LIB1", "sort_by": "name"},
        {"scope": "lib:Org1:LIB1", "order": "ascending"},
        {"scope": "lib:Org1:LIB1", "order": "descending"},
        {"scope": "lib:Org1:LIB1", "order": "up"},
        {"scope": "lib:Org1:LIB1", "order": "down"},
    )
    def test_get_users_by_scope_invalid_params(self, query_params: dict):
        """Test retrieving users with invalid query parameters.

        Test cases:
            - Missing scope parameter
            - Empty scope value
            - Scope exceeding max_length (255 chars)
            - Invalid sort_by values (not in: username, full_name, email)
            - Invalid order values (not in: asc, desc)

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Admin user
        ("admin_1", status.HTTP_200_OK),
        # Regular user with permission
        ("regular_1", status.HTTP_200_OK),
        # Regular user without permission
        ("regular_3", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_get_users_by_scope_permissions(self, username: str, status_code: int):
        """Test retrieving users in a role with different user permissions.

        Expected result:
            - Returns appropriate status code based on permissions
        """
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url, {"scope": "lib:Org1:LIB1"})

        self.assertEqual(response.status_code, status_code)

    # --- Course scope equivalents ---

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Django superuser always passes
        ("admin_1", status.HTTP_200_OK),
        # course_admin has COURSES_MANAGE_COURSE_TEAM ⊇ COURSES_VIEW_COURSE_TEAM
        ("course_admin", status.HTTP_200_OK),
        # course_editor has COURSES_VIEW_COURSE_TEAM
        ("course_editor", status.HTTP_200_OK),
        # course_auditor has COURSES_VIEW_COURSE_TEAM
        ("course_auditor", status.HTTP_200_OK),
        # Library-only user has no course permission
        ("regular_1", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_get_users_by_scope_course_permissions(self, username: str, status_code: int):
        """Mirror of test_get_users_by_scope_permissions for course scopes.

        Expected result:
            - Returns appropriate status code based on course-scope permissions.
        """
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url, {"scope": COURSE_SCOPE_ORG1})

        self.assertEqual(response.status_code, status_code)

    @data(
        # With username -----------------------------
        # Single user - success (admin user)
        (["admin_1"], 1, 0),
        # Single user - success (regular user)
        (["regular_1"], 1, 0),
        # Multiple users - success (admin and regular users)
        (["admin_1", "regular_1", "regular_2"], 3, 0),
        # With email ---------------------------------
        # Single user - success (admin user)
        (["admin_1@example.com"], 1, 0),
        # Single user - success (regular user)
        (["regular_1@example.com"], 1, 0),
        # Multiple users - admin and regular users
        (
            ["admin_1@example.com", "regular_1@example.com", "regular_2@example.com"],
            3,
            0,
        ),
        # With username and email --------------------
        # All success
        (["admin_1", "regular_1@example.com", "regular_2@example.com"], 3, 0),
        # Mixed results (user not found)
        (
            [
                "admin_1",
                "regular_1@example.com",
                "nonexistent",
                "notexistent@example.com",
            ],
            2,
            2,
        ),
    )
    @unpack
    def test_add_users_to_role_success(self, users: list[str], expected_completed: int, expected_errors: int):
        """Test adding users to a role within a scope.

        Expected result:
            - Returns 207 MULTI-STATUS status
            - Returns appropriate completed and error counts
        """
        role = LIBRARY_ADMIN.external_key
        request_data = {"role": role, "scope": "lib:Org1:LIB3", "users": users}

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

            self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
            self.assertEqual(len(response.data["completed"]), expected_completed)
            self.assertEqual(len(response.data["errors"]), expected_errors)

    @data(
        # Single user - success (admin user)
        (["admin_2"], 0, 1),
        # Single user - success (regular user)
        (["regular_3"], 0, 1),
        # Multiple users - one user already has the role
        (["regular_1", "regular_2", "regular_3"], 2, 1),
        # Multiple users - all users already have the role
        (["admin_2", "regular_3", "regular_4"], 0, 3),
    )
    @unpack
    def test_add_users_to_role_already_has_role(self, users: list[str], expected_completed: int, expected_errors: int):
        """Test adding users to a role that already has the role."""
        role = LIBRARY_USER.external_key
        scope = "lib:Org2:LIB2"
        request_data = {"role": role, "scope": scope, "users": users}

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

            self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
            self.assertEqual(len(response.data["completed"]), expected_completed)
            self.assertEqual(len(response.data["errors"]), expected_errors)

    @patch.object(api, "assign_role_to_user_in_scope")
    def test_add_users_to_role_exception_handling(self, mock_assign_role_to_user_in_scope):
        """Test adding users to a role with exception handling."""
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org1:LIB1",
            "users": ["regular_1"],
        }
        mock_assign_role_to_user_in_scope.side_effect = Exception()

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

            self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
            self.assertEqual(len(response.data["completed"]), 0)
            self.assertEqual(len(response.data["errors"]), 1)
            self.assertEqual(response.data["errors"][0]["user_identifier"], "regular_1")
            self.assertEqual(
                response.data["errors"][0]["error"],
                RoleOperationError.ROLE_ASSIGNMENT_ERROR,
            )

    @data(
        {},
        {"role": LIBRARY_ADMIN.external_key},
        {"scope": "lib:Org1:LIB1"},
        {"users": ["admin_1"]},
        {"role": LIBRARY_ADMIN.external_key, "scope": "lib:Org1:LIB1"},
        {"scope": "lib:Org1:LIB1", "users": ["admin_1"]},
        {"users": ["admin_1", "regular_1"], "role": LIBRARY_ADMIN.external_key},
        {"role": LIBRARY_ADMIN.external_key, "scope": "lib:Org1:LIB1", "users": []},
        {"role": "", "scope": "lib:Org1:LIB1", "users": ["admin_1"]},
        {"role": LIBRARY_ADMIN.external_key, "scope": "", "users": ["admin_1"]},
    )
    def test_add_users_to_role_invalid_data(self, request_data: dict):
        """Test adding users with invalid request data.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        with patch.object(DynamicScopePermission, "has_permission", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

            self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Single scope in 'scopes' list - one user, success
        (["admin_1"], ["lib:Org1:LIB3"], 1, 0),
        # Single scope in 'scopes' list - multiple users, all success
        (["admin_1", "regular_1"], ["lib:Org1:LIB3"], 2, 0),
        # Two scopes - one user, success in both
        (["admin_1"], ["lib:Org1:LIB3", "lib:Org2:LIB4"], 2, 0),
        # Two scopes - two users, all succeed (2 scopes * 2 users = 4 completed)
        (["admin_1", "regular_1"], ["lib:Org1:LIB3", "lib:Org2:LIB4"], 4, 0),
        # Three scopes - one user, success in all
        (["admin_1"], ["lib:Org1:LIB3", "lib:Org2:LIB4", "lib:Org3:LIB5"], 3, 0),
    )
    @unpack
    def test_add_users_to_role_multi_scope_success(
        self,
        users: list[str],
        scopes: list[str],
        expected_completed: int,
        expected_errors: int,
    ):
        """Test adding users to a role using the new 'scopes' list field.

        Expected result:
            - Returns 207 MULTI-STATUS
            - Completed count equals len(users) * len(scopes) when all succeed
            - Each completed entry contains a 'scope' field
        """
        role = LIBRARY_ADMIN.external_key
        request_data = {"role": role, "scopes": scopes, "users": users}

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), expected_completed)
        self.assertEqual(len(response.data["errors"]), expected_errors)
        for entry in response.data["completed"]:
            self.assertIn("scope", entry)
            self.assertIn(entry["scope"], scopes)

    def test_add_users_to_role_backward_compat_response_includes_scope(self):
        """Test that the old single-'scope' payload still works and response includes scope.

        Expected result:
            - Returns 207 MULTI-STATUS
            - Each completed entry contains a 'scope' field matching the requested scope
        """
        scope = "lib:Org1:LIB3"
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": scope,
            "users": ["admin_1", "regular_1"],
        }

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), 2)
        for entry in response.data["completed"]:
            self.assertIn("scope", entry)
            self.assertEqual(entry["scope"], scope)

    @data(
        # Both 'scope' and 'scopes' provided
        {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org1:LIB1",
            "scopes": ["lib:Org2:LIB2"],
            "users": ["admin_1"],
        },
        # 'scopes' as empty list
        {
            "role": LIBRARY_ADMIN.external_key,
            "scopes": [],
            "users": ["admin_1"],
        },
    )
    def test_add_users_to_role_invalid_scopes_field(self, request_data: dict):
        """Test that invalid combinations of scope/scopes fields return 400.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        with patch.object(DynamicScopePermission, "has_permission", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Admin user
        ("admin_3", status.HTTP_207_MULTI_STATUS),
        # Regular user with permission
        ("regular_5", status.HTTP_207_MULTI_STATUS),
        # Regular user without permission
        ("regular_3", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_add_users_to_role_permissions(self, username: str, status_code: int):
        """Test adding users to role with different permission scenarios.

        Expected result:
            - Returns appropriate status code based on permissions
        """
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org3:LIB3",
            "users": ["regular_2"],
        }
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

            self.assertEqual(response.status_code, status_code)

    # --- Course scope equivalents ---

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Django superuser always passes
        ("admin_1", status.HTTP_207_MULTI_STATUS),
        # course_admin has COURSES_MANAGE_COURSE_TEAM
        ("course_admin", status.HTTP_207_MULTI_STATUS),
        # course_editor has COURSES_VIEW_COURSE_TEAM only — cannot manage team
        ("course_editor", status.HTTP_403_FORBIDDEN),
        # course_auditor has COURSES_VIEW_COURSE_TEAM only — cannot manage team
        ("course_auditor", status.HTTP_403_FORBIDDEN),
        # Library-only user has no course permission
        ("regular_1", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_add_users_to_role_course_permissions(self, username: str, status_code: int):
        """Mirror of test_add_users_to_role_permissions for course scopes.

        Expected result:
            - Returns appropriate status code based on course-scope permissions.
        """
        request_data = {
            "role": COURSE_ADMIN.external_key,
            "scope": COURSE_SCOPE_ORG1,
            "users": ["regular_2"],
        }
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        with patch.object(api.CourseOverviewData, "exists", return_value=True):
            response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status_code)

    @override_settings(
        OPEN_EDX_FILTERS_CONFIG={
            "org.openedx.authz.role_assignment.requested.v1": {
                "pipeline": [
                    "openedx_authz.rest_api.v1.course_authoring.pipeline.CourseAuthoringRoleAssignmentFilter",
                ],
                "fail_silently": False,
            },
        },
    )
    @patch.object(api, "assign_role_to_user_in_scope")
    def test_add_users_to_role_reports_hidden_scope_without_writing(self, mock_assign_role_to_user_in_scope):
        """A scope hidden by the configured filter is reported and never written."""
        self.client.force_authenticate(user=User.objects.get(username="course_admin"))
        request_data = {
            "role": COURSE_STAFF.external_key,
            "scope": COURSE_SCOPE_ORG1,
            "users": ["regular_2"],
        }

        with (
            patch.object(api.CourseOverviewData, "exists", return_value=True),
            patch(
                "openedx_authz.rest_api.v1.course_authoring.pipeline.enable_authz_course_authoring",
                return_value=False,
            ),
        ):
            response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(response.data["completed"], [])
        self.assertEqual(
            response.data["errors"],
            [
                {
                    "user_identifier": "regular_2",
                    "scope": COURSE_SCOPE_ORG1,
                    "error": "scope_not_available",
                }
            ],
        )
        mock_assign_role_to_user_in_scope.assert_not_called()

    @data(
        # With username -----------------------------
        # Single user - success (admin user)
        (["admin_2"], 1, 0),
        # Single user - success (regular user)
        (["regular_3"], 1, 0),
        # Multiple users - all success (admin and regular users)
        (["admin_2", "regular_3", "regular_4"], 3, 0),
        # With email --------------------------------
        # Single user - success (admin user)
        (["admin_2@example.com"], 1, 0),
        # Single user - success (regular user)
        (["regular_3@example.com"], 1, 0),
        # Multiple users - all success (admin and regular users)
        (
            ["admin_2@example.com", "regular_3@example.com", "regular_4@example.com"],
            3,
            0,
        ),
        # With username and email -------------------
        # All success
        (["admin_2", "regular_3@example.com", "regular_4@example.com"], 3, 0),
        # Mixed results (user not found)
        (
            [
                "admin_2",
                "regular_3@example.com",
                "nonexistent",
                "notexistent@example.com",
            ],
            2,
            2,
        ),
    )
    @unpack
    def test_remove_users_from_role_success(self, users: list[str], expected_completed: int, expected_errors: int):
        """Test removing users from a role within a scope.

        Expected result:
            - Returns 207 MULTI-STATUS status
            - Returns appropriate completed and error counts
        """
        query_params = {
            "role": LIBRARY_USER.external_key,
            "scope": "lib:Org2:LIB2",
            "users": ",".join(users),
        }

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

            self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
            self.assertEqual(len(response.data["completed"]), expected_completed)
            self.assertEqual(len(response.data["errors"]), expected_errors)

    @data(
        # library_admin removing its own library_admin: refused
        ("admin_3", LIBRARY_ADMIN.external_key, "lib:Org3:LIB3", "admin_3", "api.ContentLibraryData"),
        # same, naming itself by email
        ("admin_3", LIBRARY_ADMIN.external_key, "lib:Org3:LIB3", "admin_3@example.com", "api.ContentLibraryData"),
        # course_admin removing its own course_admin: refused
        ("course_admin", COURSE_ADMIN.external_key, COURSE_SCOPE_ORG1, "course_admin", "api.CourseOverviewData"),
    )
    @unpack
    def test_remove_own_admin_role_is_refused(
        self, username: str, role: str, scope: str, identifier: str, scope_data: str
    ):
        """Test that a user cannot remove its own admin role, while other users in the request are removed.

        Expected result:
            - Returns 207 MULTI-STATUS status
            - The requester is reported with ``cannot_remove_own_admin_role`` and keeps the role
            - Another admin in the same request is removed
        """
        other = "regular_5" if role == LIBRARY_ADMIN.external_key else "regular_2"
        if role == COURSE_ADMIN.external_key:
            self._assign_roles_to_users(assignments=[{"subject_name": other, "role_name": role, "scope_name": scope}])
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)
        query_params = {"role": role, "scope": scope, "users": f"{identifier},{other}"}

        with patch.object(getattr(api, scope_data.split(".")[1]), "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(
            response.data["errors"],
            [{"user_identifier": identifier, "error": RoleOperationError.CANNOT_REMOVE_OWN_ADMIN_ROLE}],
        )
        self.assertEqual([c["user_identifier"] for c in response.data["completed"]], [other])
        self.assertIn(
            role,
            [r.external_key for a in api.get_user_role_assignments_in_scope(username, scope) for r in a.roles],
        )

    def test_remove_own_non_admin_role_is_allowed(self):
        """Test that a user may remove a role of its own that is not an admin role.

        Expected result:
            - Returns 207 MULTI-STATUS status with the requester in ``completed``
        """
        self.client.force_authenticate(user=User.objects.get(username="admin_3"))
        self._assign_roles_to_users(
            assignments=[
                {
                    "subject_name": "admin_3",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": "lib:Org3:LIB3",
                }
            ]
        )
        query_params = {"role": LIBRARY_USER.external_key, "scope": "lib:Org3:LIB3", "users": "admin_3"}

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(response.data["errors"], [])
        self.assertEqual([c["user_identifier"] for c in response.data["completed"]], ["admin_3"])

    @patch.object(api, "unassign_role_from_user")
    def test_remove_users_from_role_exception_handling(self, mock_unassign_role_from_user):
        """Test removing users from a role with exception handling."""
        query_params = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org1:LIB1",
            "users": "regular_1,regular_2,regular_3",
        }
        mock_unassign_role_from_user.side_effect = [True, False, Exception()]

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")
            self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
            self.assertEqual(len(response.data["completed"]), 1)
            self.assertEqual(len(response.data["errors"]), 2)
            self.assertEqual(response.data["completed"][0]["user_identifier"], "regular_1")
            self.assertEqual(
                response.data["completed"][0]["status"],
                RoleOperationStatus.ROLE_REMOVED,
            )
            self.assertEqual(response.data["errors"][0]["user_identifier"], "regular_2")
            self.assertEqual(
                response.data["errors"][0]["error"],
                RoleOperationError.USER_DOES_NOT_HAVE_ROLE,
            )
            self.assertEqual(response.data["errors"][1]["user_identifier"], "regular_3")
            self.assertEqual(
                response.data["errors"][1]["error"],
                RoleOperationError.ROLE_REMOVAL_ERROR,
            )

    @data(
        {},
        {"role": LIBRARY_ADMIN.external_key},
        {"scope": "lib:Org1:LIB1"},
        {"users": "admin_1"},
        {"role": LIBRARY_ADMIN.external_key, "scope": "lib:Org1:LIB1"},
        {"scope": "lib:Org1:LIB1", "users": "admin_1"},
        {"users": "admin_1,regular_1", "role": LIBRARY_ADMIN.external_key},
        {"role": LIBRARY_ADMIN.external_key, "scope": "lib:Org1:LIB1", "users": ""},
        {"role": "", "scope": "lib:Org1:LIB1", "users": "admin_1"},
        {"role": LIBRARY_ADMIN.external_key, "scope": "", "users": "admin_1"},
    )
    def test_remove_users_from_role_invalid_params(self, query_params: dict):
        """Test removing users with invalid query parameters.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Admin user
        ("admin_3", status.HTTP_207_MULTI_STATUS),
        # Regular user with permission
        ("regular_5", status.HTTP_207_MULTI_STATUS),
        # Regular user without permission
        ("regular_3", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_remove_users_from_role_permissions(self, username: str, status_code: int):
        """Test removing users from role with different permission scenarios.

        Expected result:
            - Returns appropriate status code based on permissions
        """
        query_params = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org3:LIB3",
            "users": "user1,user2",
        }
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

            self.assertEqual(response.status_code, status_code)

    # --- Course scope equivalents ---

    @data(
        # Unauthenticated
        (None, status.HTTP_401_UNAUTHORIZED),
        # Django superuser always passes
        ("admin_1", status.HTTP_207_MULTI_STATUS),
        # course_admin has COURSES_MANAGE_COURSE_TEAM
        ("course_admin", status.HTTP_207_MULTI_STATUS),
        # course_editor has COURSES_VIEW_COURSE_TEAM only — cannot manage team
        ("course_editor", status.HTTP_403_FORBIDDEN),
        # course_auditor has COURSES_VIEW_COURSE_TEAM only — cannot manage team
        ("course_auditor", status.HTTP_403_FORBIDDEN),
        # Library-only user has no course permission
        ("regular_1", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_remove_users_from_role_course_permissions(self, username: str, status_code: int):
        """Mirror of test_remove_users_from_role_permissions for course scopes.

        Expected result:
            - Returns appropriate status code based on course-scope permissions.
        """
        query_params = {
            "role": COURSE_ADMIN.external_key,
            "scope": COURSE_SCOPE_ORG1,
            "users": "regular_2",
        }
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        with patch.object(api.CourseOverviewData, "exists", return_value=True):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status_code)

    @override_settings(
        OPEN_EDX_FILTERS_CONFIG={
            "org.openedx.authz.role_removal.requested.v1": {
                "pipeline": [
                    "openedx_authz.rest_api.v1.course_authoring.pipeline.CourseAuthoringRoleRemovalFilter",
                ],
                "fail_silently": False,
            },
        },
    )
    @patch.object(api, "unassign_role_from_user")
    def test_remove_users_from_role_reports_hidden_scope_without_writing(self, mock_unassign_role_from_user):
        """A scope hidden by the configured filter is reported and never written."""
        self.client.force_authenticate(user=User.objects.get(username="course_admin"))
        query_params = {
            "role": COURSE_STAFF.external_key,
            "scope": COURSE_SCOPE_ORG1,
            "users": "regular_2",
        }

        with (
            patch.object(api.CourseOverviewData, "exists", return_value=True),
            patch(
                "openedx_authz.rest_api.v1.course_authoring.pipeline.enable_authz_course_authoring",
                return_value=False,
            ),
        ):
            response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(response.data["completed"], [])
        self.assertEqual(
            response.data["errors"],
            [
                {
                    "user_identifier": "regular_2",
                    "scope": COURSE_SCOPE_ORG1,
                    "error": "scope_not_available",
                }
            ],
        )
        mock_unassign_role_from_user.assert_not_called()


@ddt
class TestRoleUserAPIViewScopeStringValidation(ViewTestMixin):
    """API tests for scope string validation on role assignment and removal (PUT/DELETE).

    These mirror security rules enforced by ``ScopeData(external_key=...)``: organization-level
    globs must use ``lib:ORG:*`` or ``course-v1:ORG+*``. Malicious patterns must be rejected
    before any assignment runs.
    """

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.client.force_authenticate(user=self.admin_user)
        self.url = reverse("openedx_authz:role-user-list")

    @data(
        # Bare global wildcard — not accepted via the API
        "*",
        # Course: globs only after full org segment (ORG+*), not course-v1:ORG* or mid-key globs
        "course-v1:OpenedX*",
        "course-v1:OpenedX**",
        "course-v1:c*",
        "course-v1:Open*",
        "course-v1:OpenedX+C*",
        "course-v1:OpenedX+CS101+*",
        "course-v1:OpenedX+CS101*",
        # Library: org-level glob is lib:ORG:* — not slug-level or stray *
        "lib:Org1:LIB*",
        "lib:DemoX*",
        "lib:DemoX:*:*",
        "lib:DemoX:slug*",
        # Wrong namespace or unparsable external keys
        "other:OpenedX+*",
        "unknown:DemoX:*",
        "not-a-valid-external-key",
        # Attempts to pass namespaced keys or Casbin-style keys as the external scope
        "course-v1^course-v1:OpenedX+*",
        "lib^lib:DemoX:*",
        "course-v1^course-v1:OpenedX*",
    )
    def test_put_rejects_malformed_or_overbroad_scope_strings(self, invalid_scope: str):
        """PUT must return 400 when the scope is not a valid concrete key or org-level glob."""
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": invalid_scope,
            "users": ["regular_1"],
        }

        response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Bare global wildcard — not accepted via the API
        "*",
        "course-v1:OpenedX*",
        "course-v1:OpenedX+CS101+*",
        "lib:DemoX*",
        "unknown:DemoX:*",
        "course-v1^course-v1:OpenedX+*",
    )
    def test_delete_rejects_malformed_or_overbroad_scope_strings(self, invalid_scope: str):
        """DELETE must return 400 for the same invalid scope strings as PUT."""
        query_params = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": invalid_scope,
            "users": "regular_1",
        }

        response = self.client.delete(f"{self.url}?{urlencode(query_params)}")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Empty org segment after validation (must not assign at "all orgs")
        "lib::*",
        "course-v1:+*",
        # Valid shape but organization is not in the system
        "lib:NonexistentOrgZ99:*",
        "course-v1:NonexistentOrgZ99+*",
    )
    def test_put_rejects_scope_that_does_not_exist(self, scope: str):
        """Well-formed keys that do not resolve to an existing org/course must return 400."""
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": scope,
            "users": ["regular_1"],
        }

        response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("scope", response.data)
        self.assertIn("invalid", [error.code for error in response.data["scope"]])

    @patch.object(api, "assign_role_to_user_in_scope", return_value=True)
    @patch.object(api.OrgContentLibraryGlobData, "exists", return_value=True)
    def test_put_accepts_valid_library_org_glob_scope(self, _mock_exists, _mock_assign):
        """Valid library org glob passes serializer validation and reaches assignment."""
        request_data = {
            "role": LIBRARY_ADMIN.external_key,
            "scope": "lib:Org1:*",
            "users": ["regular_1"],
        }

        response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), 1)

    @patch.object(api, "assign_role_to_user_in_scope", return_value=True)
    @patch.object(api.OrgCourseOverviewGlobData, "exists", return_value=True)
    def test_put_accepts_valid_course_org_glob_scope(self, _mock_exists, _mock_assign):
        """Valid course org glob (course-v1:ORG+*) passes validation for a course role."""
        request_data = {
            "role": COURSE_STAFF.external_key,
            "scope": "course-v1:OpenedX+*",
            "users": ["regular_1"],
        }

        response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), 1)

    @patch.object(api, "assign_role_to_user_in_scope", return_value=True)
    @patch.object(api.CourseOverviewData, "exists", return_value=True)
    def test_put_accepts_valid_full_course_key_scope(self, _mock_exists, _mock_assign):
        """A full course run key is accepted for a course role when the course exists."""
        request_data = {
            "role": COURSE_STAFF.external_key,
            "scope": "course-v1:OpenedX+DemoCourse+2026_T1",
            "users": ["regular_1"],
        }

        response = self.client.put(self.url, data=request_data, format="json")

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), 1)


@ddt
class TestRoleListView(ViewTestMixin):
    """Test suite for RoleListView (ADR 0028)."""

    _COURSE_ASSIGNMENTS = [
        {
            "subject_name": "course_admin",
            "role_name": COURSE_ADMIN.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "course_editor",
            "role_name": COURSE_EDITOR.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "course_auditor",
            "role_name": COURSE_AUDITOR.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "regular_9",
            "role_name": COURSE_STAFF.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
    ]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._assign_roles_to_users(assignments=cls._COURSE_ASSIGNMENTS)

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.client.force_authenticate(user=self.admin_user)
        self.url = reverse("openedx_authz:role-list")
        category = AuthzPermissionCategory.objects.create(
            category_id="library_content", display_name="Content", description="Library content.", icon="book_open"
        )
        unused_category = AuthzPermissionCategory.objects.create(category_id="unused", display_name="Unused")
        self.assertIsNotNone(unused_category.pk)
        view_library = AuthzPermissionDefinition.objects.create(
            namespace="content_libraries",
            name="view_library",
            display_name="View library",
            category=category,
            scopes=["lib"],
            icon="remove_red_eye",
        )
        edit_library = AuthzPermissionDefinition.objects.create(
            namespace="content_libraries",
            name="edit_library",
            display_name="Edit library",
            category=category,
            scopes=["lib"],
        )
        view_course = AuthzPermissionDefinition.objects.create(
            namespace="courses", name="view_course", display_name="View course", category=category, scopes=["course-v1"]
        )
        author = AuthzRoleDefinition.objects.create(
            role_id=LIBRARY_AUTHOR.external_key, display_name="Library Author", scopes=["lib"]
        )
        user = AuthzRoleDefinition.objects.create(
            role_id=LIBRARY_USER.external_key, display_name="Library User", scopes=["lib"]
        )
        hidden = AuthzRoleDefinition.objects.create(
            role_id=LIBRARY_ADMIN.external_key, display_name="Hidden", scopes=["lib"], hidden=True
        )
        for role, permission, scope in [
            (author, view_library, "lib"),
            (author, edit_library, "lib"),
            (user, view_library, "lib"),
            (hidden, view_library, "lib"),
            (author, view_course, "course-v1"),
        ]:
            AuthzRolePermission.objects.create(role=role, permission=permission, scope=scope)
        AuthzPermissionDependency.objects.create(permission=edit_library, depends_on=view_library)

    def test_get_roles_catalog(self):
        """Test the catalog returned for a scope type.

        Expected result:
            - Returns 200 OK with scopes, categories, permissions and roles of the namespace only
            - Roles reference permissions by id, hidden roles and unused categories are left out
            - Categories and permissions are ordered by identifier, roles by display name
        """
        response = self.client.get(self.url, {"scope_types": "lib"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["scope_types"], ["lib"])
        self.assertEqual([c["id"] for c in response.data["categories"]], ["library_content"])
        self.assertEqual(
            response.data["categories"][0],
            {
                "id": "library_content",
                "display_name": "Content",
                "description": "Library content.",
                "icon": "book_open",
            },
        )
        self.assertEqual(
            [p["id"] for p in response.data["permissions"]],
            ["content_libraries.edit_library", "content_libraries.view_library"],
        )
        self.assertEqual(
            response.data["permissions"][1],
            {
                "id": "content_libraries.view_library",
                "display_name": "View library",
                "description": "",
                "icon": "remove_red_eye",
                "category_id": "library_content",
                "scope_types": ["lib"],
                "depends_on": [],
                "all_depends_on": [],
            },
        )
        self.assertEqual(response.data["permissions"][0]["depends_on"], ["content_libraries.view_library"])
        self.assertEqual(response.data["permissions"][0]["all_depends_on"], ["content_libraries.view_library"])
        by_role = {r["role"]: r for r in response.data["results"]}
        self.assertEqual(response.data["count"], len(by_role))
        self.assertNotIn(LIBRARY_ADMIN.external_key, by_role)
        self.assertEqual(
            by_role[LIBRARY_AUTHOR.external_key]["permissions"],
            ["content_libraries.edit_library", "content_libraries.view_library"],
        )
        self.assertEqual(by_role[LIBRARY_AUTHOR.external_key]["definition_kind"], DefinitionKind.STATIC.value)
        self.assertEqual(by_role[LIBRARY_AUTHOR.external_key]["scope_types"], ["lib"])
        self.assertEqual(by_role[LIBRARY_USER.external_key]["display_name"], "Library User")
        display_names = [r["display_name"] for r in response.data["results"]]
        self.assertEqual(display_names, sorted(display_names, key=str.lower))

    def test_get_roles_lists_direct_and_indirect_dependencies(self):
        """Each permission lists its direct dependencies apart from all of them.

        Expected result:
            - ``depends_on`` has only the direct dependency of ``delete_library``
            - ``all_depends_on`` adds the dependency reached through ``edit_library``
        """
        delete_library = AuthzPermissionDefinition.objects.create(
            namespace="content_libraries", name="delete_library", display_name="Delete library", scopes=["lib"]
        )
        AuthzPermissionDependency.objects.create(
            permission=delete_library,
            depends_on=AuthzPermissionDefinition.objects.get(namespace="content_libraries", name="edit_library"),
        )

        response = self.client.get(self.url, {"scope_types": "lib"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        by_permission = {p["id"]: p for p in response.data["permissions"]}
        self.assertEqual(
            by_permission["content_libraries.delete_library"]["depends_on"], ["content_libraries.edit_library"]
        )
        self.assertEqual(
            by_permission["content_libraries.delete_library"]["all_depends_on"],
            ["content_libraries.edit_library", "content_libraries.view_library"],
        )

    def test_get_roles_permission_without_category(self):
        """A permission without a category is listed with a null category_id.

        Expected result:
            - Returns 200 OK with the permission and ``category_id`` set to None
            - No category is added to the categories of the catalog for it
        """
        AuthzPermissionDefinition.objects.filter(namespace="content_libraries", name="edit_library").update(
            category=None
        )

        response = self.client.get(self.url, {"scope_types": "lib"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        by_permission = {p["id"]: p for p in response.data["permissions"]}
        self.assertIsNone(by_permission["content_libraries.edit_library"]["category_id"])
        self.assertEqual(by_permission["content_libraries.view_library"]["category_id"], "library_content")
        self.assertEqual([c["id"] for c in response.data["categories"]], ["library_content"])

    def test_get_roles_without_definition_is_not_listed(self):
        """A role that is only in the Casbin policy, without a stored definition, is not listed.

        Expected result:
            - The catalog is read from the schema definitions only
        """
        AuthzRoleDefinition.objects.filter(role_id=LIBRARY_CONTRIBUTOR.external_key).delete()

        response = self.client.get(self.url, {"scope_types": "lib"})

        by_role = {r["role"]: r for r in response.data["results"]}
        self.assertNotIn(LIBRARY_CONTRIBUTOR.external_key, by_role)

    def test_get_roles_query_count_does_not_depend_on_roles(self):
        """Definitions are loaded with a constant number of queries.

        Expected result:
            - Adding a role and its grants does not change the number of queries
        """
        with CaptureQueriesContext(connection) as before:
            self.client.get(self.url, {"scope_types": "lib"})
        extra = AuthzRoleDefinition.objects.create(role_id="extra_role", display_name="Extra", scopes=["lib"])
        permission = AuthzPermissionDefinition.objects.get(namespace="content_libraries", name="view_library")
        AuthzRolePermission.objects.create(role=extra, permission=permission, scope="lib")

        with CaptureQueriesContext(connection) as after:
            response = self.client.get(self.url, {"scope_types": "lib"})

        self.assertIn("extra_role", [r["role"] for r in response.data["results"]])
        self.assertEqual(len(before), len(after))

    @data(
        {},
        {"custom_param": "custom_value"},
        {"scope": "lib:Org1:LIB1"},
    )
    def test_get_roles_scope_types_is_missing(self, query_params: dict):
        """Test retrieving roles without scope_types.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("required", [error.code for error in response.data["scope_types"]])

    @data(
        ({"scope_types": ""}, "blank"),
        ({"scope_types": "global"}, "invalid_choice"),
        ({"scope_types": "course"}, "invalid_choice"),
        ({"scope_types": "library"}, "invalid_choice"),
        ({"scope_types": "course-v1,"}, "invalid_choice"),
        ({"scope_types": "course-v1,global"}, "invalid_choice"),
    )
    @unpack
    def test_get_roles_scope_types_is_invalid(self, query_params: dict, error_code: str):
        """Test retrieving roles with an empty or unsupported value in scope_types.

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(error_code, [error.code for error in response.data["scope_types"]])

    def test_get_roles_several_scope_types(self):
        """The catalog of several scope types is the union of each one.

        Expected result:
            - Permissions and categories of every requested namespace are returned
            - A role is listed if it has grants in any of them, with the grants of all of them
            - A repeated scope type is ignored
        """
        response = self.client.get(self.url, {"scope_types": "course-v1,lib,course-v1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["scope_types"], ["course-v1", "lib"])
        self.assertEqual(
            [p["id"] for p in response.data["permissions"]],
            ["content_libraries.edit_library", "content_libraries.view_library", "courses.view_course"],
        )
        by_role = {r["role"]: r for r in response.data["results"]}
        self.assertEqual(
            by_role[LIBRARY_AUTHOR.external_key]["permissions"],
            ["content_libraries.edit_library", "content_libraries.view_library", "courses.view_course"],
        )

    def test_get_roles_course_scope_type_lists_only_roles_with_course_grants(self):
        """Roles without grants in the requested namespaces are not listed.

        Expected result:
            - Only the role with a course grant is listed for ``course-v1``
        """
        response = self.client.get(self.url, {"scope_types": "course-v1"})

        self.assertEqual([r["role"] for r in response.data["results"]], [LIBRARY_AUTHOR.external_key])
        self.assertEqual(response.data["results"][0]["permissions"], ["courses.view_course"])

    def test_get_roles_pagination_only_paginates_roles(self):
        """Pagination applies to the roles; every page carries the complete catalogs.

        Expected result:
            - Each page has page_size roles at most and the same permissions and categories
        """
        first = self.client.get(self.url, {"scope_types": "lib", "page": 1, "page_size": 1})
        second = self.client.get(self.url, {"scope_types": "lib", "page": 2, "page_size": 1})

        self.assertEqual(first.status_code, status.HTTP_200_OK)
        self.assertEqual(len(first.data["results"]), 1)
        self.assertIsNotNone(first.data["next"])
        self.assertEqual(len(second.data["results"]), 1)
        self.assertNotEqual(first.data["results"][0]["role"], second.data["results"][0]["role"])
        self.assertEqual(first.data["permissions"], second.data["permissions"])
        self.assertEqual(first.data["categories"], second.data["categories"])

    def _get_user_counts(self, user: User) -> dict[str, int]:
        """Return the ``user_count`` of each library role as seen by the given user."""
        self.client.force_authenticate(user=user)
        response = self.client.get(self.url, {"scope_types": "lib"})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        return {r["role"]: r["user_count"] for r in response.data["results"]}

    def test_get_roles_static_role_has_user_count_and_null_updated_at(self):
        """Every role carries ``user_count`` and ``updated_at``.

        Expected result:
            - ``user_count`` is an integer and ``updated_at`` is null for static roles
        """
        response = self.client.get(self.url, {"scope_types": "lib"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for role in response.data["results"]:
            self.assertIsInstance(role["user_count"], int)
            self.assertIsNone(role["updated_at"])

    def test_get_roles_user_count_counts_distinct_active_users(self):
        """``user_count`` counts distinct active users, not assignments.

        Expected result:
            - A user with the role in two scopes adds 1
            - An inactive user adds nothing
        """
        before = self._get_user_counts(self.admin_user)
        User.objects.filter(username="regular_7").update(is_active=False)
        self._assign_roles_to_users(
            assignments=[
                {"subject_name": "regular_6", "role_name": LIBRARY_USER.external_key, "scope_name": scope}
                for scope in ("lib:Org3:LIB3", "lib:Org9:OTHER")
            ]
            + [
                {
                    "subject_name": "regular_7",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": "lib:Org9:OTHER",
                }
            ]
        )

        after = self._get_user_counts(self.admin_user)

        role = LIBRARY_USER.external_key
        self.assertEqual(after[role], before[role] + 1)

    def test_get_roles_user_count_only_counts_scopes_the_caller_can_view(self):
        """``user_count`` only counts assignments in scopes the caller can view.

        Expected result:
            - An admin sees both new users
            - ``regular_5``, library admin of ``lib:Org3:LIB3`` only, sees the user in that library only
        """
        regular_5 = User.objects.get(username="regular_5")
        role = LIBRARY_USER.external_key
        admin_before = self._get_user_counts(self.admin_user)[role]
        viewer_before = self._get_user_counts(regular_5)[role]
        self._assign_roles_to_users(
            assignments=[
                {"subject_name": "regular_6", "role_name": role, "scope_name": "lib:Org3:LIB3"},
                {"subject_name": "regular_7", "role_name": role, "scope_name": "lib:Org9:OTHER"},
            ]
        )

        self.assertEqual(self._get_user_counts(self.admin_user)[role], admin_before + 2)
        self.assertEqual(self._get_user_counts(regular_5)[role], viewer_before + 1)

    def test_get_roles_user_count_is_zero_without_assignments_in_scope_types(self):
        """A role with no assignments in the requested scope types has a ``user_count`` of 0.

        Expected result:
            - ``library_author`` is listed for ``course-v1`` and counts no library assignments there
        """
        self._assign_roles_to_users(
            assignments=[
                {
                    "subject_name": "regular_2",
                    "role_name": LIBRARY_AUTHOR.external_key,
                    "scope_name": "lib:Org3:LIB3",
                }
            ]
        )

        response = self.client.get(self.url, {"scope_types": "course-v1"})

        self.assertEqual(response.data["results"][0]["role"], LIBRARY_AUTHOR.external_key)
        self.assertEqual(response.data["results"][0]["user_count"], 0)

    def _get_role_ids_for(self, scope_types: str, query_params: dict) -> list[str]:
        """Return the role identifiers of the results for the scope types with the given parameters."""
        response = self.client.get(self.url, {"scope_types": scope_types, "page_size": 100, **query_params})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        return [r["role"] for r in response.data["results"]]

    def _get_role_ids(self, query_params: dict) -> list[str]:
        """Return the role identifiers of the results for the library catalog with the given parameters."""
        return self._get_role_ids_for("lib", query_params)

    def test_get_roles_search_filters_by_display_name(self):
        """``search`` keeps the roles whose display name contains it, ignoring case.

        Expected result:
            - Only ``Library Author`` matches ``AUTHOR``, and ``count`` is the filtered total
            - The permissions catalog is not filtered
        """
        unfiltered = self.client.get(self.url, {"scope_types": "lib"})

        response = self.client.get(self.url, {"scope_types": "lib", "search": "AUTHOR"})

        self.assertEqual([r["role"] for r in response.data["results"]], [LIBRARY_AUTHOR.external_key])
        self.assertEqual(response.data["count"], 1)
        self.assertEqual(response.data["permissions"], unfiltered.data["permissions"])

    def test_get_roles_definition_kind_filters_roles(self):
        """``definition_kind`` keeps only the roles of that kind.

        Expected result:
            - Every listed role is static, and there are no user-defined roles yet
        """
        static = self.client.get(self.url, {"scope_types": "lib", "definition_kind": "static"})
        user_defined = self.client.get(self.url, {"scope_types": "lib", "definition_kind": "user_defined"})

        self.assertGreater(static.data["count"], 0)
        self.assertTrue(all(r["definition_kind"] == "static" for r in static.data["results"]))
        self.assertEqual(user_defined.data["count"], 0)
        self.assertEqual(user_defined.data["results"], [])

    def test_get_roles_are_sorted_by_display_name_by_default(self):
        """Without ``sort_by``, roles are sorted by display name, ascending.

        Expected result:
            - ``Library Author`` is listed before ``Library User``, and ``desc`` reverses them
        """
        AuthzRoleDefinition.objects.filter(role_id=LIBRARY_AUTHOR.external_key).update(display_name="Zeta")

        ascending = self._get_role_ids({})
        descending = self._get_role_ids({"order": "desc"})

        self.assertLess(ascending.index(LIBRARY_USER.external_key), ascending.index("library_author"))
        self.assertEqual(descending[0], LIBRARY_AUTHOR.external_key)

    def test_get_roles_sort_by_user_count(self):
        """``sort_by=user_count`` sorts by the number of users.

        Expected result:
            - The role with the most users comes first in ``desc`` and last in ``asc``
        """
        self._assign_roles_to_users(
            assignments=[
                {"subject_name": username, "role_name": LIBRARY_AUTHOR.external_key, "scope_name": "lib:Org9:X"}
                for username in (
                    "regular_6",
                    "regular_7",
                    "regular_10",
                    "admin_2",
                    "admin_3",
                    "course_editor",
                    "library_admin",
                )
            ]
        )

        descending = self._get_role_ids({"sort_by": "user_count", "order": "desc"})
        ascending = self._get_role_ids({"sort_by": "user_count", "order": "asc"})

        self.assertEqual(descending[0], LIBRARY_AUTHOR.external_key)
        self.assertEqual(ascending[-1], LIBRARY_AUTHOR.external_key)

    def test_get_roles_sort_by_scope_type(self):
        """``sort_by=scope_type`` sorts by the requested scope types in each role's ``scopes``.

        Expected result:
            - ``Library Author``, declared for ``course-v1`` and ``lib``, sorts before the
              ``lib``-only roles in ``asc`` and after them in ``desc``
        """
        AuthzRoleDefinition.objects.filter(role_id=LIBRARY_AUTHOR.external_key).update(scopes=["course-v1", "lib"])

        ascending = self._get_role_ids_for("course-v1,lib", {"sort_by": "scope_type", "order": "asc"})
        descending = self._get_role_ids_for("course-v1,lib", {"sort_by": "scope_type", "order": "desc"})

        self.assertEqual(ascending[0], LIBRARY_AUTHOR.external_key)
        self.assertEqual(descending[-1], LIBRARY_AUTHOR.external_key)

    def test_get_roles_sort_by_updated_at_breaks_ties_by_role(self):
        """Static roles have no ``updated_at``, so ``sort_by=updated_at`` lists them by role identifier.

        Expected result:
            - The order is by role identifier, ascending, in both orders
        """
        ascending = self._get_role_ids({"sort_by": "updated_at", "order": "asc"})
        descending = self._get_role_ids({"sort_by": "updated_at", "order": "desc"})

        self.assertEqual(ascending, sorted(ascending))
        self.assertEqual(descending, ascending)

    def test_get_roles_search_and_sort_combine(self):
        """Search, filter and sort apply together.

        Expected result:
            - Only the static roles matching ``library`` are listed, sorted by display name descending
        """
        result = self._get_role_ids({"search": "library", "definition_kind": "static", "order": "desc"})

        self.assertEqual(result, [LIBRARY_USER.external_key, LIBRARY_AUTHOR.external_key])

    def test_get_roles_search_ignores_surrounding_spaces(self):
        """Regression: ``search`` is matched after the serializer strips it.

        Expected result:
            - ``" author "`` matches ``Library Author`` as ``author`` does
        """
        self.assertEqual(self._get_role_ids({"search": " author "}), [LIBRARY_AUTHOR.external_key])

    def test_get_roles_search_without_matches(self):
        """A search that matches no role returns an empty page.

        Expected result:
            - Returns 200 OK with ``count`` 0 and no results; the catalogs are still returned
        """
        response = self.client.get(self.url, {"scope_types": "lib", "search": "no such role"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)
        self.assertEqual(response.data["results"], [])
        self.assertNotEqual(response.data["permissions"], [])

    def test_get_roles_sort_is_applied_before_pagination(self):
        """Sorting runs over every role, so pages follow the sorted order.

        Expected result:
            - Concatenating one-role pages gives the same order as a single page
        """
        all_roles = self._get_role_ids({"order": "desc"})

        paged = [
            self.client.get(self.url, {"scope_types": "lib", "order": "desc", "page": page, "page_size": 1}).data[
                "results"
            ][0]["role"]
            for page in range(1, len(all_roles) + 1)
        ]

        self.assertEqual(paged, all_roles)

    @data(
        {"search": "author"},
        {"definition_kind": "static"},
        {"definition_kind": "user_defined"},
        {"sort_by": "display_name", "order": "asc"},
        {"sort_by": "scope_type", "order": "desc"},
        {"sort_by": "user_count"},
        {"sort_by": "updated_at"},
        # An empty value falls back to the default, as in the other endpoints of this API
        {"sort_by": "", "order": "", "definition_kind": ""},
    )
    def test_get_roles_list_control_params_are_accepted(self, query_params: dict):
        """The list control parameters accept their supported values.

        Expected result:
            - Returns 200 OK status
        """
        response = self.client.get(self.url, {"scope_types": "lib", **query_params})

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    @data(
        ({"sort_by": "role"}, "sort_by"),
        ({"sort_by": "modified"}, "sort_by"),
        ({"order": "ascending"}, "order"),
        ({"definition_kind": "custom"}, "definition_kind"),
    )
    @unpack
    def test_get_roles_list_control_params_are_invalid(self, query_params: dict, field: str):
        """Unknown values of the list control parameters are rejected.

        Expected result:
            - Returns 400 BAD REQUEST status with an ``invalid_choice`` error on the field
        """
        response = self.client.get(self.url, {"scope_types": "lib", **query_params})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("invalid_choice", [error.code for error in response.data[field]])

    @data(
        # Unauthenticated
        (None, "lib", status.HTTP_401_UNAUTHORIZED),
        # Admin user
        ("admin_1", "lib", status.HTTP_200_OK),
        ("admin_1", "course-v1", status.HTTP_200_OK),
        # Library roles can view the library team in any scope
        ("regular_5", "lib", status.HTTP_200_OK),
        ("regular_8", "lib", status.HTTP_200_OK),
        # ...but that does not grant access to the course catalog
        ("regular_5", "course-v1", status.HTTP_403_FORBIDDEN),
        # Course staff can view the course team but not the library team
        ("regular_9", "course-v1", status.HTTP_200_OK),
        ("regular_9", "lib", status.HTTP_403_FORBIDDEN),
        # The permission of each requested scope type is required
        ("admin_1", "course-v1,lib", status.HTTP_200_OK),
        ("regular_5", "course-v1,lib", status.HTTP_403_FORBIDDEN),
        ("regular_9", "lib,course-v1", status.HTTP_403_FORBIDDEN),
        # Non existent user
        ("non_existent_user", "lib", status.HTTP_401_UNAUTHORIZED),
    )
    @unpack
    def test_get_roles_permissions(self, username: str, scope_type: str, status_code: int):
        """Test the permission required by each scope type.

        Expected result:
            - Returns 401 UNAUTHORIZED status if user is not authenticated
            - Returns 403 FORBIDDEN status if user lacks the view team permission of the scope type
            - Returns 200 OK status otherwise
        """
        user = User.objects.filter(username=username).first()
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url, {"scope_types": scope_type})

        self.assertEqual(response.status_code, status_code)

    @data("", "global", "course", "library", "lib,global", "lib,")
    def test_get_roles_unsupported_scope_type_is_denied_for_regular_users(self, scope_type: str):
        """An unsupported scope_types value is denied by default to non-privileged users.

        Expected result:
            - A regular user gets 403 FORBIDDEN, not 400 BAD REQUEST
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_9"))

        response = self.client.get(self.url, {"scope_types": scope_type})

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    @data("", "global", "course", "library", "lib,global", "lib,")
    def test_get_roles_unsupported_scope_type_reaches_the_view_for_privileged_users(self, scope_type: str):
        """An unsupported scope_types value reaches the serializer for privileged users.

        Expected result:
            - An admin gets 400 BAD REQUEST from the serializer
        """
        self.client.force_authenticate(user=User.objects.get(username="admin_1"))

        response = self.client.get(self.url, {"scope_types": scope_type})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_get_roles_missing_scope_types_is_denied_for_regular_users(self):
        """A missing scope_types is denied to non-privileged users.

        Expected result:
            - A regular user gets 403 FORBIDDEN
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_9"))

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)


@ddt
class TestRoleListViewCreate(CustomRoleViewTestMixin):
    """Test suite for creating custom roles through RoleListView (ADR 0036)."""

    def setUp(self):
        """Point the client at the role list."""
        super().setUp()
        self.url = reverse("openedx_authz:role-list")

    @staticmethod
    def role_body(**overrides) -> dict:
        """Return the body of a valid library role request, with any field replaced by ``overrides``."""
        body = {
            "display_name": "Library Designer",
            "description": "Designs libraries",
            "scope_types": ["lib"],
            "permissions": [VIEW_LIBRARY.identifier, EDIT_LIBRARY_CONTENT.identifier],
        }
        body.update(overrides)
        return body

    def post_role(self, **overrides) -> Response:
        """Send a create request built by ``role_body``."""
        return self.client.post(self.url, self.role_body(**overrides), format="json")

    def assert_no_custom_role_created(self):
        """Fail if a rejected request left a custom role behind."""
        self.assertFalse(AuthzRoleDefinition.objects.user_defined().exists())

    def test_create_returns_the_new_role(self):
        """Test creating a custom role.

        Expected result:
            - Returns 201 CREATED with the role in the format of a role list item
            - The role ID is derived from the name and the role is stored as user defined
        """
        response = self.post_role()

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        stored = AuthzRoleDefinition.objects.get(role_id="custom_library_designer")
        self.assertEqual(stored.definition_kind, DefinitionKind.USER_DEFINED.value)
        self.assertEqual(
            response.data,
            {
                "role": "custom_library_designer",
                "display_name": "Library Designer",
                "description": "Designs libraries",
                "icon": None,
                "definition_kind": DefinitionKind.USER_DEFINED.value,
                "permissions": sorted([VIEW_LIBRARY.identifier, EDIT_LIBRARY_CONTENT.identifier]),
                "scope_types": ["lib"],
                "user_count": 0,
                "updated_at": DateTimeField().to_representation(stored.updated_at),
            },
        )

    def test_new_role_grants_its_permissions(self):
        """Test that the new role grants access once assigned.

        Expected result:
            - A user given the new role in a library holds its permissions there, and no others
        """
        response = self.post_role(permissions=[VIEW_LIBRARY.identifier])

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        assign_role_to_user_in_scope("regular_10", "custom_library_designer", LIB_SCOPE_ORG1)

        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))
        self.assertFalse(api.is_user_allowed("regular_10", EDIT_LIBRARY_CONTENT.identifier, LIB_SCOPE_ORG1))

    def test_new_role_is_listed(self):
        """Test that the new role appears in the role list.

        Expected result:
            - The role list filtered to user defined roles returns the new role
        """
        self.post_role()

        response = self.client.get(self.url, {"scope_types": "lib", "definition_kind": "user_defined"})

        self.assertEqual([role["role"] for role in response.data["results"]], ["custom_library_designer"])

    def test_search_ignores_unicode_case_and_composition(self):
        """Test that the role list search matches "Straße" for "STRASSE" and a decomposed accent.

        Expected result:
            - Both searches return the custom role
        """
        self.post_role(display_name="Straße Éditeur")

        for search in ("STRASSE", "E\u0301DITEUR"):
            with self.subTest(search=search):
                response = self.client.get(self.url, {"scope_types": "lib", "search": search})

                self.assertEqual([role["display_name"] for role in response.data["results"]], ["Straße Éditeur"])

    def test_text_is_trimmed(self):
        """Test that surrounding whitespace is dropped and a missing description is empty.

        Expected result:
            - The display name is stored without its surrounding spaces
            - The description defaults to empty
        """
        body = self.role_body(display_name=" Library Designer ")
        del body["description"]

        response = self.client.post(self.url, body, format="json")

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["display_name"], "Library Designer")
        self.assertEqual(
            AuthzRoleDefinition.objects.get(role_id="custom_library_designer").display_name, "Library Designer"
        )
        self.assertEqual(response.data["description"], "")

    @data("staff_only", "superuser_only")
    def test_staff_and_superusers_can_create(self, username):
        """Test that each privileged kind of user can create a role.

        Expected result:
            - Returns 201 CREATED for a staff user and for a superuser
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        response = self.post_role()

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_team_admin_cannot_create(self):
        """Test that a user who can read the role list cannot create roles.

        Expected result:
            - A library admin can list library roles but gets 403 FORBIDDEN on create
            - No role is created
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        list_response = self.client.get(self.url, {"scope_types": "lib"})
        response = self.client.post(f"{self.url}?scope_types=lib", self.role_body(), format="json")

        self.assertEqual(list_response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assert_no_custom_role_created()

    def test_unauthenticated_user_cannot_create(self):
        """Test that an anonymous request is rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED and no role is created
        """
        self.client.force_authenticate(user=None)

        response = self.post_role()

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assert_no_custom_role_created()

    @data(
        ({"display_name": None}, "display_name"),
        ({"display_name": "   "}, "display_name"),
        ({"display_name": 123}, "display_name"),
        ({"display_name": 1.5}, "display_name"),
        ({"scope_types": []}, "scope_types"),
        ({"scope_types": ["lib", "course-v1"]}, "scope_types"),
        ({"scope_types": ["org"]}, "scope_types"),
        ({"scope_types": "lib"}, "scope_types"),
        ({"permissions": None}, "permissions"),
        ({"permissions": VIEW_LIBRARY.identifier}, "permissions"),
    )
    @unpack
    def test_malformed_request_is_rejected(self, overrides, field):
        """Test requests whose fields have the wrong shape.

        Expected result:
            - Returns 400 BAD REQUEST naming the field, and no role is created
        """
        response = self.post_role(**overrides)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(field, response.data)
        self.assert_no_custom_role_created()

    def test_description_at_the_length_limit_is_stored(self):
        """Test a description at the length limit.

        Expected result:
            - Returns 201 CREATED and the full description is stored
        """
        description = "x" * CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH

        response = self.post_role(description=description)

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(AuthzRoleDefinition.objects.get(role_id="custom_library_designer").description, description)

    def test_description_over_the_length_limit_is_rejected(self):
        """Test a description just over the length limit.

        Expected result:
            - Returns 400 BAD REQUEST explaining the limit, and no role is created
        """
        response = self.post_role(description="x" * (CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH + 1))

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("description cannot be longer than", response.data["message"])
        self.assert_no_custom_role_created()

    @data("display_name", "scope_types", "permissions")
    def test_missing_required_field_is_rejected(self, field):
        """Test requests that leave out a required field.

        Expected result:
            - Returns 400 BAD REQUEST naming the field, and no role is created
        """
        body = self.role_body()
        del body[field]

        response = self.client.post(self.url, body, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(field, response.data)
        self.assert_no_custom_role_created()

    @data(
        ({"permissions": []}, "at least one permission"),
        ({"permissions": ["courses.does_not_exist"]}, "courses.does_not_exist"),
        (
            {"permissions": [COURSES_LEGACY_BETA_TESTER_PERMISSIONS.identifier]},
            COURSES_LEGACY_BETA_TESTER_PERMISSIONS.identifier,
        ),
        ({"permissions": [COURSES_VIEW_COURSE.identifier]}, COURSES_VIEW_COURSE.identifier),
    )
    @unpack
    def test_invalid_role_is_rejected(self, overrides, expected_in_message):
        """Test requests that cannot make a valid custom role.

        Expected result:
            - Returns 400 BAD REQUEST explaining the problem, and no role is created
        """
        response = self.post_role(**overrides)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(expected_in_message, response.data["message"])
        self.assert_no_custom_role_created()

    def test_missing_dependencies_are_listed(self):
        """Test creating a role whose permissions leave out a direct and an indirect dependency (ADR 0036 §7).

        Expected result:
            - Returns 400 BAD REQUEST with ``missing_dependencies`` mapping each permission to what it misses
            - No role is created
        """
        response = self.post_role(permissions=[DELETE_LIBRARY.identifier])

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(
            response.data["missing_dependencies"],
            {DELETE_LIBRARY.identifier: [EDIT_LIBRARY_CONTENT.identifier, VIEW_LIBRARY.identifier]},
        )
        self.assertIn(DELETE_LIBRARY.identifier, response.data["message"])
        self.assert_no_custom_role_created()

    def test_name_of_a_static_role_is_taken(self):
        """Test reusing the stored name of a static role with a different case.

        Expected result:
            - Returns 409 CONFLICT and no role is created
        """
        static_name = AuthzRoleDefinition.objects.get(role_id=LIBRARY_AUTHOR.external_key).display_name

        response = self.post_role(display_name=static_name.upper())

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assert_no_custom_role_created()

    def test_name_of_a_custom_role_is_taken(self):
        """Test reusing the name of another custom role with a different case and surrounding spaces.

        Expected result:
            - Returns 409 CONFLICT and only the first role exists
        """
        self.post_role()

        response = self.post_role(display_name=" library designer ")

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(
            list(AuthzRoleDefinition.objects.user_defined().values_list("role_id", flat=True)),
            ["custom_library_designer"],
        )

    def test_name_of_a_removed_role_can_be_reused(self):
        """Test creating a role with the name of a removed one.

        Expected result:
            - Returns 201 CREATED with a new role ID, since removed IDs stay reserved
        """
        self.post_role()
        api.remove_custom_role("custom_library_designer")

        response = self.post_role()

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["role"], "custom_library_designer_2")


@ddt
class TestRoleNameValidationView(CustomRoleViewTestMixin):
    """Test suite for checking custom role names through RoleNameValidationView (ADR 0036)."""

    def setUp(self):
        """Point the client at the name check."""
        super().setUp()
        self.url = reverse("openedx_authz:role-name-validation")

    def post_name(self, display_name) -> Response:
        """Send a name check request for ``display_name``."""
        return self.client.post(self.url, {"display_name": display_name}, format="json")

    def create_role(self, display_name: str) -> None:
        """Create a library custom role with the given name through the API."""
        api.create_custom_role(display_name, "", "lib", [VIEW_LIBRARY.identifier])

    def test_free_name_is_available(self):
        """Test checking a name no role uses.

        Expected result:
            - Returns 200 OK with the name as sent, available, and no reason or message
            - No role is created
        """
        response = self.post_name(" Library Designer ")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.data,
            {"display_name": " Library Designer ", "available": True, "reason": None, "message": None},
        )
        self.assertFalse(AuthzRoleDefinition.objects.user_defined().exists())

    def test_name_of_a_static_role_is_taken(self):
        """Test checking the stored name of a static role with a different case.

        Expected result:
            - Returns 200 OK, not available, with the ``taken`` reason and a message naming the name
        """
        static_name = AuthzRoleDefinition.objects.get(role_id=LIBRARY_AUTHOR.external_key).display_name

        response = self.post_name(static_name.upper())

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertFalse(response.data["available"])
        self.assertEqual(response.data["reason"], "taken")
        self.assertIn(static_name.upper(), response.data["message"])

    def test_name_of_a_custom_role_is_taken(self):
        """Test checking the name of a custom role with a different case and surrounding spaces.

        Expected result:
            - Returns 200 OK, not available, with the ``taken`` reason
        """
        self.create_role("Library Designer")

        response = self.post_name(" library designer ")

        self.assertFalse(response.data["available"])
        self.assertEqual(response.data["reason"], "taken")

    def test_name_of_a_removed_role_is_available(self):
        """Test checking the name of a removed custom role.

        Expected result:
            - The name is available again
        """
        self.create_role("Library Designer")
        api.remove_custom_role("custom_library_designer")

        response = self.post_name("Library Designer")

        self.assertTrue(response.data["available"])
        self.assertIsNone(response.data["reason"])

    @data(
        ("", "blank"),
        ("   ", "blank"),
        ("\u200b", "blank"),
        ("Desi\u200bgner", "zero-width"),
        ("x" * 256, "longer than"),
    )
    @unpack
    def test_invalid_name_is_not_available(self, display_name, expected_in_message):
        """Test checking names that create would reject.

        Expected result:
            - Returns 200 OK, not available, with the ``invalid`` reason explaining the problem
        """
        response = self.post_name(display_name)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertFalse(response.data["available"])
        self.assertEqual(response.data["reason"], "invalid")
        self.assertIn(expected_in_message, response.data["message"])

    @data(
        {},
        {"display_name": None},
        {"display_name": ["Designer"]},
        {"display_name": 123},
        {"display_name": 1.5},
    )
    def test_malformed_request_is_rejected(self, body):
        """Test requests without a usable ``display_name`` field.

        Expected result:
            - Returns 400 BAD REQUEST naming the field
        """
        response = self.client.post(self.url, body, format="json")

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("display_name", response.data)

    @data("staff_only", "superuser_only")
    def test_staff_and_superusers_can_check(self, username):
        """Test that each privileged kind of user can check a name.

        Expected result:
            - Returns 200 OK with the answer for a staff user and for a superuser
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        response = self.post_name("Library Designer")

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.data["available"])

    def test_team_admin_cannot_check(self):
        """Test that a user who can list roles but not create them cannot check names.

        Expected result:
            - A library admin gets 403 FORBIDDEN
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        response = self.post_name("Library Designer")

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_unauthenticated_user_cannot_check(self):
        """Test that an anonymous request is rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED
        """
        self.client.force_authenticate(user=None)

        response = self.post_name("Library Designer")

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)


@ddt
class TestRoleDetailViewUpdate(CustomRoleViewTestMixin):
    """Test suite for editing custom roles through RoleDetailView (ADR 0036)."""

    def setUp(self):
        """Create the custom role to edit and point the client at it."""
        super().setUp()
        self.role = api.create_custom_role("Library Designer", "Designs libraries", "lib", [VIEW_LIBRARY.identifier])
        self.url = reverse("openedx_authz:role-detail", args=[self.role.role_id])

    def patch_role(self, body: dict, url: str | None = None) -> Response:
        """Send an edit request with ``body`` to the role, or to ``url`` if given."""
        return self.client.patch(url or self.url, body, format="json")

    def assert_role_unchanged(self):
        """Fail if a rejected request changed the description or the permissions of the role."""
        stored = AuthzRoleDefinition.objects.get(pk=self.role.pk)
        self.assertEqual(stored.description, "Designs libraries")
        self.assertEqual(api.get_role_catalog_entry(self.role.role_id)["permissions"], [VIEW_LIBRARY.identifier])

    def test_edit_returns_the_role(self):
        """Test changing the description.

        Expected result:
            - Returns 200 OK with the role in the format of a role list item
            - The new description is stored and the permissions stay the same
        """
        response = self.patch_role({"description": "Edits libraries"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        stored = AuthzRoleDefinition.objects.get(pk=self.role.pk)
        self.assertEqual(
            response.data,
            {
                "role": "custom_library_designer",
                "display_name": "Library Designer",
                "description": "Edits libraries",
                "icon": None,
                "definition_kind": DefinitionKind.USER_DEFINED.value,
                "permissions": [VIEW_LIBRARY.identifier],
                "scope_types": ["lib"],
                "user_count": 0,
                "updated_at": DateTimeField().to_representation(stored.updated_at),
            },
        )

    def test_description_can_be_emptied(self):
        """Test clearing the description.

        Expected result:
            - Returns 200 OK and the stored description is empty
        """
        response = self.patch_role({"description": ""})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(AuthzRoleDefinition.objects.get(pk=self.role.pk).description, "")

    def test_description_at_the_length_limit_is_stored(self):
        """Test a description at the length limit.

        Expected result:
            - Returns 200 OK and the full description is stored
        """
        description = "x" * CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH

        response = self.patch_role({"description": description})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(AuthzRoleDefinition.objects.get(pk=self.role.pk).description, description)

    def test_description_over_the_length_limit_is_rejected(self):
        """Test a description just over the length limit.

        Expected result:
            - Returns 400 BAD REQUEST explaining the limit, and the role is unchanged
        """
        response = self.patch_role({"description": "x" * (CUSTOM_ROLE_DESCRIPTION_MAX_LENGTH + 1)})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("description cannot be longer than", response.data["message"])
        self.assert_role_unchanged()

    def test_permissions_are_replaced_for_holders(self):
        """Test replacing the permissions of a role that is assigned.

        Expected result:
            - Returns 200 OK listing only the new permissions
            - The holder gains the added permission and loses the dropped one
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        response = self.patch_role({"permissions": [VIEW_LIBRARY_TEAM.identifier]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["permissions"], [VIEW_LIBRARY_TEAM.identifier])
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY_TEAM.identifier, LIB_SCOPE_ORG1))
        self.assertFalse(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))

    def test_permission_hidden_after_granting_is_kept_for_holders(self):
        """Test replacing the permissions of a role whose current permission was hidden later (ADR 0038).

        Expected result:
            - Returns 200 OK listing only the new permission, since hidden ones are not listed
            - The holder gains the new permission and keeps the hidden one
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)
        AuthzPermissionDefinition.objects.with_identifiers([VIEW_LIBRARY.identifier]).update(hidden=True)

        response = self.patch_role({"permissions": [VIEW_LIBRARY_TEAM.identifier]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["permissions"], [VIEW_LIBRARY_TEAM.identifier])
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY_TEAM.identifier, LIB_SCOPE_ORG1))
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))

    def test_description_and_permissions_change_together(self):
        """Test sending both fields in one request.

        Expected result:
            - Returns 200 OK with the new description and only the new permissions
            - Both changes are stored
        """
        response = self.patch_role({"description": "Edits libraries", "permissions": [VIEW_LIBRARY_TEAM.identifier]})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            (response.data["description"], response.data["permissions"]),
            ("Edits libraries", [VIEW_LIBRARY_TEAM.identifier]),
        )
        self.assertEqual(AuthzRoleDefinition.objects.get(pk=self.role.pk).description, "Edits libraries")
        self.assertEqual(api.get_role_catalog_entry(self.role.role_id)["permissions"], [VIEW_LIBRARY_TEAM.identifier])

    def test_missing_dependencies_are_listed(self):
        """Test an edit that drops a dependency another sent permission still needs (ADR 0036 §7).

        Expected result:
            - Returns 400 BAD REQUEST with ``missing_dependencies`` mapping the permission to what it misses
            - The role is unchanged, including the description sent with the permissions
        """
        response = self.patch_role({"description": "Edits libraries", "permissions": [EDIT_LIBRARY_CONTENT.identifier]})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(
            response.data["missing_dependencies"], {EDIT_LIBRARY_CONTENT.identifier: [VIEW_LIBRARY.identifier]}
        )
        self.assert_role_unchanged()

    def test_user_count_counts_holders(self):
        """Test that the returned role counts its users, not its assignments.

        Expected result:
            - Two users, one of them in two libraries, give a user_count of 2
        """
        assign_role_to_user_in_scope("regular_9", self.role.role_id, LIB_SCOPE_ORG1)
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)
        assign_role_to_user_in_scope("regular_10", self.role.role_id, "lib:Org2:LIB2")

        response = self.patch_role({"description": "Edits libraries"})

        self.assertEqual(response.data["user_count"], 2)

    @data(
        {"display_name": "Library Editor"},
        {"display_name": "Library Designer"},
        {"scope_types": ["lib"]},
        {"scope_types": ["course-v1"]},
    )
    def test_fixed_fields_are_rejected(self, body):
        """Test requests that try to change the name or the resource type, even to the current value.

        Expected result:
            - Returns 400 BAD REQUEST naming the field, and the role is unchanged
        """
        response = self.patch_role({"description": "Edits libraries", **body})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(next(iter(body)), response.data)
        self.assert_role_unchanged()

    @data({"permissions": None}, {"permissions": VIEW_LIBRARY.identifier}, {"description": None})
    def test_malformed_request_is_rejected(self, body):
        """Test requests whose fields have the wrong shape.

        Expected result:
            - Returns 400 BAD REQUEST naming the field, and the role is unchanged
        """
        response = self.patch_role(body)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(next(iter(body)), response.data)
        self.assert_role_unchanged()

    @data(
        ({}, "description or permissions"),
        ({"permissions": []}, "at least one permission"),
        ({"permissions": ["content_libraries.does_not_exist"]}, "content_libraries.does_not_exist"),
        (
            {"permissions": [COURSES_LEGACY_BETA_TESTER_PERMISSIONS.identifier]},
            COURSES_LEGACY_BETA_TESTER_PERMISSIONS.identifier,
        ),
        ({"permissions": [COURSES_VIEW_COURSE.identifier]}, COURSES_VIEW_COURSE.identifier),
    )
    @unpack
    def test_invalid_edit_is_rejected(self, body, expected_in_message):
        """Test requests that change nothing or would leave the role with invalid permissions.

        Expected result:
            - Returns 400 BAD REQUEST explaining the problem, and the role is unchanged
        """
        response = self.patch_role(body)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn(expected_in_message, response.data["message"])
        self.assert_role_unchanged()

    def test_static_role_is_read_only(self):
        """Test editing a static role.

        Expected result:
            - Returns 400 BAD REQUEST and the static role keeps its description
        """
        static_role = AuthzRoleDefinition.objects.get(role_id=LIBRARY_AUTHOR.external_key)

        response = self.patch_role(
            {"description": "Edited"}, url=reverse("openedx_authz:role-detail", args=[static_role.role_id])
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(AuthzRoleDefinition.objects.get(pk=static_role.pk).description, static_role.description)

    def test_unknown_role_is_not_found(self):
        """Test editing a role ID that does not exist.

        Expected result:
            - Returns 404 NOT FOUND
        """
        response = self.patch_role(
            {"description": "Edited"}, url=reverse("openedx_authz:role-detail", args=["custom_missing"])
        )

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_removed_role_is_not_found(self):
        """Test editing a role after it was removed.

        Expected result:
            - Returns 404 NOT FOUND
        """
        api.remove_custom_role(self.role.role_id)

        response = self.patch_role({"description": "Edited"})

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    @data("staff_only", "superuser_only")
    def test_staff_and_superusers_can_edit(self, username):
        """Test that each privileged kind of user can edit a role.

        Expected result:
            - Returns 200 OK for a staff user and for a superuser
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        response = self.patch_role({"description": "Edits libraries"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_team_admin_cannot_edit(self):
        """Test that a user who manages library teams cannot edit roles.

        Expected result:
            - A library admin gets 403 FORBIDDEN and the role is unchanged
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        response = self.patch_role({"description": "Edits libraries"})

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assert_role_unchanged()

    def test_unauthenticated_user_cannot_edit(self):
        """Test that an anonymous request is rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED and the role is unchanged
        """
        self.client.force_authenticate(user=None)

        response = self.patch_role({"description": "Edits libraries"})

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assert_role_unchanged()


@ddt
class TestRoleDetailViewRead(CustomRoleViewTestMixin):
    """Test suite for reading one role through RoleDetailView (ADR 0036)."""

    @classmethod
    def setUpTestData(cls):
        """Make ``regular_9`` a course staff member, who can read course roles but not library roles."""
        super().setUpTestData()
        cls._assign_roles_to_users(
            assignments=[
                {"subject_name": "regular_9", "role_name": COURSE_STAFF.external_key, "scope_name": COURSE_SCOPE_ORG1}
            ]
        )

    def setUp(self):
        """Create a custom role of each resource type."""
        super().setUp()
        self.library_role = api.create_custom_role(
            "Library Designer", "Designs libraries", "lib", [VIEW_LIBRARY.identifier]
        )
        self.course_role = api.create_custom_role("Course Designer", "", "course-v1", [COURSES_VIEW_COURSE.identifier])

    def get_role(self, role_id: str) -> Response:
        """Send a read request for ``role_id``."""
        return self.client.get(reverse("openedx_authz:role-detail", args=[role_id]))

    def test_custom_role_is_returned(self):
        """Test reading a custom role that is assigned.

        Expected result:
            - Returns 200 OK with the role in the format of a role list item, with its user count
        """
        assign_role_to_user_in_scope("regular_10", self.library_role.role_id, LIB_SCOPE_ORG1)

        response = self.get_role(self.library_role.role_id)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        stored = AuthzRoleDefinition.objects.get(pk=self.library_role.pk)
        self.assertEqual(
            response.data,
            {
                "role": "custom_library_designer",
                "display_name": "Library Designer",
                "description": "Designs libraries",
                "icon": None,
                "definition_kind": DefinitionKind.USER_DEFINED.value,
                "permissions": [VIEW_LIBRARY.identifier],
                "scope_types": ["lib"],
                "user_count": 1,
                "updated_at": DateTimeField().to_representation(stored.updated_at),
            },
        )

    def test_static_role_is_returned(self):
        """Test reading a static role.

        Expected result:
            - Returns 200 OK with the static role and no ``updated_at``
        """
        response = self.get_role(LIBRARY_AUTHOR.external_key)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            (response.data["role"], response.data["definition_kind"], response.data["updated_at"]),
            (LIBRARY_AUTHOR.external_key, DefinitionKind.STATIC.value, None),
        )

    def test_user_count_counts_only_visible_holders(self):
        """Test that the user count leaves out the holders in scopes the caller cannot view.

        Expected result:
            - An admin of one library counts only the holder in that library
            - A superuser counts the holders in every library
        """
        assign_role_to_user_in_scope("regular_9", self.library_role.role_id, LIB_SCOPE_ORG1)
        assign_role_to_user_in_scope("regular_10", self.library_role.role_id, "lib:Org3:LIB3")

        self.client.force_authenticate(user=User.objects.get(username="regular_5"))
        library_admin_count = self.get_role(self.library_role.role_id).data["user_count"]
        self.client.force_authenticate(user=self.admin_user)
        superuser_count = self.get_role(self.library_role.role_id).data["user_count"]

        self.assertEqual((library_admin_count, superuser_count), (1, 2))

    @data(
        ("regular_5", "custom_library_designer", status.HTTP_200_OK),
        ("regular_8", "custom_library_designer", status.HTTP_200_OK),
        ("regular_5", "custom_course_designer", status.HTTP_403_FORBIDDEN),
        ("regular_9", "custom_course_designer", status.HTTP_200_OK),
        ("regular_9", "custom_library_designer", status.HTTP_403_FORBIDDEN),
        ("regular_9", LIBRARY_AUTHOR.external_key, status.HTTP_403_FORBIDDEN),
        ("regular_10", "custom_course_designer", status.HTTP_403_FORBIDDEN),
        ("staff_only", "custom_library_designer", status.HTTP_200_OK),
        ("superuser_only", "custom_course_designer", status.HTTP_200_OK),
        (None, "custom_library_designer", status.HTTP_401_UNAUTHORIZED),
    )
    @unpack
    def test_read_permission_follows_the_resource_type(self, username, role_id, status_code):
        """Test that reading a role needs the permission to list roles of its resource type.

        Expected result:
            - Users who can view a library team can read library roles, but not course roles
            - Users who can view a course team can read course roles, but not library roles
            - Users with neither permission get 403 FORBIDDEN
            - Staff and superusers can read any role, and anonymous requests get 401 UNAUTHORIZED
        """
        self.client.force_authenticate(user=User.objects.filter(username=username).first())

        response = self.get_role(role_id)

        self.assertEqual(response.status_code, status_code)

    def test_role_is_loaded_once_for_a_regular_user(self):
        """Test that the permission check reuses the role the view loads.

        Expected result:
            - A library admin's read loads the catalog entry of the role once
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        with patch.object(api, "get_role_catalog_entry", wraps=api.get_role_catalog_entry) as get_role_catalog_entry:
            response = self.get_role(self.library_role.role_id)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        get_role_catalog_entry.assert_called_once_with(self.library_role.role_id)

    def test_role_of_two_resource_types_needs_either_permission(self):
        """Test reading a static role that supports both resource types.

        Expected result:
            - A course staff member, who cannot view library teams, can read the role
        """
        AuthzRoleDefinition.objects.filter(role_id=COURSE_STAFF.external_key).update(scopes=["course-v1", "lib"])
        self.client.force_authenticate(user=User.objects.get(username="regular_9"))

        response = self.get_role(COURSE_STAFF.external_key)

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_role_of_an_unmapped_scope_type_is_denied(self):
        """Test reading a role whose resource type has no read permission mapped.

        Expected result:
            - A library admin gets 403 FORBIDDEN instead of a server error
            - A superuser can still read the role
        """
        AuthzRoleDefinition.objects.filter(pk=self.library_role.pk).update(scopes=["unmapped"])

        self.client.force_authenticate(user=User.objects.get(username="regular_5"))
        library_admin_status = self.get_role(self.library_role.role_id).status_code
        self.client.force_authenticate(user=self.admin_user)
        superuser_status = self.get_role(self.library_role.role_id).status_code

        self.assertEqual((library_admin_status, superuser_status), (status.HTTP_403_FORBIDDEN, status.HTTP_200_OK))

    @data("admin_1", "regular_9")
    def test_unknown_role_is_not_found(self, username):
        """Test reading a role ID that does not exist, as a privileged and as a regular user.

        Expected result:
            - Returns 404 NOT FOUND
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        response = self.get_role("custom_missing")

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_removed_role_is_not_found(self):
        """Test reading a role after it was removed.

        Expected result:
            - Returns 404 NOT FOUND
        """
        api.remove_custom_role(self.library_role.role_id)

        response = self.get_role(self.library_role.role_id)

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_other_spelling_of_the_id_is_not_found(self):
        """Test reading a role by an ID that the database matches ignoring case, as MySQL does.

        Expected result:
            - Returns 404 NOT FOUND
        """
        with role_ids_matched_ignoring_case():
            response = self.get_role(self.library_role.role_id.upper())

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)


@ddt
class TestRoleDetailViewRemove(CustomRoleViewTestMixin):
    """Test suite for removing custom roles through RoleDetailView (ADR 0036)."""

    def setUp(self):
        """Create the custom role to remove and point the client at it."""
        super().setUp()
        self.role = api.create_custom_role("Library Designer", "Designs libraries", "lib", [VIEW_LIBRARY.identifier])
        self.url = reverse("openedx_authz:role-detail", args=[self.role.role_id])

    def delete_role(self, query_params: dict | None = None, role_id: str | None = None) -> Response:
        """Send a removal request for the role, or for ``role_id`` if given, with ``query_params``."""
        url = reverse("openedx_authz:role-detail", args=[role_id]) if role_id else self.url
        if query_params:
            url = f"{url}?{urlencode(query_params)}"
        return self.client.delete(url)

    def get_listed_custom_role_ids(self) -> list[str]:
        """Return the IDs of the custom roles that the library role list returns."""
        response = self.client.get(
            reverse("openedx_authz:role-list"),
            {"scope_types": "lib", "definition_kind": DefinitionKind.USER_DEFINED.value},
        )
        return [role["role"] for role in response.data["results"]]

    def assert_role_kept(self):
        """Fail if a rejected request removed the role."""
        self.assertEqual(api.get_role_catalog_entry(self.role.role_id)["role"], self.role.role_id)

    def test_role_without_assignments_is_removed(self):
        """Test removing a role that has no assignments, without the ``assignments`` parameter.

        Expected result:
            - Returns 204 NO CONTENT with no body
            - The role can no longer be read and is left out of the role list
        """
        response = self.delete_role()

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertIsNone(response.data)
        self.assertEqual(self.client.get(self.url).status_code, status.HTTP_404_NOT_FOUND)
        self.assertNotIn(self.role.role_id, self.get_listed_custom_role_ids())

    def test_role_with_assignments_needs_confirmation(self):
        """Test removing a role that has assignments without ``assignments=revoke``.

        Expected result:
            - Returns 409 CONFLICT explaining that the assignments must be deleted
            - The role is kept and its holder keeps the access it grants
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        response = self.delete_role()

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertIn("assignment", response.data["message"])
        self.assert_role_kept()
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))

    def test_revoke_removes_the_role_and_its_assignments(self):
        """Test removing a role that has assignments with ``assignments=revoke``.

        Expected result:
            - Returns 204 NO CONTENT
            - The role has no assignments left and the holder loses the access it granted
            - The role is left out of the role list
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        response = self.delete_role({"assignments": "revoke"})

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(api.get_role_assignments(role=RoleData(external_key=self.role.role_id)), [])
        self.assertFalse(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))
        self.assertNotIn(self.role.role_id, self.get_listed_custom_role_ids())

    def test_revoke_removes_a_role_without_assignments(self):
        """Test that ``assignments=revoke`` is accepted for a role that has no assignments.

        Expected result:
            - Returns 204 NO CONTENT and the role is left out of the role list
        """
        response = self.delete_role({"assignments": "revoke"})

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertNotIn(self.role.role_id, self.get_listed_custom_role_ids())

    @data("keep", "REVOKE")
    def test_invalid_assignments_value_is_rejected(self, value):
        """Test removal requests with an ``assignments`` value other than ``revoke``.

        Expected result:
            - Returns 400 BAD REQUEST naming the parameter, and the role and its assignment are kept
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        response = self.delete_role({"assignments": value})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("assignments", response.data)
        self.assert_role_kept()
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))

    def test_empty_assignments_value_does_not_confirm(self):
        """Test that an empty ``assignments`` value is treated as not sent, like other query parameters.

        Expected result:
            - A role with assignments returns 409 CONFLICT and is kept
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        response = self.delete_role({"assignments": ""})

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assert_role_kept()

    def test_static_role_is_read_only(self):
        """Test removing a static role.

        Expected result:
            - Returns 400 BAD REQUEST and the static role is still listed
        """
        response = self.delete_role(role_id=LIBRARY_AUTHOR.external_key)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(api.get_role_catalog_entry(LIBRARY_AUTHOR.external_key)["role"], LIBRARY_AUTHOR.external_key)

    def test_unknown_role_is_not_found(self):
        """Test removing a role ID that does not exist.

        Expected result:
            - Returns 404 NOT FOUND
        """
        response = self.delete_role(role_id="custom_missing")

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    def test_removed_role_is_not_found(self):
        """Test removing a role a second time.

        Expected result:
            - Returns 404 NOT FOUND
        """
        self.delete_role()

        response = self.delete_role()

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)

    @data({}, {"assignments": "revoke"})
    def test_other_spelling_of_the_id_is_not_found(self, query_params):
        """Test removing an assigned role by an ID that the database matches ignoring case, as MySQL does.

        Expected result:
            - Returns 404 NOT FOUND
            - The role is kept and its holder keeps the access it grants
        """
        assign_role_to_user_in_scope("regular_10", self.role.role_id, LIB_SCOPE_ORG1)

        with role_ids_matched_ignoring_case():
            response = self.delete_role(query_params, role_id=self.role.role_id.upper())

        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.assert_role_kept()
        self.assertTrue(api.is_user_allowed("regular_10", VIEW_LIBRARY.identifier, LIB_SCOPE_ORG1))

    @data("staff_only", "superuser_only")
    def test_staff_and_superusers_can_remove(self, username):
        """Test that each privileged kind of user can remove a role.

        Expected result:
            - Returns 204 NO CONTENT for a staff user and for a superuser
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        response = self.delete_role()

        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)

    def test_team_admin_cannot_remove(self):
        """Test that a user who manages library teams cannot remove roles.

        Expected result:
            - A library admin gets 403 FORBIDDEN and the role is kept
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        response = self.delete_role({"assignments": "revoke"})

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assert_role_kept()

    def test_unauthenticated_user_cannot_remove(self):
        """Test that an anonymous request is rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED and the role is kept
        """
        self.client.force_authenticate(user=None)

        response = self.delete_role()

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assert_role_kept()


class TestArbitraryRoleSupport(ViewTestMixin):
    """Regression tests for openedx-authz#414.

    RoleListView, RoleUserAPIView, and role assignment/unassignment must not depend
    on any built-in, statically-known role name (e.g. library_admin). They're expected
    to work identically for a role that exists only as raw policy/grouping data, the
    same way a built-in role seeded from constants/roles.py would.

    CUSTOM_ROLE is deliberately not one of the roles defined in constants/roles.py: it's
    added directly to the enforcer's policy, bypassing that registry entirely.
    """

    CUSTOM_ROLE = "pilot_reviewer"
    CUSTOM_ACTION = "content_libraries.pilot_review"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Defined with the same wildcard library scope as the built-in library roles
        # (see library_roles.yaml), so it's visible for any specific library scope.
        AuthzEnforcer.get_enforcer().add_policy(
            make_role_key(cls.CUSTOM_ROLE),
            make_action_key(cls.CUSTOM_ACTION),
            make_wildcard_key("lib"),
            "allow",
        )
        assign_role_to_user_in_scope(
            user_external_key="regular_9",
            role_external_key=cls.CUSTOM_ROLE,
            scope_external_key=LIB_SCOPE_ORG1,
        )

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.client.force_authenticate(user=self.admin_user)
        self.role_list_url = reverse("openedx_authz:role-list")
        self.role_user_url = reverse("openedx_authz:role-user-list")

    def test_custom_role_without_definition_is_not_in_role_catalog(self):
        """RoleListView lists only roles with a stored definition (ADR 0028).

        A role known only through raw policy data still works for enforcement, but it cannot be
        described, so the catalog omits it.
        """
        response = self.client.get(self.role_list_url, {"scope_types": "lib"})

        assert response.status_code == status.HTTP_200_OK
        assert self.CUSTOM_ROLE not in {role["role"] for role in response.data["results"]}

    def test_custom_role_users_appear_in_role_user_view(self):
        """RoleUserAPIView lists a user assigned to a role it doesn't statically know about."""
        response = self.client.get(self.role_user_url, {"scope": LIB_SCOPE_ORG1, "roles": self.CUSTOM_ROLE})

        assert response.status_code == status.HTTP_200_OK
        assert response.data["count"] == 1
        assert response.data["results"][0]["username"] == "regular_9"
        assert self.CUSTOM_ROLE in response.data["results"][0]["roles"]

    def test_assign_user_to_custom_role_via_api(self):
        """PUT on RoleUserAPIView assigns a user to a role that only exists as raw policy data."""
        request_data = {"role": self.CUSTOM_ROLE, "scope": LIB_SCOPE_ORG1, "users": ["regular_10"]}

        response = self.client.put(self.role_user_url, data=request_data, format="json")

        assert response.status_code == status.HTTP_207_MULTI_STATUS
        assert response.data["completed"] == [
            {"user_identifier": "regular_10", "scope": LIB_SCOPE_ORG1, "status": RoleOperationStatus.ROLE_ADDED}
        ]
        assert response.data["errors"] == []

        list_response = self.client.get(self.role_user_url, {"scope": LIB_SCOPE_ORG1, "roles": self.CUSTOM_ROLE})
        usernames = {result["username"] for result in list_response.data["results"]}
        assert "regular_10" in usernames

    def test_unassign_user_from_custom_role_via_api(self):
        """DELETE on RoleUserAPIView removes a user from a role that only exists as raw policy data."""
        query_params = {"users": "regular_9", "role": self.CUSTOM_ROLE, "scope": LIB_SCOPE_ORG1}

        response = self.client.delete(f"{self.role_user_url}?{urlencode(query_params)}")

        assert response.status_code == status.HTTP_207_MULTI_STATUS
        assert response.data["completed"] == [
            {"user_identifier": "regular_9", "status": RoleOperationStatus.ROLE_REMOVED}
        ]
        assert response.data["errors"] == []

        list_response = self.client.get(self.role_user_url, {"scope": LIB_SCOPE_ORG1, "roles": self.CUSTOM_ROLE})
        assert list_response.data["count"] == 0


@ddt
class TestUserValidationAPIView(ViewTestMixin):
    """Test suite for UserValidationAPIView."""

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:user-validation")

    @data(
        # All users valid - usernames
        (["admin_1", "regular_1"], ["admin_1", "regular_1"], []),
        # All users valid - emails
        (["admin_1@example.com", "regular_1@example.com"], ["admin_1@example.com", "regular_1@example.com"], []),
        # Mixed usernames and emails
        (["admin_1", "regular_1@example.com"], ["admin_1", "regular_1@example.com"], []),
        # Single user
        (["admin_1"], ["admin_1"], []),
    )
    @unpack
    def test_post_all_users_valid(self, input_users: list, expected_valid: list, expected_invalid: list):
        """Test user validation when all users are valid.

        Expected result:
            - Returns 200 OK status
            - All users are in valid_users list
            - invalid_users list is empty
            - Summary contains correct counts
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": input_users}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["valid_users"], expected_valid)
        self.assertEqual(response.data["invalid_users"], expected_invalid)
        self.assertEqual(response.data["summary"]["total"], len(input_users))
        self.assertEqual(response.data["summary"]["valid_count"], len(expected_valid))
        self.assertEqual(response.data["summary"]["invalid_count"], len(expected_invalid))

    @data(
        # Mix of valid and invalid users
        (["admin_1", "nonexistent_user"], ["admin_1"], ["nonexistent_user"]),
        # Mix of valid and invalid with emails
        (["admin_1@example.com", "fake@example.com"], ["admin_1@example.com"], ["fake@example.com"]),
        # Mix of usernames and emails with some invalid
        (
            ["admin_1", "fake@example.com", "regular_1@example.com"],
            ["admin_1", "regular_1@example.com"],
            ["fake@example.com"],
        ),
        # More complex mix
        (
            ["admin_1", "nonexistent1", "regular_1@example.com", "nonexistent2"],
            ["admin_1", "regular_1@example.com"],
            ["nonexistent1", "nonexistent2"],
        ),
    )
    @unpack
    def test_post_mixed_valid_invalid_users(self, input_users: list, expected_valid: list, expected_invalid: list):
        """Test user validation when some users are valid and others are invalid.

        Expected result:
            - Returns 200 OK status
            - Valid users are in valid_users list
            - Invalid users are in invalid_users list
            - Summary contains correct counts
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": input_users}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(set(response.data["valid_users"]), set(expected_valid))
        self.assertEqual(set(response.data["invalid_users"]), set(expected_invalid))
        self.assertEqual(response.data["summary"]["total"], len(input_users))
        self.assertEqual(response.data["summary"]["valid_count"], len(expected_valid))
        self.assertEqual(response.data["summary"]["invalid_count"], len(expected_invalid))

    @data(
        # All users invalid
        (["nonexistent1", "nonexistent2"], [], ["nonexistent1", "nonexistent2"]),
        # All invalid emails
        (["fake1@example.com", "fake2@example.com"], [], ["fake1@example.com", "fake2@example.com"]),
        # Single invalid user
        (["nonexistent_user"], [], ["nonexistent_user"]),
        # Single invalid email
        (["fake@example.com"], [], ["fake@example.com"]),
    )
    @unpack
    def test_post_all_users_invalid(self, input_users: list, expected_valid: list, expected_invalid: list):
        """Test user validation when all users are invalid.

        Expected result:
            - Returns 200 OK status
            - valid_users list is empty
            - All users are in invalid_users list
            - Summary contains correct counts
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": input_users}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["valid_users"], expected_valid)
        self.assertEqual(set(response.data["invalid_users"]), set(expected_invalid))
        self.assertEqual(response.data["summary"]["total"], len(input_users))
        self.assertEqual(response.data["summary"]["valid_count"], len(expected_valid))
        self.assertEqual(response.data["summary"]["invalid_count"], len(expected_invalid))

    @data(
        # Missing users field
        {},
        {"other_field": "value"},
        # Empty users list (not allowed by serializer)
        {"users": []},
        # Invalid data types
        {"users": "not_a_list"},
        {"users": [{"not": "string"}]},
        # Null values
        {"users": None},
        {"users": [None, "admin_1"]},
        # Users with strings too long (over 255 characters)
        {"users": ["a" * 256]},
    )
    def test_post_invalid_request_data(self, request_data: dict):
        """Test user validation with invalid request data.

        Test cases:
            - Missing required fields
            - Empty users list (not allowed)
            - Invalid data types
            - Null values
            - Strings exceeding max length

        Expected result:
            - Returns 400 BAD REQUEST status
        """
        self.client.force_authenticate(user=self.admin_user)
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @data(
        # Unauthenticated request
        (None, status.HTTP_401_UNAUTHORIZED),
        # Admin user with proper permissions (superuser)
        ("admin_1", status.HTTP_200_OK),
        # Regular user without required permissions (only LIBRARY_USER)
        ("regular_1", status.HTTP_403_FORBIDDEN),
        # Regular user with LIBRARY_ADMIN role (has MANAGE_LIBRARY_TEAM permission)
        ("regular_5", status.HTTP_200_OK),
    )
    @unpack
    def test_post_authentication_and_permissions(self, username: str, expected_status: int):
        """Test user validation with different authentication and permission scenarios.

        Expected result:
            - Returns 401 UNAUTHORIZED for unauthenticated requests
            - Returns 403 FORBIDDEN for authenticated users without permissions
            - Returns 200 OK for users with proper permissions
        """
        if username:
            user = User.objects.get(username=username)
            self.client.force_authenticate(user=user)
        else:
            self.client.force_authenticate(user=None)
        request_data = {"users": ["admin_1", "regular_1"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, expected_status)
        if expected_status == status.HTTP_200_OK:
            self.assertIn("valid_users", response.data)
            self.assertIn("invalid_users", response.data)
            self.assertIn("summary", response.data)
            self.assertIn("total", response.data["summary"])
            self.assertIn("valid_count", response.data["summary"])
            self.assertIn("invalid_count", response.data["summary"])

    def test_post_serializer_deduplication(self):
        """Test that serializer properly deduplicates users while preserving order.

        The serializer automatically removes duplicates using dict.fromkeys().

        Expected result:
            - Returns 200 OK status
            - Duplicates are automatically removed by the serializer
            - Order is preserved for first occurrence
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": ["admin_1", "admin_1", "nonexistent", "nonexistent", "regular_1"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["valid_users"], ["admin_1", "regular_1"])
        self.assertEqual(response.data["invalid_users"], ["nonexistent"])
        self.assertEqual(response.data["summary"]["total"], 3)
        self.assertEqual(response.data["summary"]["valid_count"], 2)
        self.assertEqual(response.data["summary"]["invalid_count"], 1)

    def test_post_large_user_list(self):
        """Test user validation with a large list of users.

        Expected result:
            - Returns 200 OK status
            - Correctly processes all users in the list
            - Response structure is maintained
        """
        self.client.force_authenticate(user=self.admin_user)
        valid_users = ["admin_1", "admin_2", "regular_1", "regular_2"]
        invalid_users = [f"nonexistent_{i}" for i in range(10)]
        all_users = valid_users + invalid_users
        request_data = {"users": all_users}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(set(response.data["valid_users"]), set(valid_users))
        self.assertEqual(set(response.data["invalid_users"]), set(invalid_users))
        self.assertEqual(response.data["summary"]["total"], len(all_users))
        self.assertEqual(response.data["summary"]["valid_count"], len(valid_users))
        self.assertEqual(response.data["summary"]["invalid_count"], len(invalid_users))

    def test_post_response_serializer_structure(self):
        """Test that response matches UserValidationAPIViewResponseSerializer structure.

        Expected result:
            - Returns 200 OK status
            - Response contains all required fields
            - Field types match serializer definition
        """
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": ["admin_1", "nonexistent"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        required_fields = ["valid_users", "invalid_users", "summary"]
        for field in required_fields:
            self.assertIn(field, response.data)
        summary_fields = ["total", "valid_count", "invalid_count"]
        for field in summary_fields:
            self.assertIn(field, response.data["summary"])
            self.assertIsInstance(response.data["summary"][field], int)
        self.assertIsInstance(response.data["valid_users"], list)
        self.assertIsInstance(response.data["invalid_users"], list)

    def test_post_inactive_user_validation(self):
        """Test that inactive users are returned as invalid.

        Expected result:
            - Inactive users appear in invalid_users list
            - Summary counts reflect inactive users as invalid
            - Active users appear in valid_users list
        """
        User.objects.create(username="inactive_user", email="inactive@example.com", is_active=False)
        self.client.force_authenticate(user=self.admin_user)
        request_data = {"users": ["inactive_user", "inactive@example.com", "admin_1"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("inactive_user", response.data["invalid_users"])
        self.assertIn("inactive@example.com", response.data["invalid_users"])
        self.assertIn("admin_1", response.data["valid_users"])
        self.assertEqual(response.data["summary"]["total"], 3)
        self.assertEqual(response.data["summary"]["valid_count"], 1)
        self.assertEqual(response.data["summary"]["invalid_count"], 2)

    def test_post_with_validate_users_exception(self):
        """Test handling of unexpected exceptions from validate_users."""
        self.client.force_authenticate(user=self.admin_user)
        with patch.object(api, "validate_users") as mock_validate_users:
            mock_validate_users.side_effect = Exception("Database connection error")
            request_data = {"users": ["admin_1"]}
            response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_500_INTERNAL_SERVER_ERROR)
        self.assertEqual(response.data["message"], "An error occurred while validating users")

    def test_post_global_permission_inheritance(self):
        """Test that UserValidationAPIView properly inherits from AnyScopePermission class."""
        self.assertIn(AnyScopePermission, UserValidationAPIView.permission_classes)

    def test_post_multiple_roles_user_access(self):
        """Test access for a user with multiple roles that include management permissions."""
        test_user = User.objects.create(username="multi_role_user", email="multi@example.com")
        assign_role_to_user_in_scope(
            user_external_key="multi_role_user",
            role_external_key=LIBRARY_ADMIN.external_key,
            scope_external_key="lib:Org1:LIB1",
        )
        assign_role_to_user_in_scope(
            user_external_key="multi_role_user",
            role_external_key=LIBRARY_USER.external_key,
            scope_external_key="lib:Org2:LIB2",
        )
        self.client.force_authenticate(user=test_user)
        request_data = {"users": ["admin_1", "regular_1"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_post_empty_role_assignments_denied(self):
        """Test that a user with no role assignments is properly denied access."""
        test_user = User.objects.create(username="no_roles_user", email="noroles@example.com")
        self.client.force_authenticate(user=test_user)
        request_data = {"users": ["admin_1", "regular_1"]}
        response = self.client.post(self.url, data=request_data, format="json")
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)


class TestScopeHierarchyFiltering(ViewTestMixin):
    """Test that filtering assignments by scope includes hierarchical ancestors.

    The scope hierarchy is::

        specific resource  →  organization glob  →  platform glob

    When querying by a specific scope (e.g. ``course-v1:Org1+COURSE1+2024``), the
    response must also include assignments at the org level (``course-v1:Org1+*``) and
    platform level (``course-v1:*``).  Analogous rules apply to library scopes.
    """

    @classmethod
    def setUpClass(cls):
        """Create assignments at every hierarchy level for courses and libraries.

        Assignment matrix (each row is one assignment):

        ======= ========================= =========================== ====
        User    Role                        Scope                      #
        ======= ========================= =========================== ====
        Courses
        regular_1  course_staff            course-v1:Org1+COURSE1+2024  1   ← specific
        regular_2  course_staff            course-v1:Org1+*             1   ← org glob
        regular_3  course_staff            course-v1:*                  1   ← platform glob

        Libraries
        regular_4  library_user            lib:Org1:LIB1                1   ← specific
        regular_5  library_user            lib:Org1:*                   1   ← org glob
        regular_6  library_user            lib:*                        1   ← platform glob
        ======= ========================= =========================== ====

        Note: the base ``ViewTestMixin.setUpClass`` also creates library assignments.
        The hierarchy tests account for these additional assignments in their
        expected counts.
        """
        super().setUpClass()

        cls._assign_roles_to_users(
            [
                # -- Course hierarchy: Org1 --
                {
                    "subject_name": "regular_1",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_SCOPE_ORG1,
                },
                {
                    "subject_name": "regular_2",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_ORG1_GLOB,
                },
                {
                    "subject_name": "regular_3",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": PLATFORM_COURSE_GLOB,
                },
                # -- Library hierarchy: Org1 --
                {
                    "subject_name": "regular_4",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": LIB_SCOPE_ORG1,
                },
                {
                    "subject_name": "regular_5",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": LIB_ORG1_GLOB,
                },
                {
                    "subject_name": "regular_6",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": PLATFORM_LIBRARY_GLOB,
                },
            ]
        )

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:user-list")

    # -- Helpers ----------------------------------------------------------- #

    def _get_response(self, scopes: str):
        """Query the team-members endpoint filtered by scopes and assert 200 OK."""
        response = self.client.get(self.url, {"scopes": scopes})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        return response

    def _collect_scopes_from_response(self, scopes: str) -> set[str]:
        """Return the distinct scope values across all users' assignments."""
        response = self._get_response(scopes)
        result_scopes: set[str] = set()
        for user_entry in response.data["results"]:
            for assignment in user_entry.get("assignments", []):
                result_scopes.add(assignment["scope"])
        return result_scopes

    def _get_user_count(self, scopes: str) -> int:
        """Return the number of users (count) from the response."""
        response = self._get_response(scopes)
        return response.data["count"]

    # ================================================================== #
    # Course scopes                                                      #
    # ================================================================== #

    def test_course_specific_scope_includes_org_and_platform_ancestors(self):
        """Filtering by a specific course returns users from org-glob and platform-glob too.

        Querying ``course-v1:Org1+COURSE1+2024`` should include users with assignments at:
            - course-v1:Org1+COURSE1+2024  (regular_1)
            - course-v1:Org1+*             (regular_2)
            - course-v1:*                  (regular_3)
        Total users: 3
        """
        result_scopes = self._collect_scopes_from_response(COURSE_SCOPE_ORG1)

        self.assertIn(COURSE_SCOPE_ORG1, result_scopes)
        self.assertIn(COURSE_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_COURSE_GLOB, result_scopes)

        self.assertEqual(self._get_user_count(COURSE_SCOPE_ORG1), 3)

    def test_course_org_glob_includes_platform_ancestor(self):
        """Filtering by an org-glob course scope returns users from platform-glob too.

        Querying ``course-v1:Org1+*`` should include users with assignments at:
            - course-v1:Org1+*  (regular_2)
            - course-v1:*       (regular_3)
        Total users: 2
        """
        result_scopes = self._collect_scopes_from_response(COURSE_ORG1_GLOB)

        self.assertIn(COURSE_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_COURSE_GLOB, result_scopes)
        # Must NOT include specific course assignment
        self.assertNotIn(COURSE_SCOPE_ORG1, result_scopes)

        self.assertEqual(self._get_user_count(COURSE_ORG1_GLOB), 2)

    def test_course_platform_glob_returns_only_platform(self):
        """Filtering by platform-glob returns only platform-level course users.

        Querying ``course-v1:*`` should include only:
            - course-v1:*  (regular_3)
        Total users: 1
        """
        result_scopes = self._collect_scopes_from_response(PLATFORM_COURSE_GLOB)

        self.assertIn(PLATFORM_COURSE_GLOB, result_scopes)
        self.assertNotIn(COURSE_SCOPE_ORG1, result_scopes)
        self.assertNotIn(COURSE_ORG1_GLOB, result_scopes)

        self.assertEqual(self._get_user_count(PLATFORM_COURSE_GLOB), 1)

    # ================================================================== #
    # Library scopes                                                     #
    # ================================================================== #

    def test_library_specific_scope_includes_org_and_platform_ancestors(self):
        """Filtering by a specific library returns users from org-glob and platform-glob too.

        Querying ``lib:Org1:LIB1`` should include users with assignments at:
            - lib:Org1:LIB1  (specific — includes base ViewTestMixin users)
            - lib:Org1:*     (regular_5)
            - lib:*          (regular_6)
        """
        result_scopes = self._collect_scopes_from_response(LIB_SCOPE_ORG1)

        self.assertIn(LIB_SCOPE_ORG1, result_scopes)
        self.assertIn(LIB_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_LIBRARY_GLOB, result_scopes)

    def test_library_org_glob_includes_platform_ancestor(self):
        """Filtering by an org-glob library scope returns users from platform-glob too.

        Querying ``lib:Org1:*`` should include users with assignments at:
            - lib:Org1:*  (regular_5)
            - lib:*       (regular_6)
        Total users: 2
        """
        result_scopes = self._collect_scopes_from_response(LIB_ORG1_GLOB)

        self.assertIn(LIB_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_LIBRARY_GLOB, result_scopes)
        # Must NOT include specific library assignments
        self.assertNotIn(LIB_SCOPE_ORG1, result_scopes)

        self.assertEqual(self._get_user_count(LIB_ORG1_GLOB), 2)

    def test_library_platform_glob_returns_only_platform(self):
        """Filtering by platform-glob returns only platform-level library users.

        Querying ``lib:*`` should include only:
            - lib:*  (regular_6)
        Total users: 1
        """
        result_scopes = self._collect_scopes_from_response(PLATFORM_LIBRARY_GLOB)

        self.assertIn(PLATFORM_LIBRARY_GLOB, result_scopes)
        self.assertNotIn(LIB_SCOPE_ORG1, result_scopes)
        self.assertNotIn(LIB_ORG1_GLOB, result_scopes)

        self.assertEqual(self._get_user_count(PLATFORM_LIBRARY_GLOB), 1)

    # ================================================================== #
    # Cross-namespace isolation                                          #
    # ================================================================== #

    def test_course_scope_does_not_include_library_ancestors(self):
        """Filtering by a course scope does not pull in library-namespace users.

        Querying ``course-v1:Org1+COURSE1+2024`` must not return any ``lib:`` scopes.
        """
        result_scopes = self._collect_scopes_from_response(COURSE_SCOPE_ORG1)

        lib_scopes = {s for s in result_scopes if s.startswith("lib:")}
        self.assertEqual(lib_scopes, set())

    def test_library_scope_does_not_include_course_ancestors(self):
        """Filtering by a library scope does not pull in course-namespace users.

        Querying ``lib:Org1:LIB1`` must not return any ``course-v1:`` scopes.
        """
        result_scopes = self._collect_scopes_from_response(LIB_SCOPE_ORG1)

        course_scopes = {s for s in result_scopes if s.startswith("course-v1:")}
        self.assertEqual(course_scopes, set())

    # ================================================================== #
    # Multiple scopes combined                                           #
    # ================================================================== #

    def test_multiple_scopes_each_expand_independently(self):
        """Providing multiple scopes expands each one independently.

        Querying ``course-v1:Org1+COURSE1+2024,lib:Org1:LIB1`` should include users
        from both hierarchies:
            - Course ancestors: course-v1:Org1+*, course-v1:*
            - Library ancestors: lib:Org1:*, lib:*
        """
        combined = f"{COURSE_SCOPE_ORG1},{LIB_SCOPE_ORG1}"
        result_scopes = self._collect_scopes_from_response(combined)

        # Course hierarchy
        self.assertIn(COURSE_SCOPE_ORG1, result_scopes)
        self.assertIn(COURSE_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_COURSE_GLOB, result_scopes)

        # Library hierarchy
        self.assertIn(LIB_SCOPE_ORG1, result_scopes)
        self.assertIn(LIB_ORG1_GLOB, result_scopes)
        self.assertIn(PLATFORM_LIBRARY_GLOB, result_scopes)


@ddt
class TestBulkPutScopesAllLogic(ViewTestMixin):
    """Test that DynamicScopePermission enforces AND logic across scopes in bulk PUT.

    validate_permissions uses OR logic (any permission suffices per scope), but
    DynamicScopePermission wraps that with all(...for sv in scopes_list), meaning
    the user must pass the permission check for EVERY scope in the list.

    Three users illustrate the difference between specific-scope, org-level, and platform-level permissions:
      - course_admin: COURSE_ADMIN on COURSE_SCOPE_ORG1 only (specific course).
      - course_admin_org: COURSE_ADMIN on COURSE_ORG1_GLOB (all courses in Org1).
      - course_admin_platform: COURSE_ADMIN on PLATFORM_COURSE_GLOB (all courses on the platform).
    """

    ANOTHER_COURSE_SCOPE = "course-v1:Org2+COURSE2+2024"
    _COURSE_ASSIGNMENTS = [
        {
            "subject_name": "course_admin",
            "role_name": COURSE_ADMIN.external_key,
            "scope_name": COURSE_SCOPE_ORG1,
        },
        {
            "subject_name": "course_admin_org",
            "role_name": COURSE_ADMIN.external_key,
            "scope_name": COURSE_ORG1_GLOB,
        },
        {
            "subject_name": "course_admin_platform",
            "role_name": COURSE_ADMIN.external_key,
            "scope_name": PLATFORM_COURSE_GLOB,
        },
    ]

    def setUp(self):
        super().setUp()
        self.user = User.objects.get(username="course_admin")
        self.client.force_authenticate(user=self.user)
        self.url = reverse("openedx_authz:role-user-list")
        self._assign_roles_to_users(assignments=self._COURSE_ASSIGNMENTS)

    def _put_course(self, scopes):
        """Send a bulk PUT assigning COURSE_ADMIN to regular_2 for the given course scopes.

        Patches scope existence checks so validation does not depend on the database.
        """
        request_data = {"role": COURSE_ADMIN.external_key, "scopes": scopes, "users": ["regular_2"]}
        with (
            patch.object(api.CourseOverviewData, "exists", return_value=True),
            patch.object(api.OrgCourseOverviewGlobData, "exists", return_value=True),
        ):
            return self.client.put(self.url, data=request_data, format="json")

    def _put_lib(self, scopes):
        """Send a bulk PUT assigning LIBRARY_ADMIN to regular_2 for the given library scopes.

        Patches ContentLibraryData.exists so validation does not depend on the database.
        """
        request_data = {"role": LIBRARY_ADMIN.external_key, "scopes": scopes, "users": ["regular_2"]}
        with patch.object(api.ContentLibraryData, "exists", return_value=True):
            return self.client.put(self.url, data=request_data, format="json")

    def test_all_scopes_permitted_succeeds(self):
        """course_admin has permission on their specific scope → 207."""
        response = self._put_course([COURSE_SCOPE_ORG1])
        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)

    def test_one_scope_not_permitted_denied(self):
        """User lacks permission on one of the scopes → 403.

        course_admin has no role on ANOTHER_COURSE_SCOPE, so the all() check must
        fail even though they pass for COURSE_SCOPE_ORG1.
        """
        response = self._put_course([COURSE_SCOPE_ORG1, self.ANOTHER_COURSE_SCOPE])
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_course_user_cannot_add_library_roles(self):
        """A course-only user is denied when trying to assign library roles.

        course_admin has no library permissions at all, so a bulk PUT targeting
        a library scope must be denied regardless of the OR logic inside
        validate_permissions.
        """
        response = self._put_lib(["lib:Org1:LIB1"])
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    @data(
        # course_admin has COURSE_ADMIN on the specific course only.
        # Passes for the exact scope, but fails for the org-level glob or any combo including it.
        ("course_admin", [COURSE_SCOPE_ORG1], status.HTTP_207_MULTI_STATUS),
        ("course_admin", [COURSE_ORG1_GLOB], status.HTTP_403_FORBIDDEN),
        ("course_admin", [COURSE_SCOPE_ORG1, COURSE_ORG1_GLOB], status.HTTP_403_FORBIDDEN),
        # course_admin_org has COURSE_ADMIN on the org-level glob.
        # Via Casbin glob matching, this covers both the glob itself and any specific course within the org.
        ("course_admin_org", [COURSE_SCOPE_ORG1], status.HTTP_207_MULTI_STATUS),
        ("course_admin_org", [COURSE_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
        ("course_admin_org", [COURSE_SCOPE_ORG1, COURSE_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
    )
    @unpack
    def test_scope_permission_vs_org_permission(self, username, scopes, expected_status):
        """A user with a specific-scope role and one with an org-level role behave differently
        when bulk PUT includes the org-level glob alongside specific scopes.

        course_admin (specific scope) fails on any scope list that includes the org glob,
        because they have no permission at that level.
        course_admin_org (org-level glob) passes for both the glob and any specific course
        within that org, thanks to Casbin's glob matching.
        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)
        response = self._put_course(scopes)
        self.assertEqual(response.status_code, expected_status)

    @data(
        # course_admin and course_admin_org lack permission at the platform glob.
        ("course_admin", [PLATFORM_COURSE_GLOB], status.HTTP_403_FORBIDDEN),
        ("course_admin", [COURSE_SCOPE_ORG1, PLATFORM_COURSE_GLOB], status.HTTP_403_FORBIDDEN),
        ("course_admin_org", [PLATFORM_COURSE_GLOB], status.HTTP_403_FORBIDDEN),
        ("course_admin_org", [COURSE_ORG1_GLOB, PLATFORM_COURSE_GLOB], status.HTTP_403_FORBIDDEN),
        # course_admin_platform has COURSE_ADMIN on the platform glob.
        # Via Casbin glob matching, this covers the platform glob and any org or course scope.
        ("course_admin_platform", [PLATFORM_COURSE_GLOB], status.HTTP_207_MULTI_STATUS),
        ("course_admin_platform", [COURSE_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
        ("course_admin_platform", [COURSE_SCOPE_ORG1], status.HTTP_207_MULTI_STATUS),
        ("course_admin_platform", [PLATFORM_COURSE_GLOB, COURSE_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
    )
    @unpack
    def test_scope_permission_vs_platform_permission(self, username, scopes, expected_status):
        """Users with course- or org-level roles cannot assign at the platform glob.

        course_admin (specific scope) and course_admin_org (org glob) fail on any scope
        list that includes the platform glob, because they have no permission at that level.
        course_admin_platform (platform glob) passes for the platform glob and any org or
        specific course within it, thanks to Casbin's glob matching.
        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)

        response = self._put_course(scopes)

        self.assertEqual(response.status_code, expected_status)


@ddt
class TestPlatformGlobLibraryRoleAssignment(ViewTestMixin):
    """Test that a platform-level library_admin can assign library roles at lib:*.

    Three users illustrate the difference between specific-scope, org-level, and
    platform-level library permissions:
      - library_admin: LIBRARY_ADMIN on LIB_SCOPE_ORG1 only (specific library).
      - library_admin_org: LIBRARY_ADMIN on LIB_ORG1_GLOB (all libraries in Org1).
      - library_admin_platform: LIBRARY_ADMIN on PLATFORM_LIBRARY_GLOB (all libraries).
    """

    _LIBRARY_ASSIGNMENTS = [
        {
            "subject_name": "library_admin",
            "role_name": LIBRARY_ADMIN.external_key,
            "scope_name": LIB_SCOPE_ORG1,
        },
        {
            "subject_name": "library_admin_org",
            "role_name": LIBRARY_ADMIN.external_key,
            "scope_name": LIB_ORG1_GLOB,
        },
        {
            "subject_name": "library_admin_platform",
            "role_name": LIBRARY_ADMIN.external_key,
            "scope_name": PLATFORM_LIBRARY_GLOB,
        },
    ]

    def setUp(self):
        super().setUp()
        self.url = reverse("openedx_authz:role-user-list")
        self._assign_roles_to_users(assignments=self._LIBRARY_ASSIGNMENTS)

    def _put_lib(self, scopes, role):
        """Send a bulk PUT assigning the given library role for the given scopes."""
        request_data = {"role": role, "scopes": scopes, "users": ["regular_2"]}
        with (
            patch.object(api.ContentLibraryData, "exists", return_value=True),
            patch.object(api.OrgContentLibraryGlobData, "exists", return_value=True),
            patch.object(api.PlatformContentLibraryGlobData, "exists", return_value=True),
        ):
            return self.client.put(self.url, data=request_data, format="json")

    @data(
        LIBRARY_ADMIN.external_key,
        LIBRARY_AUTHOR.external_key,
        LIBRARY_CONTRIBUTOR.external_key,
        LIBRARY_USER.external_key,
    )
    def test_platform_library_admin_can_assign_any_role_globally(self, role):
        """A platform library_admin can assign any library role at lib:*."""
        user = User.objects.get(username="library_admin_platform")
        self.client.force_authenticate(user=user)

        response = self._put_lib([PLATFORM_LIBRARY_GLOB], role)

        self.assertEqual(response.status_code, status.HTTP_207_MULTI_STATUS)
        self.assertEqual(len(response.data["completed"]), 1)
        self.assertEqual(response.data["completed"][0]["scope"], PLATFORM_LIBRARY_GLOB)

    @data(
        # library_admin and library_admin_org lack permission at the platform glob.
        ("library_admin", [PLATFORM_LIBRARY_GLOB], status.HTTP_403_FORBIDDEN),
        ("library_admin", [LIB_SCOPE_ORG1, PLATFORM_LIBRARY_GLOB], status.HTTP_403_FORBIDDEN),
        ("library_admin_org", [PLATFORM_LIBRARY_GLOB], status.HTTP_403_FORBIDDEN),
        ("library_admin_org", [LIB_ORG1_GLOB, PLATFORM_LIBRARY_GLOB], status.HTTP_403_FORBIDDEN),
        # library_admin_platform has LIBRARY_ADMIN on the platform glob.
        # Via Casbin glob matching, this covers the platform glob and any org or library scope.
        ("library_admin_platform", [PLATFORM_LIBRARY_GLOB], status.HTTP_207_MULTI_STATUS),
        ("library_admin_platform", [LIB_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
        ("library_admin_platform", [LIB_SCOPE_ORG1], status.HTTP_207_MULTI_STATUS),
        ("library_admin_platform", [PLATFORM_LIBRARY_GLOB, LIB_ORG1_GLOB], status.HTTP_207_MULTI_STATUS),
    )
    @unpack
    def test_scope_permission_vs_platform_permission(self, username, scopes, expected_status):
        """Users with library- or org-level roles cannot assign at the platform glob.

        library_admin (specific scope) and library_admin_org (org glob) fail on any scope
        list that includes the platform glob, because they have no permission at that level.
        library_admin_platform (platform glob) passes for the platform glob and any org or
        specific library within it, thanks to Casbin's glob matching.
        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)

        response = self._put_lib(scopes, LIBRARY_ADMIN.external_key)

        self.assertEqual(response.status_code, expected_status)
