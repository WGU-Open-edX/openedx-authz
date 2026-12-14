"""
Unit tests for the Admin-Console-specific REST API views.

These views (``ScopesAPIView``, ``AdminConsoleOrgsAPIView``, ``RoleOptionsAPIView``, ``TeamMembersAPIView``,
``TeamMemberAssignmentsAPIView``, ``AssignmentsAPIView``) operate on Authorization's own
data but are shaped around the Admin Console's specific screens. See
``docs/decisions/0026-rest-api-domain-ownership-boundary.rst``.
"""

from unittest.mock import patch

from ddt import data, ddt, unpack
from django.contrib.auth import get_user_model
from django.urls import reverse
from organizations.models import Organization
from rest_framework import status

from openedx_authz import api
from openedx_authz.api.data import (
    OrgContentLibraryGlobData,
    OrgCourseOverviewGlobData,
    PlatformContentLibraryGlobData,
    PlatformCourseOverviewGlobData,
)
from openedx_authz.api.users import assign_role_to_user_in_scope
from openedx_authz.authz import (
    COURSE_ADMIN,
    COURSE_AUDITOR,
    COURSE_STAFF,
    COURSES_MANAGE_COURSE_TEAM,
    COURSES_VIEW_COURSE_TEAM,
    LIBRARY_ADMIN,
    LIBRARY_AUTHOR,
    LIBRARY_USER,
    MANAGE_LIBRARY_TEAM,
    VIEW_LIBRARY,
    VIEW_LIBRARY_TEAM,
)
from openedx_authz.models.scopes import get_content_library_model, get_course_overview_model
from openedx_authz.rest_api.v1.admin_console.views import ScopesAPIView
from openedx_authz.tests.rest_api.mixins import CustomRoleViewTestMixin, ViewTestMixin
from openedx_authz.tests.stubs.models import LearningPackage

ContentLibrary = get_content_library_model()
CourseOverview = get_course_overview_model()

User = get_user_model()

COURSE_SCOPE_ORG1 = "course-v1:Org1+COURSE1+2024"
COURSE_ORG1_GLOB = OrgCourseOverviewGlobData.build_external_key("Org1")
PLATFORM_COURSE_GLOB = PlatformCourseOverviewGlobData.build_external_key()
PLATFORM_LIBRARY_GLOB = PlatformContentLibraryGlobData.build_external_key()


@ddt
class TestScopesAPIView(ViewTestMixin):
    """
    Test suite for ScopesAPIView.

    Setup summary (from ViewTestMixin.setUpClass):
        lib:Org1:LIB1 → admin_1 (library_admin), regular_1 (library_user), regular_2 (library_user)
        lib:Org2:LIB2 → admin_2 (library_user),  regular_3 (library_user),  regular_4 (library_user)
        lib:Org3:LIB3 → admin_3 (library_admin), regular_5 (library_admin), regular_6 (library_author),
                        regular_7 (library_contributor), regular_8 (library_user)

    Courses and ContentLibrary objects are mocked via get_scopes_for_user_and_permission
    and the queryset helper methods, since those models live in openedx-platform.
    """

    COURSE_ORG1 = COURSE_SCOPE_ORG1
    COURSE_ORG2 = "course-v1:Org2+COURSE2+2024"
    LIBRARY_ORG1 = "lib:Org1:LIB1"
    LIBRARY_ORG2 = "lib:Org2:LIB2"

    @classmethod
    def setUpClass(cls):
        """Assign course and library roles to test users."""
        super().setUpClass()
        cls._assign_roles_to_users(
            [
                # regular_9: can view course team on Org1 course
                {
                    "subject_name": "regular_9",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": cls.COURSE_ORG1,
                },
                # regular_10: can manage course team on Org2 course
                {
                    "subject_name": "regular_10",
                    "role_name": COURSE_ADMIN.external_key,
                    "scope_name": cls.COURSE_ORG2,
                },
            ]
        )

    @classmethod
    def setUpTestData(cls):
        """Create Organization, CourseOverview and ContentLibrary fixtures."""
        super().setUpTestData()

        org1, _ = Organization.objects.get_or_create(name="Org1", short_name="Org1")
        org2, _ = Organization.objects.get_or_create(name="Org2", short_name="Org2")
        org3, _ = Organization.objects.get_or_create(name="Org3", short_name="Org3")

        CourseOverview.objects.get_or_create(
            id=cls.COURSE_ORG1, defaults={"org": "Org1", "display_name": "Course Org1"}
        )
        CourseOverview.objects.get_or_create(
            id=cls.COURSE_ORG2, defaults={"org": "Org2", "display_name": "Course Org2"}
        )

        lp1, _ = LearningPackage.objects.get_or_create(title="Library Org1")
        lp2, _ = LearningPackage.objects.get_or_create(title="Library Org2")
        lp3, _ = LearningPackage.objects.get_or_create(title="Library Org3")

        ContentLibrary.objects.get_or_create(
            slug="LIB1",
            org=org1,
            defaults={"locator": "lib:Org1:LIB1", "title": "Library Org1", "learning_package": lp1},
        )
        ContentLibrary.objects.get_or_create(
            slug="LIB2",
            org=org2,
            defaults={"locator": "lib:Org2:LIB2", "title": "Library Org2", "learning_package": lp2},
        )
        ContentLibrary.objects.get_or_create(
            slug="LIB3",
            org=org3,
            defaults={"locator": "lib:Org3:LIB3", "title": "Library Org3", "learning_package": lp3},
        )

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:scope-list")

        # Default combined result used by most tests.
        self.fake_scopes = [
            {
                "scope_id": self.COURSE_ORG1,
                "display_name_col": "Course Org1",
                "org_name": "Org1",
                "scope_type": "course-v1",
            },
            {"scope_id": "LIB1", "display_name_col": "Library LIB1", "org_name": "Org1", "scope_type": "lib"},
            {
                "scope_id": self.COURSE_ORG2,
                "display_name_col": "Course Org2",
                "org_name": "Org2",
                "scope_type": "course-v1",
            },
            {"scope_id": "LIB2", "display_name_col": "Library LIB2", "org_name": "Org2", "scope_type": "lib"},
        ]

        # Patch _build_queryset so tests don't need real DB querysets.
        self.build_qs_patcher = patch.object(
            ScopesAPIView,
            "_build_queryset",
            return_value=self.fake_scopes,
        )
        self.build_qs_patcher.start()
        self.addCleanup(self.build_qs_patcher.stop)

    # ------------------------------------------------------------------ #
    # Authentication                                                      #
    # ------------------------------------------------------------------ #

    def test_unauthenticated_returns_401(self):
        """Unauthenticated requests are rejected."""
        self.client.force_authenticate(user=None)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    # ------------------------------------------------------------------ #
    # Response shape                                                      #
    # ------------------------------------------------------------------ #

    def test_response_shape(self):
        """Each result contains external_key, display_name, and org fields."""
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertIn("external_key", item)
            self.assertIn("display_name", item)
            self.assertIn("org", item)

    # ------------------------------------------------------------------ #
    # Sorted by org                                                       #
    # ------------------------------------------------------------------ #

    def test_results_sorted_by_org(self):
        """Results are sorted by org_name across courses and libraries."""
        # Stop only build_qs_patcher; libraries_qs_patcher stays active (uses stub-compatible field name).
        self.build_qs_patcher.stop()

        response = self.client.get(self.url)  # admin_1 is staff, sees all

        self.build_qs_patcher.start()

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        org_names = [item["org"]["short_name"] if item["org"] else "" for item in response.data["results"]]
        self.assertEqual(org_names, sorted(org_names))

    # ------------------------------------------------------------------ #
    # type param                                                          #
    # ------------------------------------------------------------------ #

    @data(
        ("course-v1", "_get_courses_queryset", "_get_libraries_queryset"),
        ("lib", "_get_libraries_queryset", "_get_courses_queryset"),
    )
    @unpack
    def test_type_param_calls_only_expected_queryset(self, scope_type, called_method, skipped_method):
        """When type=course-v1 only courses are fetched; when type=lib only libraries."""
        self.build_qs_patcher.stop()
        with (
            patch.object(ScopesAPIView, called_method, return_value=[]) as mock_called,
            patch.object(ScopesAPIView, skipped_method) as mock_skipped,
            patch.object(ScopesAPIView, "_build_queryset", return_value=[]),
        ):
            response = self.client.get(self.url, {"scope_type": scope_type})
        self.build_qs_patcher.start()

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        mock_called.assert_called_once()
        mock_skipped.assert_not_called()

    @data("invalid", "course", "library")
    def test_type_param_invalid_returns_400(self, scope_type):
        """An invalid type value, including the removed ``course`` and ``library`` aliases, returns 400."""
        response = self.client.get(self.url, {"scope_type": scope_type})

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_type_param_absent_returns_both(self):
        """When type is not specified, both courses and libraries are returned."""
        self.build_qs_patcher.stop()
        with (
            patch.object(ScopesAPIView, "_get_courses_queryset", return_value=[]) as mock_courses,
            patch.object(ScopesAPIView, "_get_libraries_queryset", return_value=[]) as mock_libraries,
            patch.object(ScopesAPIView, "_build_queryset", return_value=[]),
        ):
            response = self.client.get(self.url)
        self.build_qs_patcher.start()

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        mock_courses.assert_called_once()
        mock_libraries.assert_called_once()

    # ------------------------------------------------------------------ #
    # Search                                                              #
    # ------------------------------------------------------------------ #

    def test_search_filters_by_display_name(self):
        """search param filters results by display_name."""
        # Search is applied pre-union inside get_queryset. Use real DB rows (staff user, type=course)
        # to avoid the union so the queryset remains filterable.
        self.build_qs_patcher.stop()

        response_match = self.client.get(self.url, {"search": "Course Org1", "scope_type": "course-v1"})
        response_no_match = self.client.get(self.url, {"search": "nonexistent_xyz", "scope_type": "course-v1"})

        self.build_qs_patcher.start()

        self.assertEqual(response_match.status_code, status.HTTP_200_OK)
        self.assertEqual(response_match.data["count"], 1)
        self.assertIn("Org1", response_match.data["results"][0]["display_name"])

        self.assertEqual(response_no_match.status_code, status.HTTP_200_OK)
        self.assertEqual(response_no_match.data["count"], 0)

    # ------------------------------------------------------------------ #
    # Pagination                                                          #
    # ------------------------------------------------------------------ #

    @data(
        ({"page": 1, "page_size": 1}, 1, True),
        ({"page": 2, "page_size": 1}, 1, True),
        ({"page": 3, "page_size": 1}, 1, False),
        ({"page": 1, "page_size": 3}, 3, False),
    )
    @unpack
    def test_pagination(self, query_params: dict, expected_page_count: int, has_next: bool):
        """Results are paginated correctly."""
        mixed = [
            {
                "scope_id": self.COURSE_ORG1,
                "display_name_col": "Course 1",
                "org_name": "Org1",
                "scope_type": "course-v1",
            },
            {"scope_id": "LIB1", "display_name_col": "Library 1", "org_name": "Org1", "scope_type": "lib"},
            {
                "scope_id": self.COURSE_ORG2,
                "display_name_col": "Course 2",
                "org_name": "Org2",
                "scope_type": "course-v1",
            },
        ]
        self.build_qs_patcher.stop()
        with patch.object(ScopesAPIView, "_build_queryset", return_value=mixed):
            response = self.client.get(self.url, query_params)
        self.build_qs_patcher.start()

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)
        self.assertEqual(len(response.data["results"]), expected_page_count)
        if has_next:
            self.assertIsNotNone(response.data["next"])
        else:
            self.assertIsNone(response.data["next"])

    # ------------------------------------------------------------------ #
    # Staff / superuser bypass                                            #
    # ------------------------------------------------------------------ #

    def test_staff_sees_all_scopes_without_permission_check(self):
        """Staff users bypass permission filtering and see all scopes."""
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission"
        ) as mock_get_scopes:
            response = self.client.get(self.url)  # admin_1 is staff

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        mock_get_scopes.assert_not_called()

    def test_non_staff_triggers_permission_check(self):
        """Non-staff users go through get_scopes_for_user_and_permission."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[],
        ) as mock_get_scopes:
            response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(mock_get_scopes.call_count, 2)  # once per scope type

    # ------------------------------------------------------------------ #
    # Permission filtering: view                                          #
    # ------------------------------------------------------------------ #

    def test_view_permission_filters_courses_for_non_staff(self):
        """Non-staff user only sees courses they have VIEW_COURSE_TEAM permission for."""
        # regular_9 has COURSE_STAFF on COURSE_ORG1 → VIEW_COURSE_TEAM granted
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    def test_view_permission_filters_libraries_for_non_staff(self):
        """Non-staff user only sees libraries they have VIEW_LIBRARY_TEAM permission for."""
        # regular_1 has LIBRARY_USER on lib:Org1:LIB1 → VIEW_LIBRARY_TEAM granted
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)
        self.assertNotIn(self.LIBRARY_ORG2, external_keys)
        # Verify display_name is populated from the library title, not empty.
        for item in response.data["results"]:
            self.assertTrue(item["display_name"])

    def test_library_display_name_populated_in_standalone_path(self):
        """display_name is non-empty for libraries when type=library bypasses the union.

        Regression test: without aliasing learning_package__title as display_name,
        the standalone library queryset returns 'title' as the key and the serializer
        silently produces empty strings since it only reads 'display_name'.
        """
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertGreater(response.data["count"], 0)
        for item in response.data["results"]:
            self.assertTrue(item["display_name"])

    # ------------------------------------------------------------------ #
    # Permission filtering: manage                                        #
    # ------------------------------------------------------------------ #

    def test_manage_permission_filters_courses_for_non_staff(self):
        """management_permission_only=true filters to courses with MANAGE_COURSE_TEAM only."""
        # regular_10 has COURSE_ADMIN on COURSE_ORG2 → MANAGE_COURSE_TEAM granted
        user = User.objects.get(username="regular_10")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "course-v1", "management_permission_only": "true"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG2, external_keys)
        self.assertNotIn(self.COURSE_ORG1, external_keys)

    def test_manage_permission_filters_libraries_for_non_staff(self):
        """management_permission_only=true filters to libraries with MANAGE_LIBRARY_TEAM only."""
        # regular_5 has LIBRARY_ADMIN on lib:Org3:LIB3 → MANAGE_LIBRARY_TEAM granted
        # regular_1 has LIBRARY_USER on lib:Org1:LIB1 → only VIEW, not MANAGE
        user = User.objects.get(username="regular_5")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "lib", "management_permission_only": "true"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn("lib:Org3:LIB3", external_keys)
        self.assertNotIn(self.LIBRARY_ORG1, external_keys)

    def test_empty_allowed_library_pairs_returns_no_libraries(self):
        """When a non-staff user has no allowed libraries, no libraries are returned.

        Regression test: an empty allowed_pairs set must not bypass the filter
        and return all libraries (reduce with Q() default was a no-op).
        """
        # regular_9 has no library permissions, only a course role.
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_empty_allowed_course_ids_returns_no_courses(self):
        """When a non-staff user has no allowed courses, no courses are returned.

        Regression test: an empty allowed_ids/allowed_orgs set must not bypass the filter
        and return all courses (empty Q() | empty Q() was a no-op).
        """
        # regular_1 has only library permissions, no course permissions.
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_library_only_user_sees_no_courses_in_mixed_listing(self):
        """A user with only library permissions sees no courses in the default mixed listing.

        Regression test: without the empty-set guard, a user with library access but no
        course permissions would see all courses in the combined results.
        """
        # regular_1 has only library permissions, no course permissions.
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url)

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        scope_types = {item["external_key"].split(":")[0] for item in response.data["results"]}
        self.assertNotIn("course-v1", scope_types)
        self.assertIn("lib", scope_types)

    def test_org_glob_scope_returns_all_org_libraries(self):
        """A user with an org-level glob permission (lib:ORG:*) sees all libraries in that org."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        # Simulate get_scopes_for_user_and_permission returning an org-level glob.
        glob_scope = OrgContentLibraryGlobData(external_key="lib:Org1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)
        self.assertNotIn(self.LIBRARY_ORG2, external_keys)

    def test_org_glob_scope_returns_all_org_courses(self):
        """A user with an org-level glob permission (course-v1:ORG+*) sees all courses in that org."""
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        # Simulate get_scopes_for_user_and_permission returning an org-level glob.
        glob_scope = OrgCourseOverviewGlobData(external_key=COURSE_ORG1_GLOB)
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    def test_platform_glob_scope_returns_all_courses(self):
        """A user with platform-level glob (course-v1:*) sees all courses across orgs."""
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        platform_scope = PlatformCourseOverviewGlobData(external_key="course-v1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[platform_scope],
        ):
            response = self.client.get(self.url, {"scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertIn(self.COURSE_ORG2, external_keys)

    def test_manage_permission_only_uses_manage_permission(self):
        """management_permission_only=true calls get_admin_manage_permission, not get_admin_view_permission."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[],
        ) as mock_get_scopes:
            self.client.get(self.url, {"management_permission_only": "true"})

        called_permissions = [call.args[1] for call in mock_get_scopes.call_args_list]
        self.assertIn(MANAGE_LIBRARY_TEAM.identifier, called_permissions)
        self.assertIn(COURSES_MANAGE_COURSE_TEAM.identifier, called_permissions)

    def test_view_permission_only_uses_view_permission(self):
        """management_permission_only=false (default) calls get_admin_view_permission."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[],
        ) as mock_get_scopes:
            self.client.get(self.url)

        called_permissions = [call.args[1] for call in mock_get_scopes.call_args_list]
        self.assertIn(VIEW_LIBRARY_TEAM.identifier, called_permissions)
        self.assertIn(COURSES_VIEW_COURSE_TEAM.identifier, called_permissions)

    # ------------------------------------------------------------------ #
    # Org filter                                                          #
    # ------------------------------------------------------------------ #

    def test_org_filter_staff_courses(self):
        """Staff user with org param sees only courses from that org."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org1", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertIn("Org1", item["external_key"])
        # Org2 course should not appear
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    def test_org_filter_staff_libraries(self):
        """Staff user with org param sees only libraries from that org."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG2, external_keys)
        self.assertNotIn(self.LIBRARY_ORG1, external_keys)

    def test_org_filter_staff_no_match(self):
        """Staff user with org param for a non-existent org gets empty results."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "NonExistentOrg", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_org_filter_non_staff_with_permission(self):
        """Non-staff user with org param sees scopes only if they have permission for that org."""
        # regular_1 has LIBRARY_USER on lib:Org1:LIB1 → VIEW_LIBRARY_TEAM granted
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org1", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)

    def test_org_filter_non_staff_without_permission(self):
        """Non-staff user with org param for an org they have no permission for gets empty results."""
        # regular_1 has no permissions on Org2
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_org_filter_non_staff_courses(self):
        """Non-staff user with org param sees only courses from that org if they have permission."""
        # regular_9 has COURSE_STAFF on COURSE_ORG1 → VIEW_COURSE_TEAM granted
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org1", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)

    def test_org_filter_non_staff_courses_no_permission(self):
        """Non-staff user with org param for an org they have no course permission for gets empty results."""
        # regular_9 has no course permissions on Org2
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org2", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_org_filter_with_glob_permission(self):
        """Non-staff user with org glob permission and org filter sees only that org's scopes."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        glob_scope = OrgContentLibraryGlobData(external_key="lib:Org1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"org": "Org1", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)
        self.assertNotIn(self.LIBRARY_ORG2, external_keys)

    def test_org_filter_with_glob_permission_wrong_org(self):
        """Non-staff user with org glob for Org1 but filtering by Org2 gets empty results."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        glob_scope = OrgContentLibraryGlobData(external_key="lib:Org1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"org": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_org_filter_absent_returns_all_permitted(self):
        """When org param is absent, all permitted scopes are returned (existing behavior)."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        # Staff user sees all courses
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertIn(self.COURSE_ORG2, external_keys)

    def test_org_filter_combined_with_search(self):
        """Org filter works together with search filter."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"org": "Org1", "search": "Course", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    # ------------------------------------------------------------------ #
    # Orgs filter                                                          #
    # ------------------------------------------------------------------ #

    def test_orgs_filter_staff_courses(self):
        """Staff user with orgs param sees only courses from that org."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org1", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertIn("Org1", item["external_key"])
        # Org2 course should not appear
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    def test_orgs_filter_staff_libraries(self):
        """Staff user with orgs param sees only libraries from that org."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG2, external_keys)
        self.assertNotIn(self.LIBRARY_ORG1, external_keys)

    def test_orgs_filter_staff_no_match(self):
        """Staff user with orgs param for a non-existent org gets empty results."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "NonExistentOrg", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_orgs_filter_non_staff_with_permission(self):
        """Non-staff user with orgs param sees scopes only if they have permission for that org."""
        # regular_1 has LIBRARY_USER on lib:Org1:LIB1 → VIEW_LIBRARY_TEAM granted
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org1", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)

    def test_orgs_filter_non_staff_without_permission(self):
        """Non-staff user with org param for an org they have no permission for gets empty results."""
        # regular_1 has no permissions on Org2
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_orgs_filter_non_staff_courses(self):
        """Non-staff user with orgs param sees only courses from that org if they have permission."""
        # regular_9 has COURSE_STAFF on COURSE_ORG1 → VIEW_COURSE_TEAM granted
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org1", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)

    def test_orgs_filter_non_staff_courses_no_permission(self):
        """Non-staff user with orgs param for an org they have no course permission for gets empty results."""
        # regular_9 has no course permissions on Org2
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org2", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_orgs_filter_with_glob_permission(self):
        """Non-staff user with orgs glob permission and org filter sees only that org's scopes."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        glob_scope = OrgContentLibraryGlobData(external_key="lib:Org1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"orgs": "Org1", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.LIBRARY_ORG1, external_keys)
        self.assertNotIn(self.LIBRARY_ORG2, external_keys)

    def test_orgs_filter_with_glob_permission_wrong_org(self):
        """Non-staff user with org glob for Org1 but filtering by Org2 gets empty results."""
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)
        self.build_qs_patcher.stop()

        glob_scope = OrgContentLibraryGlobData(external_key="lib:Org1:*")
        with patch(
            "openedx_authz.rest_api.v1.admin_console.views.get_scopes_for_user_and_permission",
            return_value=[glob_scope],
        ):
            response = self.client.get(self.url, {"orgs": "Org2", "scope_type": "lib"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    def test_orgs_filter_combined_with_search(self):
        """Orgs filter works together with search filter."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org1", "search": "Course", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertNotIn(self.COURSE_ORG2, external_keys)

    def test_orgs_filter_combined_with_org(self):
        """Orgs filter works together with the singluar org filter."""
        self.build_qs_patcher.stop()

        response = self.client.get(
            self.url, {"org": "Org2", "orgs": "Org1", "search": "Course", "scope_type": "course-v1"}
        )

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertIn(self.COURSE_ORG2, external_keys)

    def test_orgs_filter_with_multiple_orgs(self):
        """Orgs filter with multiple orgs returns scopes from both orgs."""
        self.build_qs_patcher.stop()

        response = self.client.get(self.url, {"orgs": "Org1,Org2", "search": "Course", "scope_type": "course-v1"})

        self.build_qs_patcher.start()
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        external_keys = [item["external_key"] for item in response.data["results"]]
        self.assertIn(self.COURSE_ORG1, external_keys)
        self.assertIn(self.COURSE_ORG2, external_keys)


@ddt
class TestAdminConsoleOrgsAPIView(ViewTestMixin):
    """Test suite for AdminConsoleOrgsAPIView."""

    @classmethod
    def setUpClass(cls):
        """Assign a course role to regular_9 for COURSES_VIEW_COURSE_TEAM permission tests."""
        super().setUpClass()
        cls._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_9",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_SCOPE_ORG1,
                },
            ]
        )

    @classmethod
    def setUpTestData(cls):
        """Create Organization fixtures."""
        super().setUpTestData()

        Organization.objects.bulk_create(
            [
                Organization(name="Alpha University", short_name="AlphaU"),
                Organization(name="Beta Institute", short_name="BetaI"),
                Organization(name="Gamma College", short_name="GammaC"),
            ]
        )

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:orgs-list")

    def test_get_orgs_returns_all(self):
        """Test that all orgs are returned when no search param is provided.

        Expected result:
            - Returns 200 OK status
            - Returns all 3 orgs
        """
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)
        self.assertEqual(len(response.data["results"]), 3)

    @data(
        # Match by name
        ("Alpha", 1),
        ("university", 1),
        # Match by short_name
        ("BetaI", 1),
        ("gamma", 1),
        # Partial match across multiple orgs
        ("a", 3),
        # No match
        ("nonexistent", 0),
    )
    @unpack
    def test_get_orgs_search(self, search_term: str, expected_count: int):
        """Test filtering orgs by name or short_name via the search param.

        Expected result:
            - Returns 200 OK status
            - Returns only orgs matching the search term
        """
        response = self.client.get(self.url, {"search": search_term})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)
        self.assertEqual(len(response.data["results"]), expected_count)

    @data(
        ({}, 3, False),
        ({"page": 1, "page_size": 2}, 2, True),
        ({"page": 2, "page_size": 2}, 1, False),
        ({"page": 1, "page_size": 3}, 3, False),
    )
    @unpack
    def test_get_orgs_pagination(self, query_params: dict, expected_count: int, has_next: bool):
        """Test pagination of org results.

        Expected result:
            - Returns 200 OK status
            - Returns correct page size and next link
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data["results"]), expected_count)
        if has_next:
            self.assertIsNotNone(response.data["next"])
        else:
            self.assertIsNone(response.data["next"])

    def test_get_orgs_response_shape(self):
        """Test that each org result contains the expected fields.

        Expected result:
            - Each result has id, name, and short_name fields
        """
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        result = response.data["results"][0]
        self.assertIn("id", result)
        self.assertIn("name", result)
        self.assertIn("short_name", result)

    def test_get_orgs_excludes_inactive(self):
        """Test that inactive orgs are not returned.

        Expected result:
            - Returns 200 OK status
            - Inactive orgs are excluded from results
        """
        Organization.objects.create(name="Inactive Org", short_name="InactiveO", active=False)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)
        result_names = [org["name"] for org in response.data["results"]]
        self.assertNotIn("Inactive Org", result_names)

    @data(
        # Only VIEW_LIBRARY_TEAM (library_user role in a lib scope)
        ("regular_1", status.HTTP_200_OK),
        # Only COURSES_VIEW_COURSE_TEAM (course_staff role in a course scope)
        ("regular_9", status.HTTP_200_OK),
        # No relevant permissions
        ("regular_10", status.HTTP_403_FORBIDDEN),
        # Superuser
        ("admin_1", status.HTTP_200_OK),
    )
    @unpack
    def test_get_orgs_permissions(self, username: str, expected_status: int):
        """Test access control for AdminConsoleOrgsAPIView.

        Test cases:
            - User with only VIEW_LIBRARY_TEAM (via library role): allowed
            - User with only COURSES_VIEW_COURSE_TEAM (via course role): allowed
            - User with neither permission: forbidden
            - Superuser/staff: allowed

        Expected result:
            - Returns appropriate status code based on user permissions

        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, expected_status)

    def test_get_orgs_user_with_both_permissions_allowed(self):
        """Test that a user with both VIEW_LIBRARY_TEAM and COURSES_VIEW_COURSE_TEAM can access the endpoint.

        Expected result:
            - Returns 200 OK status
        """
        # regular_1 has library_user (VIEW_LIBRARY_TEAM); assign a course role too
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_1",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_SCOPE_ORG1,
                },
            ]
        )
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_get_orgs_unauthenticated(self):
        """Test that unauthenticated requests are rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED status

        """
        self.client.force_authenticate(user=None)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_django_staff_sees_all_orgs_regardless_of_assignments(self):
        """Test that a Django staff/superuser sees every active org, not just the ones from their assignments.

        admin_2's only role assignment is in scope "lib:Org2:LIB2" (org "Org2"), which doesn't match
        any of the AlphaU/BetaI/GammaC fixtures, yet all 3 must still be returned.

        Expected result:
            - Returns 200 OK status
            - Returns all 3 orgs
        """
        user = User.objects.get(username="admin_2")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)

    @data(
        # Specific (non-glob) scopes
        ([("lib:AlphaU:LIB_ADMIN_TEST", LIBRARY_USER.external_key)], {"AlphaU"}),
        ([("course-v1:BetaI+COURSE1+2024", COURSE_STAFF.external_key)], {"BetaI"}),
        # Org-level glob scopes
        ([(OrgContentLibraryGlobData.build_external_key("AlphaU"), LIBRARY_ADMIN.external_key)], {"AlphaU"}),
        ([(OrgCourseOverviewGlobData.build_external_key("BetaI"), COURSE_STAFF.external_key)], {"BetaI"}),
        # Multiple assignments across different orgs and scope types
        (
            [
                ("course-v1:AlphaU+COURSE1+2024", COURSE_STAFF.external_key),
                (OrgContentLibraryGlobData.build_external_key("BetaI"), LIBRARY_ADMIN.external_key),
            ],
            {"AlphaU", "BetaI"},
        ),
        # Two specific course scopes, different orgs
        (
            [
                ("course-v1:AlphaU+COURSE1+2024", COURSE_STAFF.external_key),
                ("course-v1:BetaI+COURSE2+2024", COURSE_STAFF.external_key),
            ],
            {"AlphaU", "BetaI"},
        ),
        # Two org-level glob scopes, different orgs
        (
            [
                (OrgContentLibraryGlobData.build_external_key("AlphaU"), LIBRARY_ADMIN.external_key),
                (OrgCourseOverviewGlobData.build_external_key("BetaI"), COURSE_STAFF.external_key),
            ],
            {"AlphaU", "BetaI"},
        ),
    )
    @unpack
    def test_non_staff_sees_only_assigned_orgs(self, assignments: list[tuple[str, str]], expected_orgs: set[str]):
        """Test that a non-staff user only sees the orgs covered by their role assignments.

        Test cases:
            - Specific ContentLibraryData scope (a single library)
            - Specific CourseOverviewData scope (a single course)
            - Org-level OrgContentLibraryGlobData scope (all libraries in an org)
            - Org-level OrgCourseOverviewGlobData scope (all courses in an org)
            - A specific CourseOverviewData scope and an OrgContentLibraryGlobData scope together,
              in different orgs
            - Two specific CourseOverviewData scopes, in different orgs
            - Two org-level glob scopes (OrgContentLibraryGlobData and OrgCourseOverviewGlobData),
              in different orgs

        Expected result:
            - Returns 200 OK status
            - Returns only the orgs covered by the assignments
            - GammaC, where the user has no assignment, is always excluded
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_1",
                    "role_name": role_name,
                    "scope_name": scope_name,
                }
                for scope_name, role_name in assignments
            ]
        )
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], len(expected_orgs))
        result_short_names = {org["short_name"] for org in response.data["results"]}
        self.assertEqual(result_short_names, expected_orgs)

    @data(
        (PLATFORM_COURSE_GLOB, COURSE_STAFF.external_key),
        (PLATFORM_LIBRARY_GLOB, LIBRARY_ADMIN.external_key),
    )
    @unpack
    def test_non_staff_with_platform_glob_sees_all_orgs(self, scope_name: str, role_name: str):
        """Test that a platform-level glob assignment grants visibility into every active org.

        Platform-level scopes (e.g. PlatformCourseOverviewGlobData) cover every org, so a user
        with a role there is treated like staff/superuser for this endpoint, regardless of which
        orgs they'd otherwise be able to derive from `.org` on their other assignments.

        Expected result:
            - Returns 200 OK status
            - Returns all 3 orgs
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_1",
                    "role_name": role_name,
                    "scope_name": scope_name,
                },
            ]
        )
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)


@ddt
class TestTeamMembersAPIView(ViewTestMixin):
    """
    Test suite for TeamMembersAPIView.

    Setup summary (from ViewTestMixin.setUpClass):
        lib:Org1:LIB1 → admin_1 (library_admin), regular_1 (library_user), regular_2 (library_user)  [3 users]
        lib:Org2:LIB2 → admin_2 (library_user),  regular_3 (library_user),  regular_4 (library_user) [3 users]
        lib:Org3:LIB3 → admin_3 (library_admin), regular_5 (library_admin), regular_6 (library_author),
                        regular_7 (library_contributor), regular_8 (library_user)                    [5 users]

    Total unique users with assignments: 11
    (admin_1..3 are staff/superuser; regular_1..8 are plain users)

    Visibility via filter_allowed_assignments:
        - Staff/superuser: sees all 11 users (is_admin_or_superuser_check grants VIEW_LIBRARY_TEAM on lib scopes)
        - regular_1 (library_user in Org1:LIB1): VIEW_LIBRARY_TEAM granted → sees Org1 members (3)
        - regular_3 (library_user in Org2:LIB2): VIEW_LIBRARY_TEAM granted → sees Org2 members (3)
        - regular_6 (library_author in Org3:LIB3): VIEW_LIBRARY_TEAM granted → sees Org3 members (5)
    """

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:user-list")

    def test_empty_sort_params_use_the_defaults(self):
        """Regression: an empty ``sort_by`` or ``order`` falls back to the default instead of a 500.

        Expected result:
            - Returns 200 OK with the same order as when the parameters are omitted
        """
        default = self.client.get(self.url)
        empty = self.client.get(self.url, {"sort_by": "", "order": ""})

        self.assertEqual(empty.status_code, status.HTTP_200_OK)
        self.assertEqual(
            [item["username"] for item in empty.data["results"]],
            [item["username"] for item in default.data["results"]],
        )

    # -------------------------------------------------------------------- #
    # Visibility: calling user only sees assignments it has view access to #
    # -------------------------------------------------------------------- #

    @data(
        # Staff/superuser sees all users across all scopes
        ("admin_1", status.HTTP_200_OK, 11),
        # regular_1 has LIBRARY_USER in lib:Org1:LIB1 (VIEW_LIBRARY_TEAM granted) → sees only Org1 members
        ("regular_1", status.HTTP_200_OK, 3),
        # regular_3 has LIBRARY_USER in lib:Org2:LIB2 (VIEW_LIBRARY_TEAM granted) → sees only Org2 members
        ("regular_3", status.HTTP_200_OK, 3),
        # regular_6 has LIBRARY_AUTHOR in lib:Org3:LIB3 (VIEW_LIBRARY_TEAM granted) → sees only Org3 members
        ("regular_6", status.HTTP_200_OK, 5),
        # regular_9 has no assignments → 403 (AnyScopePermission requires at least one relevant permission)
        ("regular_9", status.HTTP_403_FORBIDDEN, None),
    )
    @unpack
    def test_visibility_limited_to_accessible_scopes(
        self, username: str, expected_status: int, expected_count: int | None
    ):
        """Calling user only sees assignments for scopes it has VIEW_*_TEAM access to.

        Expected result:
            - Staff/superuser sees all users across all scopes.
            - Regular users only see members of scopes they have VIEW_*_TEAM permission for.
            - Users with no relevant permissions get 403.
        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)
        self.assertEqual(response.status_code, expected_status)
        if expected_count is not None:
            self.assertEqual(response.data["count"], expected_count)

    def test_unauthenticated_returns_401(self):
        """Unauthenticated requests are rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED.
        """
        self.client.force_authenticate(user=None)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    # -------------------------------------------------------------------- #
    # Filter by scopes                                                     #
    # -------------------------------------------------------------------- #

    @data(
        # Single scope
        ("lib:Org1:LIB1", 3),
        ("lib:Org2:LIB2", 3),
        ("lib:Org3:LIB3", 5),
        # Multiple scopes (users are unique per scope, no overlap)
        ("lib:Org1:LIB1,lib:Org2:LIB2", 6),
        ("lib:Org1:LIB1,lib:Org3:LIB3", 8),
        ("lib:Org1:LIB1,lib:Org2:LIB2,lib:Org3:LIB3", 11),
        # Non-existent scope returns no results
        ("lib:Org99:NOLIB", 0),
    )
    @unpack
    def test_filter_by_scopes(self, scopes: str, expected_count: int):
        """Results are filtered to the requested scopes.

        Expected result:
            - Only users with assignments in the given scope(s) are returned.
            - Multiple scopes are OR-combined.
        """
        response = self.client.get(self.url, {"scopes": scopes})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    # ------------------------------------------------------------------ #
    # Filter by orgs                                                     #
    # ------------------------------------------------------------------ #

    @data(
        # Single org
        ("Org1", 3),
        ("Org2", 3),
        ("Org3", 5),
        # Multiple orgs
        ("Org1,Org2", 6),
        ("Org1,Org3", 8),
        ("Org1,Org2,Org3", 11),
        # Non-existent org returns no results
        ("OrgX", 0),
    )
    @unpack
    def test_filter_by_orgs(self, orgs: str, expected_count: int):
        """Results are filtered to the requested orgs.

        Expected result:
            - Only users with assignments in the given org(s) are returned.
            - Multiple orgs are OR-combined.
        """
        response = self.client.get(self.url, {"orgs": orgs})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    # ------------------------------------------------------------------ #
    # Search (username, full_name, email)                                #
    # ------------------------------------------------------------------ #

    @data(
        # Exact username match
        ("admin_1", 1),
        # Partial username match
        ("admin", 3),
        ("regular", 8),
        # Email match
        ("admin_1@example.com", 1),
        ("@example.com", 11),
        # No match
        ("nonexistent", 0),
    )
    @unpack
    def test_search(self, search: str, expected_count: int):
        """Search filters by username, full_name, or email (case-insensitive).

        Expected result:
            - Returns only users whose username, full_name, or email contains the search term.
        """
        response = self.client.get(self.url, {"search": search})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    # ------------------------------------------------------------------ #
    # Sorting                                                            #
    # ------------------------------------------------------------------ #

    @data(
        ("username", "asc"),
        ("username", "desc"),
        ("email", "asc"),
        ("email", "desc"),
        ("full_name", "asc"),
        ("full_name", "desc"),
    )
    @unpack
    def test_sorting(self, sort_by: str, order: str):
        """Results can be sorted by username, full_name, or email in asc/desc order.

        Expected result:
            - Returns 200 OK.
            - Results are ordered according to the requested field and direction.
        """
        response = self.client.get(self.url, {"sort_by": sort_by, "order": order})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        values = [item[sort_by] for item in response.data["results"]]
        expected = sorted(values, key=lambda v: (v or "").lower(), reverse=order == "desc")
        self.assertEqual(values, expected)

    @data(
        {"sort_by": "invalid"},
        {"order": "ascending"},
        {"order": "descending"},
    )
    def test_sorting_invalid_params(self, query_params: dict):
        """Invalid sort_by or order values return 400.

        Expected result:
            - Returns 400 BAD REQUEST.
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    # ------------------------------------------------------------------ #
    # Pagination                                                         #
    # ------------------------------------------------------------------ #

    @data(
        ({"page": 1, "page_size": 5}, 5, True),
        ({"page": 2, "page_size": 5}, 5, True),
        ({"page": 3, "page_size": 5}, 1, False),
        ({"page": 1, "page_size": 11}, 11, False),
        ({"page": 1, "page_size": 6}, 6, True),
    )
    @unpack
    def test_pagination(self, query_params: dict, expected_page_count: int, has_next: bool):
        """Results are paginated correctly.

        Expected result:
            - Returns 200 OK.
            - Page contains the expected number of items.
            - `next` link is present only when more pages exist.
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 11)
        self.assertEqual(len(response.data["results"]), expected_page_count)
        if has_next:
            self.assertIsNotNone(response.data["next"])
        else:
            self.assertIsNone(response.data["next"])

    # ------------------------------------------------------------------ #
    # Response shape                                                     #
    # ------------------------------------------------------------------ #

    def test_response_shape(self):
        """Each result item contains the expected top-level and nested assignment fields.

        Expected result:
            - Returns 200 OK.
            - Each item has username, full_name, email, assignment_count, and assignments.
            - Each nested assignment has role, org, scope, scope_display_name, permission_count.
        """
        response = self.client.get(self.url, {"scopes": "lib:Org1:LIB1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        expected_assignment_fields = {"role", "org", "scope", "scope_display_name", "permission_count"}
        for item in response.data["results"]:
            self.assertIn("username", item)
            self.assertIn("full_name", item)
            self.assertIn("email", item)
            self.assertIn("assignment_count", item)
            self.assertEqual(item["assignment_count"], 1)
            self.assertIn("assignments", item)
            self.assertIsInstance(item["assignments"], list)
            self.assertGreater(len(item["assignments"]), 0)
            for assignment in item["assignments"]:
                self.assertEqual(set(assignment.keys()), expected_assignment_fields)

    # ------------------------------------------------------------------ #
    # assignments_limit: default and cap                                 #
    # ------------------------------------------------------------------ #

    def test_assignments_limit_defaults_to_three(self):
        """When assignments_limit is not provided, at most 3 assignments are returned per user.

        Setup:
            Assign 5 roles to regular_1 across different scopes so that the user
            has more assignments than the default limit.

        Expected result:
            - assignments array has exactly 3 entries (the default limit).
            - assignment_count is greater than 3, proving truncation occurred.
        """
        # regular_1 already has library_user in lib:Org1:LIB1 from setUpClass.
        # Add 4 more assignments so total >= 5, exceeding the default limit of 3.
        extra_scopes = ["lib:Org2:LIB2", "lib:Org3:LIB3", "lib:Org4:LIB4", "lib:Org5:LIB5"]
        for scope in extra_scopes:
            assign_role_to_user_in_scope("regular_1", LIBRARY_USER.external_key, scope)

        response = self.client.get(self.url, {"search": "regular_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        user_data = results[0]
        self.assertGreater(user_data["assignment_count"], 3, "Need >3 assignments to prove the default limit")
        self.assertEqual(len(user_data["assignments"]), 3)

    def test_assignments_limit_custom_value(self):
        """assignments_limit=2 returns at most 2 assignment entries.

        Expected result:
            - assignments array has at most 2 entries.
            - assignment_count still reflects the full total.
        """
        # Assign enough to exceed the requested limit.
        extra_scopes = ["lib:Org2:LIB2", "lib:Org3:LIB3", "lib:Org4:LIB4"]
        for scope in extra_scopes:
            assign_role_to_user_in_scope("regular_1", LIBRARY_USER.external_key, scope)

        response = self.client.get(self.url, {"search": "regular_1", "assignments_limit": 2})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        self.assertLessEqual(len(results[0]["assignments"]), 2)
        self.assertGreater(results[0]["assignment_count"], 2)

    def test_assignments_limit_capped_at_ten(self):
        """assignments_limit values above 10 are silently capped to 10.

        Setup:
            Assign 12 roles to regular_2 so the user has more assignments than
            the hard maximum of 10.

        Expected result:
            - Request with assignments_limit=50 succeeds (200 OK).
            - assignment_count is greater than 10 (confirming enough data exists).
            - assignments array has exactly 10 entries (the hard cap).
        """
        # Add 12 more assignments so total >= 12, which exceeds the hard cap of 10.
        extra_scopes = [f"lib:CapOrg{i}:CAPLIB{i}" for i in range(1, 12)]
        for scope in extra_scopes:
            assign_role_to_user_in_scope("regular_2", LIBRARY_USER.external_key, scope)

        response = self.client.get(self.url, {"search": "regular_2", "assignments_limit": 50})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_2"]
        self.assertEqual(len(results), 1)
        user_data = results[0]
        self.assertGreater(user_data["assignment_count"], 10, "Need >10 assignments to prove the cap works")
        self.assertEqual(len(user_data["assignments"]), 10)

    # ------------------------------------------------------------------ #
    # scope_display_name resolution                                      #
    # ------------------------------------------------------------------ #

    def test_scope_display_name_resolved_for_libraries(self):
        """scope_display_name is resolved from ContentLibrary.learning_package.title.

        Setup:
            Create ContentLibrary DB records with learning_package titles for
            the scopes used in the fixture.

        Expected result:
            - Assignments for lib:Org1:LIB1 have scope_display_name matching
              the learning_package title.
        """
        lib_scope = "lib:Org1:LIB1"
        org1, _ = Organization.objects.get_or_create(name="Org1", short_name="Org1")
        lp1, _ = LearningPackage.objects.get_or_create(title="Intro to CS Library")
        ContentLibrary.objects.get_or_create(
            slug="LIB1",
            org=org1,
            defaults={"locator": lib_scope, "title": "Intro to CS Library", "learning_package": lp1},
        )

        response = self.client.get(self.url, {"scopes": lib_scope})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        lib_assignments = [a for a in results[0]["assignments"] if a["scope"] == lib_scope]
        self.assertGreater(len(lib_assignments), 0, "Expected at least one library assignment")
        for assignment in lib_assignments:
            self.assertEqual(assignment["scope_display_name"], "Intro to CS Library")

    def test_scope_display_name_resolved_for_courses(self):
        """scope_display_name is resolved from CourseOverview.display_name.

        Setup:
            Create a CourseOverview DB record with a display_name, then assign
            a course role to regular_1 in that scope.

        Expected result:
            - The assignment for the course scope has scope_display_name matching
              the CourseOverview display_name.
        """
        course_scope = "course-v1:Org1+CS101+2024"
        CourseOverview.objects.get_or_create(
            id=course_scope, defaults={"org": "Org1", "display_name": "Introduction to Computer Science"}
        )
        assign_role_to_user_in_scope("regular_1", COURSE_STAFF.external_key, course_scope)

        response = self.client.get(self.url, {"search": "regular_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        course_assignments = [a for a in results[0]["assignments"] if a["scope"] == course_scope]
        self.assertGreater(len(course_assignments), 0, "Expected at least one course assignment")
        for assignment in course_assignments:
            self.assertEqual(assignment["scope_display_name"], "Introduction to Computer Science")

    def test_scope_display_name_empty_for_missing_resource(self):
        """scope_display_name is an empty string when the backing library/course no longer exists.

        Setup:
            Assign regular_1 to a scope (lib:OrgX:GONE_LIB) that has no backing
            ContentLibrary DB record, simulating a deleted library.

        Expected result:
            - The assignment has scope_display_name == "" because the scope cannot
              be resolved to a DB record.
        """
        orphan_scope = "lib:OrgX:GONE_LIB"
        assign_role_to_user_in_scope("regular_1", LIBRARY_USER.external_key, orphan_scope)

        response = self.client.get(self.url, {"search": "regular_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        orphan_assignments = [a for a in results[0]["assignments"] if a["scope"] == orphan_scope]
        self.assertGreater(len(orphan_assignments), 0, "Expected the orphan scope assignment to be present")
        for assignment in orphan_assignments:
            self.assertEqual(assignment["scope_display_name"], "")

    def test_scope_display_name_empty_for_glob_scopes(self):
        """scope_display_name is an empty string for glob scopes (org-level or platform-level).

        Setup:
            Assign regular_1 an org-level glob scope (lib:Org1:*).

        Expected result:
            - The glob assignment has scope_display_name == "".
        """
        assign_role_to_user_in_scope("regular_1", LIBRARY_ADMIN.external_key, "lib:Org1:*")

        response = self.client.get(self.url, {"search": "regular_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        glob_assignments = [a for a in results[0]["assignments"] if a["scope"] == "lib:Org1:*"]
        self.assertGreater(len(glob_assignments), 0, "Expected at least one glob scope assignment")
        for assignment in glob_assignments:
            self.assertEqual(assignment["scope_display_name"], "")

    # ------------------------------------------------------------------ #
    # scope_display_name: DB query exception handling                     #
    # ------------------------------------------------------------------ #

    @patch("openedx_authz.api.utils.ContentLibrary")
    def test_scope_display_name_graceful_on_library_db_error(self, mock_content_library):
        """When the ContentLibrary query raises, scope_display_name falls back to empty string.

        Expected result:
            - The endpoint still returns 200 OK.
            - scope_display_name is "" for the affected library scopes.
        """
        mock_content_library.objects.filter.return_value.select_related.side_effect = Exception("DB error")

        response = self.client.get(self.url, {"scopes": "lib:Org1:LIB1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        lib_assignments = [a for a in results[0]["assignments"] if a["scope"] == "lib:Org1:LIB1"]
        self.assertGreater(len(lib_assignments), 0, "Expected at least one library assignment")
        for assignment in lib_assignments:
            self.assertEqual(assignment["scope_display_name"], "")

    @patch("openedx_authz.api.utils.CourseOverview")
    def test_scope_display_name_graceful_on_course_db_error(self, mock_course_overview):
        """When the CourseOverview query raises, scope_display_name falls back to empty string.

        Setup:
            Assign regular_1 a course role so there's a CourseOverviewData scope.

        Expected result:
            - The endpoint still returns 200 OK.
            - scope_display_name is "" for the affected course scopes.
        """
        course_scope = "course-v1:Org1+CS101+2024"
        assign_role_to_user_in_scope("regular_1", COURSE_STAFF.external_key, course_scope)
        mock_course_overview.objects.filter.side_effect = Exception("DB error")

        response = self.client.get(self.url, {"search": "regular_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = [r for r in response.data["results"] if r["username"] == "regular_1"]
        self.assertEqual(len(results), 1)
        course_assignments = [a for a in results[0]["assignments"] if a["scope"] == course_scope]
        self.assertGreater(len(course_assignments), 0, "Expected at least one course assignment")
        for assignment in course_assignments:
            self.assertEqual(assignment["scope_display_name"], "")


@ddt
class TestTeamMemberAssignmentsAPIView(ViewTestMixin):
    """
    Test suite for TeamMemberAssignmentsAPIView.

    Setup summary (from ViewTestMixin.setUpClass):
        lib:Org1:LIB1 → admin_1 (library_admin), regular_1 (library_user), regular_2 (library_user)
        lib:Org2:LIB2 → admin_2 (library_user),  regular_3 (library_user),  regular_4 (library_user)
        lib:Org3:LIB3 → admin_3 (library_admin), regular_5 (library_admin), regular_6 (library_author),
                        regular_7 (library_contributor), regular_8 (library_user)

    URL: /api/authz/v1/users/<username>/assignments/
    Response fields per item: role, org, scope, scope_display_name, permission_count

    Superadmin entries:
        admin_1..3 are staff/superusers, but this endpoint returns role assignments
        only. Staff/superuser entries are not backed by Casbin policies and do not
        pass through the org/role filter logic, so they are excluded entirely.

    Visibility via filter_allowed_assignments:
        - Staff/superuser: sees all role assignments for any user.
        - regular_1 (library_user in Org1:LIB1): sees only Org1:LIB1 role assignments.
        - regular_9 (no assignments): rejected with 403 by AnyScopePermission
          (requires at least one VIEW_LIBRARY_TEAM or COURSES_VIEW_COURSE_TEAM permission).
    """

    def _url(self, username: str) -> str:
        return reverse("openedx_authz:user-assignment-list", kwargs={"username": username})

    def test_empty_sort_params_use_the_defaults(self):
        """Regression: an empty ``sort_by`` or ``order`` falls back to the default instead of a 500.

        Expected result:
            - Returns 200 OK with the same order as when the parameters are omitted
        """
        default = self.client.get(self._url("regular_6"))
        empty = self.client.get(self._url("regular_6"), {"sort_by": "", "order": ""})

        self.assertEqual(empty.status_code, status.HTTP_200_OK)
        self.assertEqual(
            [item["role"] for item in empty.data["results"]],
            [item["role"] for item in default.data["results"]],
        )

    # -------------------------------------------------------------------- #
    # Visibility: calling user only sees assignments it has view access to #
    # -------------------------------------------------------------------- #

    @data(
        # Staff/superuser targets get only their role assignments
        ("admin_1", "admin_1", status.HTTP_200_OK, 1),  # library_admin in Org1
        ("admin_1", "admin_2", status.HTTP_200_OK, 1),  # library_user in Org2
        ("admin_1", "admin_3", status.HTTP_200_OK, 1),  # library_admin in Org3
        ("admin_1", "regular_5", status.HTTP_200_OK, 1),
        # regular_1 sees admin_1's library_admin in Org1 (visible via Org1 access)
        ("regular_1", "admin_1", status.HTTP_200_OK, 1),
        # regular_1 cannot see admin_2's Org2 role assignment
        ("regular_1", "admin_2", status.HTTP_200_OK, 0),
        # regular_9 has no assignments → 403 (AnyScopePermission requires at least one relevant permission)
        ("regular_9", "admin_1", status.HTTP_403_FORBIDDEN, None),
    )
    @unpack
    def test_visibility_limited_to_accessible_scopes(
        self, caller: str, target: str, expected_status: int, expected_count: int | None
    ):
        """Calling user only sees role assignments for scopes it has view access to.

        Expected result:
            - Role assignments are filtered by the calling user's permissions.
            - Superadmin targets return only their role assignments.
            - Users with no relevant permissions get 403.
        """
        self.client.force_authenticate(user=User.objects.get(username=caller))

        response = self.client.get(self._url(target))

        self.assertEqual(response.status_code, expected_status)
        if expected_count is not None:
            self.assertEqual(response.data["count"], expected_count)

    def test_unauthenticated_returns_401(self):
        """Unauthenticated requests are rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED.
        """
        self.client.force_authenticate(user=None)

        response = self.client.get(self._url("admin_1"))

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_unknown_user_returns_empty(self):
        """Requesting assignments for a non-existent user returns an empty list.

        Expected result:
            - Returns 200 OK with count 0.
        """
        response = self.client.get(self._url("nonexistent_user"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 0)

    # ------------------------------------------------------------------ #
    # Filter by orgs                                                     #
    # ------------------------------------------------------------------ #

    @data(
        # admin_3 has library_admin in lib:Org3:LIB3
        ("admin_3", "Org3", 1),
        ("admin_3", "Org1", 0),  # no Org1 role assignment
        # regular_5 has library_admin in lib:Org3:LIB3
        ("regular_5", "Org3", 1),
        ("regular_5", "Org1", 0),
        # non-existent org: no matches
        ("admin_1", "OrgX", 0),
    )
    @unpack
    def test_filter_by_orgs(self, target: str, orgs: str, expected_count: int):
        """Results are filtered to the requested orgs.

        Expected result:
            - Only assignments in the given org(s) are returned.
            - Multiple orgs are OR-combined.
        """
        response = self.client.get(self._url(target), {"orgs": orgs})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_filter_by_multiple_orgs(self):
        """Multiple orgs are OR-combined.

        Expected result:
            - Returns assignments matching any of the given orgs.
        """
        # regular_6 has library_author in lib:Org3:LIB3
        # regular_7 has library_contributor in lib:Org3:LIB3
        # Use admin_1 (staff) to see all of regular_8's assignments
        # regular_8 has library_user in lib:Org3:LIB3 only
        response = self.client.get(self._url("regular_8"), {"orgs": "Org1,Org3"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)

    # ------------------------------------------------------------------ #
    # Filter by roles                                                    #
    # ------------------------------------------------------------------ #

    @data(
        ("admin_1", LIBRARY_ADMIN.external_key, 1),
        ("admin_1", LIBRARY_USER.external_key, 0),
        ("regular_5", LIBRARY_ADMIN.external_key, 1),
        ("regular_5", LIBRARY_USER.external_key, 0),
        ("regular_6", LIBRARY_AUTHOR.external_key, 1),
        ("regular_6", LIBRARY_ADMIN.external_key, 0),
        ("admin_1", "non_existent_role", 0),
    )
    @unpack
    def test_filter_by_roles(self, target: str, role_filter: str, expected_count: int):
        """Results are filtered to the requested roles.

        Expected result:
            - Only assignments with the given role(s) are returned.
        """
        response = self.client.get(self._url(target), {"roles": role_filter})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_filter_by_multiple_roles(self):
        """Multiple roles are OR-combined.

        Expected result:
            - Returns assignments matching any of the given roles.
        """
        # admin_3 has library_admin in Org3:LIB3; filter for admin + author returns 1 role assignment
        response = self.client.get(
            self._url("admin_3"),
            {"roles": f"{LIBRARY_ADMIN.external_key},{LIBRARY_AUTHOR.external_key}"},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)

    # ------------------------------------------------------------------ #
    # Sorting                                                            #
    # ------------------------------------------------------------------ #

    @data(
        ("role", "asc"),
        ("role", "desc"),
        ("org", "asc"),
        ("org", "desc"),
        ("scope", "asc"),
        ("scope", "desc"),
    )
    @unpack
    def test_sorting(self, sort_by: str, order: str):
        """Results are sorted by role, org, or scope in asc/desc order.

        Assigns regular_8 a second role (library_admin in Org1:LIB1) on top of its
        existing library_user in Org3:LIB3, so the response has 2 items with distinct
        role, org and scope values, making the sort order non-trivial and verifiable.

        Expected result:
            - Returns 200 OK.
            - Results are ordered according to the requested field and direction.
        """
        assign_role_to_user_in_scope("regular_8", LIBRARY_ADMIN.external_key, "lib:Org1:LIB1")

        response = self.client.get(self._url("regular_8"), {"sort_by": sort_by, "order": order})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertGreater(len(response.data["results"]), 1)
        values = [item[sort_by] for item in response.data["results"]]
        expected = sorted(values, key=lambda v: (v or "").lower(), reverse=order == "desc")
        self.assertEqual(values, expected)

    @data(
        {"sort_by": "invalid"},
        {"sort_by": "username"},
        {"order": "ascending"},
        {"order": "descending"},
    )
    def test_sorting_invalid_params(self, query_params: dict):
        """Invalid sort_by or order values return 400.

        Expected result:
            - Returns 400 BAD REQUEST.
        """
        response = self.client.get(self._url("admin_1"), query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    # ------------------------------------------------------------------ #
    # Pagination                                                         #
    # ------------------------------------------------------------------ #

    @data(
        ({"page": 1, "page_size": 1}, 1, True),
        ({"page": 2, "page_size": 1}, 1, False),
        ({"page": 1, "page_size": 2}, 2, False),
    )
    @unpack
    def test_pagination(self, query_params: dict, expected_page_count: int, has_next: bool):
        """Results are paginated correctly.

        Assigns regular_8 a second role (library_admin in Org1:LIB1) so it has
        2 assignments visible to admin_1 (staff).

        Expected result:
            - Returns 200 OK.
            - Page contains the expected number of items.
            - `next` link is present only when more pages exist.
        """
        assign_role_to_user_in_scope("regular_8", LIBRARY_ADMIN.external_key, "lib:Org1:LIB1")

        response = self.client.get(self._url("regular_8"), query_params)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data["results"]), expected_page_count)
        if has_next:
            self.assertIsNotNone(response.data["next"])
        else:
            self.assertIsNone(response.data["next"])

    def test_platform_glob_assignment_serializes_wildcard_org(self):
        """User with platform glob role assignment returns org '*' in the API response.

        regular_10 is assigned course_staff on course-v1:* (all courses on the platform).
        regular_9 is assigned course_admin on the same scope so they can view team
        assignments for that platform-level glob.
        """
        assign_role_to_user_in_scope("regular_10", COURSE_STAFF.external_key, PLATFORM_COURSE_GLOB)
        assign_role_to_user_in_scope("regular_9", COURSE_ADMIN.external_key, PLATFORM_COURSE_GLOB)

        self.client.force_authenticate(user=User.objects.get(username="regular_9"))
        response = self.client.get(self._url("regular_10"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)
        assignment = response.data["results"][0]
        self.assertNotIn("is_superadmin", assignment)
        self.assertEqual(assignment["org"], "*")
        self.assertEqual(assignment["scope_display_name"], "")
        self.assertEqual(assignment["scope"], PLATFORM_COURSE_GLOB)
        self.assertEqual(assignment["role"], COURSE_STAFF.external_key)

    # ------------------------------------------------------------------ #
    # Response shape                                                     #
    # ------------------------------------------------------------------ #

    def test_response_shape(self):
        """Each result item contains the expected fields.

        admin_1 is a superuser, but the endpoint returns role assignments only, so
        the response contains a single item: its library_admin assignment in Org1.

        Expected result:
            - Returns 200 OK.
            - Each item has role, org, scope, scope_display_name, and permission_count.
            - is_superadmin is absent.
        """
        response = self.client.get(self._url("admin_1"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)

        role_item = response.data["results"][0]
        self.assertEqual(
            set(role_item.keys()),
            {"role", "org", "scope", "scope_display_name", "permission_count"},
        )
        self.assertEqual(role_item["role"], LIBRARY_ADMIN.external_key)
        self.assertEqual(role_item["org"], "Org1")
        self.assertEqual(role_item["scope"], "lib:Org1:LIB1")
        self.assertGreater(role_item["permission_count"], 0)

    # ------------------------------------------------------------------ #
    # scope_display_name resolution                                      #
    # ------------------------------------------------------------------ #

    def test_scope_display_name_resolved_for_libraries(self):
        """scope_display_name is the learning package title for existing libraries."""
        org1, _ = Organization.objects.get_or_create(name="Org1", short_name="Org1")
        lp1, _ = LearningPackage.objects.get_or_create(title="Intro to CS Library")
        ContentLibrary.objects.get_or_create(
            slug="LIB1",
            org=org1,
            defaults={"locator": "lib:Org1:LIB1", "title": "Intro to CS Library", "learning_package": lp1},
        )

        response = self.client.get(self._url("admin_1"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        item = next(r for r in response.data["results"] if r["scope"] == "lib:Org1:LIB1")
        self.assertEqual(item["scope_display_name"], "Intro to CS Library")

    def test_scope_display_name_resolved_for_courses(self):
        """scope_display_name is CourseOverview.display_name for existing courses."""
        course_scope = "course-v1:Org1+CS101+2024"
        CourseOverview.objects.get_or_create(
            id=course_scope, defaults={"org": "Org1", "display_name": "Introduction to Computer Science"}
        )
        assign_role_to_user_in_scope("regular_1", COURSE_STAFF.external_key, course_scope)

        response = self.client.get(self._url("regular_1"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        item = next(r for r in response.data["results"] if r["scope"] == course_scope)
        self.assertEqual(item["scope_display_name"], "Introduction to Computer Science")

    def test_scope_display_name_empty_for_missing_resource(self):
        """scope_display_name is empty when the backing library no longer exists."""
        orphan_scope = "lib:OrgX:GONE_LIB"
        assign_role_to_user_in_scope("regular_1", LIBRARY_USER.external_key, orphan_scope)

        response = self.client.get(self._url("regular_1"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        item = next(r for r in response.data["results"] if r["scope"] == orphan_scope)
        self.assertEqual(item["scope_display_name"], "")

    @data("lib:Org1:*", "lib:*")
    def test_scope_display_name_empty_for_glob_scopes(self, glob_scope: str):
        """scope_display_name is empty for org-level and platform-level glob scopes."""
        assign_role_to_user_in_scope("regular_1", LIBRARY_ADMIN.external_key, glob_scope)

        response = self.client.get(self._url("regular_1"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        item = next(r for r in response.data["results"] if r["scope"] == glob_scope)
        self.assertEqual(item["scope_display_name"], "")

    @patch("openedx_authz.rest_api.utils.get_scope_display_name_map", return_value={})
    def test_scope_display_names_resolved_in_single_bulk_call_per_page(self, mock_map):
        """Names are resolved with one bulk call containing only the current page's scopes."""
        assign_role_to_user_in_scope("regular_1", LIBRARY_ADMIN.external_key, "lib:Org1:*")

        response = self.client.get(self._url("regular_1"), {"page_size": 1})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        mock_map.assert_called_once()
        self.assertEqual(mock_map.call_args.args[0], {r["scope"] for r in response.data["results"]})

    @data("admin_1", "admin_2", "admin_3")
    def test_no_superadmin_entries_in_response(self, target: str):
        """The endpoint never returns superadmin entries."""
        response = self.client.get(self._url(target))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertNotIn("is_superadmin", item)

    def test_no_superadmin_entries_when_filtering_by_org(self):
        """An organization filter does not add superadmin entries."""
        response = self.client.get(self._url("admin_1"), {"orgs": "NonExistentOrg"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["results"], [])

    def test_no_superadmin_entries_when_filtering_by_role(self):
        """A role filter does not add superadmin entries."""
        response = self.client.get(self._url("admin_1"), {"roles": LIBRARY_ADMIN.external_key})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertNotIn("is_superadmin", item)


@ddt
class TestAssignmentsAPIView(ViewTestMixin):
    """
    Test suite for AssignmentsAPIView.

    Setup summary (from ViewTestMixin.setUpClass):
        lib:Org1:LIB1 → admin_1 (library_admin), regular_1 (library_user), regular_2 (library_user)
        lib:Org2:LIB2 → admin_2 (library_user),  regular_3 (library_user),  regular_4 (library_user)
        lib:Org3:LIB3 → admin_3 (library_admin), regular_5 (library_admin), regular_6 (library_author),
                        regular_7 (library_contributor), regular_8 (library_user)

    URL: /api/authz/v1/assignments/
    Response fields per item: is_superadmin, role, org, org_display_name, scope, scope_display_name,
        permission_count, full_name, username, email

    This endpoint returns one row per (user, assignment) pair — i.e. assignments are
    "unpacked" so each row carries user info alongside the assignment fields.
    Total rows when called by a staff user with no filters:
        + 11 role assignments (see setup above)
        = 11 rows

    Visibility via get_visible_role_assignments_for_user:
        - Staff/superuser: sees all role assignments across all scopes.
        - regular_1 (library_user in Org1:LIB1): sees only Org1:LIB1 assignments (3).
        - regular_9 (no assignments): sees no role assignments.
    """

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:assignment-list")

    def test_empty_sort_params_use_the_defaults(self):
        """Regression: an empty ``sort_by`` or ``order`` falls back to the default instead of a 500.

        Expected result:
            - Returns 200 OK with the same order as when the parameters are omitted
        """
        default = self.client.get(self.url)
        empty = self.client.get(self.url, {"sort_by": "", "order": ""})

        self.assertEqual(empty.status_code, status.HTTP_200_OK)
        self.assertEqual(
            [item["username"] for item in empty.data["results"]],
            [item["username"] for item in default.data["results"]],
        )

    # -------------------------------------------------------------------- #
    # Visibility: calling user only sees assignments it has view access to #
    # -------------------------------------------------------------------- #

    @data(
        # Staff/superuser sees all: 11 role assignments
        ("admin_1", status.HTTP_200_OK, 11),
        # regular_1 has LIBRARY_USER in lib:Org1:LIB1 → sees 3 Org1 role assignments
        ("regular_1", status.HTTP_200_OK, 3),
        # regular_3 has LIBRARY_USER in lib:Org2:LIB2 → sees 3 Org2 role assignments
        ("regular_3", status.HTTP_200_OK, 3),
        # regular_6 has LIBRARY_AUTHOR in lib:Org3:LIB3 → sees 5 Org3 role assignments
        ("regular_6", status.HTTP_200_OK, 5),
        # regular_9 has no assignments → 403 (AnyScopePermission requires at least one relevant permission)
        ("regular_9", status.HTTP_403_FORBIDDEN, None),
    )
    @unpack
    def test_visibility_limited_to_accessible_scopes(
        self, username: str, expected_status: int, expected_count: int | None
    ):
        """Calling user only sees role assignments for scopes it has view access to.

        Users with no VIEW_LIBRARY_TEAM or COURSES_VIEW_COURSE_TEAM permission in any scope
        are rejected with 403 by AnyScopePermission.

        Expected result:
            - Staff/superuser sees all role assignments.
            - Regular users see only assignments for their accessible scopes.
            - Users with no relevant permissions get 403.
        """
        user = User.objects.get(username=username)
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, expected_status)
        if expected_count is not None:
            self.assertEqual(response.data["count"], expected_count)

    def test_unauthenticated_returns_401(self):
        """Unauthenticated requests are rejected.

        Expected result:
            - Returns 401 UNAUTHORIZED.
        """
        self.client.force_authenticate(user=None)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    # ------------------------------------------------------------------ #
    # Filter by orgs                                                     #
    # ------------------------------------------------------------------ #

    @data(
        ("Org1", 3),
        ("Org2", 3),
        ("Org3", 5),
        ("OrgX", 0),
    )
    @unpack
    def test_filter_by_orgs(self, orgs: str, expected_count: int):
        """Results are filtered to the requested orgs.

        Expected result:
            - Only role assignments in the given org(s) are returned.
        """
        response = self.client.get(self.url, {"orgs": orgs})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_filter_by_multiple_orgs(self):
        """Multiple orgs are OR-combined.

        Expected result:
            - Returns role assignments matching any of the given orgs.
        """
        # Org1 has 3 role assignments, Org2 has 3 → 6
        response = self.client.get(self.url, {"orgs": "Org1,Org2"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 6)

    # ------------------------------------------------------------------ #
    # Filter by roles                                                    #
    # ------------------------------------------------------------------ #

    @data(
        # library_admin: admin_1 (Org1), admin_3 (Org3), regular_5 (Org3) = 3
        (LIBRARY_ADMIN.external_key, 3),
        # library_user: admin_2 (Org2), regular_1..4 (Org1+Org2), regular_8 (Org3) = 6
        (LIBRARY_USER.external_key, 6),
        # library_author: regular_6 (Org3) = 1
        (LIBRARY_AUTHOR.external_key, 1),
        # library_contributor: regular_7 (Org3) = 1
        ("library_contributor", 1),
        # Non-existent role: no matches
        ("non_existent_role", 0),
    )
    @unpack
    def test_filter_by_roles(self, role_filter: str, expected_count: int):
        """Results are filtered to the requested roles.

        Expected result:
            - Only role assignments with the given role(s) are returned.
        """
        response = self.client.get(self.url, {"roles": role_filter})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_filter_by_multiple_roles(self):
        """Multiple roles are OR-combined.

        Expected result:
            - Returns role assignments matching any of the given roles.
        """
        # library_admin (3) + library_author (1) = 4
        response = self.client.get(
            self.url,
            {"roles": f"{LIBRARY_ADMIN.external_key},{LIBRARY_AUTHOR.external_key}"},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 4)

    # ------------------------------------------------------------------ #
    # Filter by scopes                                                   #
    # ------------------------------------------------------------------ #

    @data(
        ("lib:Org1:LIB1", 3),
        ("lib:Org2:LIB2", 3),
        ("lib:Org3:LIB3", 5),
        ("lib:Org99:NOLIB", 0),
    )
    @unpack
    def test_filter_by_scopes(self, scopes: str, expected_count: int):
        """Results are filtered to the requested scopes.

        Expected result:
            - Only role assignments in the given scope(s) are returned.
        """
        response = self.client.get(self.url, {"scopes": scopes})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_filter_by_multiple_scopes(self):
        """Multiple scopes are OR-combined.

        Expected result:
            - Returns role assignments matching any of the given scopes.
        """
        # Org1 (3) + Org2 (3) = 6
        response = self.client.get(self.url, {"scopes": "lib:Org1:LIB1,lib:Org2:LIB2"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 6)

    # ------------------------------------------------------------------ #
    # Search (full_name, username, email)                                #
    # ------------------------------------------------------------------ #

    @data(
        # Exact username match — admin_1 has 1 role assignment
        ("admin_1", 1),
        # Partial username match — "admin" matches admin_1, admin_2, admin_3, each with 1 role assignment = 3
        ("admin", 3),
        # Partial username match — "regular" matches regular_1..8 (8 role assignments)
        ("regular", 8),
        # Email match
        ("admin_1@example.com", 1),
        # Partial email match — all 11 users have @example.com
        ("@example.com", 11),
        # No match
        ("nonexistent", 0),
    )
    @unpack
    def test_search(self, search: str, expected_count: int):
        """Search filters by full_name, username, or email (case-insensitive).

        Expected result:
            - Returns only assignments whose user's full_name, username, or email
              contains the search term.
        """
        response = self.client.get(self.url, {"search": search})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], expected_count)

    def test_search_case_insensitive(self):
        """Search is case-insensitive.

        Expected result:
            - Uppercase and lowercase search terms return the same results.
        """
        response_lower = self.client.get(self.url, {"search": "admin_1"})
        response_upper = self.client.get(self.url, {"search": "ADMIN_1"})

        self.assertEqual(response_lower.status_code, status.HTTP_200_OK)
        self.assertEqual(response_upper.status_code, status.HTTP_200_OK)
        self.assertEqual(response_lower.data["count"], response_upper.data["count"])

    # ------------------------------------------------------------------ #
    # Sorting                                                            #
    # ------------------------------------------------------------------ #

    @data(
        ("role", "asc"),
        ("role", "desc"),
        ("org", "asc"),
        ("org", "desc"),
        ("scope", "asc"),
        ("scope", "desc"),
        ("full_name", "asc"),
        ("full_name", "desc"),
        ("username", "asc"),
        ("username", "desc"),
        ("email", "asc"),
        ("email", "desc"),
    )
    @unpack
    def test_sorting(self, sort_by: str, order: str):
        """Results can be sorted by role, org, scope, full_name, username, or email.

        Expected result:
            - Returns 200 OK.
            - Results are ordered according to the requested field and direction.
        """
        response = self.client.get(self.url, {"sort_by": sort_by, "order": order})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertGreater(len(response.data["results"]), 1)
        values = [item[sort_by] for item in response.data["results"]]
        expected = sorted(values, key=lambda v: (v or "").lower(), reverse=order == "desc")
        self.assertEqual(values, expected)

    @data(
        {"sort_by": "invalid"},
        {"sort_by": "permission_count"},
        {"order": "ascending"},
        {"order": "descending"},
    )
    def test_sorting_invalid_params(self, query_params: dict):
        """Invalid sort_by or order values return 400.

        Expected result:
            - Returns 400 BAD REQUEST.
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    # ------------------------------------------------------------------ #
    # Pagination                                                         #
    # ------------------------------------------------------------------ #

    @data(
        # Total is 11 role assignments
        ({"page": 1, "page_size": 5}, 5, True),
        ({"page": 2, "page_size": 5}, 5, True),
        ({"page": 3, "page_size": 5}, 1, False),
        ({"page": 1, "page_size": 11}, 11, False),
        ({"page": 1, "page_size": 7}, 7, True),
        ({"page": 2, "page_size": 7}, 4, False),
    )
    @unpack
    def test_pagination(self, query_params: dict, expected_page_count: int, has_next: bool):
        """Results are paginated correctly.

        Expected result:
            - Returns 200 OK.
            - Page contains the expected number of items.
            - `next` link is present only when more pages exist.
        """
        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 11)
        self.assertEqual(len(response.data["results"]), expected_page_count)
        if has_next:
            self.assertIsNotNone(response.data["next"])
        else:
            self.assertIsNone(response.data["next"])

    # ------------------------------------------------------------------ #
    # Response shape                                                     #
    # ------------------------------------------------------------------ #

    def test_response_shape(self):
        """Each result item contains the expected fields.

        Expected result:
            - Returns 200 OK.
            - Each item has is_superadmin, role, org, org_display_name, scope,
              scope_display_name, permission_count, full_name, username, and email.
        """
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        expected_fields = {
            "is_superadmin",
            "role",
            "org",
            "org_display_name",
            "scope",
            "scope_display_name",
            "permission_count",
            "full_name",
            "username",
            "email",
        }
        for item in response.data["results"]:
            self.assertEqual(set(item.keys()), expected_fields)

    def test_response_shape_role_assignment_entry(self):
        """Role assignment entries have the expected field values.

        Expected result:
            - Role assignment entries have is_superadmin=False, concrete role/org/scope
              values, a non-null permission_count, and populated user fields.
        """
        # Filter to a single scope to get predictable results
        response = self.client.get(self.url, {"scopes": "lib:Org1:LIB1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        role_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        self.assertGreater(len(role_items), 0)
        for item in role_items:
            self.assertFalse(item["is_superadmin"])
            self.assertIn("role", item)
            self.assertEqual(item["org"], "Org1")
            self.assertEqual(item["scope"], "lib:Org1:LIB1")
            self.assertIsNotNone(item["permission_count"])
            self.assertGreater(item["permission_count"], 0)
            self.assertTrue(item["username"])
            self.assertTrue(item["email"])

    # ------------------------------------------------------------------ #
    # Superadmin entries                                                #
    # ------------------------------------------------------------------ #

    def test_no_superadmin_entries_in_response(self):
        """The list endpoint never returns superadmin entries.

        staff/superuser entries are not backed by Casbin policies and do not
        pass through the standard filter logic. They are excluded from this
        endpoint entirely.

        Expected result:
            - All items in the response have is_superadmin=False.
        """
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        for item in response.data["results"]:
            self.assertFalse(item["is_superadmin"])

    def test_no_superadmin_entries_when_filtering_by_org(self):
        """No superadmin entries appear even when an org filter is active.

        Expected result:
            - No items with is_superadmin=True in the response.
        """
        response = self.client.get(self.url, {"orgs": "NonExistentOrg"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        superadmin_items = [item for item in response.data["results"] if item["is_superadmin"]]
        self.assertEqual(len(superadmin_items), 0)

    def test_no_superadmin_entries_when_filtering_by_role(self):
        """No superadmin entries appear even when a role filter is active.

        Expected result:
            - No items with is_superadmin=True in the response.
        """
        response = self.client.get(self.url, {"roles": LIBRARY_ADMIN.external_key})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        superadmin_items = [item for item in response.data["results"] if item["is_superadmin"]]
        self.assertEqual(len(superadmin_items), 0)

    def test_no_superadmin_entries_when_filtering_by_scope(self):
        """No superadmin entries appear even when a scope filter is active.

        Expected result:
            - No items with is_superadmin=True in the response.
        """
        response = self.client.get(self.url, {"scopes": "lib:Org1:LIB1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        superadmin_items = [item for item in response.data["results"] if item["is_superadmin"]]
        self.assertEqual(len(superadmin_items), 0)

    def test_superadmin_user_search_returns_only_role_assignments(self):
        """Searching for a superadmin user returns only their role assignments.

        admin_1 is staff/superuser and has one role assignment (library_admin in Org1).
        The endpoint returns role assignments only, so the search result should be 1.

        Expected result:
            - Count is 1.
            - The result belongs to admin_1.
        """
        response = self.client.get(self.url, {"search": "admin_1"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)
        usernames = {item["username"] for item in response.data["results"]}
        self.assertEqual(usernames, {"admin_1"})

    def test_unprivileged_user_gets_403(self):
        """A user with no relevant permissions is rejected by AnyScopePermission.

        Expected result:
            - Returns 403 FORBIDDEN.
        """
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    # ------------------------------------------------------------------ #
    # Combined filters                                                   #
    # ------------------------------------------------------------------ #

    def test_combined_org_and_role_filter(self):
        """Org and role filters can be combined.

        Expected result:
            - Only role assignments matching both the org and role are returned.
        """
        # library_admin in Org1 = admin_1 (1 assignment)
        response = self.client.get(
            self.url,
            {"orgs": "Org1", "roles": LIBRARY_ADMIN.external_key},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 1)

    def test_combined_scope_and_search(self):
        """Scope filter and search can be combined.

        Expected result:
            - Results are filtered by scope first, then search is applied.
        """
        # Org1 has admin_1, regular_1, regular_2 → 3 role assignments
        # Search "regular" matches regular_1, regular_2 → 2 results
        response = self.client.get(
            self.url,
            {"scopes": "lib:Org1:LIB1", "search": "regular"},
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 2)

    # ------------------------------------------------------------------ #
    # Active user filtering                                              #
    # ------------------------------------------------------------------ #

    def test_inactive_users_excluded_from_results(self):
        """Role assignments for inactive users are not included in results.

        Deactivating a user (is_active=False) should remove their role assignments
        from the response, even though the assignments still exist in the database.

        Expected result:
            - Returns 200 OK.
            - The inactive user's assignments do not appear in the results.
            - The total count decreases by the number of assignments the inactive user had.
        """
        # Baseline: admin_1 (staff) sees all 11 role assignments
        baseline_response = self.client.get(self.url)
        self.assertEqual(baseline_response.status_code, status.HTTP_200_OK)
        baseline_count = baseline_response.data["count"]

        # Deactivate regular_1, who has 1 role assignment in lib:Org1:LIB1
        inactive_user = User.objects.get(username="regular_1")
        inactive_user.is_active = False
        inactive_user.save()
        try:
            response = self.client.get(self.url)

            self.assertEqual(response.status_code, status.HTTP_200_OK)
            # regular_1 had 1 role assignment → count should drop by 1
            self.assertEqual(response.data["count"], baseline_count - 1)
            # Confirm regular_1 is not in the results
            usernames = {item["username"] for item in response.data["results"]}
            self.assertNotIn("regular_1", usernames)
        finally:
            inactive_user.is_active = True
            inactive_user.save()

    def _create_named_org1(self) -> Organization:
        """Give Org1 a display name that differs from its short name.

        This keeps the display-name tests from passing by echoing the ``org`` value back.

        Returns:
            The Org1 organization.
        """
        org, _ = Organization.objects.update_or_create(short_name="Org1", defaults={"name": "Organization One"})
        return org

    def _get_items_for_scope(self, scope: str) -> list[dict]:
        """Return the response items for the given scope, requesting it explicitly.

        Args:
            scope: The scope external key to filter by.

        Returns:
            The serialized assignments for that scope.
        """
        response = self.client.get(self.url, {"scopes": scope, "page_size": 100})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        items = response.data["results"]
        self.assertGreater(len(items), 0, f"Expected at least one assignment in {scope}")
        return items

    def test_display_names_resolved_for_libraries(self):
        """Library assignments get the learning package title and the organization name."""
        lib_scope = "lib:Org1:LIB1"
        learning_package = LearningPackage.objects.create(title="Intro to CS Library")
        ContentLibrary.objects.update_or_create(
            slug="LIB1",
            org=self._create_named_org1(),
            defaults={"locator": lib_scope, "title": "Library model title", "learning_package": learning_package},
        )

        for item in self._get_items_for_scope(lib_scope):
            self.assertEqual(item["scope_display_name"], "Intro to CS Library")
            self.assertEqual(item["org_display_name"], "Organization One")

    def test_display_names_resolved_for_courses(self):
        """Course assignments get the course overview display name and the organization name."""
        self._create_named_org1()
        CourseOverview.objects.update_or_create(
            id=COURSE_SCOPE_ORG1, defaults={"org": "Org1", "display_name": "Introduction to Computer Science"}
        )
        assign_role_to_user_in_scope("regular_1", COURSE_STAFF.external_key, COURSE_SCOPE_ORG1)

        for item in self._get_items_for_scope(COURSE_SCOPE_ORG1):
            self.assertEqual(item["scope_display_name"], "Introduction to Computer Science")
            self.assertEqual(item["org_display_name"], "Organization One")

    def test_display_names_empty_for_inactive_org(self):
        """Assignments on an inactive organization get no org display name, so the UI shows the short name."""
        org = self._create_named_org1()
        org.active = False
        org.save()

        items = self._get_items_for_scope("lib:Org1:LIB1")

        self.assertTrue(items)
        for item in items:
            self.assertEqual(item["org"], "Org1")
            self.assertEqual(item["org_display_name"], "")

    def test_display_names_empty_for_missing_resources(self):
        """A scope with no backing library or organization gets empty display names."""
        orphan_scope = "lib:GoneOrg:GONE_LIB"
        assign_role_to_user_in_scope("regular_1", LIBRARY_USER.external_key, orphan_scope)

        for item in self._get_items_for_scope(orphan_scope):
            self.assertEqual(item["scope_display_name"], "")
            self.assertEqual(item["org_display_name"], "")

    def test_display_names_org_glob_resolves_org_name_only(self):
        """An org-level glob has no scope display name but still resolves its organization."""
        self._create_named_org1()
        assign_role_to_user_in_scope("regular_1", COURSE_ADMIN.external_key, COURSE_ORG1_GLOB)

        for item in self._get_items_for_scope(COURSE_ORG1_GLOB):
            self.assertEqual(item["org"], "Org1")
            self.assertEqual(item["scope_display_name"], "")
            self.assertEqual(item["org_display_name"], "Organization One")

    def test_display_names_empty_for_platform_glob(self):
        """A platform-level glob matches no single scope or organization, so both names are empty."""
        assign_role_to_user_in_scope("regular_1", LIBRARY_ADMIN.external_key, PLATFORM_LIBRARY_GLOB)

        for item in self._get_items_for_scope(PLATFORM_LIBRARY_GLOB):
            self.assertEqual(item["org"], "*")
            self.assertEqual(item["scope_display_name"], "")
            self.assertEqual(item["org_display_name"], "")


@ddt
class TestAssignmentsAPIViewPermissions(ViewTestMixin):
    """
    Test suite for AssignmentsAPIView calling-user permission scenarios.

    This class extends the base ViewTestMixin setup with course-scope assignments
    to test cross-scope visibility rules.

    Base setup (from ViewTestMixin.setUpClass) — library scopes only:
        lib:Org1:LIB1 → admin_1 (library_admin), regular_1 (library_user), regular_2 (library_user)
        lib:Org2:LIB2 → admin_2 (library_user),  regular_3 (library_user),  regular_4 (library_user)
        lib:Org3:LIB3 → admin_3 (library_admin), regular_5 (library_admin), regular_6 (library_author),
                        regular_7 (library_contributor), regular_8 (library_user)

    Additional course-scope assignments (added in this class):
        course-v1:Org1+COURSE1+2024 → regular_9 (course_staff), regular_10 (course_auditor)

    Permission model:
        - Library scopes require VIEW_LIBRARY_TEAM to be visible.
        - Course scopes require COURSES_VIEW_COURSE_TEAM to be visible.
        - Superadmins (staff/superuser) bypass all permission checks and see everything.
        - Superadmin entries (from get_superadmin_assignments) are always included for all callers.

    Total role assignments after setup:
        11 library assignments + 2 course assignments = 13 role assignments
        + 3 superadmin entries (admin_1, admin_2, admin_3)
        = 16 total rows for a superadmin caller with no filters.
    """

    @classmethod
    def setUpClass(cls):
        """Add course-scope assignments on top of the base library assignments."""
        super().setUpClass()
        cls._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_9",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_SCOPE_ORG1,
                },
                {
                    "subject_name": "regular_10",
                    "role_name": COURSE_AUDITOR.external_key,
                    "scope_name": COURSE_SCOPE_ORG1,
                },
            ]
        )

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:assignment-list")

    def test_superadmin_sees_all_assignments(self):
        """A superadmin caller sees all role assignments across all scope types.

        admin_1 is staff/superuser and bypasses all permission checks. The list
        endpoint does not include superadmin entries, only role assignments.

        Expected result:
            - Returns 200 OK.
            - Sees all 13 role assignments (no superadmin entries).
        """
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 13)

    def test_superadmin_sees_library_and_course_assignments(self):
        """A superadmin caller sees both library and course scope assignments.

        Expected result:
            - Response includes assignments with both lib: and course-v1: scope prefixes.
        """
        response = self.client.get(self.url, {"page_size": 100})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        scopes = {item["scope"] for item in non_superadmin_items}
        lib_scopes = {s for s in scopes if s.startswith("lib:")}
        course_scopes = {s for s in scopes if s.startswith("course-v1:")}
        self.assertGreater(len(lib_scopes), 0)
        self.assertGreater(len(course_scopes), 0)

    # ------------------------------------------------------------------ #
    # No permissions at all                                              #
    # ------------------------------------------------------------------ #

    def test_user_without_any_permissions_gets_403(self):
        """A user with no role assignments at all is rejected by AnyScopePermission.

        AnyScopePermission requires the user to have at least one of
        VIEW_LIBRARY_TEAM or COURSES_VIEW_COURSE_TEAM in any scope.
        A user with no assignments has neither, so they get 403.

        Expected result:
            - Returns 403 FORBIDDEN.
        """
        no_perms_user, _ = User.objects.get_or_create(
            username="no_perms_user",
            defaults={"email": "no_perms@example.com"},
        )
        self.client.force_authenticate(user=no_perms_user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    # ------------------------------------------------------------------ #
    # Scoped permissions: courses only                                   #
    # ------------------------------------------------------------------ #

    def test_user_with_course_scope_permission_sees_course_assignments(self):
        """A user with COURSES_VIEW_COURSE_TEAM on a specific course sees those assignments.

        regular_9 has course_staff in course-v1:Org1+COURSE1+2024.
        course_staff includes COURSES_VIEW_COURSE_TEAM.

        Expected result:
            - Sees the 2 course assignments in course-v1:Org1+COURSE1+2024 (no superadmin entries).
            - Does NOT see any library assignments (no VIEW_LIBRARY_TEAM).
        """
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 2)

        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        # All non-superadmin items should be course assignments
        for item in non_superadmin_items:
            self.assertTrue(item["scope"].startswith("course-v1:"), f"Expected course scope, got {item['scope']}")

    def test_user_with_course_scope_permission_does_not_see_library_assignments(self):
        """A user with only course permissions cannot see library assignments.

        regular_9 has course_staff in course-v1:Org1+COURSE1+2024 but no library roles.

        Expected result:
            - No library-scope assignments appear in the results.
        """
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        lib_items = [item for item in non_superadmin_items if item["scope"].startswith("lib:")]
        self.assertEqual(len(lib_items), 0)

    # ------------------------------------------------------------------ #
    # Scoped permissions: libraries only                                 #
    # ------------------------------------------------------------------ #

    def test_user_with_library_scope_permission_sees_library_assignments(self):
        """A user with VIEW_LIBRARY_TEAM on a specific library sees those assignments.

        regular_1 has library_user in lib:Org1:LIB1.
        library_user includes VIEW_LIBRARY_TEAM.

        Expected result:
            - Sees the 3 library assignments in lib:Org1:LIB1 (no superadmin entries).
            - Does NOT see any course assignments (no COURSES_VIEW_COURSE_TEAM).
        """
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["count"], 3)

        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        # All non-superadmin items should be library assignments
        for item in non_superadmin_items:
            self.assertTrue(item["scope"].startswith("lib:"), f"Expected library scope, got {item['scope']}")

    def test_user_with_library_scope_permission_does_not_see_course_assignments(self):
        """A user with only library permissions cannot see course assignments.

        regular_1 has library_user in lib:Org1:LIB1 but no course roles.

        Expected result:
            - No course-scope assignments appear in the results.
        """
        user = User.objects.get(username="regular_1")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        course_items = [item for item in non_superadmin_items if item["scope"].startswith("course-v1:")]
        self.assertEqual(len(course_items), 0)

    # ------------------------------------------------------------------ #
    # Org-level permissions: courses                                     #
    # ------------------------------------------------------------------ #

    def test_user_with_org_course_permission_sees_org_course_assignments(self):
        """A user with course_staff at org level sees all course assignments in that org.

        Assign regular_10 course_staff at org-level glob course-v1:Org1+* so they
        can see all course assignments in Org1.

        Expected result:
            - Sees course assignments in Org1.
            - Does NOT see library assignments.
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_10",
                    "role_name": COURSE_STAFF.external_key,
                    "scope_name": COURSE_ORG1_GLOB,
                },
            ]
        )
        user = User.objects.get(username="regular_10")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        # All non-superadmin items should be course assignments
        for item in non_superadmin_items:
            self.assertTrue(item["scope"].startswith("course-v1:"), f"Expected course scope, got {item['scope']}")
        # Should not see any library assignments
        lib_items = [item for item in non_superadmin_items if item["scope"].startswith("lib:")]
        self.assertEqual(len(lib_items), 0)

    # ------------------------------------------------------------------ #
    # Org-level permissions: libraries                                   #
    # ------------------------------------------------------------------ #

    def test_user_with_org_library_permission_sees_org_library_assignments(self):
        """A user with library_user at org level sees all library assignments in that org.

        Assign regular_9 library_user at org-level glob lib:Org1:* so they
        can see all library assignments in Org1, in addition to their existing
        course assignments.

        Expected result:
            - Sees library assignments in Org1 + course assignments + superadmin entries.
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_9",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": "lib:Org1:*",
                },
            ]
        )
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        lib_items = [item for item in non_superadmin_items if item["scope"].startswith("lib:")]
        course_items = [item for item in non_superadmin_items if item["scope"].startswith("course-v1:")]
        # Should see library assignments in Org1 (3 assignments)
        self.assertGreater(len(lib_items), 0)
        for item in lib_items:
            self.assertEqual(item["org"], "Org1")
        # Should also see course assignments (from their existing course_staff role)
        self.assertGreater(len(course_items), 0)

    def test_user_with_org_library_permission_does_not_see_other_org_libraries(self):
        """A user with org-level library permission only sees that org's library assignments.

        Assign regular_9 library_user at org-level glob lib:Org1:* — they should
        NOT see Org2 or Org3 library assignments.

        Expected result:
            - Library assignments are limited to Org1.
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_9",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": "lib:Org1:*",
                },
            ]
        )
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        lib_items = [item for item in non_superadmin_items if item["scope"].startswith("lib:")]
        lib_orgs = {item["org"] for item in lib_items}
        self.assertEqual(lib_orgs, {"Org1"})

    # ------------------------------------------------------------------ #
    # Mixed permissions: both library and course                         #
    # ------------------------------------------------------------------ #

    def test_user_with_both_library_and_course_permissions(self):
        """A user with permissions in both library and course scopes sees both.

        Assign regular_9 library_user at lib:Org1:* (in addition to their existing
        course_staff at course-v1:Org1+COURSE1+2024).

        Expected result:
            - Sees both library and course assignments + superadmin entries.
        """
        self._assign_roles_to_users(
            [
                {
                    "subject_name": "regular_9",
                    "role_name": LIBRARY_USER.external_key,
                    "scope_name": "lib:Org1:*",
                },
            ]
        )
        user = User.objects.get(username="regular_9")
        self.client.force_authenticate(user=user)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        non_superadmin_items = [item for item in response.data["results"] if not item["is_superadmin"]]
        scope_types = {item["scope"].split(":")[0] for item in non_superadmin_items}
        self.assertIn("lib", scope_types)
        self.assertIn("course-v1", scope_types)


@ddt
class TestRoleOptionsAPIView(CustomRoleViewTestMixin):
    """
    Test suite for RoleOptionsAPIView.

    Setup summary:
        - The built-in role definitions are stored, plus a custom library role, "Library Designer".
        - regular_5 has library_admin in lib:Org3:LIB3, so it can view the library team only.
        - regular_9 has course_staff in a course, so it can view the course team only.
        - regular_10 has no assignments.
    """

    @classmethod
    def setUpClass(cls):
        """Give regular_9 a course role."""
        super().setUpClass()
        cls._assign_roles_to_users(
            [{"subject_name": "regular_9", "role_name": COURSE_STAFF.external_key, "scope_name": COURSE_SCOPE_ORG1}]
        )

    @classmethod
    def setUpTestData(cls):
        """Create a custom library role."""
        super().setUpTestData()
        api.create_custom_role("Library Designer", "", "lib", [VIEW_LIBRARY.identifier])

    def setUp(self):
        """Set up test fixtures."""
        super().setUp()
        self.url = reverse("openedx_authz:role-option-list")

    def _get_all(self, query_params: dict) -> list[dict]:
        """Return the results of every page of the endpoint, in order."""
        results = []
        page = 1
        while True:
            response = self.client.get(self.url, {**query_params, "page": page, "page_size": 3})
            self.assertEqual(response.status_code, status.HTTP_200_OK)
            results.extend(response.data["results"])
            if not response.data["next"]:
                return results
            page += 1

    @staticmethod
    def _expected(scope_types: list[str]) -> list[dict]:
        """Return the role options of the scope types, ordered as the endpoint orders them."""
        return sorted(api.get_role_options(scope_types), key=lambda role: (role["display_name"].lower(), role["role"]))

    @data(
        ("admin_1", ["course-v1", "lib"]),
        ("regular_5", ["lib"]),
        ("regular_9", ["course-v1"]),
    )
    @unpack
    def test_defaults_to_the_scope_types_the_user_can_view(self, username: str, scope_types: list[str]):
        """Without ``scope_types``, the endpoint lists the roles of the scope types the user can view.

        Expected result:
            - Returns every role of those scope types, across pages, ordered by display name
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        self.assertEqual(self._get_all({}), self._expected(scope_types))

    @data(["lib"], ["course-v1"], ["course-v1", "lib"])
    def test_requested_scope_types_list_the_role_catalog_roles(self, scope_types: list[str]):
        """The endpoint lists the roles the role catalog lists in the requested scope types.

        Expected result:
            - Returns the same role identifiers as ``get_role_catalog``, with the custom role in ``lib``
        """
        results = self._get_all({"scope_types": ",".join(scope_types)})

        self.assertEqual(
            sorted(role["role"] for role in results),
            sorted(role["role"] for role in api.get_role_catalog(scope_types)),
        )
        self.assertEqual("Library Designer" in [role["display_name"] for role in results], "lib" in scope_types)

    def test_response_shape(self):
        """Each result has only the fields needed to pick a role.

        Expected result:
            - Returns role, display_name, definition_kind and scope_types
        """
        response = self.client.get(self.url, {"scope_types": "lib", "search": "library designer"})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        (role,) = response.data["results"]
        self.assertEqual(
            role,
            {
                "role": role["role"],
                "display_name": "Library Designer",
                "definition_kind": "user_defined",
                "scope_types": ["lib"],
            },
        )

    @data(
        ("designer", ["Library Designer"]),
        ("  DESIGNER ", ["Library Designer"]),
        ("nonexistent", []),
    )
    @unpack
    def test_search_matches_the_display_name_ignoring_case(self, search: str, expected_names: list[str]):
        """``search`` keeps the roles whose display name contains it, ignoring case and surrounding spaces.

        Expected result:
            - Returns only the matching roles
        """
        response = self.client.get(self.url, {"scope_types": "lib", "search": search})

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual([role["display_name"] for role in response.data["results"]], expected_names)

    @data(
        # Unauthenticated
        (None, None, status.HTTP_401_UNAUTHORIZED),
        # Staff and superusers can view every scope type
        ("admin_1", None, status.HTTP_200_OK),
        ("admin_1", "course-v1,lib", status.HTTP_200_OK),
        # Library team viewers can only request libraries
        ("regular_5", None, status.HTTP_200_OK),
        ("regular_5", "", status.HTTP_200_OK),
        ("regular_5", "lib", status.HTTP_200_OK),
        ("regular_5", "course-v1", status.HTTP_403_FORBIDDEN),
        ("regular_5", "course-v1,lib", status.HTTP_403_FORBIDDEN),
        # Course team viewers can only request courses
        ("regular_9", None, status.HTTP_200_OK),
        ("regular_9", "course-v1", status.HTTP_200_OK),
        ("regular_9", "lib", status.HTTP_403_FORBIDDEN),
        # Users who can view no team are denied
        ("regular_10", None, status.HTTP_403_FORBIDDEN),
        ("regular_10", "lib", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_permissions(self, username: str | None, scope_types: str | None, status_code: int):
        """The user needs the view team permission of each requested scope type, or of any when none is requested.

        An empty ``scope_types`` counts as none requested.

        Expected result:
            - Returns the expected status code
        """
        self.client.force_authenticate(user=User.objects.filter(username=username).first())
        query_params = {} if scope_types is None else {"scope_types": scope_types}

        response = self.client.get(self.url, query_params)

        self.assertEqual(response.status_code, status_code)

    def test_search_ignores_unicode_case_and_composition(self):
        """``search`` matches "Straße" for "STRASSE", and a composed accent for a decomposed one.

        Expected result:
            - Both searches return the custom role
        """
        api.create_custom_role("Straße Éditeur", "", "lib", [VIEW_LIBRARY.identifier])

        for search in ("STRASSE", "E\u0301DITEUR"):
            with self.subTest(search=search):
                response = self.client.get(self.url, {"scope_types": "lib", "search": search})

                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertEqual([role["display_name"] for role in response.data["results"]], ["Straße Éditeur"])

    def test_default_scope_types_are_looked_up_once_per_request(self):
        """Without ``scope_types``, the permission check and the view share one lookup per scope type.

        Expected result:
            - Checks the view team permission once for each supported scope type
        """
        self.client.force_authenticate(user=User.objects.get(username="regular_5"))

        with patch.object(
            api, "get_scopes_for_user_and_permission", wraps=api.get_scopes_for_user_and_permission
        ) as mock_lookup:
            response = self.client.get(self.url)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(mock_lookup.call_count, 2)

    @data(
        ("admin_1", status.HTTP_400_BAD_REQUEST),
        ("regular_5", status.HTTP_403_FORBIDDEN),
    )
    @unpack
    def test_unsupported_scope_types(self, username: str, status_code: int):
        """An unsupported ``scope_types`` is a 400 for privileged users and denied for other users.

        Expected result:
            - Returns the expected status code for every unsupported value
        """
        self.client.force_authenticate(user=User.objects.get(username=username))

        for scope_types in ("global", "library", "lib,global", "lib,"):
            with self.subTest(scope_types=scope_types):
                response = self.client.get(self.url, {"scope_types": scope_types})

                self.assertEqual(response.status_code, status_code)
