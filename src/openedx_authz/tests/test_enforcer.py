"""Test cases for enforcer policy loading strategies.

This test suite verifies the functionality of policy loading mechanisms
including filtered loading, scope-based loading, and lifecycle management
that would be used in production environments.
"""

import threading
import time
from unittest import mock
from uuid import uuid4

from casbin import SyncedEnforcer
from casbin_adapter.models import CasbinRule
from ddt import data as ddt_data
from ddt import ddt
from django.conf import settings
from django.db import OperationalError, ProgrammingError, connections
from django.test import TestCase, TransactionTestCase, override_settings

from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.engine.filter import Filter
from openedx_authz.models.engine import PolicyCacheControl
from openedx_authz.tests.test_utils import (
    AuthzEnforcerTestMixin,
    make_action_key,
    make_role_key,
    make_scope_key,
    make_user_key,
    seed_static_authorization_policies,
)


class PolicyLoadingTestSetupMixin(TestCase):
    """Mixin providing policy loading test utilities."""

    def _count_schema_policies(self, scope_pattern: str = None, role: str = None):
        """Count schema policies matching the given criteria.

        This provides a dynamic way to get expected policy counts without
        hardcoding values that might change as the schema evolves.

        Args:
            scope_pattern: Scope pattern to match (e.g., 'lib^*')
            role: Role to match (e.g., 'role^library_admin')

        Returns:
            int: Number of matching policies
        """
        return sum(
            1
            for policy in self.schema_policies
            if (not role or policy[0] == role) and (not scope_pattern or policy[2] == scope_pattern)
        )

    def _seed_database_with_policies(self):
        """Seed the database with policies from the authorization schema.

        This simulates the one-time database seeding that would happen
        during application deployment, separate from runtime policy loading.
        """
        # Always start with completely clean state
        global_enforcer = AuthzEnforcer.get_enforcer()
        global_enforcer.clear_policy()

        self.schema_policies = seed_static_authorization_policies(global_enforcer)
        # Ensure enforcer memory is clean for test isolation
        global_enforcer.clear_policy()

    def _load_policies_for_scope(self, scope: str = None):
        """Load policies for a specific scope using load_filtered_policy.

        This simulates the real-world scenario where the application
        loads only relevant policies based on the current context.

        Args:
            scope: The scope to load policies for (e.g., 'lib^*' for all libraries).
                  If None, loads all policies using load_policy().
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        if scope is None:
            global_enforcer.load_policy()
        else:
            policy_filter = Filter(v2=[scope])
            global_enforcer.load_filtered_policy(policy_filter)

    def _load_policies_for_user_context(self, scopes: list[str] = None):
        """Load policies relevant to a user's context like accessible scopes.

        Args:
            scopes: List of scopes the user is operating in.
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        global_enforcer.clear_policy()

        if scopes:
            scope_filter = Filter(v2=scopes)
            global_enforcer.load_filtered_policy(scope_filter)
        else:
            global_enforcer.load_policy()

    def _load_policies_for_role_management(self, role_name: str = None):
        """Load policies needed for role management operations.

        This simulates loading policies when performing role management
        operations like assigning roles, checking permissions, etc.

        Args:
            role_name: Specific role to load policies for, if any.
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        global_enforcer.clear_policy()

        if role_name:
            role_filter = Filter(v0=[role_name])
            global_enforcer.load_filtered_policy(role_filter)
        else:
            role_filter = Filter(ptype=["p"])
            global_enforcer.load_filtered_policy(role_filter)

    def _add_test_policies_for_multiple_scopes(self):
        """Add test policies for different scopes to demonstrate filtering.

        This adds course and organization policies in addition to existing
        library policies to create a realistic multi-scope environment.
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        test_policies = [
            # Course policies
            ["role^course_instructor", "act^edit_course", "course-v1^*", "allow"],
            ["role^course_instructor", "act^grade_students", "course-v1^*", "allow"],
            ["role^course_ta", "act^view_course", "course-v1^*", "allow"],
            ["role^course_ta", "act^grade_assignments", "course-v1^*", "allow"],
            ["role^course_student", "act^view_course", "course-v1^*", "allow"],
            ["role^course_student", "act^submit_assignment", "course-v1^*", "allow"],
            # Organization policies
            ["role^org_admin", "act^manage_org", "org^*", "allow"],
            ["role^org_admin", "act^create_courses", "org^*", "allow"],
            ["role^org_member", "act^view_org", "org^*", "allow"],
        ]

        for policy in test_policies:
            global_enforcer.add_policy(*policy)


@ddt
class TestPolicyLoadingStrategies(PolicyLoadingTestSetupMixin):
    """Test cases demonstrating realistic policy loading strategies.

    These tests demonstrate how policy loading would work in real-world scenarios,
    including scope-based loading, user-context loading, and role-specific loading.
    Static role-permission policies come from the authorization schema.
    """

    LIBRARY_ROLES = [
        "role^library_user",
        "role^library_admin",
        "role^library_author",
        "role^library_contributor",
    ]

    def setUp(self):
        """Set up test environment without auto-loading policies."""
        super().setUp()
        self._seed_database_with_policies()

    def tearDown(self):
        """Clean up after each test to ensure isolation."""
        AuthzEnforcer.get_enforcer().clear_policy()
        super().tearDown()

    @ddt_data(
        "lib^*",  # Library policies from the authorization schema
        "course^*",  # No course policies in basic setup
        "org^*",  # No org policies in basic setup
    )
    def test_scope_based_policy_loading(self, scope):
        """Test loading policies for specific scopes.

        This demonstrates how an application would load only policies
        relevant to the current scope when user navigates to a section.

        Expected result:
            - Enforcer starts empty
            - Only scope-relevant policies are loaded
            - Policy count matches expected for scope
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        expected_policy_count = self._count_schema_policies(scope_pattern=scope)
        initial_policy_count = len(global_enforcer.get_policy())

        self._load_policies_for_scope(scope)
        loaded_policies = global_enforcer.get_policy()

        self.assertEqual(initial_policy_count, 0)
        self.assertEqual(len(loaded_policies), expected_policy_count)

        if expected_policy_count > 0:
            scope_prefix = scope.replace("*", "")
            for policy in loaded_policies:
                self.assertTrue(policy[2].startswith(scope_prefix))

    @ddt_data(
        ["lib^*"],
        ["lib^*", "course^*"],
        ["org^*"],
    )
    def test_user_context_policy_loading(self, user_scopes):
        """Test loading policies based on user context.

        This demonstrates loading policies when a user logs in or
        changes context switching between accessible resources.

        Expected result:
            - Enforcer starts empty
            - Policies are loaded for user's scopes
            - Policy count is reasonable for context
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        initial_policy_count = len(global_enforcer.get_policy())

        self._load_policies_for_user_context(user_scopes)
        loaded_policies = global_enforcer.get_policy()

        self.assertEqual(initial_policy_count, 0)
        self.assertGreaterEqual(len(loaded_policies), 0)

    @ddt_data(*LIBRARY_ROLES)
    def test_role_specific_policy_loading(self, role_name):
        """Test loading policies for specific role management operations.

        This demonstrates loading policies when performing administrative
        operations like role assignment or permission checking.

        Expected result:
            - Enforcer starts empty
            - Role-specific policies are loaded
            - Loaded policies contain expected role
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        initial_policy_count = len(global_enforcer.get_policy())

        self._load_policies_for_role_management(role_name)
        loaded_policies = global_enforcer.get_policy()

        self.assertEqual(initial_policy_count, 0)
        self.assertGreater(len(loaded_policies), 0)

        role_found = any(role_name in str(policy) for policy in loaded_policies)
        self.assertTrue(role_found)

    def test_policy_loading_lifecycle(self):
        """Test the complete policy loading lifecycle.

        This demonstrates a realistic sequence of policy loading operations
        that might occur during application runtime.

        Expected result:
            - Each loading stage produces expected policy counts
            - Policy counts change appropriately between stages
            - No policies exist at startup
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        startup_policy_count = len(global_enforcer.get_policy())

        self.assertEqual(startup_policy_count, 0)

        self._load_policies_for_scope("lib^*")
        library_policy_count = len(global_enforcer.get_policy())

        self.assertGreater(library_policy_count, 0)

        self._load_policies_for_role_management("role^library_admin")
        admin_policy_count = len(global_enforcer.get_policy())

        self.assertLessEqual(admin_policy_count, library_policy_count)

        self._load_policies_for_user_context(["lib^*"])
        user_policy_count = len(global_enforcer.get_policy())

        self.assertEqual(user_policy_count, library_policy_count)

    def test_empty_enforcer_behavior(self):
        """Test behavior when no policies are loaded.

        This demonstrates what happens when the enforcer has no policies,
        which is the default state in production before explicit loading.

        Expected result:
            - Enforcer starts empty
            - Policy queries return empty results
            - No enforcement decisions are possible
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        initial_policy_count = len(global_enforcer.get_policy())
        all_policies = global_enforcer.get_policy()
        all_grouping_policies = global_enforcer.get_grouping_policy()

        self.assertEqual(initial_policy_count, 0)
        self.assertEqual(len(all_policies), 0)
        self.assertEqual(len(all_grouping_policies), 0)

    @ddt_data(
        Filter(v2=["lib^*"]),  # Load all library policies
        Filter(v2=["course^*"]),  # Load all course policies
        Filter(v2=["org^*"]),  # Load all organization policies
        Filter(v2=["lib^*", "course^*"]),  # Load library and course policies
        Filter(v0=["role^library_user"]),  # Load policies for specific role
        Filter(ptype=["p"]),  # Load all 'p' type policies
    )
    def test_filtered_policy_loading_variations(self, policy_filter):
        """Test various filtered policy loading scenarios.

        This demonstrates different filtering strategies that can be used
        to load specific subsets of policies based on application needs.

        Expected result:
            - Enforcer starts empty
            - Filtered loading works without errors
            - Appropriate policies are loaded based on filter
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        initial_policy_count = len(global_enforcer.get_policy())

        global_enforcer.clear_policy()
        global_enforcer.load_filtered_policy(policy_filter)

        loaded_policies = global_enforcer.get_policy()

        self.assertEqual(initial_policy_count, 0)
        self.assertGreaterEqual(len(loaded_policies), 0)

    def test_policy_clear_and_reload(self):
        """Test clearing and reloading policies maintains consistency.

        Expected result:
            - Cleared enforcer has no policies
            - Reloading produces same count as initial load
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        self._load_policies_for_scope("lib^*")
        initial_load_count = len(global_enforcer.get_policy())

        self.assertGreater(initial_load_count, 0)

        global_enforcer.clear_policy()
        cleared_count = len(global_enforcer.get_policy())

        self.assertEqual(cleared_count, 0)

        self._load_policies_for_scope("lib^*")
        reloaded_count = len(global_enforcer.get_policy())

        self.assertEqual(reloaded_count, initial_load_count)

    @ddt_data(*LIBRARY_ROLES)
    def test_filtered_loading_by_role(self, role_name):
        """Test loading policies filtered by specific role.

        Expected result:
            - Filtered count matches policies in file for that role
            - All loaded policies contain the specified role
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        expected_count = self._count_schema_policies(role=role_name)

        self._load_policies_for_role_management(role_name)
        loaded_policies = global_enforcer.get_policy()

        self.assertEqual(len(loaded_policies), expected_count)

        for policy in loaded_policies:
            self.assertIn(role_name, str(policy))

    def test_multi_scope_filtering(self):
        """Test filtering across multiple scopes.

        Expected result:
            - Combined scope filter loads sum of individual scopes
            - Total load equals sum of all scope policies
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        lib_scope = "lib^*"
        course_scope = "course-v1^*"
        org_scope = "org^*"

        expected_lib_count = self._count_schema_policies(scope_pattern=lib_scope)
        expected_course_count = self._count_schema_policies(scope_pattern=course_scope)
        self._add_test_policies_for_multiple_scopes()
        # The previous function added 6 custom policies for courses, add to expected
        expected_course_count += 6

        self._load_policies_for_scope(lib_scope)
        lib_count = len(global_enforcer.get_policy())

        self._load_policies_for_scope(course_scope)
        course_count = len(global_enforcer.get_policy())

        self._load_policies_for_scope(org_scope)
        org_count = len(global_enforcer.get_policy())

        self.assertEqual(lib_count, expected_lib_count)
        self.assertEqual(course_count, expected_course_count)
        self.assertEqual(org_count, 3)

        global_enforcer.clear_policy()
        combined_filter = Filter(v2=[lib_scope, course_scope])
        global_enforcer.load_filtered_policy(combined_filter)
        combined_count = len(global_enforcer.get_policy())

        self.assertEqual(combined_count, lib_count + course_count)

        global_enforcer.load_policy()
        total_count = len(global_enforcer.get_policy())

        self.assertEqual(total_count, lib_count + course_count + org_count)


class TestAutoLoadPolicy(AuthzEnforcerTestMixin, TransactionTestCase):
    """Test cases for auto-load policy functionality.

    Uses TransactionTestCase to avoid database locking issues with SQLite
    when testing concurrent access patterns.
    """

    def setUp(self):
        """Set up test environment."""
        super().setUp()
        AuthzEnforcer._enforcer = None  # pylint: disable=protected-access

    def _seed_database_with_policies(self):
        """Seed the database with policies from the authorization schema."""
        global_enforcer = AuthzEnforcer.get_enforcer()
        with self.pause_authz_auto_load(global_enforcer):
            global_enforcer.clear_policy()
            seed_static_authorization_policies(global_enforcer)
            global_enforcer.clear_policy()

    def _wait_for_auto_load(self) -> None:
        """Wait for one auto-load cycle plus a small buffer.

        This uses the configured interval plus a buffer to ensure
        the auto-load has completed.
        """
        interval = settings.CASBIN_AUTO_LOAD_POLICY_INTERVAL
        # Add 50% buffer to ensure auto-load completes
        time.sleep(interval * 1.5)

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0.5)
    def test_auto_load_policy_detects_changes(self):
        """Test that policy changes are automatically detected without manual reload.

        This test verifies that the SyncedEnforcer's auto-load functionality
        works correctly by:
        1. Setting a short auto-load interval (0.5 seconds)
        2. Seeding the database with policies
        3. Waiting for auto-load to populate the enforcer
        4. Adding a new policy via add_policy() (auto-saved to DB)
        5. Waiting for auto-load to detect and load the change
        6. Adding a role assignment via add_role_for_user_in_domain()
        7. Verifying both changes appear without manual reload

        Expected result:
            - Seeded policies are automatically loaded from database
            - New policies added via add_policy() appear after auto-load interval
            - Role assignments added via add_role_for_user_in_domain() appear after auto-load interval
            - No explicit load_policy() calls are needed
        """
        global_enforcer = AuthzEnforcer.get_enforcer()
        self._seed_database_with_policies()

        # Initial policy count should be 0
        initial_policy_count = len(global_enforcer.get_policy())
        self.assertEqual(initial_policy_count, 0)
        self._wait_for_auto_load()

        # After auto-load, the default policies should be loaded
        policies_after_auto_load = global_enforcer.get_policy()
        self.assertGreater(len(policies_after_auto_load), initial_policy_count)

        # Add a new policy
        new_policy = [
            make_role_key("fake_role"),
            make_action_key("fake_action"),
            make_scope_key("lib", "*"),
            "allow",
        ]
        global_enforcer.add_policy(*new_policy)
        self._wait_for_auto_load()

        # After auto-load, the new policy should be loaded
        policies_after_auto_load = global_enforcer.get_policy()
        self.assertIn(new_policy, policies_after_auto_load)

        # Add a new role assignment
        new_assignment = [
            make_user_key("fake_user"),
            make_role_key("fake_role"),
            make_scope_key("lib", "lib:FakeOrg:FAKELIB"),
        ]
        global_enforcer.add_role_for_user_in_domain(*new_assignment)
        self._wait_for_auto_load()

        # After auto-load, the new role assignment should be loaded
        policies_after_auto_load = global_enforcer.get_grouping_policy()
        self.assertIn(new_assignment, policies_after_auto_load)

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_auto_load_disabled(self):
        """Test that auto-load can be disabled while auto-save remains enabled.

        This test verifies that when CASBIN_AUTO_LOAD_POLICY_INTERVAL is 0,
        the enforcer does NOT automatically load policies, but auto-save
        works normally for manual operations.

        Expected result:
            - Policies remain empty initially (no auto-load)
            - Policies can be seeded to database (auto-save works)
            - Manual load_policy() loads policies from database
        """
        global_enforcer = AuthzEnforcer.get_enforcer()

        initial_policy_count = len(global_enforcer.get_policy())
        self.assertEqual(initial_policy_count, 0)

        with self.assertNumQueries(0):
            time.sleep(1.0)
            policies_after_wait = global_enforcer.get_policy()
            self.assertEqual(len(policies_after_wait), 0)

        self._seed_database_with_policies()

        with self.assertNumQueries(1):
            time.sleep(1.0)
            global_enforcer.load_policy()
            policies_after_manual_load = global_enforcer.get_policy()
            self.assertGreater(len(policies_after_manual_load), 0)


class TestEnforcerPolicyCacheBehavior(TransactionTestCase):
    """Test cases for enforcer policy cache behavior.

    These tests verify that the policy cache logic works correctly,
    ensuring that policies are reloaded only when needed.
    """

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_load_policy_if_needed_initializes_cache_version(self):
        """Test that load_policy_if_needed initializes cache version on first call.

        Expected result:
            - On first call, cache invalidation model is initialized
            - Policy is loaded since last load version is None
        """

        AuthzEnforcer._last_policy_loaded_version = None  # pylint: disable=protected-access
        # get_enforcer calls load_policy_if_needed internally
        AuthzEnforcer.get_enforcer()

        cached_version = PolicyCacheControl.get_version()
        self.assertIsNotNone(cached_version)
        self.assertIsNotNone(AuthzEnforcer._last_policy_loaded_version)  # pylint: disable=protected-access
        self.assertEqual(
            AuthzEnforcer._last_policy_loaded_version,  # pylint: disable=protected-access
            cached_version,
        )

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_load_policy_if_needed_loads_when_stale(self):
        """Test that load_policy_if_needed reloads policy when stale.

        Expected result:
            - If policy is stale, it is reloaded
            - _last_policy_loaded_version is updated with new version
        """

        stale_version = uuid4()
        current_version = uuid4()

        # Set last loaded version to stale value
        AuthzEnforcer._last_policy_loaded_version = stale_version  # pylint: disable=protected-access
        # Set last cache invalidation current version
        PolicyCacheControl.set_version(current_version)

        # get_enforcer calls load_policy_if_needed internally
        AuthzEnforcer.get_enforcer()

        self.assertIsNotNone(AuthzEnforcer._last_policy_loaded_version)  # pylint: disable=protected-access
        self.assertEqual(
            AuthzEnforcer._last_policy_loaded_version,  # pylint: disable=protected-access
            current_version,
        )

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_load_policy_if_needed_doesnt_reload_when_not_stale(self):
        """Test that load_policy_if_needed does not reload policy when not stale.

        Expected result:
            - If policy is not stale, it is not reloaded
            - _last_policy_loaded_version remains unchanged
        """

        current_version = uuid4()

        # Set last loaded version to current version
        AuthzEnforcer._last_policy_loaded_version = current_version  # pylint: disable=protected-access
        # Set last cache invalidation to same version
        PolicyCacheControl.set_version(current_version)

        # get_enforcer calls load_policy_if_needed internally
        AuthzEnforcer.get_enforcer()

        self.assertEqual(
            AuthzEnforcer._last_policy_loaded_version,  # pylint: disable=protected-access
            current_version,
        )

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_invalidate_policy_cache(self):
        """Test that invalidate_policy_cache updates the cache invalidation model.

        Expected result:
            - Cache invalidation key is updated to a new version
        """

        AuthzEnforcer._last_policy_loaded_version = uuid4()  # pylint: disable=protected-access
        old_cache_value = uuid4()
        PolicyCacheControl.set_version(old_cache_value)

        AuthzEnforcer.invalidate_policy_cache()

        new_cache_value = PolicyCacheControl.get_version()
        self.assertIsNotNone(new_cache_value)
        self.assertNotEqual(new_cache_value, old_cache_value)


@ddt
class TestPolicyReloadError(AuthzEnforcerTestMixin, TestCase):
    """Test that a failed reload keeps the loaded policy."""

    @ddt_data(OperationalError, ProgrammingError)
    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_db_error_keeps_policy_and_retries(self, error_class):
        """A database error during reload propagates, keeps the policy, and the next call reloads."""
        user = make_user_key("fake_user")
        action = make_action_key("fake_action")
        scope = make_scope_key("lib", "lib:FakeOrg:FAKELIB")
        enforcer = AuthzEnforcer.get_enforcer()
        enforcer.add_policy(make_role_key("fake_role"), action, make_scope_key("lib", "*"), "allow")
        enforcer.add_role_for_user_in_domain(user, make_role_key("fake_role"), scope)
        version = AuthzEnforcer._last_policy_loaded_version  # pylint: disable=protected-access
        AuthzEnforcer.invalidate_policy_cache()

        with mock.patch.object(CasbinRule.objects, "using", side_effect=error_class):
            with self.assertRaises(error_class):
                AuthzEnforcer.get_enforcer()

        self.assertTrue(enforcer.enforce(user, action, scope))
        self.assertEqual(AuthzEnforcer._last_policy_loaded_version, version)  # pylint: disable=protected-access
        self.assertTrue(AuthzEnforcer.get_enforcer().enforce(user, action, scope))
        self.assertEqual(AuthzEnforcer._last_policy_loaded_version, PolicyCacheControl.get_version())  # pylint: disable=protected-access


class TestEnforcerConcurrentInitialization(AuthzEnforcerTestMixin, TransactionTestCase):
    """Regression tests for concurrent first access to the singleton (openedx-authz#671).

    Uses TransactionTestCase so worker threads read committed policy rows
    through their own database connections.
    """

    THREAD_COUNT = 4

    def _seed_and_reset(self) -> None:
        """Store the static policies in the database, then drop the singleton."""
        enforcer = AuthzEnforcer.get_enforcer()
        seed_static_authorization_policies(enforcer)
        self._reset_authz_enforcer()

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_concurrent_first_access_shares_one_loaded_enforcer(self):
        """Concurrent first callers build the enforcer once and all see a loaded policy.

        Building is slowed down so every thread reaches the singleton check while
        the first build is still in progress, the window in which an unguarded
        singleton is replaced by a second, never-loaded enforcer.

        Expected result:
            - The enforcer is built exactly once
            - Every thread receives the same enforcer instance
            - That enforcer holds the stored policy (not an empty one)
        """
        self._seed_and_reset()

        real_initialize = AuthzEnforcer._initialize_enforcer  # pylint: disable=protected-access

        def slow_initialize():
            enforcer = real_initialize()
            time.sleep(0.2)
            return enforcer

        barrier = threading.Barrier(self.THREAD_COUNT)
        results: list = []
        errors: list[BaseException] = []
        results_lock = threading.Lock()

        def worker():
            try:
                barrier.wait(timeout=10)
                enforcer = AuthzEnforcer.get_enforcer()
                with results_lock:
                    results.append(enforcer)
            except BaseException as exc:
                with results_lock:
                    errors.append(exc)
            finally:
                connections.close_all()

        with mock.patch.object(AuthzEnforcer, "_initialize_enforcer", side_effect=slow_initialize) as spy:
            threads = [threading.Thread(target=worker) for _ in range(self.THREAD_COUNT)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)

        self.assertFalse(any(thread.is_alive() for thread in threads), "A worker thread did not finish")
        self.assertEqual(errors, [])
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(len(results), self.THREAD_COUNT)
        self.assertTrue(all(enforcer is results[0] for enforcer in results))
        self.assertIs(AuthzEnforcer._enforcer, results[0])  # pylint: disable=protected-access
        self.assertGreater(len(AuthzEnforcer._enforcer.get_policy()), 0)  # pylint: disable=protected-access

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_instantiation_returns_loaded_enforcer(self):
        """``AuthzEnforcer()`` returns the singleton with its policy already loaded.

        Expected result:
            - The returned enforcer is the singleton
            - Its policy is loaded and the loaded version matches the stored one
        """
        self._seed_and_reset()

        enforcer = AuthzEnforcer()

        self.assertIs(enforcer, AuthzEnforcer._enforcer)  # pylint: disable=protected-access
        # __new__ returns the SyncedEnforcer, which pylint can't infer.
        self.assertGreater(len(enforcer.get_policy()), 0)  # pylint: disable=no-member
        self.assertEqual(
            AuthzEnforcer._last_policy_loaded_version,  # pylint: disable=protected-access
            PolicyCacheControl.get_version(),
        )

    def _assert_loaded_singleton(self) -> None:
        """Assert the singleton exists, holds the stored policy, and recorded the stored version."""
        self.assertIsNotNone(AuthzEnforcer._enforcer)  # pylint: disable=protected-access
        self.assertGreater(len(AuthzEnforcer._enforcer.get_policy()), 0)  # pylint: disable=protected-access
        self.assertEqual(
            AuthzEnforcer._last_policy_loaded_version,  # pylint: disable=protected-access
            PolicyCacheControl.get_version(),
        )

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_failed_first_load_publishes_nothing_and_retries(self):
        """A first load that raises leaves no singleton, releases the lock, and the next call succeeds.

        Expected result:
            - The load error reaches the caller
            - No enforcer or loaded version is recorded and the lock is free
            - The next ``get_enforcer()`` returns a loaded enforcer
        """
        self._seed_and_reset()

        with mock.patch.object(SyncedEnforcer, "load_policy", side_effect=RuntimeError("load failed")):
            with self.assertRaisesRegex(RuntimeError, "load failed"):
                AuthzEnforcer.get_enforcer()

        self.assertIsNone(AuthzEnforcer._enforcer)  # pylint: disable=protected-access
        self.assertIsNone(AuthzEnforcer._last_policy_loaded_version)  # pylint: disable=protected-access
        self.assertFalse(AuthzEnforcer._init_lock.locked())  # pylint: disable=protected-access

        enforcer = AuthzEnforcer.get_enforcer()

        self.assertIs(enforcer, AuthzEnforcer._enforcer)  # pylint: disable=protected-access
        self._assert_loaded_singleton()

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_load_policy_if_needed_creates_loaded_enforcer(self):
        """``load_policy_if_needed()`` called first creates and loads the singleton.

        Expected result:
            - No error, and the singleton holds the stored policy and version
        """
        self._seed_and_reset()

        AuthzEnforcer.load_policy_if_needed()

        self._assert_loaded_singleton()

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_configure_enforcer_auto_save_creates_loaded_enforcer(self):
        """``configure_enforcer_auto_save()`` called first creates the singleton, then applies the setting.

        Expected result:
            - No error, the singleton holds the stored policy, and auto-save is on
        """
        self._seed_and_reset()

        AuthzEnforcer.configure_enforcer_auto_save(True)

        self._assert_loaded_singleton()
        self.assertTrue(AuthzEnforcer.is_auto_save_enabled())

    @override_settings(CASBIN_AUTO_LOAD_POLICY_INTERVAL=0)
    def test_configure_enforcer_auto_loading_creates_loaded_enforcer(self):
        """``configure_enforcer_auto_loading()`` called first creates the singleton, then starts auto-load.

        Starting the loader is mocked so no background thread outlives the test.

        Expected result:
            - No error, the singleton holds the stored policy
            - Auto-load is started on it with the given interval
        """
        self._seed_and_reset()

        with mock.patch.object(SyncedEnforcer, "start_auto_load_policy") as start:
            AuthzEnforcer.configure_enforcer_auto_loading(30)

        self._assert_loaded_singleton()
        start.assert_called_once_with(30)
