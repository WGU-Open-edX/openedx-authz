"""Tests for the authz exception types and the backend-error wrapper."""

from unittest.mock import patch

from ddt import data, ddt
from django.db import DatabaseError, OperationalError
from django.test import SimpleTestCase, TestCase

from openedx_authz import api
from openedx_authz.api.data import CourseOverviewData, ScopeData
from openedx_authz.api.exceptions import CustomRoleError, RoleNotFoundError
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.engine.schema.discovery import SchemaDiscoveryError
from openedx_authz.engine.schema.exceptions import SchemaError
from openedx_authz.engine.schema.translation import SchemaTranslationExtractionError
from openedx_authz.engine.utils import migrate_legacy_course_roles_to_authz
from openedx_authz.exceptions import (
    AuthzBackendError,
    AuthzError,
    AuthzValidationError,
    raise_backend_errors_as_authz_errors,
)


@ddt
class TestExceptionHierarchy(SimpleTestCase):
    """The new types sit under AuthzError and keep the built-in types they replaced."""

    def test_validation_error_is_still_a_value_error(self):
        """Existing ``except ValueError`` clauses keep catching validation errors."""
        self.assertTrue(issubclass(AuthzValidationError, AuthzError))
        self.assertTrue(issubclass(AuthzValidationError, ValueError))

    def test_backend_error_is_still_a_database_error(self):
        """Existing ``except DatabaseError`` clauses keep catching backend errors."""
        self.assertTrue(issubclass(AuthzBackendError, AuthzError))
        self.assertTrue(issubclass(AuthzBackendError, DatabaseError))

    @data(
        RoleNotFoundError,
        CustomRoleError,
        SchemaError,
        SchemaDiscoveryError,
        SchemaTranslationExtractionError,
    )
    def test_existing_errors_are_authz_errors(self, error_class):
        """Every error family the library already had now shares the AuthzError base."""
        self.assertTrue(issubclass(error_class, AuthzError))

    @data("AuthzError", "AuthzBackendError", "AuthzValidationError")
    def test_base_types_are_exported_from_public_api(self, name):
        """Callers can import the base types from ``openedx_authz.api``."""
        self.assertTrue(hasattr(api, name))


@ddt
class TestValidationErrors(SimpleTestCase):
    """Malformed keys raise AuthzValidationError."""

    @data(
        {"external_key": "*"},
        {"external_key": "no-separator"},
        {"external_key": "unknownns:Org:slug"},
        {"namespaced_key": "no-caret"},
        {"namespaced_key": "unknownns^unknownns:Org:slug"},
        {"namespaced_key": "global^*"},
    )
    def test_scope_parsing_raises_validation_error(self, kwargs):
        """Each kind of malformed scope key raises AuthzValidationError."""
        with self.assertRaises(AuthzValidationError):
            ScopeData(**kwargs)

    def test_scope_parsing_error_is_caught_by_value_error(self):
        """A caller that still catches ValueError keeps working."""
        with self.assertRaises(ValueError):
            ScopeData(external_key="no-separator")

    @data(
        {"course_id_list": [], "org_id": None},
        {"course_id_list": ["ccx-v1:Org+Course+Run+ccx@1"], "org_id": None},
    )
    def test_migration_input_raises_validation_error(self, kwargs):
        """The legacy-role migration rejects missing or unsupported course filters."""
        with self.assertRaises(AuthzValidationError):
            migrate_legacy_course_roles_to_authz(
                course_access_role_model=None,
                delete_after_migration=False,
                **kwargs,
            )


class TestRaiseBackendErrorsAsAuthzErrors(SimpleTestCase):
    """The decorator wraps DatabaseError and leaves everything else alone."""

    def test_wraps_database_error_and_keeps_cause(self):
        """A DatabaseError becomes an AuthzBackendError raised from the original."""
        original = OperationalError("connection lost")

        @raise_backend_errors_as_authz_errors
        def read():
            raise original

        with self.assertRaises(AuthzBackendError) as context:
            read()

        self.assertIs(context.exception.__cause__, original)
        self.assertIn("read", str(context.exception))
        self.assertIn("connection lost", str(context.exception))

    def test_nested_calls_wrap_only_once(self):
        """An AuthzBackendError from an inner decorated call passes through unchanged."""
        original = OperationalError("connection lost")

        @raise_backend_errors_as_authz_errors
        def inner():
            raise original

        @raise_backend_errors_as_authz_errors
        def outer():
            inner()

        with self.assertRaises(AuthzBackendError) as context:
            outer()

        self.assertIs(context.exception.__cause__, original)
        self.assertIn("inner", str(context.exception))

    def test_other_errors_pass_through(self):
        """Errors that are not DatabaseError keep their own type."""

        @raise_backend_errors_as_authz_errors
        def read():
            raise KeyError("missing")

        with self.assertRaises(KeyError):
            read()

    def test_keeps_function_metadata(self):
        """The wrapper keeps the wrapped function's name and docstring."""
        self.assertEqual(api.get_user_role_assignments.__name__, "get_user_role_assignments")
        self.assertIsNotNone(api.get_user_role_assignments.__doc__)


class TestPublicReadApiBackendErrors(TestCase):
    """Public read functions raise AuthzBackendError when the policy store fails."""

    def setUp(self):
        super().setUp()
        self.original = OperationalError("connection lost")
        patcher = patch.object(AuthzEnforcer, "get_enforcer", side_effect=self.original)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_get_user_role_assignments_per_scope_type(self):
        """The read path used by Studio search surfaces an authz-owned error."""
        with self.assertRaises(AuthzBackendError) as context:
            api.get_user_role_assignments_per_scope_type(
                user_external_key="alice",
                scope_types=(CourseOverviewData,),
            )

        self.assertIs(context.exception.__cause__, self.original)

    def test_is_user_allowed(self):
        """An enforcement check raises instead of answering, so callers can fail closed."""
        with self.assertRaises(AuthzBackendError) as context:
            api.is_user_allowed("alice", "courses.view_course", "course-v1:OpenedX+Demo+2024")

        self.assertIs(context.exception.__cause__, self.original)

    def test_still_caught_by_database_error(self):
        """A caller that still catches DatabaseError keeps working."""
        with self.assertRaises(DatabaseError):
            api.get_user_role_assignments(user_external_key="alice")
