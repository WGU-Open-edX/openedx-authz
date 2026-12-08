"""Policy loader module.

This module provides functionality to load and manage policy definitions
for the Open edX AuthZ system using Casbin.
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import StrEnum, auto

from casbin import Enforcer
from django.db import IntegrityError, transaction
from django.db.models import Q
from opaque_keys.edx.django.models import CourseKeyField

from openedx_authz.api.data import CourseOverviewData, OrgCourseOverviewGlobData
from openedx_authz.api.roles import get_all_role_assignments_per_scope_type
from openedx_authz.api.users import (
    assign_role_to_user_in_scope,
    batch_assign_role_to_users_in_scope,
    batch_unassign_role_from_users,
)
from openedx_authz.authz import (
    LEGACY_COURSE_ROLE_EQUIVALENCES,
    LIBRARY_ADMIN,
    LIBRARY_AUTHOR,
    LIBRARY_USER,
)
from openedx_authz.exceptions import AuthzValidationError
from openedx_authz.models.authz_migration import AuthzCourseAuthoringMigrationRun, MigrationType, ScopeType

logger = logging.getLogger(__name__)

GROUPING_POLICY_PTYPES = ["g", "g2", "g3", "g4", "g5", "g6"]


# Map new roles back to legacy roles for rollback purposes
COURSE_ROLE_EQUIVALENCES = {v: k for k, v in LEGACY_COURSE_ROLE_EQUIVALENCES.items()}


class MigrationErrorReason(StrEnum):
    """String constants for categorising why a single role assignment failed during migration."""

    # Forward (legacy → authz) reasons
    UNKNOWN_ROLE = auto()
    NO_SCOPE = auto()
    ASSIGNMENT_FAILED = auto()

    # Rollback (authz → legacy) reasons
    UNEXPECTED_SCOPE_TYPE = auto()
    NO_LEGACY_EQUIVALENT = auto()
    UNEXPECTED_ERROR = auto()

    # Forward and rollback reasons
    SKIPPED_FOR_FLAG_OVERRIDE = auto()


@dataclass
class MigrationMetadata:
    """Normalised representation of a single role-assignment outcome during migration.

    Can represent both successful and failed assignments. Populate ``reason`` /
    ``details`` only for failures; leave them empty for successes.

    Attributes:
        subject: External key of the user whose assignment was attempted.
        role: Role external key (new-style for rollback, legacy key for forward).
        scope: Scope external key, or empty string when not yet determined.
        reason: One of the ``MigrationErrorReason`` constants; empty for successes.
        details: Optional human-readable extra context (e.g. exception message).
    """

    subject: str
    role: str
    scope: str = field(default="")
    reason: MigrationErrorReason | None = field(default=None)
    details: str = field(default="")

    def to_dict(self) -> dict:
        """Convert the migration metadata to a dictionary."""
        return {k: v for k, v in self.__dict__.items() if v}


def migrate_policy_between_enforcers(
    source_enforcer: Enforcer,
    target_enforcer: Enforcer,
) -> None:
    """Load policies from a Casbin policy file into the Django database model.

    Args:
        source_enforcer (Enforcer): The Casbin enforcer instance to migrate policies from (e.g., file-based).
        target_enforcer (Enforcer): The Casbin enforcer instance to migrate policies to (e.g.,database).
    """
    try:
        # Load latest policies from the source enforcer
        source_enforcer.load_policy()
        policies = source_enforcer.get_policy()
        logger.info(f"Loaded {len(policies)} policies from source enforcer.")

        # Load target enforcer policies to check for duplicates
        target_enforcer.load_policy()
        logger.info(f"Target enforcer has {len(target_enforcer.get_policy())} existing policies before migration.")

        # TODO: this operations use the enforcer directly, which may not be ideal
        # since we have to load the policy after each addition to avoid duplicates.
        # I think we should consider using an API which can validate whether
        # all policies exist before adding them or we have the
        # latest policies loaded in the enforcer.

        for policy in policies:
            if target_enforcer.has_policy(*policy):
                logger.info(f"Policy {policy} already exists in target, skipping.")
                continue
            target_enforcer.add_policy(*policy)

            # Ensure latest policies are loaded in the target enforcer after each addition
            # to avoid duplicates
            target_enforcer.load_policy()

        for grouping_policy_ptype in GROUPING_POLICY_PTYPES:
            try:
                grouping_policies = source_enforcer.get_named_grouping_policy(grouping_policy_ptype)
                for grouping in grouping_policies:
                    if target_enforcer.has_named_grouping_policy(grouping_policy_ptype, *grouping):
                        logger.info(
                            f"Grouping policy {grouping_policy_ptype}, {grouping} already exists in target, skipping."
                        )
                        continue
                    target_enforcer.add_named_grouping_policy(grouping_policy_ptype, *grouping)

                    # Ensure latest policies are loaded in the target enforcer after each addition
                    # to avoid duplicates
                    target_enforcer.load_policy()
            except KeyError as e:
                logger.info(f"Skipping {grouping_policy_ptype} policies: {e} not found in source enforcer.")
        logger.info(f"Successfully loaded policies from {source_enforcer.get_model()} into the database.")
    except Exception as e:
        logger.error(f"Error loading policies from file: {e}")
        raise


def migrate_legacy_permissions(ContentLibraryPermission):
    """
    Migrate legacy permission data to the new Casbin-based authorization model.
    This function reads legacy permissions from the ContentLibraryPermission model
    and assigns equivalent roles in the new authorization system.

    The old Library permissions are stored in the ContentLibraryPermission model, it consists of the following columns:

    - library: FK to ContentLibrary
    - user: optional FK to User
    - group: optional FK to Group
    - access_level: 'admin' | 'author' | 'read'

    In the new Authz model, this would roughly translate to:

    - library: scope
    - user: subject
    - access_level: role

    Now, we don't have an equivalent concept to "Group", for this we will go through the users in the group and assign
    roles independently.

    param ContentLibraryPermission: The ContentLibraryPermission model to use.
    """

    legacy_permissions = ContentLibraryPermission.objects.select_related(
        "library", "library__org", "user", "group"
    ).all()

    # List to keep track of any permissions that could not be migrated
    permissions_with_errors = []

    for permission in legacy_permissions:
        # Migrate the permission to the new model

        # Derive equivalent role based on access level
        access_level_to_role = {
            "admin": LIBRARY_ADMIN,
            "author": LIBRARY_AUTHOR,
            "read": LIBRARY_USER,
        }

        role = access_level_to_role.get(permission.access_level)
        if role is None:
            # This should not happen as there are no more access_levels defined
            # in ContentLibraryPermission, log and skip
            logger.error(f"Unknown access level: {permission.access_level} for User: {permission.user}")
            permissions_with_errors.append(permission)
            continue

        # Generating scope based on library identifier
        scope = f"lib:{permission.library.org.short_name}:{permission.library.slug}"

        if permission.group:
            # Permission applied to a group
            users = [user.username for user in permission.group.user_set.all()]
            logger.info(
                f"Migrating permissions for Users: {users} in Group: {permission.group.name} "
                f"to Role: {role.external_key} in Scope: {scope}"
            )
            batch_assign_role_to_users_in_scope(
                users=users, role_external_key=role.external_key, scope_external_key=scope
            )
        else:
            # Permission applied to individual user
            logger.info(
                f"Migrating permission for User: {permission.user.username} "
                f"to Role: {role.external_key} in Scope: {scope}"
            )

            assign_role_to_user_in_scope(
                user_external_key=permission.user.username,
                role_external_key=role.external_key,
                scope_external_key=scope,
            )

    return permissions_with_errors


def _validate_migration_input(course_id_list, org_id):
    """
    Validate the common inputs for the migration functions.
    """
    if not course_id_list and not org_id:
        raise AuthzValidationError(
            "At least one of course_id_list or org_id must be provided to limit the scope of the migration."
        )

    if course_id_list and any(not course_key.startswith("course-v1:") for course_key in course_id_list):
        raise AuthzValidationError(
            "Only full course keys (e.g., 'course-v1:org+course+run') are supported in the course_id_list."
            " Other course types such as CCX are not supported."
        )


# pylint: disable=too-many-statements
def migrate_legacy_course_roles_to_authz(
    course_access_role_model,
    course_id_list,
    org_id,
    delete_after_migration,
    excluded_course_ids: frozenset[str] = frozenset(),
) -> tuple[list[MigrationMetadata], list[MigrationMetadata]]:
    """
    Migrate legacy course role data to the new Casbin-based authorization model.
    This function reads legacy permissions from the CourseAccessRole model
    and assigns equivalent roles in the new authorization system.

    The old Course permissions are stored in the CourseAccessRole model, it consists of the following columns:

    - user: FK to User
    - org: optional Organization string
    - course_id: optional CourseKeyField of Course
    - role: 'instructor' | 'staff' | 'limited_staff' | 'data_researcher'

    In the new Authz model, this would roughly translate to:

    - course_id: scope
    - user: subject
    - role: role

    The scope assigned per row depends on which fields are set:
    - course_id set: course-level scope (e.g. "course-v1:OpenedX+CS101+2024").
    - course_id blank, org set: org-level glob scope (e.g. "course-v1:OpenedX+*").
    - both set: course_id takes precedence as the more specific scope.

    param course_access_role_model: It should be the CourseAccessRole model. This is passed in because the function
    is intended to run within a Django migration context, where direct model imports can cause issues.
    param course_id_list: Optional list of course IDs to filter the migration.
    param org_id: Optional organization ID to filter the migration.
    param delete_after_migration: Whether to delete successfully migrated legacy permissions after migration.
    param excluded_course_ids: Course ids for which migration is skipped (course-level
    override opposes the org-level transition).
    """
    _validate_migration_input(course_id_list, org_id)

    course_access_role_filter = {}

    if org_id:
        course_access_role_filter["org"] = org_id

    if course_id_list and not org_id:
        # Only filter by course_id if org_id is not provided,
        # otherwise we will filter by org_id which is more efficient
        course_access_role_filter["course_id__in"] = course_id_list

    legacy_permissions = (
        course_access_role_model.objects.filter(**course_access_role_filter)
        .filter(Q(course_id=CourseKeyField.Empty) | Q(course_id__startswith=CourseOverviewData.NAMESPACE))
        .select_related("user")
    )

    permissions_with_errors: list[MigrationMetadata] = []
    permissions_with_no_errors: list[MigrationMetadata] = []
    permission_ids: list[int] = []

    for permission in legacy_permissions:
        # Migrate the permission to the new model
        migration_metadata = MigrationMetadata(subject=permission.user.username, role=permission.role)

        role = LEGACY_COURSE_ROLE_EQUIVALENCES.get(permission.role)
        if role is None:
            # This should not happen as there are no more access_levels defined
            # in CourseAccessRole, log and skip
            logger.error(f"Unknown access level: {permission.role} for User: {permission.user}")
            migration_metadata.reason = MigrationErrorReason.UNKNOWN_ROLE
            migration_metadata.details = f"Unknown access level: {permission.role} for User: {permission.user.username}"
            permissions_with_errors.append(migration_metadata)
            continue

        if permission.course_id and str(permission.course_id) in excluded_course_ids:
            migration_metadata.reason = MigrationErrorReason.SKIPPED_FOR_FLAG_OVERRIDE
            migration_metadata.scope = str(permission.course_id)
            migration_metadata.details = (
                "Course-level authoring flag override opposes this organization-level transition"
            )
            permissions_with_errors.append(migration_metadata)
            continue

        if permission.course_id:
            scope_external_key = str(permission.course_id)
        elif permission.org:
            scope_external_key = OrgCourseOverviewGlobData.build_external_key(permission.org)
        else:
            # Instance-wide roles (no course_id, no org) are not supported by this migration, log and skip.
            logger.error(
                f"Permission for User: {permission.user.username} has neither course_id nor org defined, skipping."
            )
            migration_metadata.reason = MigrationErrorReason.NO_SCOPE
            migration_metadata.details = f"User '{permission.user.username}' has neither course_id nor org defined"
            permissions_with_errors.append(migration_metadata)
            continue

        # Permission applied to individual user
        logger.info(
            f"Migrating permission for User: {permission.user.username} to Role: {role} in Scope: {scope_external_key}"
        )

        is_user_added = assign_role_to_user_in_scope(
            user_external_key=permission.user.username,
            role_external_key=role,
            scope_external_key=scope_external_key,
        )

        if not is_user_added:
            logger.error(
                f"Failed to migrate permission for User: {permission.user.username} "
                f"to Role: {role} in Scope: {permission.course_id} "
                "user may already have this permission assigned"
            )
            migration_metadata.scope = scope_external_key
            migration_metadata.reason = MigrationErrorReason.ASSIGNMENT_FAILED
            migration_metadata.details = f"User '{permission.user.username}' may already have this permission assigned"
            permissions_with_errors.append(migration_metadata)
            continue

        migration_metadata.scope = scope_external_key
        permissions_with_no_errors.append(migration_metadata)

        permission_ids.append(permission.id)

    if delete_after_migration:
        # Only delete permissions that were successfully migrated to avoid data loss.
        course_access_role_model.objects.filter(id__in=permission_ids).delete()
        logger.info(f"Deleted {len(permissions_with_no_errors)} legacy permissions after successful migration.")
        logger.info(f"Retained {len(permissions_with_errors)} legacy permissions that had errors during migration.")

    return permissions_with_errors, permissions_with_no_errors


# pylint: disable=too-many-statements,too-many-positional-arguments
def migrate_authz_to_legacy_course_roles(
    course_access_role_model,
    user_subject_model,
    course_id_list,
    org_id,
    delete_after_migration,
    excluded_course_ids: frozenset[str] = frozenset(),
) -> tuple[list[MigrationMetadata], list[MigrationMetadata]]:
    """
    Migrate permissions from the new Casbin-based authorization model back to the legacy CourseAccessRole model.
    This function reads permissions from the Casbin enforcer and creates equivalent entries in the
    CourseAccessRole model.

    This is essentially the reverse of migrate_legacy_course_roles_to_authz and is intended
    for rollback purposes in case of migration issues.

    To build each CourseAccessRole entry, the function needs:
    - A user: resolved from role assignments in scopes linked to courses.
    - A scope: a CourseOverviewData or OrgCourseOverviewGlobData instance, optionally filtered by course_id or org_id.
    - A role: a role external key that maps to a legacy role in COURSE_ROLE_EQUIVALENCES.

    param course_access_role_model: It should be the CourseAccessRole model. This is passed in because the function
    is intended to run within a Django migration context, where direct model imports can cause issues.
    param user_subject_model: It should be the UserSubject model. This is passed in because the function
    is intended to run within a Django migration context, where direct model imports can cause issues.
    param course_id_list: Optional list of course IDs to filter the migration.
    param org_id: Optional organization ID to filter the migration.
    param delete_after_migration: Whether to unassign successfully migrated permissions from
    the new model after migration.
    param excluded_course_ids: Course ids for which rollback is skipped (course-level override
    opposes the org-level transition).
    """
    _validate_migration_input(course_id_list, org_id)

    role_assignments = get_all_role_assignments_per_scope_type(
        scope_types=(
            CourseOverviewData,
            OrgCourseOverviewGlobData,
        )
    )

    # Two cases here:
    # 1. org_id provided: filter by org — includes org-level glob and course-level scopes for that org.
    # 2. only course_id_list provided: filter by course_id — org-level glob scopes are excluded (no course_id).
    if org_id:
        role_assignments = [
            role_assignment for role_assignment in role_assignments if role_assignment.scope.org == org_id
        ]

    if course_id_list and not org_id:
        role_assignments = [
            role_assignment
            for role_assignment in role_assignments
            if isinstance(role_assignment.scope, CourseOverviewData)
            and role_assignment.scope.course_id in course_id_list
        ]

    roles_with_errors: list[MigrationMetadata] = []
    roles_with_no_errors: list[MigrationMetadata] = []
    unassignments = defaultdict(list)

    user_external_keys = {assignment.subject.external_key for assignment in role_assignments}
    users_by_username = {
        subject.user.username: subject.user
        for subject in user_subject_model.objects.filter(user__username__in=user_external_keys).select_related("user")
    }

    for role_assignment in role_assignments:
        # Per valid role assignment, create corresponding CourseAccessRole entry
        # depending on whether the scope is course-level or org-level glob
        try:
            user_external_key = role_assignment.subject.external_key
            role_external_key = role_assignment.roles[0].external_key
            scope_external_key = role_assignment.scope.external_key

            migration_metadata = MigrationMetadata(
                subject=user_external_key, role=role_external_key, scope=scope_external_key
            )

            if isinstance(role_assignment.scope, CourseOverviewData) and scope_external_key in excluded_course_ids:
                migration_metadata.reason = MigrationErrorReason.SKIPPED_FOR_FLAG_OVERRIDE
                migration_metadata.details = (
                    "Course-level authoring flag override opposes this organization-level transition"
                )
                roles_with_errors.append(migration_metadata)
                continue

            legacy_role = COURSE_ROLE_EQUIVALENCES.get(role_external_key)
            if legacy_role is None:
                logger.error(
                    f"No legacy equivalent found for role: {role_external_key}, "
                    f"user: {user_external_key}, scope: {scope_external_key}. Skipping."
                )
                migration_metadata.reason = MigrationErrorReason.NO_LEGACY_EQUIVALENT
                migration_metadata.details = f"Role '{role_external_key}' has no legacy equivalent."
                roles_with_errors.append(migration_metadata)
                continue

            course_access_role_kwargs = {
                "user": users_by_username[user_external_key],
                "role": legacy_role,
            }

            if isinstance(role_assignment.scope, CourseOverviewData):
                course_access_role_kwargs["org"] = role_assignment.scope.org
                course_access_role_kwargs["course_id"] = scope_external_key
            elif isinstance(role_assignment.scope, OrgCourseOverviewGlobData):
                course_access_role_kwargs["org"] = role_assignment.scope.org
                course_access_role_kwargs["course_id"] = CourseKeyField.Empty
            else:
                # This would only happen for course roles assigned instance-wide
                # which is not yet supported
                logger.error(
                    f"Unexpected scope type: {type(role_assignment.scope)} for RoleAssignment with "
                    f"scope: {scope_external_key}, user: {user_external_key} and role: {role_external_key}, skipping."
                )
                migration_metadata.reason = MigrationErrorReason.UNEXPECTED_SCOPE_TYPE
                migration_metadata.details = f"Unexpected scope type: {type(role_assignment.scope).__name__}"
                roles_with_errors.append(migration_metadata)
                continue

            course_access_role_model.objects.get_or_create(**course_access_role_kwargs)
            roles_with_no_errors.append(migration_metadata)

            logger.info(
                f"Successfully rolled back RoleAssignment for User: {user_external_key} "
                f"in Role: {role_external_key} and Scope: {scope_external_key} "
                f"to legacy CourseAccessRole entry."
            )

            if delete_after_migration:
                unassignments[(role_external_key, scope_external_key)].append(user_external_key)

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error(
                f"Error rolling back RoleAssignment for User: {role_assignment.subject.external_key} "
                f"in Role: {role_assignment.roles[0].external_key} and Scope: {role_assignment.scope.external_key}: {e}"
            )
            migration_metadata.reason = MigrationErrorReason.UNEXPECTED_ERROR
            migration_metadata.details = str(e)
            roles_with_errors.append(migration_metadata)

    # Once the loop is done, we can log summary of unassignments
    # and perform batch unassignment if delete_after_migration is True
    if delete_after_migration:
        total_unassignments = sum(len(users) for users in unassignments.values())
        logger.info(f"Total of {total_unassignments} role assignments unassigned after successful rollback migration.")
        for (role_external_key, scope), users in unassignments.items():
            logger.info(
                f"Unassigned Role: {role_external_key} from {len(users)} users "
                f"in Scope: {scope} after successful rollback migration."
            )
            batch_unassign_role_from_users(
                users=users,
                role_external_key=role_external_key,
                scope_external_key=scope,
            )

    return roles_with_errors, roles_with_no_errors


# pylint: disable=too-many-positional-arguments
def run_course_authoring_migration(
    migration_type: MigrationType,
    scope_type: ScopeType,
    scope_key: str,
    course_access_role_model,
    user_subject_model,
    course_id_list: list[str] | None,
    org_id: str | None,
    excluded_course_ids: frozenset[str],
    delete_after_migration: bool,
) -> AuthzCourseAuthoringMigrationRun:
    """
    Orchestrate a course authoring role migration with concurrency protection and lifecycle tracking.

    Wraps either :func:`migrate_legacy_course_roles_to_authz` (``FORWARD``) or
    :func:`migrate_authz_to_legacy_course_roles` (``ROLLBACK``) with three guarantees:

    1. Concurrency guard: an ``AuthzCourseAuthoringMigrationRun`` record is
       created atomically before work begins. If an active run already exists for the
       same ``(scope_type, scope_key)``, the call is skipped immediately to prevent
       duplicate parallel runs.
    2. Lifecycle tracking: the run record is updated to ``COMPLETED``,
       ``PARTIAL_SUCCESS``, or ``FAILED`` regardless of the outcome, with per-role
       error details persisted in the record's ``metadata`` field.
    3. Transactional safety: data-migration work runs inside an inner
       ``atomic()`` block so that an unexpected exception rolls back all data changes
       while the tracking record (updated outside that block) is always persisted.

    Args:
        migration_type (MigrationType): Direction of the migration (``FORWARD`` or ``ROLLBACK``).
        scope_type (ScopeType): Granularity key dimension for the tracking record (e.g. course or org).
        scope_key (str): Concrete identifier — a course-v1 key or an org name.
        course_access_role_model: The ``CourseAccessRole`` model class.
        user_subject_model: The ``UserSubject`` model class; required for ``ROLLBACK``, ignored otherwise.
        course_id_list (list[str] | None): Restrict migration to these course-v1 keys.
        org_id (str | None): Restrict migration to this org; takes precedence over ``course_id_list``.
        excluded_course_ids (frozenset[str]): For org-scoped runs, course ids
            whose course-level waffle override opposes the org transition
        delete_after_migration (bool): Remove successfully migrated entries from the source system.
    """
    try:
        with transaction.atomic():
            run = AuthzCourseAuthoringMigrationRun.create_running(migration_type, scope_type, scope_key)
    except IntegrityError:
        logger.warning(
            "Skipping %s migration for %s:%s — an active run already exists.", migration_type, scope_type, scope_key
        )
        return AuthzCourseAuthoringMigrationRun.create_skipped(migration_type, scope_type, scope_key)

    logger.info("Started %s migration run [%s] for %s:%s", migration_type, run.id, scope_type, scope_key)

    try:
        with transaction.atomic():
            if migration_type == MigrationType.FORWARD:
                errors, successes = migrate_legacy_course_roles_to_authz(
                    course_access_role_model,
                    course_id_list,
                    org_id,
                    delete_after_migration,
                    excluded_course_ids,
                )
            else:
                errors, successes = migrate_authz_to_legacy_course_roles(
                    course_access_role_model,
                    user_subject_model,
                    course_id_list,
                    org_id,
                    delete_after_migration,
                    excluded_course_ids,
                )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # The inner atomic block is rolled back on exception; mark_failed() runs
        # outside it so the tracking record is always persisted.
        logger.exception(
            "Unexpected error in migration run [%s] for %s:%s", run.id, scope_type, scope_key, exc_info=exc
        )
        return run.mark_failed(exception=exc)

    errors_by_reason: dict = defaultdict(list)
    for entry in errors:
        entry_dict = entry.to_dict()
        errors_by_reason[entry_dict.pop("reason")].append(entry_dict)

    metadata_updates = {
        "total": len(successes) + len(errors),
        "success_count": len(successes),
        "error_count": len(errors),
        "successes": [entry.to_dict() for entry in successes],
        "errors": dict(errors_by_reason),
    }

    if errors:
        run.mark_partial_success(metadata_updates=metadata_updates)
        logger.warning(
            "Partial success in %s migration run [%s] for %s:%s — successes=%d, errors=%d",
            migration_type,
            run.id,
            scope_type,
            scope_key,
            len(successes),
            len(errors),
        )
        return run
    else:
        run.mark_completed(metadata_updates=metadata_updates)
        logger.info(
            "Completed %s migration run [%s] for %s:%s — successes=%d",
            migration_type,
            run.id,
            scope_type,
            scope_key,
            len(successes),
        )
        return run
