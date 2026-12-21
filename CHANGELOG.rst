Change Log
##########

..
   All enhancements and patches to openedx_authz will be documented
   in this file.  It adheres to the structure of https://keepachangelog.com/ ,
   but in reStructuredText instead of Markdown (for ease of incorporation into
   Sphinx documentation and the PyPI description).

   This project adheres to Semantic Versioning (https://semver.org/).

.. There should always be an "Unreleased" section for changes pending release.

Unreleased
**********

Changed
=======

* **Breaking change:** the ``icon`` field of permission categories, permissions, roles and role
  extensions now takes an identifier from the Open edX AuthZ icon set instead of a Paragon icon
  name (ADR 0039, which supersedes ADR 0029). Identifiers use lowercase snake case, and any other
  value fails schema validation, so update the schema files of plugins and deployments before
  upgrading: for example, ``RemoveRedEye`` becomes ``remove_red_eye``. The role catalog returns
  the new identifiers, so clients must map them to their own icons. The built-in schema files use
  the new identifiers, and the copied Paragon list, its generator script and the
  ``paragon_icons`` and ``paragon_icons_check`` make targets are removed.
* **Breaking change:** the course permissions now declare their remaining dependencies
  (ADR 0034). Edit, manage, create and delete permissions depend on the view permission in their
  area, Studio view permissions depend on ``courses.view_course``, and Instructor Dashboard view
  permissions depend on ``courses.view_course_info``. ``courses.publish_course_content``,
  ``courses.manage_library_updates``, ``courses.manage_tags`` and ``courses.import_course`` also
  depend on ``courses.edit_course_content``, and ``courses.edit_grading_settings`` and
  ``courses.manage_course_team`` also depend on ``courses.view_course``.
  ``courses.view_grading_settings``, ``courses.view_course_team``, ``courses.enroll_learners`` and
  ``courses.unenroll_learners`` declare no dependencies. ``docs/references/compiled-schema.yaml``
  lists every dependency. The built-in roles already grant every dependency, so their access is
  unchanged.

  To migrate:

  * A role in a schema file outside this package that grants one of these permissions without its
    direct and indirect dependencies now fails validation in ``load_authz_schema``, even if the file
    declares ``schema_version: "1.0"``. Add the missing dependencies to the role's ``permissions``
    or ``add_permissions``. A file that redefines one of these permissions must declare the same
    ``depends_on`` in a ``1.1`` file.
  * An existing custom role that grants one of these permissions without a dependency gets the
    dependency through the new ``g2`` rows after ``load_authz_schema`` runs. Editing that role then
    requires adding the missing dependency.
  * Through ``courses.view_learner_course_status``, the learner grading and learner extension
    permissions now grant ``courses.view_course_info``.

Added
=====

* Added the storage for custom roles in the role definition table (ADR 0035), in migration
  ``0014_add_custom_role_fields``: a ``definition_kind`` (``static`` or ``user_defined``) and a
  ``removed_at`` time. Existing roles stay ``static``. The role catalog now returns the stored
  definition kind of each role and leaves out removed custom roles.
* The ``load_authz_schema`` command and the schema applier now leave custom roles alone: they do
  not create, update, prune or report them (ADR 0035). Schema validation rejects a static role ID
  that starts with the reserved ``custom_`` prefix and names the file that declares it.
* Added ``--drop-custom-role-permissions`` to ``load_authz_schema``. When a release removes a
  permission that a custom role grants, the deployment stops before any write and lists each
  affected grant. Run the command with this option to drop those grants and their policy rows in
  the same deployment; a custom role left with no permissions keeps its assignments, and the
  report lists it. Releases that remove a permission must say so in their operator release notes
  and name this option.
* ``load_authz_schema`` now warns when it hides a permission, or its category, that custom roles
  grant (ADR 0038). The change report and the log name each permission and the custom roles that
  grant it, because the UI no longer shows the permission, so it can no longer be seen or edited
  in those roles. The grants stay and keep working, and the load does not fail. A permission that
  was already hidden is not reported again.
* Added ``create_custom_role``, ``update_custom_role`` and ``remove_custom_role`` to the public
  API (ADR 0035). Each change updates the role definition, its grants and its policy rows in one
  transaction, under the same lock as schema deployments, and reaches every holder of the role
  right away. A custom role ID is ``custom_`` followed by the display name and never changes.
  Removing a role keeps its definition marked as removed, so the ID is not reused, and deletes its
  grants, policy rows and assignments; a role that still has assignments needs
  ``delete_assignments=True``. A display name is stored without surrounding whitespace and must not
  be used by another role that has not been removed, ignoring case, and custom roles cannot grant
  hidden permissions or permissions in hidden categories. The errors these operations raise are in
  ``openedx_authz.api.exceptions``.
* Added ``POST /api/authz/v1/roles/`` to create a custom role for one resource type (ADR 0036).
  Only staff and superusers can call it. A display name used by another role returns 409, and any
  other invalid request returns 400. It returns the new role in the format of the role list.
  Permissions that leave out a direct or indirect dependency of another permission in the request
  return 400 with ``missing_dependencies``, which maps each permission to the dependencies it is
  missing; the server does not add them (ADR 0036 §7). ``create_custom_role`` and
  ``update_custom_role`` raise ``MissingPermissionDependenciesError`` in that case.
* Added ``PATCH /api/authz/v1/roles/<role_id>/`` to change the description or the permissions of a
  custom role (ADR 0036). ``permissions`` replaces the visible permissions; hidden permissions the
  role already grants are kept (ADR 0038). Only staff and superusers can call it. Sending
  ``display_name`` or ``scope_types``, or editing a static role, returns 400, and a role that does
  not exist or was removed returns 404. It returns the role in the format of the role list.
  Permission dependencies are checked as for create, including an edit that removes a dependency
  another permission still needs. Hidden permissions the role keeps count as granted.
* Added ``GET /api/authz/v1/roles/<role_id>/`` to read one role, static or custom, in the format
  of the role list (ADR 0036). The caller needs the permission to list the roles of one of the
  role's resource types (``courses.view_course_team`` or ``content_libraries.view_library_team``);
  staff and superusers always pass. A role that does not exist or was removed returns 404.
* Added ``DELETE /api/authz/v1/roles/<role_id>/`` to remove a custom role (ADR 0036). Only staff
  and superusers can call it. A role that has assignments is removed only with
  ``assignments=revoke``, which deletes them too; without it the response is 409 and nothing is
  removed. Any other ``assignments`` value, or removing a static role, returns 400, and a role that
  does not exist or was removed returns 404. It returns 204.
* Added ``POST /api/authz/v1/roles/validate-name/`` to check whether a new custom role can use a
  display name before it is created (ADR 0036). Only staff and superusers can call it. It returns
  200 with ``available`` and, when the name cannot be used, a ``reason`` (``taken`` or
  ``invalid``) and a ``message``. The check is not a reservation; create checks the name again.
  Added ``validate_custom_role_name`` to the public API, which applies the same name rules as
  ``create_custom_role`` without writing anything.
  Both this endpoint and ``POST /api/authz/v1/roles/`` return 400 for a ``display_name`` that is
  not a string, such as a number, instead of converting it.
  Custom role names are now stored in Unicode NFC form. A name made only of invisible characters
  is blank, and a name with a zero-width space (U+200B), word joiner (U+2060) or U+FEFF is
  rejected, on both create and this endpoint.
* Added ``get_role_catalog_entry`` to the public API, which returns one role in the format of the
  role catalog and raises the new ``RoleNotFoundError`` for a role that is not in the catalog. The
  role catalog now returns ``updated_at`` for custom roles.
* ``assign_role_to_subject_in_scope`` now raises ``CustomRoleNotFoundError`` for a custom role that
  does not exist or was removed. It assigns custom roles under the same lock as removing them, so
  an assignment cannot outlive a concurrent removal. Static role assignments are unchanged.
* Added ``scope_display_name`` and ``org_display_name`` to each result of the
  ``/api/authz/v1/assignments/`` endpoint. Unresolvable scopes and orgs, such as glob scopes or
  deleted resources, return an empty string.
* Added authorization schema version ``1.1``, with its own ``authz-schema-v1.1.json``. It adds an
  optional ``depends_on`` list to permissions (ADR 0034). Files of versions ``1.0`` and ``1.1`` can
  be loaded together. Validation rejects unknown dependencies, dependency cycles, dependencies that
  do not support the dependent permission's scopes, visible permissions that depend on hidden
  ones, and roles that grant a permission without all of its dependencies.
* Permission dependencies are stored in a new definition table, in migration
  ``0015_authzpermissiondependency``, and rendered as one Casbin ``g2`` row each (ADR 0034).
  ``load_authz_schema`` adds and removes these rows with the ``p`` rows, keeps existing rows that
  match, leaves ``g2`` rows that no schema declares in place, and lists the ``g2`` changes in its
  report.
* The content library permissions now use schema version ``1.1`` and declare the dependencies that
  ``authz.policy`` held before the static schema, so new installations get the library ``g2`` rows
  again. Installations that loaded ``authz.policy`` keep their rows unchanged. A schema file outside
  this package that redefines a content library permission must remove that definition, or declare
  the same ``depends_on`` in a ``1.1`` file; otherwise ``load_authz_schema`` reports a conflicting
  permission definition.
* Each permission in the role catalog (``GET /api/authz/v1/roles/``) now lists its direct
  dependencies in ``depends_on`` and its direct and indirect dependencies in ``all_depends_on``,
  both sorted by ID (ADR 0034, ADR 0036). The catalog still uses a constant number of queries.
* Added an optional ``hidden`` flag to permission categories and permissions in the authorization
  schema. Hidden permissions, and the permissions of hidden categories, are left out of the
  role and permission catalog, including each role's permission list, but keep their role grants
  and permission checks.
* Added the static authorization schema, a versioned YAML format for declaring permissions,
  permission categories, roles, and role extensions (ADR 0017). The permissions and roles
  previously defined in ``authz.policy`` are expressed as schema files under
  ``openedx_authz/authz/schema/``.
* Added the schema loading pipeline in ``openedx_authz/engine/schema/``, covering the discover,
  load, validate and compile phases of the lifecycle (ADR 0018), plus render and apply in
  ``openedx_authz/engine/renderer.py``.
* Added schema discovery through the ``authz.schema`` entry-point group and the
  ``OPENEDX_AUTHZ_SCHEMA_DIRECTORIES`` setting, so applications can ship authorization definitions
  with their code and operators can contribute them through deployment configuration (ADR 0019).
* Added the ``load_authz_schema`` management command, the single non-interactive deployment entry
  point, with ``--dry-run`` to print the change report without writing, ``--force`` to allow
  removing roles that still have assignments, and repeatable ``--dir`` for CI and local runs.
* Added ``role_extensions`` support: an application or deployment can add or remove permissions and
  replace the display metadata or ``hidden`` flag of an existing static role without copying its
  definition. ``priority`` resolves conflicts between extensions; an unresolvable equal-priority
  conflict stops the run before any database change (ADR 0023). Priority does not resolve conflicting
  base definitions (ADR 0031).
* Added first-class tables for compiled definitions and their provenance, in migration
  ``0011_authz_schema_definitions``: permission categories, permission definitions, role
  definitions, role-permission grants, schema sources, and one source-link table per definition kind
  recording whether a contribution was a base definition or an extension (ADR 0025).
* Added source attribution at the role-permission grain, so contributions from different
  applications to the same role remain distinguishable and queryable through
  ``origins_for_role``, ``origins_for_permission``, ``origins_for_category`` and
  ``origin_for_role_permission``.
* Added a change report before any write: the command lists the policy rows and the definitions that
  would be added, updated or removed, including metadata-only edits that change no policy row
  (ADR 0018 §6).
* Added validation of Paragon ``icon`` names in authorization schema definitions
  (ADR 0017 §4). Category, permission, role, and role-extension icons are now checked
  against the set of names exported by ``@openedx/paragon/icons``, vendored in
  ``openedx_authz/engine/schema/paragon_icons.py`` and regenerated with
  ``make paragon_icons`` (ADR 0029).
* Added the Instructor Dashboard permissions from issue #484 for course information, enrollments, learner grading, learner extensions, and cohorts. The ``enrollments``, ``learner_grading``, and ``learner_administration`` applets define them and add them to the ``course_admin`` and ``course_staff`` roles.
* Added list controls to the role catalog, ``GET /api/authz/v1/roles/``, for the Admin Console
  Roles and Permissions table (ADR 0036):

  * ``search`` matches role display names, ignoring case.
  * ``definition_kind`` (``static`` or ``user_defined``) keeps only roles of that kind.
  * ``sort_by`` (``display_name``, ``scope_type``, ``user_count`` or ``updated_at``) and ``order``
    (``asc`` or ``desc``) sort the roles. Roles without ``updated_at`` go last, and ties are
    broken by role identifier.
  * Unknown values of ``definition_kind``, ``sort_by`` or ``order`` return 400.
  * ``count`` and the pages reflect the filtered and sorted roles. The ``categories`` and
    ``permissions`` catalogs are not filtered.

* Added ``user_count`` and ``updated_at`` to each role of the role catalog. ``user_count`` is the
  number of distinct active users with the role in the scopes of the requested types that the
  caller can view. ``updated_at`` is ``null`` for static roles.
* Added ``get_visible_role_user_counts`` to the public API to count those users.
* Added the ``courses.manage_bulk_learner_grading`` permission for using grading tools on all
  learners, granted to Course Admin only.
* Added the ``courses.view_learner_course_status`` permission for viewing a learner's course
  status in the Instructor Dashboard, granted to Course Admin and Course Staff.

Changed
========

* **Breaking**: The Instructor Dashboard permissions now declare dependencies (ADR 0034).
  ``courses.manage_learner_grading`` and ``courses.manage_learner_extensions`` depend on
  ``courses.view_learner_course_status``, ``courses.manage_bulk_learner_grading`` depends on
  ``courses.manage_learner_grading``, and ``courses.view_gradebook`` depends on
  ``courses.view_course_info``. A role in a schema file outside this package that grants one of these
  permissions without its direct and indirect dependencies now fails validation in
  ``load_authz_schema``, even if the file declares ``schema_version: "1.0"``. To migrate, add the
  missing dependencies to the ``permissions`` of each affected role, or to its ``add_permissions``
  extension. A file that redefines one of these permissions must also declare the same
  ``depends_on`` in a ``1.1`` file.
* **Breaking**: ``courses.manage_learner_grading`` now covers grading tools for individual learners
  only. Use ``courses.manage_bulk_learner_grading`` for all learners. Course Staff, and custom roles
  that grant ``courses.manage_learner_grading``, do not get the new permission.
* ``courses.view_course_info`` now also covers background task status.
* Updated course permission and category descriptions to match the Roles and Permissions Matrix. The
  grading permissions are displayed as ``Manage learner grading`` and ``Manage bulk learner
  grading``. Apart from the changes listed in this release, role grants and permission checks are
  unchanged.
* Updated the course permission categories and permissions to match the Roles and Permissions console proposal. ``View course info`` and ``View checklists`` move to ``Course access & content``, ``Export tags`` moves to ``Tags``, and the group configuration permissions move to ``Cohorts & content groups``. The ``course_information`` and ``course_other`` categories are removed. ``Course team & groups``, ``Grading``, ``Advanced & certificates``, and ``Import / export`` are renamed, the category IDs ``course_cohorts``, ``course_team_group``, ``course_grading``, and ``course_advanced_certificates`` become ``course_cohorts_content_groups``, ``course_team``, ``course_grading_settings``, and ``course_advanced_settings_certificates``, and several category and permission descriptions now name Studio and the Instructor Dashboard. ``courses.manage_taxonomies`` is now hidden. Role grants are unchanged.
* Static roles may declare an empty permission list when ``role_extensions`` contribute their permissions. Permission lists used by extension edits remain non-empty.
* Built-in Content Library and course authorization definitions now live in capability applets. The compiled authorization schema, the permission constants, and the role keys remain unchanged.
* **Breaking**: ``GET /api/authz/v1/scopes/`` no longer accepts ``course`` and ``library`` as
  ``scope_type`` values. Use ``course-v1`` and ``lib`` instead. Requests with the old values now
  return a 400 validation error, the same as ``/roles/``.
* The role catalog now lists roles by display name by default, instead of by role identifier.
  Pass ``sort_by`` and ``order`` to choose another order.
* Replaced the ``OPENEDX_AUTHZ_JSON_SCHEMA`` setting with ``OPENEDX_AUTHZ_JSON_SCHEMAS``, which maps
  ``schema_version`` values to JSON Schema resources. It overrides only the versions it lists, and
  the built-in schemas cover the rest. Setting the old name raises ``ImproperlyConfigured``.

Removed
=======

* Removed the role permission lists from ``openedx_authz.constants.roles``, such as ``COURSE_ADMIN_PERMISSIONS`` and ``LIBRARY_ADMIN_PERMISSIONS``. Role constants now identify a role and have an empty ``permissions`` list. Use ``openedx_authz.api.get_permissions_for_single_role`` or the compiled schema to read a role's permissions.
* Removed ``COURSES_CREATE_COURSE`` (``courses.create_course``) from ``openedx_authz.constants.permissions``. No schema file defined it, so no role could include it.

Fixed
=====

* The schema compiler no longer resolves conflicting base definitions by ``priority``. Two files
  that declare the same permission category, permission, or role with differing content are now a
  conflict regardless of priority, matching schema validation; only ``role_extensions`` are resolved
  by priority. This aligns the compiler with ADR 0031 and removes a path where a higher-priority file
  could silently replace a role's base definition.
* ``AuthzEnforcer`` now builds and loads its enforcer under a lock and publishes it only after the
  first policy load. Before, two requests arriving together as a process's first could leave that
  process with an enforcer that never loaded its policy, so it refused role assignments and
  permission checks until the next authz write
  (`#671 <https://github.com/openedx/openedx-authz/issues/671>`_).
* Migration ``0007_coursescope`` no longer fails with MySQL error 3780 when the platform's course table has a collation other than ``utf8mb4_unicode_ci``, because on MySQL it gives ``course_overview_id`` the collation of the course column it references before creating the foreign key (`#593 <https://github.com/openedx/openedx-authz/issues/593>`_). Databases where an earlier run of ``0007`` failed need the steps in :doc:`Recover From Failed Course Scope Migrations </how-tos/recover-failed-course-scope-migrations>` first.

Changed
========

* Removed ``authz.policy`` after moving its static role-permission policies to the authorization schema. Existing Casbin action grouping remains supported until permission dependencies move to the schema.
* Calls to the deprecated ``load_policies`` command without an explicit policy file are now a no-op while deployment integrations move to ``load_authz_schema``.

Notes
=====

* Existing custom policy files can still be loaded by passing their path to ``load_policies``.
  Calls without a policy file do nothing while deployment integrations move to
  ``load_authz_schema``.
* Applying a schema is idempotent and preserves data the loader does not own: user assignments,
  dynamic roles, legacy ``g2`` action-inheritance rows, and pre-existing policy rows that no schema
  declares. Rows that already exist are adopted, gaining definition and source records rather than
  being rewritten (ADR 0025 §6).
* Removing a static role that still has user assignments stops the deployment and reports the
  assignments. ``--force`` removes the role together with its assignments and writes a
  ``RoleAssignmentAudit`` record for each one.

Fixed
=====

* ``DELETE /api/authz/v1/roles/users/`` no longer lets a user remove its own ``library_admin`` or
  ``course_admin`` role, matching the admin console. The user is reported in ``errors`` with
  ``cannot_remove_own_admin_role`` and keeps the role; other users in the request are processed.
* The hidden ``course_limited_staff`` role now grants the Instructor Dashboard permissions that match
  its legacy access to the Course Info, Enrollments, Grading and Cohorts tabs, so the dashboard no
  longer denies it access to them. It does not get bulk learner grading, learner extensions or course
  team permissions. Run ``load_authz_schema`` to apply the new grants.

1.24.0 - 2026-09-14
*******************

Changed
=======

* Add assignments array to the response of GET /api/authz/v1/users/ endpoint.
* Add ``assignments_limit`` query parameter (default 3, max 10) to control the number of inline assignments per user.
* Rename ``assignation_count`` to ``assignment_count`` for consistency with the rest of the codebase.
* Add roles query parameter passthrough to the underlying API call.
* Add ``get_scope_display_name_map`` batch helper to ``api/utils.py``.
* Retrieve ``full_name`` from ``UserProfile.name`` instead of ``get_full_name()`` for consistency across serializers.

1.23.0 - 2026-08-13
*******************

Added
=====

* Added ``courses.view_advanced_settings`` permission for read-only access to advanced settings.
* Added ``courses.view_certificates`` permission for read-only access to certificates.
* Added ``courses.view_group_configurations`` permission for read-only access to group configurations.
* Added ``courses.view_library_updates`` permission for read-only access to library updates.
* All four view permissions are granted to all four course roles (Admin, Staff, Editor, Auditor).

1.22.0 - 2026-08-12
*******************

Added
=====

* Role assignment now succeeds for a course/library scope key before its CourseOverview/ContentLibrary
  exists, and links up automatically once the object is created. (#369)

1.21.3 - 2026-08-04
*******************

Fixed
=====

* Scoped the AdminConsole orgs endpoint to the orgs the requesting user has a course or library role in, including org-level and platform-level glob scopes, instead of returning every active org.

1.21.2 - 2026-07-29
*******************

Fixed
=====

* Exclude superadmin entries from the user-specific assignments endpoint following the same pattern as the global assignments endpoint.

1.21.1 - 2026-07-24
*******************

Fixed
=====

* Corrected a mismatched parameter in the queryset builder for scopes.

1.21.0 - 2026-07-14
*******************

Added
=====

* Introduced a new REST API endpoint and utility functions to fetch course authoring waffle flag states. (#358)

1.20.1 - 2026-07-03
*******************

Changed
=======

* Drop superadmin entries from the assignment list endpoint to avoid exposing sensitive information about superadmins to non-superadmin users.

1.20.0 - 2026-07-01
*******************

Added
=====

* Make ``scope`` optional when validating actions: the permission validation API and
  ``/permissions/validate/me`` endpoint now allow checking whether a user holds a
  permission in any scope (via ``is_user_allowed_in_any_scope``) when no scope is provided.

1.19.0 - 2026-06-17
*******************

Added
=====

* Add ``get_user_role_assignments_per_scope_type`` API function to fetch a user's role assignments filtered by scope type.

1.18.0 - 2026-06-09
*******************

Added
=====

* Add platform glob scope for content libraries.

1.17.1 - 2026-06-05
*******************

Fixed
======

* Performance: Fixed an O(N) bottleneck in visible assignments by pre-filtering data before authorization, avoiding repetitive Casbin enforcer evaluations, and caching role permission lookups (#278).

1.17.0 - 2026-06-03
*******************

Added
=====

* Add support for platform glob scopes.

1.16.0 - 2026-05-21
********************

Changed
=======

* (Patched onto newer changes as well as 0.20.1) Removed checks for libraries v2 when
  the enforcer is loaded. This was originally add to improve performance, but a circular
  import on openedx-platform caused it to always default to true. This ensures that the
  enforcer continues to work even if the circular import is resolved.

1.15.0 - 2026-04-30
*******************

Added
=====

* Add support for course permission in Authz REST APIs (#274)

1.14.0 - 2026-04-22
*******************

Added
=====

* Add optional ``orgs`` query param to the ``GET /api/authz/v1/scopes/`` endpoint, that supports filtering results by multiple orgs.

1.13.0 - 2026-04-22
*******************

Added
=====

* Add ``RoleAssignmentAudit`` model to record role assignment and removal events, including operation type, subject, role, scope, actor database ID, and timestamp.
* Emit ``ROLE_ASSIGNMENT_CREATED`` and ``ROLE_ASSIGNMENT_DELETED`` Open edX public signal events via ``transaction.on_commit`` after every successful role assignment or removal.
* Add Django admin for ``RoleAssignmentAudit`` with filters by operation type and scope type (course, content library), date hierarchy, and search by subject, role, and scope.

1.12.0 - 2026-04-20
*******************

Added
=====

* Add automatic course authoring migration mechanism triggered by the ``authz.enable_course_authoring`` waffle flag when it is toggled at course or organization scope.

1.11.0 - 2026-04-16
*******************

Added
=====

* Add bulk scope support to ``PUT /api/authz/v1/roles/users/``: accept a ``scopes`` list field to assign a role across multiple scopes in a single request, while keeping backward compatibility with the existing single ``scope`` field.

1.10.0 - 2026-04-16
*******************

Added
=====

* Add ``scopes/`` endpoint to list all scopes (courses and libraries), sorted by org, with search and pagination support.

1.9.0 - 2026-04-14
*******************

Added
=====

* Add the ``/api/authz/v1/assignments/`` endpoint for listing all user role assignments, to be used in the admin console.

Changed
=======

* Apply view team permissions to the user assignments and team members endpoints.
* Align docstrings and API docs accordingly.

1.8.0 - 2026-04-14
******************

Added
=====

* Add the ``/api/authz/v1/users/<username>/assignments/`` endpoint to get a list of role assignations for a user.

1.7.0 - 2026-04-14
******************

Added
=====

* Add ``users/validate`` endpoint for bulk validation of user identifiers (usernames or emails).

1.6.0 - 2026-04-10
******************

Added
=====

* Add ``users/validate`` endpoint for bulk validation of user identifiers (usernames or emails).
* Add org-wide support to migration commands for forward and backward migration of course authoring permissions.

1.5.0 - 2026-04-09
******************

Added
=====

* Add ``users/`` endpoint to fetch all team members, with optional filters for orgs, scopes, search by username user full name or email, sorting and pagination.

Fixed
=====

* Fix enforcer ``is_admin_or_superuser_check`` that was not taking into account Org glob scopes.

1.4.0 - 2026-04-09
******************

Added
=====

* Add ``orgs/`` endpoint to list and search orgs, with pagination, as required for filters in the Admin Console.

1.3.0 2026-04-08
****************

Added
=====

* Add stub CCX_COACH role/ CCXCourseOverviewData scope to prevent errors when working with CCX courses.
* Add ADR for global scope support for role assignments.

1.2.0 - 2026-03-30
******************

Added
=====

* Add ``get_user_role_assignments_filtered`` api function to fetch user role assignments filtered by user, role, and/or scope.
* Add ``org`` property to ``ContentLibraryData`` and ``CourseOverviewData``.

1.1.0 - 2026-03-17
******************

Added
=====

* Add support for organization global scopes.

1.0.0 - 2026-03-13
******************

Removed
=======

* Dropped support for Python 3.11.

0.23.0 - 2026-02-18
********************

Added
=====

* Add authz_migrate_course_authoring command to migrate legacy CourseAccessRole data to the new Authz (Casbin-based) system
* Add authz_rollback_course_authoring command to rollback Authz roles back to legacy CourseAccessRole
* Support optional --delete flag for controlled cleanup of source permissions after successful migration
* Add migrate_legacy_course_roles_to_authz and migrate_authz_to_legacy_course_roles service functions
* Add unit tests to verify migration and command behavior

Added
=====

* ADR on the AuthZ for Course Authoring Migration Process Details.

0.22.0 - 2026-02-19
********************

* ADR on the AuthZ for Course Authoring implementation plan.
* ADR on the AuthZ for Course Authoring Feature Flag Implementation Details.
* Defined courses roles and permissions mappings, including legacy compatible permissions.

0.21.0 - 2026-02-12
********************

Added
=====

* Add course staff role, permission to manage advanced course settings, and introduce course scope

0.20.1 - 2026-05-21
********************

Changed
=======

* Removed checks for libraries v2 when the enforcer is loaded. This was
  originally add to improve performance, but a circular import on
  openedx-platform caused it to always default to true. This ensures that the
  enforcer continues to work even if the circular import is resolved.

0.20.0 - 2025-11-27
********************

Added
=====

* Add configurable logging level for Casbin enforcer via ``CASBIN_LOG_LEVEL`` setting (defaults to WARNING).


0.19.2 - 2025-11-25
********************

Performance
===========

* Use a RequestCache for is_admin_or_superuser matcher to improve performance.

0.19.1 - 2025-11-25
********************

Fixed
=====

* Use `short_name` instead of `name` from organization when building library key.

0.19.0 - 2025-11-18
********************

Added
=====

* Handle cache invalidation via a uuid in the database to ensure policy reloads
  occur only when necessary.

0.18.0 - 2025-11-17
********************

Added
=====

* Migration to transfer legacy permissions from ContentLibraryPermission to the new Casbin-based authorization model.

0.17.1 - 2025-11-14
********************

Fixed
=====

* Avoid circular import of AuthzEnforcer.

0.17.0 - 2025-11-14
********************

Added
=====

* Signal to clear policies associated to a user when they are retired.

0.16.0 - 2025-11-13
********************

Changed
=======

* **BREAKING**: Update permission format to include app namespace prefix.

Added
=====

* Register ``CasbinRule`` model in the Django admin.
* Register ``ExtendedCasbinRule`` model in the Django admin as an inline model of ``CasbinRule``.

0.15.0 - 2025-11-11
********************

Added
=====

* `ExtendedCasbinRule` model to extend the base CasbinRule model for additional metadata, and cascade delete
  support.

0.14.0 - 2025-11-11
********************

Added
=====

* Implement custom matcher to check for staff and superuser status.

0.13.1 - 2025-11-11
********************

Fixed
=====

* Avoid duplicates when getting scopes for given user and permissions.

0.13.0 - 2025-11-05
********************

Added
=====

* Add support for global scopes instead of generic `sc` scope to support instance-level permissions.

0.12.0 - 2025-10-30
********************

Changed
=======

* Load authorization policies in permission class.

0.11.2 - 2025-10-30
********************

Added
=====

* Consider Content Library V2 toggle only in CMS service variant.

0.11.1 - 2025-10-29
********************

Changed
=======

* Refactor to get permissions' scopes instead of role.

Fixed
=====

* Use correct content library toggle to check if Content Library V2 is enabled.

0.11.0 - 2025-10-29
********************

Added
=====

* Disable auto-save and auto-load of policies if Content Library V2 is disabled.

0.10.1 - 2025-10-28
********************

Fixed
=====

* Fix constants and test class to be able to use it outside this app.

0.10.0 - 2025-10-28
*******************

Added
=====

* New ``get_object()`` method in ScopeData to retrieve underlying domain objects
* Implementation of ``get_object()`` for ContentLibraryData with canonical key validation

Changed
=======

* Refactor ``ContentLibraryData.exists()`` to use ``get_object()`` internally

0.9.1 - 2025-10-28
******************

Fixed
=====

* Fix role user count to accurately filter users assigned to roles within specific scopes instead of across all scopes.

0.9.0 - 2025-10-27
******************

Added
=====

* Function API to retrieve scopes for a given role and subject.

0.8.0 - 2025-10-24
******************

Added
=====

* Allow disabling auto-load and auto-save of policies by setting CASBIN_AUTO_LOAD_POLICY_INTERVAL to -1.

Changed
=======

* Migrate from using pycodestyle and isort to ruff for code quality checks and formatting.
* Enhance enforcement command with dual operational modes (database and file mode).

0.7.0 - 2025-10-23
******************

Added
=====

* Initial migration to establish dependency on casbin_adapter for automatic CasbinRule table creation.

0.6.0 - 2025-10-22
******************

Changed
=======

* Use a SyncedEnforcer with default auto load policy.

Removed
=======

* Remove Casbin Redis watcher from engine configuration.

0.5.0 - 2025-10-21
******************

Added
=====

* Default policy for Content Library roles and permissions.

Fixed
=====

* Add plugin_settings in test settings.
* Update permissions for RoleListView.

0.4.1 - 2025-10-16
******************

Fixed
=====

* Load policy before adding policies in the loading script to avoid duplicates.

0.4.0 - 2025-16-10
******************

Changed
=======

* Initialize enforcer when application is ready to avoid access errors.

0.3.0 - 2025-10-10
******************

Added
=====

* Implementation of REST API for roles and permissions management.

0.2.0 - 2025-10-10
******************

Added
=====

* ADRs for key design decisions.
* Casbin model (CONF) and engine layer for authorization.
* Implementation of public API for roles and permissions management.

0.1.0 - 2025-08-27
******************

Added
=====

* Basic repo structure and initial setup.
