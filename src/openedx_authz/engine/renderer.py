"""Render compiled definitions to Casbin rows and apply them (ADR 0018 §1, §5, §8).

This is the only Casbin/Django-aware part of the schema pipeline. It implements
the ``render`` and ``apply`` lifecycle steps:

* ``render`` builds the Casbin ``p`` rows and the ``g2`` permission-dependency
  rows (ADR 0034 §4) for a :class:`CompiledSchema` in memory, without touching
  the database.
* ``apply`` persists the rows in a single transaction, while preserving data
  owned by other services (ADR 0018 §3): dynamic roles, user assignments, and
  ``g2`` rows that no schema declares.

Key semantics:
    * Idempotent (ADR 0018 §2): re-applying identical definitions changes
      nothing and creates no duplicates. After a successful apply the stored
      policy equals the compiled definition — no stale rows remain.
    * Change report before write (ADR 0018 §6): :meth:`SchemaApplier.plan`
      reports the ``p`` rows that will be added or removed by comparing rendered
      output against the currently stored policy.
    * Adoption, not duplication (ADR 0025 §6): a rendered row that already
      exists as a ``p`` row gains definition and source records without being
      rewritten, while a stored row no schema declares is left in place and
      enforceable but unattributed.
    * Removal is force-gated (ADR 0018 §6): a role slated for removal that still
      has user assignments requires an explicit force option. Without force the
      apply aborts before any write; with force the role's ``p`` rows and its
      ``g`` assignment rows are removed together.

:meth:`SchemaApplier.apply` reconciles the stored policy to the rendered set:
it adds missing rows, removes stale rows it owns, and prunes definition/source
records that the compiled schema no longer contains, all in one transaction.

The definition/source model (ADR 0018 §3, ADR 0025) is the ownership record
that makes precise pruning safe, and it is consulted rather than assumed:
removal candidates are intersected with the stored role-permission grants and
permission dependencies (see :meth:`SchemaApplier._managed_rows` and
:meth:`SchemaApplier._managed_action_rows`), so unmanaged ``p`` and ``g2`` rows,
dynamic roles, and user assignments are all preserved.

``render`` is pure in behavior — it touches no database and holds no Casbin
state. ``plan``/``apply`` resolve the enforcer only when called (not at import),
so enforcer initialization still happens after Django settings are configured.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from crum import get_current_user
from django.db import transaction
from django.db.models import QuerySet
from django.db.models.functions import Now
from openedx_events.authz.data import RoleAssignmentData as RoleAssignmentEventData
from openedx_events.authz.data import RoleDefinitionData as RoleDefinitionEventData
from openedx_events.authz.signals import ROLE_ASSIGNMENT_DELETED, ROLE_DEFINITION_UPDATED

from openedx_authz.data import AUTHZ_POLICY_ATTRIBUTES_SEPARATOR as SEP
from openedx_authz.data import ROLE_NAMESPACE
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.engine.policy import ActionGroupingRow, PolicyRow, PolicyStore, serialized_policy_update
from openedx_authz.engine.schema.exceptions import SchemaApplyError
from openedx_authz.engine.schema.types import CompiledSchema, RoleDefinition
from openedx_authz.models import schema as schema_models
from openedx_authz.models.core import RoleAssignmentAudit

logger = logging.getLogger(__name__)


@dataclass
class RenderedPolicy:
    """The full set of ``p`` and ``g2`` rows for a compiled schema (no DB access)."""

    rows: list[PolicyRow] = field(default_factory=list)
    # One ``g2`` row per direct permission dependency (ADR 0034 §4).
    action_rows: list[ActionGroupingRow] = field(default_factory=list)


@dataclass
class DefinitionDiff:
    """What would change for one kind of definition (ADR 0018 §6).

    ``updated`` covers metadata-only edits — a new display name or icon — which
    change no policy row at all and would otherwise be invisible in the report.
    """

    added: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        """True when this kind of definition is untouched."""
        return not (self.added or self.updated or self.removed)

    def __len__(self) -> int:
        return len(self.added) + len(self.updated) + len(self.removed)


@dataclass
class ChangePlan:
    """Diff between rendered definitions and what is currently stored.

    Presented to the operator before any write (ADR 0018 §6). Covers both the
    Casbin ``p`` rows and the definition tables, because the apply step syncs
    definitions even when no policy row changes.
    """

    added_rows: list[PolicyRow] = field(default_factory=list)
    removed_rows: list[PolicyRow] = field(default_factory=list)
    added_action_rows: list[ActionGroupingRow] = field(default_factory=list)
    removed_action_rows: list[ActionGroupingRow] = field(default_factory=list)
    unchanged: bool = False
    # (role_subject, assignment_subject) pairs: roles being removed that still
    # have user assignments; block removal unless force is set.
    blocking_assignments: list[tuple[str, str]] = field(default_factory=list)
    # Definition-level changes, keyed by kind for reporting.
    categories: DefinitionDiff = field(default_factory=DefinitionDiff)
    permissions: DefinitionDiff = field(default_factory=DefinitionDiff)
    roles: DefinitionDiff = field(default_factory=DefinitionDiff)
    grants: DefinitionDiff = field(default_factory=DefinitionDiff)
    dependencies: DefinitionDiff = field(default_factory=DefinitionDiff)
    # (role_id, permission_id, scope) grants of custom roles whose permission the schema no longer
    # declares (ADR 0035 §5); apply stops unless the operator opts in to dropping them.
    unlinked_custom_grants: list[tuple[str, str, str]] = field(default_factory=list)
    # IDs of the custom roles that dropping the unlinked grants leaves with no permissions.
    emptied_custom_roles: list[str] = field(default_factory=list)

    @property
    def unlinked_custom_rows(self) -> list[PolicyRow]:
        """The ``p`` rows of the unlinked custom role grants, removed together with the grants."""
        return [
            PolicyRow.from_grant(role, permission, scope) for role, permission, scope in self.unlinked_custom_grants
        ]

    @property
    def definition_diffs(self) -> list[tuple[str, DefinitionDiff]]:
        """The definition diffs paired with their display label."""
        return [
            ("category", self.categories),
            ("permission", self.permissions),
            ("role", self.roles),
            ("role-permission", self.grants),
            ("permission dependency", self.dependencies),
        ]

    @property
    def definitions_unchanged(self) -> bool:
        """True when no definition of any kind would change."""
        return all(diff.is_empty for _, diff in self.definition_diffs)


@dataclass
class ApplyResult:
    """Outcome of an apply operation, for reporting."""

    added: int = 0
    removed: int = 0
    added_action_rows: int = 0
    removed_action_rows: int = 0
    unchanged: bool = False
    # The change plan that was applied, so callers can report the same detailed
    # policy-row and definition breakdown they would print for a dry run.
    plan: ChangePlan | None = None


class PolicyRenderer:
    """Turns a :class:`CompiledSchema` into Casbin ``p`` and ``g2`` rows in memory."""

    def render(self, schema: CompiledSchema) -> RenderedPolicy:
        """Produce one ``p`` row per (role, permission, supported scope) and one ``g2`` row per direct dependency.

        Never emits ``g`` (assignment) rows. Applies the internal Casbin namespacing here.
        Performs no database access. Output order is deterministic.
        """
        rows: list[PolicyRow] = []
        for role_id in sorted(schema.roles):
            role: RoleDefinition = schema.roles[role_id].definition
            for scope in sorted(role.scopes):
                for permission in sorted(role.permissions):
                    rows.append(PolicyRow.from_grant(role.id, permission, scope))
        action_rows = [
            ActionGroupingRow.from_dependency(permission_id, depends_on_id)
            for permission_id, depends_on_id in self.dependency_pairs(schema)
        ]
        return RenderedPolicy(rows=rows, action_rows=action_rows)

    @staticmethod
    def dependency_pairs(schema: CompiledSchema) -> list[tuple[str, str]]:
        """Return every ``(permission_id, depends_on_id)`` direct dependency, sorted."""
        return sorted(
            (permission_id, depends_on_id)
            for permission_id, compiled in schema.permissions.items()
            for depends_on_id in compiled.definition.depends_on
        )


class SchemaApplier:
    """Compares, then transactionally applies rendered policy to the database."""

    def __init__(self, policy_store: PolicyStore | None = None):
        """Args:
        policy_store: The domain-typed :class:`PolicyStore` the applier reads and
            writes through; defaults to a bare ``PolicyStore()`` that resolves the
            enforcer lazily on first use. Tests inject a store wrapping a fake
            enforcer. The applier never holds the enforcer handle itself — every
            policy operation goes through the store.
        """
        self._policy_store = policy_store or PolicyStore()

    def plan(self, rendered: RenderedPolicy, schema: CompiledSchema | None = None) -> ChangePlan:
        """Compute the change report without writing (ADR 0018 §6).

        Compares ``rendered`` against the currently stored ``p`` rows. Flags
        roles that would be removed (their subject no longer appears in the
        rendered set) that still have user assignments as blocking.

        When ``schema`` is given, the report also covers the definition tables.
        Apply syncs definitions even when no policy row changes, so a
        metadata-only edit is a real change the operator has to see — without it
        the report would say "unchanged" and then rewrite display metadata.
        """
        policy_store = self._policy_store

        rendered_set = set(rendered.rows)
        stored_set = set(policy_store.get_policy_rows())
        managed_set = self._managed_rows()

        added = sorted(rendered_set - stored_set, key=self._row_sort_key)
        # Only rows the loader recorded as its own may be pruned (ADR 0025 §6):
        # a stored row that no schema declares stays in place and enforceable,
        # unattributed. Intersecting with the managed set is what keeps the
        # ownership boundary of ADR 0018 §3 real rather than aspirational.
        removed = sorted((stored_set & managed_set) - rendered_set, key=self._row_sort_key)

        # ``g2`` rows follow the same ownership rule (ADR 0034 §5): a stored row that matches a
        # rendered one is adopted, and only rows backed by a stored dependency are removed.
        rendered_action_set = set(rendered.action_rows)
        stored_action_set = set(policy_store.get_action_grouping_rows())
        added_action_rows = sorted(rendered_action_set - stored_action_set, key=self._action_row_sort_key)
        removed_action_rows = sorted(
            (stored_action_set & self._managed_action_rows()) - rendered_action_set, key=self._action_row_sort_key
        )

        rendered_subjects = {row.subject for row in rendered_set}
        removed_subjects = {row.subject for row in removed} - rendered_subjects

        blocking = self._find_blocking_assignments(policy_store, removed_subjects)

        definitions = self._diff_definitions(schema) if schema is not None else {}
        unlinked_custom_grants: list[tuple[str, str, str]] = []
        emptied_custom_roles: list[str] = []
        if schema is not None:
            unlinked = self._unlinked_custom_grants(schema)
            unlinked_custom_grants = self._sorted_grant_triples(unlinked)
            emptied_custom_roles = self._emptied_custom_roles(unlinked)

        plan = ChangePlan(
            added_rows=added,
            removed_rows=removed,
            added_action_rows=added_action_rows,
            removed_action_rows=removed_action_rows,
            blocking_assignments=blocking,
            unlinked_custom_grants=unlinked_custom_grants,
            emptied_custom_roles=emptied_custom_roles,
            **definitions,
        )
        plan.unchanged = (
            not added
            and not removed
            and not added_action_rows
            and not removed_action_rows
            and plan.definitions_unchanged
            and not unlinked_custom_grants
        )
        return plan

    def apply(
        self,
        rendered: RenderedPolicy,
        schema: CompiledSchema,
        *,
        force: bool = False,
        drop_custom_role_permissions: bool = False,
    ) -> ApplyResult:
        """Reconcile the stored policy to the rendered set in one transaction.

        Adds rendered rows not already present, removes stale schema-owned rows
        no longer rendered, prunes definition/source records the compiled schema
        no longer contains, and invalidates the policy cache so the enforcer
        reloads. Adds and removes the ``g2`` rows of permission dependencies the same way.
        Preserves dynamic roles, user assignments, and ``g2`` rows that no schema declares.
        Custom roles and their grants are never created, updated or removed, except for
        the grants of a permission the schema no longer declares (ADR 0035 §5).

        A role slated for removal that still has user assignments is blocking:
        without ``force`` the apply aborts before any write; with ``force`` the
        role's stale ``p`` rows and its ``g`` assignment rows are removed
        together (ADR 0018 §6).

        A custom role that grants a permission the schema no longer declares is blocking too:
        without ``drop_custom_role_permissions`` the apply aborts before any write, and with it
        those grants and their ``p`` rows are removed in the same transaction. A custom role left
        with no permissions stays, with its assignments.

        If the write fails, the transaction rolls back and the policy cache is
        invalidated so the enforcer reloads the last committed state rather than
        keeping the uncommitted in-memory rows (ADR 0018 §5).

        Concurrency (ADR 0018 §8): the whole read-modify-write cycle runs inside
        :func:`~openedx_authz.engine.policy.serialized_policy_update`, which takes an exclusive row lock as the
        transaction's first statement, reloads the enforcer, and — on a change —
        bumps the policy cache version *inside* the same transaction. Two
        concurrent ``load_authz_schema`` runs would otherwise each diff against
        the same starting snapshot and both write, leaving the Casbin ``p`` rows
        and the ``Authz*`` definition tables disagreeing (a lost update); the lock
        serializes them so the second reads the already-applied state. Bumping the
        version in-transaction also closes the reader stale window: without it the
        policy writes commit before the version changes, so a concurrent enforcer
        could serve stale in-memory policy against already-updated rows.

        Raises:
            SchemaApplyError: If the plan has blocking assignments and ``force``
                is False, or custom role grants of removed permissions and
                ``drop_custom_role_permissions`` is False.
        """
        policy_store = self._policy_store

        try:
            with serialized_policy_update(policy_store):
                plan = self.plan(rendered, schema)

                # Invariant: this gate must stay *before* any add_policy_row/
                # remove_policy_row below. SchemaApplyError is caught separately
                # and re-raised without invalidating the policy cache, which is
                # only safe while nothing has mutated the in-memory enforcer. If a
                # future change needs to raise SchemaApplyError after a write, it
                # must invalidate the cache (like the generic except below) so the
                # process does not keep enforcing rolled-back rows.
                if plan.blocking_assignments and not force:
                    details = ", ".join(
                        f"{role} (assigned to {subject})" for role, subject in plan.blocking_assignments
                    )
                    raise SchemaApplyError(
                        "Refusing to proceed: static roles with existing assignments would be removed: "
                        f"{details}. Re-run with --force to remove them together with their assignments."
                    )
                if plan.unlinked_custom_grants and not drop_custom_role_permissions:
                    raise SchemaApplyError(self._unlinked_custom_grants_message(plan.unlinked_custom_grants))

                for row in plan.added_rows:
                    policy_store.add_policy_row(row)
                for row in plan.removed_rows:
                    policy_store.remove_policy_row(row)
                for action_row in plan.added_action_rows:
                    policy_store.add_action_grouping_row(action_row)
                for action_row in plan.removed_action_rows:
                    policy_store.remove_action_grouping_row(action_row)
                if plan.unlinked_custom_grants:
                    self._drop_unlinked_custom_grants(policy_store, schema)
                removed_assignments: list[tuple[str, str, str]] = []
                if force and plan.blocking_assignments:
                    removed_assignments = self._remove_assignments(policy_store, plan.blocking_assignments)
                self._store_sources(schema)

                changed = bool(
                    plan.added_rows
                    or plan.removed_rows
                    or plan.added_action_rows
                    or plan.removed_action_rows
                    or plan.unlinked_custom_grants
                )
                if changed:
                    # Bump the cache version *inside* the transaction so it commits
                    # atomically with the p-row writes. If it ran after the block
                    # (as it once did), the rows would be committed-and-visible
                    # while the version still read old, and a concurrent enforcer
                    # would skip the reload and serve stale policy for that window.
                    AuthzEnforcer.invalidate_policy_cache()

                # Emit the audit events only if the transaction commits, mirroring
                # unassign_role_from_subject_in_scope, so no audit row is written for
                # an assignment removal that gets rolled back.
                if removed_assignments:
                    transaction.on_commit(lambda: self._emit_assignment_deleted(removed_assignments))
        except SchemaApplyError:
            # The force gate fired before any write (see the invariant above):
            # nothing was mutated and the cache does not need bumping. Re-raise
            # without the failure handling below, which exists for partial-write
            # rollbacks.
            raise
        except Exception:
            # The transaction rolled back the database, but add_policy_row/
            # remove_policy_row already mutated the enforcer's in-memory model, so
            # this process would keep enforcing rows the database no longer has.
            # The in-transaction bump above was rolled back too, so bump again
            # here — outside the rolled-back block, where it commits — to force a
            # reload from the committed (pre-apply) state (ADR 0018 §5).
            AuthzEnforcer.invalidate_policy_cache()
            logger.exception("Authz schema apply failed; policy cache invalidated to force a reload.")
            raise

        removed_count = len(plan.removed_rows) + len(plan.unlinked_custom_rows)
        if plan.added_rows or removed_count or plan.added_action_rows or plan.removed_action_rows:
            logger.info(
                "Authz schema apply: added %d p row(s), removed %d p row(s), added %d g2 row(s), removed %d g2 row(s).",
                len(plan.added_rows),
                removed_count,
                len(plan.added_action_rows),
                len(plan.removed_action_rows),
            )
        else:
            logger.info("Authz schema apply: policy rows unchanged; definitions synced.")

        return ApplyResult(
            added=len(plan.added_rows),
            removed=removed_count,
            added_action_rows=len(plan.added_action_rows),
            removed_action_rows=len(plan.removed_action_rows),
            unchanged=plan.unchanged,
            plan=plan,
        )

    @staticmethod
    def _remove_assignments(
        policy_store: PolicyStore, blocking_assignments: list[tuple[str, str]]
    ) -> list[tuple[str, str, str]]:
        """Remove the ``g`` assignment rows for force-removed roles (ADR 0018 §6).

        ``blocking_assignments`` are ``(role_subject, assignment_subject)`` pairs
        produced by :meth:`plan`. Each corresponds to a :class:`GroupingRow` whose
        ``role``/``subject`` match the pair; the row's own ``scope`` is preserved
        by matching against the live grouping policy so we remove the exact stored
        row rather than a reconstructed one.

        Returns the ``(subject, role, scope)`` triples that were removed so the
        caller can emit a ``ROLE_ASSIGNMENT_DELETED`` audit event per removal.
        """
        targets = set(blocking_assignments)
        removed: list[tuple[str, str, str]] = []
        for grouping in policy_store.get_grouping_rows():
            if (grouping.role, grouping.subject) in targets:
                policy_store.remove_grouping_row(grouping)
                removed.append((grouping.subject, grouping.role, grouping.scope))
        return removed

    @staticmethod
    def _emit_assignment_deleted(removed_assignments: list[tuple[str, str, str]]) -> None:
        """Emit ``ROLE_ASSIGNMENT_DELETED`` for each force-removed assignment.

        Every assignment change must leave an audit trail: the
        ``create_audit_record_on_role_assignment_change`` handler turns each event
        into a :class:`RoleAssignmentAudit` row, matching the audit behavior of
        ``unassign_role_from_subject_in_scope``.
        """
        if not removed_assignments:
            return

        actor_id = getattr(get_current_user(), "id", None)
        for subject, role, scope in removed_assignments:
            ROLE_ASSIGNMENT_DELETED.send_event(
                role_assignment=RoleAssignmentEventData(
                    operation=RoleAssignmentAudit.OPERATIONS.deleted,
                    subject=subject,
                    role=role,
                    scope=scope,
                    actor_id=actor_id,
                )
            )

    @staticmethod
    def _find_blocking_assignments(policy_store: PolicyStore, removed_subjects: set[str]) -> list[tuple[str, str]]:
        """Return (role_subject, assignment_subject) for removed roles still assigned.

        A :class:`GroupingRow` links a subject to a role; a role being removed is
        blocking if any grouping row names it as its ``role``.
        """
        if not removed_subjects:
            return []
        blocking: list[tuple[str, str]] = []
        for grouping in policy_store.get_grouping_rows():
            if grouping.role in removed_subjects:
                blocking.append((grouping.role, grouping.subject))
        return sorted(set(blocking))

    @staticmethod
    def _unlinked_custom_grants(schema: CompiledSchema) -> QuerySet:
        """Return the custom role grants whose permission the compiled schema no longer declares.

        Permissions are only declared by the schema, so a custom role can hold a grant of one that
        a deployment removes. Pruning that permission would delete the grant row through the
        foreign key cascade and leave its ``p`` row behind, so these grants are found first and
        handled explicitly (ADR 0035 §5).
        """
        declared = schema_models.AuthzPermissionDefinition.objects.with_identifiers(schema.permissions)
        return (
            schema_models.AuthzRolePermission.objects.user_defined()
            .exclude(permission__in=declared)
            .select_related("role", "permission")
        )

    @staticmethod
    def _sorted_grant_triples(grants: QuerySet) -> list[tuple[str, str, str]]:
        """Return the grants as sorted ``(role_id, permission_id, scope)`` triples."""
        return sorted((grant.role.role_id, grant.permission.identifier, grant.scope) for grant in grants)

    @staticmethod
    def _emptied_custom_roles(unlinked_grants: QuerySet) -> list[str]:
        """Return the sorted IDs of the custom roles whose every grant is in ``unlinked_grants``."""
        other_grants = schema_models.AuthzRolePermission.objects.exclude(pk__in=unlinked_grants.values("pk"))
        return sorted(
            schema_models.AuthzRoleDefinition.objects.user_defined()
            .filter(role_permissions__in=unlinked_grants.values("pk"))
            .exclude(role_permissions__in=other_grants)
            .values_list("role_id", flat=True)
            .distinct()
        )

    @staticmethod
    def _unlinked_custom_grants_message(grants: list[tuple[str, str, str]]) -> str:
        """Explain why an apply stopped because custom roles still grant removed permissions."""
        details = ", ".join(f"{role} grants {permission} @ {scope}" for role, permission, scope in grants)
        return (
            "Refusing to proceed: custom roles grant permissions the schema no longer declares: "
            f"{details}. Re-run with --drop-custom-role-permissions to remove these grants."
        )

    def _drop_unlinked_custom_grants(self, policy_store: PolicyStore, schema: CompiledSchema) -> None:
        """Remove the unlinked custom role grants and their ``p`` rows (ADR 0035 §5).

        Must run before the definitions are pruned, because deleting a permission definition
        cascades to every grant of it. Each role that loses a grant has its ``updated_at`` set
        to the database time, since a permission change is a change to the role (ADR 0036).
        """
        grants = list(self._unlinked_custom_grants(schema))
        affected_role_pks = set()
        for grant in grants:
            affected_role_pks.add(grant.role_id)
            policy_store.remove_policy_row(
                PolicyRow.from_grant(grant.role.role_id, grant.permission.identifier, grant.scope)
            )
        schema_models.AuthzRolePermission.objects.filter(pk__in=[grant.pk for grant in grants]).delete()
        schema_models.AuthzRoleDefinition.objects.filter(pk__in=affected_role_pks).update(updated_at=Now())
        events = self._dropped_grant_events(grants)
        # Sent only if the apply commits, like the assignment removals above.
        transaction.on_commit(lambda: self._emit_role_definition_updated(events))

    @staticmethod
    def _dropped_grant_events(grants: list) -> list[RoleDefinitionEventData]:
        """Build one ``ROLE_DEFINITION_UPDATED`` payload per custom role that lost grants (ADR 0037).

        Each role gets its own ``change_id``, and its changes list the permissions it no longer
        grants. A deployment has no user, so the actor is normally ``None``.
        """
        dropped: dict[str, set[str]] = defaultdict(set)
        for grant in grants:
            dropped[grant.role.role_id].add(grant.permission.identifier)
        actor_id = getattr(get_current_user(), "id", None)
        return [
            RoleDefinitionEventData(
                change_id=str(uuid.uuid4()),
                role=f"{ROLE_NAMESPACE}{SEP}{role_id}",
                changes=json.dumps({"permissions_removed": sorted(permissions)}),
                actor_id=actor_id,
            )
            for role_id, permissions in sorted(dropped.items())
        ]

    @staticmethod
    def _emit_role_definition_updated(events: list[RoleDefinitionEventData]) -> None:
        """Emit ``ROLE_DEFINITION_UPDATED`` for each custom role whose grants were dropped."""
        # .. event_implemented_name: ROLE_DEFINITION_UPDATED
        # .. event_type: org.openedx.authz.role_definition.updated
        for event in events:
            ROLE_DEFINITION_UPDATED.send_event(role_definition=event)

    @staticmethod
    def _row_sort_key(row: PolicyRow) -> tuple[str, str, str, str]:
        return (row.subject, row.action, row.scope, row.effect)

    @staticmethod
    def _action_row_sort_key(row: ActionGroupingRow) -> tuple[str, str]:
        return (row.action, row.implied_action)

    def _diff_definitions(self, schema: CompiledSchema) -> dict[str, DefinitionDiff]:
        """Diff the compiled definitions against the stored ones (ADR 0018 §6).

        Returns one :class:`DefinitionDiff` per kind, keyed by the
        :class:`ChangePlan` field name. Grants carry no updatable fields, so
        they only ever appear as added or removed.
        """
        return {
            "categories": self._diff_kind(
                {cid: compiled.definition for cid, compiled in schema.categories.items()},
                {obj.category_id: obj for obj in schema_models.AuthzPermissionCategory.objects.all()},
                lambda definition, obj: (
                    definition.display_name == obj.display_name
                    and (definition.description or "") == obj.description
                    and definition.icon == obj.icon
                    and definition.hidden == obj.hidden
                ),
            ),
            "permissions": self._diff_kind(
                {pid: compiled.definition for pid, compiled in schema.permissions.items()},
                {
                    f"{obj.namespace}.{obj.name}": obj
                    for obj in schema_models.AuthzPermissionDefinition.objects.select_related("category")
                },
                lambda definition, obj: (
                    definition.display_name == obj.display_name
                    and (definition.description or "") == obj.description
                    and definition.icon == obj.icon
                    and list(definition.scopes) == list(obj.scopes or [])
                    and definition.category_id == (obj.category.category_id if obj.category_id else "")
                    and definition.hidden == obj.hidden
                ),
            ),
            "roles": self._diff_kind(
                {rid: compiled.definition for rid, compiled in schema.roles.items()},
                {obj.role_id: obj for obj in schema_models.AuthzRoleDefinition.objects.static()},
                lambda definition, obj: (
                    definition.display_name == obj.display_name
                    and (definition.description or "") == obj.description
                    and definition.icon == obj.icon
                    and list(definition.scopes) == list(obj.scopes or [])
                    and definition.hidden == obj.hidden
                ),
            ),
            "grants": self._diff_kind(
                {self._grant_key(rid, perm, scope): None for rid, perm, scope in self._compiled_grants(schema)},
                {
                    self._grant_key(
                        grant.role.role_id, f"{grant.permission.namespace}.{grant.permission.name}", grant.scope
                    ): None
                    for grant in schema_models.AuthzRolePermission.objects.static().select_related("role", "permission")
                },
                lambda _compiled, _stored: True,
            ),
            "dependencies": self._diff_kind(
                {
                    self._dependency_key(permission_id, depends_on_id): None
                    for permission_id, depends_on_id in PolicyRenderer.dependency_pairs(schema)
                },
                {
                    self._dependency_key(dependency.permission.identifier, dependency.depends_on.identifier): None
                    for dependency in schema_models.AuthzPermissionDependency.objects.select_related(
                        "permission", "depends_on"
                    )
                },
                lambda _compiled, _stored: True,
            ),
        }

    @staticmethod
    def _dependency_key(permission_id: str, depends_on_id: str) -> str:
        return f"{permission_id} -> {depends_on_id}"

    @staticmethod
    def _compiled_grants(schema: CompiledSchema):
        """Yield every ``(role_id, permission_id, scope)`` the schema grants."""
        for role_id, compiled in schema.roles.items():
            definition = compiled.definition
            for scope in definition.scopes:
                for permission_id in definition.permissions:
                    yield role_id, permission_id, scope

    @staticmethod
    def _grant_key(role_id: str, permission_id: str, scope: str) -> str:
        return f"{role_id} -> {permission_id} @ {scope}"

    @staticmethod
    def _diff_kind(compiled: dict, stored: dict, matches) -> DefinitionDiff:
        """Split keys into added/updated/removed using ``matches`` for equality."""
        compiled_keys, stored_keys = set(compiled), set(stored)
        return DefinitionDiff(
            added=sorted(compiled_keys - stored_keys),
            updated=sorted(key for key in compiled_keys & stored_keys if not matches(compiled[key], stored[key])),
            removed=sorted(stored_keys - compiled_keys),
        )

    @staticmethod
    def _managed_rows() -> set[PolicyRow]:
        """Return the ``p`` rows the loader previously recorded as schema-owned.

        Ownership lives in the definition tables (ADR 0025 §1): every stored
        role-permission grant of a static role corresponds one-to-one with a
        rendered ``p`` row. Grants of custom roles are not included, because the
        loader never manages them (ADR 0035).
        Anything outside this set was not produced by the loader — a row from
        the legacy policy file, an administrative fix (ADR 0018 §7), or a role
        owned by another service — and is therefore not ours to remove.

        Empty on a first deployment, which is what makes adoption safe: nothing
        is pruned before the loader has recorded what it owns.
        """
        return {
            PolicyRow.from_grant(
                grant.role.role_id,
                f"{grant.permission.namespace}.{grant.permission.name}",
                grant.scope,
            )
            for grant in schema_models.AuthzRolePermission.objects.static().select_related("role", "permission")
        }

    @staticmethod
    def _managed_action_rows() -> set[ActionGroupingRow]:
        """Return the ``g2`` rows the loader previously recorded as schema-owned (ADR 0034 §5).

        Each stored permission dependency corresponds to one rendered ``g2`` row. A ``g2`` row
        outside this set, such as one loaded from ``authz.policy`` before any dependency was
        stored, is not removed. Empty on the first deployment that stores dependencies, so
        existing rows are adopted before anything can be pruned.
        """
        return {
            ActionGroupingRow.from_dependency(dependency.permission.identifier, dependency.depends_on.identifier)
            for dependency in schema_models.AuthzPermissionDependency.objects.select_related("permission", "depends_on")
        }

    def _store_sources(self, schema: CompiledSchema) -> None:
        """Persist compiled definitions and their sources (ADR 0025).

        Upserts categories, permissions, roles, and each ``(role, permission,
        scope)`` grant, linking every definition and grant to its contributing
        sources, then prunes any definition rows the compiled schema no longer
        contains (see :meth:`_prune_definitions`). Idempotent: re-applying an
        identical schema is a no-op. Pre-existing ``p`` rows are adopted because
        grants are upserted for every rendered triple regardless of prior
        ``p``-row existence.

        Called inside the ``apply`` transaction.
        """
        source_cache: dict[tuple[str, str], object] = {}

        def source_obj(record):
            key = (record.distribution, record.module)
            cached = source_cache.get(key)
            if cached is not None:
                return cached
            obj, _ = schema_models.AuthzSchemaSource.objects.update_or_create(
                distribution=record.distribution,
                module=record.module,
                defaults={
                    "distribution_version": record.distribution_version,
                    "resource_path": record.resource_path,
                    "content_digest": record.content_digest,
                    "schema_version": record.schema_version,
                },
            )
            source_cache[key] = obj
            return obj

        # Categories.
        category_objs: dict[str, object] = {}
        for cid, compiled in schema.categories.items():
            definition = compiled.definition
            obj, _ = schema_models.AuthzPermissionCategory.objects.update_or_create(
                category_id=definition.id,
                defaults={
                    "display_name": definition.display_name,
                    "description": definition.description or "",
                    "icon": definition.icon,
                    "hidden": definition.hidden,
                },
            )
            category_objs[cid] = obj
            for record in compiled.sources:
                schema_models.AuthzCategorySource.objects.update_or_create(
                    category=obj, source=source_obj(record), defaults={"origin_kind": schema_models.OriginKind.BASE}
                )

        # Permissions.
        permission_objs: dict[str, object] = {}
        for pid, compiled in schema.permissions.items():
            definition = compiled.definition
            obj, _ = schema_models.AuthzPermissionDefinition.objects.update_or_create(
                namespace=definition.namespace,
                name=definition.name,
                defaults={
                    "display_name": definition.display_name,
                    "description": definition.description or "",
                    "category": category_objs.get(definition.category_id),
                    "scopes": list(definition.scopes),
                    "icon": definition.icon,
                    "hidden": definition.hidden,
                },
            )
            permission_objs[pid] = obj
            for record in compiled.sources:
                schema_models.AuthzPermissionSource.objects.update_or_create(
                    permission=obj, source=source_obj(record), defaults={"origin_kind": schema_models.OriginKind.BASE}
                )

        # Permission dependencies (one per rendered ``g2`` row). Track the ones the schema still
        # declares so stale dependencies can be pruned below.
        live_dependency_ids: set[int] = set()
        for permission_id, depends_on_id in PolicyRenderer.dependency_pairs(schema):
            permission_obj, depends_on_obj = permission_objs.get(permission_id), permission_objs.get(depends_on_id)
            if permission_obj is None or depends_on_obj is None:
                continue  # validated away in practice; skip defensively
            dependency, _ = schema_models.AuthzPermissionDependency.objects.get_or_create(
                permission=permission_obj, depends_on=depends_on_obj
            )
            live_dependency_ids.add(dependency.pk)

        # Roles.
        role_objs: dict[str, object] = {}
        for rid, compiled in schema.roles.items():
            definition = compiled.definition
            obj, _ = schema_models.AuthzRoleDefinition.objects.update_or_create(
                role_id=definition.id,
                defaults={
                    "display_name": definition.display_name,
                    "description": definition.description or "",
                    "scopes": list(definition.scopes),
                    "icon": definition.icon,
                    "hidden": definition.hidden,
                },
            )
            role_objs[rid] = obj
            for record in compiled.sources:
                schema_models.AuthzRoleSource.objects.update_or_create(
                    role=obj, source=source_obj(record), defaults={"origin_kind": schema_models.OriginKind.BASE}
                )

        # Role-permission grants (one per rendered role/permission/scope triple).
        # Track the grant keys the schema still contains so stale grants can be
        # pruned below.
        live_grant_ids: set[int] = set()
        for rid, compiled in schema.roles.items():
            role_obj = role_objs[rid]
            definition = compiled.definition
            for scope in definition.scopes:
                for perm_id in definition.permissions:
                    permission_obj = permission_objs.get(perm_id)
                    if permission_obj is None:
                        continue  # validated away in practice; skip defensively
                    grant, _ = schema_models.AuthzRolePermission.objects.update_or_create(
                        role=role_obj, permission=permission_obj, scope=scope
                    )
                    live_grant_ids.add(grant.pk)
                    for rel in schema.role_permission_sources.get((rid, perm_id), []):
                        schema_models.AuthzRolePermissionSource.objects.update_or_create(
                            role_permission=grant,
                            source=source_obj(rel.source),
                            defaults={"origin_kind": rel.origin_kind, "priority": rel.priority},
                        )

        self._prune_definitions(schema, live_grant_ids, live_dependency_ids)

        logger.info(
            "Authz schema apply: persisted %d role(s), %d permission(s), %d category(ies).",
            len(schema.roles),
            len(schema.permissions),
            len(schema.categories),
        )

    @staticmethod
    def _prune_definitions(schema: CompiledSchema, live_grant_ids: set[int], live_dependency_ids: set[int]) -> None:
        """Delete definition/source rows the compiled schema no longer contains.

        Removes stale role-permission grants, permission dependencies, roles, permissions, and
        categories so the definition tables match the compiled schema (ADR 0018 §2). Source
        link rows and per-source records cascade via their foreign keys; the
        shared :class:`AuthzSchemaSource` rows are left in place because they may
        still back other definitions and carry no access on their own.

        Ordering matters: grants and dependencies first (they reference roles and permissions),
        then roles and permissions, then categories.
        """
        # Stale role-permission grants: any grant not re-created this run.
        schema_models.AuthzRolePermission.objects.static().exclude(pk__in=live_grant_ids).delete()
        schema_models.AuthzPermissionDependency.objects.exclude(pk__in=live_dependency_ids).delete()

        live_role_ids = {compiled.definition.id for compiled in schema.roles.values()}
        schema_models.AuthzRoleDefinition.objects.static().exclude(role_id__in=live_role_ids).delete()

        live_permission_keys = {
            (compiled.definition.namespace, compiled.definition.name) for compiled in schema.permissions.values()
        }
        for permission_obj in schema_models.AuthzPermissionDefinition.objects.all():
            if (permission_obj.namespace, permission_obj.name) not in live_permission_keys:
                permission_obj.delete()

        live_category_ids = {compiled.definition.id for compiled in schema.categories.values()}
        schema_models.AuthzPermissionCategory.objects.exclude(category_id__in=live_category_ids).delete()
