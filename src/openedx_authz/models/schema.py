"""Models for compiled authorization definitions and their sources (ADR 0025).

These tables are the authoritative store of the compiled static schema:
permission categories, permission definitions, role definitions, and the
role-permission grants rendered into Casbin ``p`` rows. Each definition and each
role-permission grant is attributed to one or more contributing sources so the
origin of any role or permission can be queried, so a built-in role and a
module-added grant on that role stay distinguishable, and so a future
application removal can prune only what that application uniquely provided.

Casbin ``p`` rows remain the enforcement representation; these tables are the
definition/provenance record written alongside them in the same transaction.

By convention, all models in this package are prefixed with ``Authz`` (e.g.
:class:`AuthzSchemaSource`, :class:`AuthzRoleDefinition`) so the project's
tables are easy to identify at a glance in the shared database and admin, and
to avoid name collisions with models from other installed apps.
"""

from __future__ import annotations

from collections.abc import Iterable
from functools import reduce
from operator import or_

from django.db import models
from django.db.models import Prefetch

from openedx_authz.constants import DefinitionKind, SchemaOriginKind
from openedx_authz.models.base import SoftDeletableModel, TimeStampedModel

__all__ = [
    "OriginKind",
    "RoleDefinitionKind",
    "AuthzSchemaSource",
    "AuthzPermissionCategory",
    "AuthzPermissionDefinition",
    "AuthzRoleDefinition",
    "AuthzRolePermission",
    "AuthzPermissionDependency",
    "AuthzCategorySource",
    "AuthzPermissionSource",
    "AuthzRoleSource",
    "AuthzRolePermissionSource",
    "origins_for_role",
    "origins_for_permission",
    "origins_for_category",
    "origin_for_role_permission",
]


class OriginKind(models.TextChoices):
    """Whether a contribution is a base definition or an extension (ADR 0023/0025).

    Values are sourced from
    :class:`openedx_authz.constants.SchemaOriginKind` so the persistence layer
    and the (Django-free) engine schema types share a single source of truth;
    the second tuple element is the human-readable label.
    """

    BASE = SchemaOriginKind.BASE.value, "Base"
    EXTENSION = SchemaOriginKind.EXTENSION.value, "Extension"


class RoleDefinitionKind(models.TextChoices):
    """Whether a role comes from the schema or was created by an administrator (ADR 0035).

    Values are sourced from :class:`openedx_authz.constants.DefinitionKind` so the persistence
    layer and the role catalog share a single source of truth; the second tuple element is the
    human-readable label.
    """

    STATIC = DefinitionKind.STATIC.value, "Static"
    USER_DEFINED = DefinitionKind.USER_DEFINED.value, "User defined"


class AuthzSchemaSourceQuerySet(models.QuerySet):
    """QuerySet for AuthzSchemaSource with provenance lookups.

    The filter methods narrow to the sources that contribute to a given role,
    permission, category, or single role-permission grant; they return a
    queryset so callers can refine further. :meth:`distributions` is the
    terminal that renders the sorted, de-duplicated distribution names the
    ``origins_*`` helpers expose.
    """

    def contributing_to_role(self, role_id: str) -> "AuthzSchemaSourceQuerySet":
        """Return sources that contribute to a role (base definition + extensions)."""
        return self.filter(roles__role_id=role_id)

    def defining_permission(self, identifier: str) -> "AuthzSchemaSourceQuerySet":
        """Return sources that define a permission, matched on its complete ``namespace.name`` id."""
        namespace, _, name = identifier.partition(".")
        return self.filter(permissions__namespace=namespace, permissions__name=name)

    def defining_category(self, category_id: str) -> "AuthzSchemaSourceQuerySet":
        """Return sources that define a category."""
        return self.filter(categories__category_id=category_id)

    def contributing_role_permission(self, role_id: str, permission_identifier: str) -> "AuthzSchemaSourceQuerySet":
        """Return sources that contribute one specific role-permission grant.

        This isolates a single grant on a role, so grants provided by different
        modules to the same role stay distinguishable from one another.
        """
        namespace, _, name = permission_identifier.partition(".")
        return self.filter(
            role_permissions__role__role_id=role_id,
            role_permissions__permission__namespace=namespace,
            role_permissions__permission__name=name,
        )

    def distributions(self) -> list[str]:
        """Return the sorted, de-duplicated distribution names for the current filter."""
        return sorted(self.values_list("distribution", flat=True).distinct())


class AuthzSchemaSource(TimeStampedModel):
    """A distinct schema contribution, identified by distribution and module.

    .. no_pii:

    Identity is ``(distribution, module)`` — moving a definition between files
    within the same module does not change its source. ``resource_path`` and
    ``content_digest`` are non-identifying and advisory (kept latest-seen for
    diagnostics); change detection relies on diffing compiled definitions.
    """

    objects = AuthzSchemaSourceQuerySet.as_manager()

    distribution = models.CharField(
        max_length=255,
        help_text="Installed distribution that shipped the contribution (e.g. 'openedx-authz').",
    )
    module = models.CharField(
        max_length=255,
        help_text="Python module that owns the schema resource (e.g. 'openedx_authz.authz').",
    )
    distribution_version = models.CharField(max_length=64, blank=True, default="")
    resource_path = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Latest-seen resource path within the module. Non-identifying.",
    )
    content_digest = models.CharField(max_length=64, blank=True, default="")
    schema_version = models.CharField(max_length=16, blank=True, default="")

    class Meta:
        verbose_name = "Authz Schema Source"
        verbose_name_plural = "Authz Schema Sources"
        constraints = [
            models.UniqueConstraint(fields=["distribution", "module"], name="authz_source_dist_module_uniq"),
        ]

    @property
    def source_id(self) -> str:
        """Stable identifier, e.g. ``'openedx-authz:openedx_authz/authz'``."""
        return f"{self.distribution}:{self.module.replace('.', '/')}"

    def __str__(self):
        return self.source_id


class AuthzPermissionDefinitionQuerySet(models.QuerySet):
    """QuerySet for AuthzPermissionDefinition with catalog lookups."""

    def visible(self) -> "AuthzPermissionDefinitionQuerySet":
        """Return the permissions that are not hidden, nor in a hidden category."""
        return self.filter(hidden=False).exclude(category__hidden=True)

    def with_identifiers(self, identifiers: Iterable[str]) -> "AuthzPermissionDefinitionQuerySet":
        """Return the permissions whose complete IDs (``namespace.name``) are in ``identifiers``.

        The complete ID is not a column, so each one is split into its namespace and name. Repeated
        IDs are dropped first, so each one adds a single condition to the query.
        """
        keys = [identifier.partition(".") for identifier in dict.fromkeys(identifiers)]
        if not keys:
            return self.none()
        return self.filter(reduce(or_, (models.Q(namespace=namespace, name=name) for namespace, _, name in keys)))

    def supporting_scope_types(self, scope_types: list[str]) -> "AuthzPermissionDefinitionQuerySet":
        """Return permissions that can be granted in any of the scope types.

        ``scopes`` is a JSON list, which not every database can query for membership, so the
        matching is done in Python over ``scopes`` alone and then narrowed by primary key.
        """
        wanted = set(scope_types)
        matching = [pk for pk, scopes in self.values_list("pk", "scopes") if wanted.intersection(scopes)]
        return self.filter(pk__in=matching)


class AuthzPermissionCategory(TimeStampedModel):
    """A display/grouping category for permissions (grants no access).

    .. no_pii:

    A hidden category is excluded from normal discovery/selection together with
    all of its permissions; it keeps its definition and role grants.
    """

    category_id = models.CharField(max_length=255, unique=True)
    display_name = models.CharField(max_length=255)
    description = models.TextField(blank=True, default="")
    icon = models.CharField(max_length=128, blank=True, null=True)
    hidden = models.BooleanField(default=False)
    sources = models.ManyToManyField(AuthzSchemaSource, through="AuthzCategorySource", related_name="categories")

    class Meta:
        verbose_name = "Authz Permission Category"
        verbose_name_plural = "Authz Permission Categories"

    def __str__(self):
        return self.category_id


class AuthzPermissionDefinition(TimeStampedModel):
    """A compiled permission definition.

    .. no_pii:

    The complete permission id is ``namespace.name`` (see :attr:`identifier`).
    """

    objects = AuthzPermissionDefinitionQuerySet.as_manager()

    namespace = models.CharField(max_length=255)
    name = models.CharField(max_length=255)
    display_name = models.CharField(max_length=255)
    description = models.TextField(blank=True, default="")
    category = models.ForeignKey(
        AuthzPermissionCategory,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="permissions",
    )
    scopes = models.JSONField(default=list)
    icon = models.CharField(max_length=128, blank=True, null=True)
    hidden = models.BooleanField(default=False)
    sources = models.ManyToManyField(AuthzSchemaSource, through="AuthzPermissionSource", related_name="permissions")

    class Meta:
        verbose_name = "Authz Permission Definition"
        verbose_name_plural = "Authz Permission Definitions"
        constraints = [
            models.UniqueConstraint(fields=["namespace", "name"], name="authz_permission_ns_name_uniq"),
        ]

    @property
    def identifier(self) -> str:
        """Complete permission id, e.g. ``'courses.view_course'``."""
        return f"{self.namespace}.{self.name}"

    def __str__(self):
        return self.identifier


class AuthzRoleDefinitionQuerySet(models.QuerySet):
    """QuerySet for AuthzRoleDefinition with catalog lookups.

    Every method returns a queryset, so they can be combined and refined further.
    """

    def active(self) -> "AuthzRoleDefinitionQuerySet":
        """Return the roles that have not been removed."""
        return self.filter(removed_at__isnull=True)

    def visible(self) -> "AuthzRoleDefinitionQuerySet":
        """Return the roles that are neither removed nor hidden."""
        return self.active().filter(hidden=False)

    def static(self) -> "AuthzRoleDefinitionQuerySet":
        """Return the roles declared by the authorization schema."""
        return self.filter(definition_kind=RoleDefinitionKind.STATIC)

    def user_defined(self) -> "AuthzRoleDefinitionQuerySet":
        """Return the custom roles created by administrators, including removed ones."""
        return self.filter(definition_kind=RoleDefinitionKind.USER_DEFINED)

    def user_defined_in_scope_types(self, scope_types: list[str]) -> "AuthzRoleDefinitionQuerySet":
        """Return the custom roles whose stored resource type is one of the scope types.

        ``scopes`` is a JSON list, which not every database can query for membership, so the
        matching is done in Python over ``scopes`` alone and then narrowed by primary key. Unlike the
        other methods here, this runs that query when called, not when the result is evaluated.
        """
        wanted = set(scope_types)
        matching = [pk for pk, scopes in self.user_defined().values_list("pk", "scopes") if wanted.intersection(scopes)]
        return self.filter(pk__in=matching)

    def with_grants_in_scope_types(self, scope_types: list[str]) -> "AuthzRoleDefinitionQuerySet":
        """Return the roles with a permission grant in any of the scope types.

        Hidden permissions count as grants here, so a role whose grants are all hidden is still returned.
        """
        granting_roles = AuthzRolePermission.objects.filter(scope__in=scope_types).values("role_id")
        return self.filter(pk__in=granting_roles)

    def prefetch_grants_in_scope_types(self, scope_types: list[str]) -> "AuthzRoleDefinitionQuerySet":
        """Load each role's grants in the scope types, with their permission, in ``grants``.

        Grants of hidden permissions, or of permissions in hidden categories, are not loaded, so a role
        whose grants are all hidden gets empty ``grants``.
        """
        grants = (
            AuthzRolePermission.objects.filter(scope__in=scope_types, permission__hidden=False)
            .exclude(permission__category__hidden=True)
            .select_related("permission")
        )
        return self.prefetch_related(Prefetch("role_permissions", queryset=grants, to_attr="grants"))


class AuthzRoleDefinition(TimeStampedModel, SoftDeletableModel):
    """A role definition, either compiled from the schema or created by an administrator.

    .. no_pii:

    ``hidden`` mirrors ADR 0023: a hidden role is excluded from normal role
    discovery/selection but keeps its assignments, permission checks, and
    reserved id.

    ``definition_kind`` (ADR 0035) tells static roles, which the schema loader manages, from
    custom roles, which it never touches. Removing a custom role sets ``removed_at`` and keeps the
    row, so its id stays reserved and audit records can still name it. The rules that tie the two
    kinds to their ids, ``hidden`` and ``removed_at`` are enforced where each kind is written, not
    by the database (see ADR 0035).
    """

    objects = AuthzRoleDefinitionQuerySet.as_manager()

    role_id = models.CharField(max_length=255, unique=True)
    display_name = models.CharField(max_length=255)
    description = models.TextField(blank=True, default="")
    scopes = models.JSONField(default=list)
    icon = models.CharField(max_length=128, blank=True, null=True)
    hidden = models.BooleanField(default=False)
    definition_kind = models.CharField(
        max_length=16,
        choices=RoleDefinitionKind.choices,
        default=RoleDefinitionKind.STATIC,
    )
    sources = models.ManyToManyField(AuthzSchemaSource, through="AuthzRoleSource", related_name="roles")

    class Meta:
        verbose_name = "Authz Role Definition"
        verbose_name_plural = "Authz Role Definitions"

    def __str__(self):
        return self.role_id


class AuthzRolePermissionQuerySet(models.QuerySet):
    """QuerySet for AuthzRolePermission, narrowed by the kind of role that owns the grant."""

    def static(self) -> "AuthzRolePermissionQuerySet":
        """Return the grants of static roles, the ones the schema loader manages."""
        return self.filter(role__definition_kind=RoleDefinitionKind.STATIC)

    def user_defined(self) -> "AuthzRolePermissionQuerySet":
        """Return the grants of custom roles."""
        return self.filter(role__definition_kind=RoleDefinitionKind.USER_DEFINED)


class AuthzRolePermission(TimeStampedModel):
    """A single role-permission-scope association (one per rendered Casbin ``p`` row).

    .. no_pii:

    This records the association declared by the schema or chosen for a custom role; Casbin
    still manages the actual permission check. It is the atomic unit of attribution: a base
    association and an extension association on the same role are distinct rows
    with distinct sources. A custom role's grants have no sources.
    """

    objects = AuthzRolePermissionQuerySet.as_manager()

    role = models.ForeignKey(AuthzRoleDefinition, on_delete=models.CASCADE, related_name="role_permissions")
    permission = models.ForeignKey(AuthzPermissionDefinition, on_delete=models.CASCADE, related_name="role_permissions")
    scope = models.CharField(
        max_length=255,
        help_text="Scope namespace where the grant applies (e.g. 'course-v1', 'lib').",
    )
    sources = models.ManyToManyField(
        AuthzSchemaSource, through="AuthzRolePermissionSource", related_name="role_permissions"
    )

    class Meta:
        verbose_name = "Authz Role Permission"
        verbose_name_plural = "Authz Role Permissions"
        constraints = [
            models.UniqueConstraint(fields=["role", "permission", "scope"], name="authz_role_permission_uniq"),
        ]

    def __str__(self):
        # ``self.role_id``/``self.permission_id`` are the FK columns (integers),
        # not the stable schema identifiers, so traverse to the definitions.
        return f"{self.role.role_id} -> {self.permission.identifier} @ {self.scope}"


class AuthzPermissionDependencyManager(models.Manager):
    """Manager for :class:`AuthzPermissionDependency`."""

    def dependency_map(self) -> dict[str, list[str]]:
        """Return every stored permission ID mapped to the IDs of its direct dependencies, in one query.

        The map covers all stored dependencies, as the dependency helpers require. It always reads
        every stored dependency, even when called through a related manager such as
        ``permission.dependencies``. Permissions without dependencies are not keys.
        """
        dependency_map: dict[str, list[str]] = {}
        for namespace, name, depends_on_namespace, depends_on_name in self.model.objects.values_list(
            "permission__namespace", "permission__name", "depends_on__namespace", "depends_on__name"
        ):
            dependency_map.setdefault(f"{namespace}.{name}", []).append(f"{depends_on_namespace}.{depends_on_name}")
        return dependency_map


class AuthzPermissionDependency(TimeStampedModel):
    """A direct dependency of one permission on another (ADR 0034 §5).

    .. no_pii:

    Each row corresponds to one rendered Casbin ``g2`` row and marks that row as schema-owned.
    It has no scope, because ``g2`` rows have none, and no source records, because only the file
    that defines a permission declares its dependencies.
    """

    permission = models.ForeignKey(AuthzPermissionDefinition, on_delete=models.CASCADE, related_name="dependencies")
    depends_on = models.ForeignKey(AuthzPermissionDefinition, on_delete=models.CASCADE, related_name="dependents")

    objects = AuthzPermissionDependencyManager()

    class Meta:
        verbose_name = "Authz Permission Dependency"
        verbose_name_plural = "Authz Permission Dependencies"
        constraints = [
            models.UniqueConstraint(fields=["permission", "depends_on"], name="authz_permission_dependency_uniq"),
        ]

    def __str__(self):
        return f"{self.permission.identifier} -> {self.depends_on.identifier}"


# ---------------------------------------------------------------------------
# Source link (through) models. Each carries origin and priority so the winning
# metadata source is derivable and shared ownership is representable.
# ---------------------------------------------------------------------------


class _BaseSourceLink(models.Model):
    """Common fields for source links.

    .. no_pii:
    """

    source = models.ForeignKey(AuthzSchemaSource, on_delete=models.CASCADE)
    origin_kind = models.CharField(max_length=16, choices=OriginKind.choices, default=OriginKind.BASE)
    priority = models.IntegerField(default=0)

    class Meta:
        abstract = True


class AuthzCategorySource(_BaseSourceLink):
    """Links a category to a contributing source.

    .. no_pii:
    """

    category = models.ForeignKey(AuthzPermissionCategory, on_delete=models.CASCADE)

    class Meta:
        verbose_name = "Authz Category Source"
        verbose_name_plural = "Authz Category Sources"
        constraints = [
            models.UniqueConstraint(fields=["category", "source"], name="authz_category_source_uniq"),
        ]


class AuthzPermissionSource(_BaseSourceLink):
    """Links a permission definition to a contributing source.

    .. no_pii:
    """

    permission = models.ForeignKey(AuthzPermissionDefinition, on_delete=models.CASCADE)

    class Meta:
        verbose_name = "Authz Permission Source"
        verbose_name_plural = "Authz Permission Sources"
        constraints = [
            models.UniqueConstraint(fields=["permission", "source"], name="authz_permission_source_uniq"),
        ]


class AuthzRoleSource(_BaseSourceLink):
    """Links a role definition to a contributing source.

    .. no_pii:
    """

    role = models.ForeignKey(AuthzRoleDefinition, on_delete=models.CASCADE)

    class Meta:
        verbose_name = "Authz Role Source"
        verbose_name_plural = "Authz Role Sources"
        constraints = [
            models.UniqueConstraint(fields=["role", "source"], name="authz_role_source_uniq"),
        ]


class AuthzRolePermissionSource(_BaseSourceLink):
    """Links a role-permission grant to a contributing source.

    .. no_pii:

    This is where the extension case is recorded: a grant defined together with
    the role links to that role's source (``origin_kind=base``), while a grant
    added via a ``role_extension`` links to the extending source
    (``origin_kind=extension``).
    """

    role_permission = models.ForeignKey(AuthzRolePermission, on_delete=models.CASCADE)

    class Meta:
        verbose_name = "Authz Role Permission Source"
        verbose_name_plural = "Authz Role Permission Sources"
        constraints = [
            models.UniqueConstraint(fields=["role_permission", "source"], name="authz_role_permission_source_uniq"),
        ]


# ---------------------------------------------------------------------------
# Query helpers: given any role or permission, get its origin(s).
# ---------------------------------------------------------------------------


def origins_for_role(role_id: str) -> list[str]:
    """Return the distributions that contribute to a role (base + extensions)."""
    return AuthzSchemaSource.objects.contributing_to_role(role_id).distributions()


def origins_for_permission(identifier: str) -> list[str]:
    """Return the distributions that define a permission, by complete id."""
    return AuthzSchemaSource.objects.defining_permission(identifier).distributions()


def origins_for_category(category_id: str) -> list[str]:
    """Return the distributions that define a category."""
    return AuthzSchemaSource.objects.defining_category(category_id).distributions()


def origin_for_role_permission(role_id: str, permission_identifier: str) -> list[str]:
    """Return the distributions that contribute a specific role-permission grant.

    This distinguishes, for one role, the grants provided by one module vs another,
    even though both live in the same role.
    """
    return AuthzSchemaSource.objects.contributing_role_permission(role_id, permission_identifier).distributions()
