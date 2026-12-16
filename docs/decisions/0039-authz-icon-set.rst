0039: Define an Open edX AuthZ Icon Set
########################################

Status
******

**Draft**

Supersedes `ADR 0029`_ and amends the icon rules of `ADR 0017`_, `ADR 0018`_, `ADR 0020`_ and `ADR 0028`_.

Context
*******

Permission categories, permissions, roles, and role extensions each have an optional ``icon`` field. `ADR 0017`_ §4 requires it to be a name exported by ``@openedx/paragon/icons``, and `ADR 0029`_ validates it against a generated copy of that list, taken from the Paragon version that ``frontend-app-admin-console`` declares.

This has two problems:

* **The backend is coupled to a frontend presentation library.** An icon renamed or removed in Paragon changes which schema files are valid, and keeping the copied list current needs a script, a pinned version, and a change in two repositories.
* **No repository decides which Paragon version a site uses.** Paragon is a peer dependency of ``frontend-base``, and each operator's site picks its version. A list taken from the admin console cannot guarantee that a valid icon can be rendered on a given site.

Schema files are also written outside this repository, by applications, plugins, and site operators, so the allowed values need to be stable and documented for them.

Decision
********

1. This repository owns the icon set
====================================

``openedx-authz`` defines a fixed set of icon identifiers in ``openedx_authz.constants.icons.AUTHZ_ICONS``. An identifier names an icon the authorization framework supports. It does not name a component in any library, and it does not have to match a Paragon name.

The first version of the set is the icon proposal for Open edX: the icons used for roles and permissions, plus the essential and recommended general icons.

2. Identifiers use lowercase snake case
=======================================

Identifiers match ``^[a-z][a-z0-9]*(_[a-z0-9]+)*$``, such as ``arrow_back`` or ``lms_book``. This follows the style of the other identifiers in the schema, and it makes a Paragon component name easy to tell apart from an identifier. Library-specific naming, such as the ``Icon`` suffix in ``MenuIcon``, is left out.

3. Unknown values fail validation
=================================

The JSON Schema checks the format of an ``icon`` value, and semantic validation checks that it belongs to the set. Both report an error, which stops the deployment, as unknown Paragon names did before. A warning would let a misspelled value reach the database and show up only as a default icon in the user interface.

4. The set is part of the extension API
=======================================

The set is documented in the :ref:`Authorization Icon Set` reference, and a test keeps that page and the constant in step. Adding an identifier is a compatible change. Removing or renaming one is a breaking change.

5. Clients map identifiers to icons
===================================

The API returns the identifier as written. Each client maps it to the icon it renders and shows a default icon when it has no mapping or the mapped icon is not available. For the admin console, that mapping and its tests live in ``frontend-app-admin-console``.

6. No new schema version
========================

``schema_version`` stays ``1.0``. The change is released as a breaking change instead, so schema files written with Paragon names must be updated.

Consequences
************

* Icon validation no longer depends on Paragon. The copied Paragon list, its generator script, and the ``paragon_icons`` and ``paragon_icons_check`` make targets are removed.
* **Breaking change:** a schema file that uses a Paragon name, such as ``RemoveRedEye``, fails validation. Plugin authors and operators must replace it with an identifier from the set, such as ``remove_red_eye``, before deploying.
* The built-in schema files use the new identifiers. The next deployment updates the stored icon of each built-in definition.
* A Paragon upgrade can no longer change which schema files are valid. It can only affect a client's mapping, where a missing icon falls back to the default.
* A new icon needs a change in this repository and a mapping in each client. Until a client adds the mapping, it shows the default icon.
* The set is limited. Extension authors cannot use an icon that is not in it.

Rejected Alternatives
*********************

Keep Paragon names and automate the list update
===============================================

A scheduled job could refresh the copied list (`Pull request #537`_). It would keep both problems described above.

Accept any string
=================

Dropping the check would remove the coupling, but typos would go unnoticed and clients could not know which values to support.

Report unknown values as warnings
=================================

Upgrades would be easier for existing schema files, but the set would stop being a reliable contract for clients.

References
**********

* `ADR 0017`_
* `ADR 0018`_
* `ADR 0020`_
* `ADR 0028`_
* `ADR 0029`_
* `Issue #651`_
* `Pull request #537`_

.. _ADR 0017: 0017-static-authorization-schema.rst
.. _ADR 0018: 0018-authorization-schema-lifecycle.rst
.. _ADR 0020: 0020-authorization-schema-internationalization.rst
.. _ADR 0028: 0028-api-contract-for-role-catalog.rst
.. _ADR 0029: 0029-paragon-icon-list-maintenance.rst
.. _Issue #651: https://github.com/openedx/openedx-authz/issues/651
.. _Pull request #537: https://github.com/openedx/openedx-authz/pull/537
