"""openedx-authz's own static authorization schema resources.

This package exposes the built-in applet schema directories through the
``authz.schema`` entry point (ADR 0019). openedx-authz is a schema provider like
any other distribution; its directories are discovered the same way a
third-party application's would be, and the loader reads every ``.yaml`` file
inside them.

Register in setup.py / pyproject.toml::

    entry_points = {
        "authz.schema": [
            "openedx_authz = openedx_authz.authz:get_schema_resources",
        ],
    }
"""

from __future__ import annotations

from openedx_authz.applets.content_libraries.constants import *
from openedx_authz.applets.content_libraries.constants import __all__ as _content_library_constants
from openedx_authz.applets.course_authoring.constants import *
from openedx_authz.applets.course_authoring.constants import __all__ as _course_authoring_constants
from openedx_authz.applets.course_team_roles.constants import *
from openedx_authz.applets.course_team_roles.constants import __all__ as _course_team_constants
from openedx_authz.applets.enrollments.constants import *
from openedx_authz.applets.enrollments.constants import __all__ as _enrollments_constants
from openedx_authz.applets.learner_administration.constants import *
from openedx_authz.applets.learner_administration.constants import __all__ as _learner_administration_constants
from openedx_authz.applets.learner_certificates.constants import *
from openedx_authz.applets.learner_certificates.constants import __all__ as _learner_certificates_constants
from openedx_authz.applets.learner_grading.constants import *
from openedx_authz.applets.learner_grading.constants import __all__ as _learner_grading_constants

# Directory paths (relative to an importable top-level package) that contain
# this distribution's ``.yaml`` schema files. Per ADR 0019, providers return
# directories, not individual files.
SCHEMA_DIRECTORIES: tuple[str, ...] = (
    "openedx_authz/applets/content_libraries/schema",
    "openedx_authz/applets/course_team_roles/schema",
    "openedx_authz/applets/course_authoring/schema",
    "openedx_authz/applets/enrollments/schema",
    "openedx_authz/applets/learner_grading/schema",
    "openedx_authz/applets/learner_administration/schema",
    "openedx_authz/applets/learner_certificates/schema",
)

__all__ = [
    "SCHEMA_DIRECTORIES",
    "get_schema_resources",
    *_content_library_constants,
    *_course_authoring_constants,
    *_course_team_constants,
    *_enrollments_constants,
    *_learner_administration_constants,
    *_learner_certificates_constants,
    *_learner_grading_constants,
]


def get_schema_resources() -> list[str]:
    """Return this package's schema directory paths.

    The ``authz.schema`` entry point points at this callable; the discovery
    step resolves each returned directory via ``importlib.resources`` and loads
    every ``.yaml`` file it contains.
    """
    return list(SCHEMA_DIRECTORIES)
