"""Learner Certificates permission constants."""

from openedx_authz.data import ActionData, PermissionData

__all__ = [
    "COURSES_VIEW_LEARNER_CERTIFICATES",
    "COURSES_VIEW_CERTIFICATE_GENERATION_HISTORY",
    "COURSES_MANAGE_LEARNER_CERTIFICATES",
    "COURSES_MANAGE_STUDENT_GENERATED_CERTIFICATE_SETTINGS",
]

COURSES_NAMESPACE = "courses"

COURSES_VIEW_LEARNER_CERTIFICATES = PermissionData(
    action=ActionData(external_key=f"{COURSES_NAMESPACE}.view_learner_certificates"),
    effect="allow",
)

COURSES_VIEW_CERTIFICATE_GENERATION_HISTORY = PermissionData(
    action=ActionData(external_key=f"{COURSES_NAMESPACE}.view_certificate_generation_history"),
    effect="allow",
)

COURSES_MANAGE_LEARNER_CERTIFICATES = PermissionData(
    action=ActionData(external_key=f"{COURSES_NAMESPACE}.manage_learner_certificates"),
    effect="allow",
)

COURSES_MANAGE_STUDENT_GENERATED_CERTIFICATE_SETTINGS = PermissionData(
    action=ActionData(external_key=f"{COURSES_NAMESPACE}.manage_student_generated_certificate_settings"),
    effect="allow",
)
