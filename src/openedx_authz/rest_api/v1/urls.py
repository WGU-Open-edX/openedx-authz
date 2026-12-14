"""Open edX AuthZ API v1 URLs."""

from django.urls import path

from openedx_authz.rest_api.v1 import views
from openedx_authz.rest_api.v1.admin_console import views as admin_console_views
from openedx_authz.rest_api.v1.course_authoring import views as course_authoring_views

authz_urlpatterns = [
    path(
        "permissions/validate/me",
        views.PermissionValidationMeView.as_view(),
        name="permission-validation-me",
    ),
    path("roles/", views.RoleListView.as_view(), name="role-list"),
    path("roles/users/", views.RoleUserAPIView.as_view(), name="role-user-list"),
    path("roles/validate-name/", views.RoleNameValidationView.as_view(), name="role-name-validation"),
    path("roles/<str:role_id>/", views.RoleDetailView.as_view(), name="role-detail"),
    path("users/validate/", views.UserValidationAPIView.as_view(), name="user-validation"),
]

admin_console_urlpatterns = [
    path("orgs/", admin_console_views.AdminConsoleOrgsAPIView.as_view(), name="orgs-list"),
    path("users/", admin_console_views.TeamMembersAPIView.as_view(), name="user-list"),
    path(
        "users/<str:username>/assignments/",
        admin_console_views.TeamMemberAssignmentsAPIView.as_view(),
        name="user-assignment-list",
    ),
    path("assignments/", admin_console_views.AssignmentsAPIView.as_view(), name="assignment-list"),
    path("scopes/", admin_console_views.ScopesAPIView.as_view(), name="scope-list"),
    path("role-options/", admin_console_views.RoleOptionsAPIView.as_view(), name="role-option-list"),
]

course_authoring_urlpatterns = [
    path(
        "waffle-flag-states/",
        course_authoring_views.WaffleFlagStatesAPIView.as_view(),
        name="waffle-flag-states",
    ),
]

urlpatterns = authz_urlpatterns + admin_console_urlpatterns + course_authoring_urlpatterns
