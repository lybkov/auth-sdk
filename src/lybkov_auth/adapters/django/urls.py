"""Django URLConf for lybkov-auth BFF routes."""

from __future__ import annotations

from django.urls import path

from . import views

urlpatterns = [
    path("login", views.login_view, name="lybkov_auth_login"),
    path("callback", views.callback_view, name="lybkov_auth_callback"),
    path("logout", views.logout_view, name="lybkov_auth_logout"),
    path("logout/global", views.logout_global_view, name="lybkov_auth_logout_global"),
    path("session", views.session_view, name="lybkov_auth_session"),
    path("me", views.me_view, name="lybkov_auth_me"),
    path("avatar", views.avatar_view, name="lybkov_auth_avatar"),
    path("profile", views.profile_view, name="lybkov_auth_profile"),
    path(
        "backchannel-logout", views.backchannel_logout_view, name="lybkov_auth_backchannel_logout"
    ),
    path("data-deletion", views.data_deletion_view, name="lybkov_auth_data_deletion"),
    path(
        "data-deletion/status",
        views.data_deletion_status_view,
        name="lybkov_auth_data_deletion_status",
    ),
    path(
        "registration/status",
        views.registration_status_view,
        name="lybkov_auth_registration_status",
    ),
]
