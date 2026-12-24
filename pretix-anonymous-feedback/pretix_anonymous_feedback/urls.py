from django.urls import path

from . import views


urlpatterns = [
    path("control/event/<slug:organizer>/<slug:event>/feedback/", views.results, name="results"),
    path("control/event/<slug:organizer>/<slug:event>/feedback/settings/", views.edit_settings, name="settings"),
    path("control/event/<slug:organizer>/<slug:event>/feedback/reset/", views.reset_results, name="reset"),
]

event_patterns = [
    path("feedback/", views.survey, name="survey"),
]
