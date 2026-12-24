from django.dispatch import receiver
from django.utils.translation import gettext_lazy as _
from pretix.control.signals import nav_event

from .views import RESULTS_PERMISSION, control_url


@receiver(nav_event, dispatch_uid="pretix_anonymous_feedback_nav")
def anonymous_feedback_nav(sender, request, **kwargs):
    if not request.user.has_event_permission(sender.organizer, sender, RESULTS_PERMISSION, request=request):
        return []
    url = control_url(sender, "results")
    return [{"label": _("Anonymous feedback"), "url": url, "active": request.path.startswith(url), "icon": "star"}]
