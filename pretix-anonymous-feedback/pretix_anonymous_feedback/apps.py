from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class AnonymousFeedbackApp(AppConfig):
    name = "pretix_anonymous_feedback"
    verbose_name = _("Anonymous feedback")

    class PretixPluginMeta:
        name = _("Anonymous feedback")
        version = "1.0.0"
        category = "FEATURE"
        description = _("Collects anonymous ratings and comments about an event.")

    def ready(self):
        from . import signals  # noqa: F401
