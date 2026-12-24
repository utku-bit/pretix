import secrets
import sqlite3
from contextlib import contextmanager, closing
from ipaddress import IPv6Address, ip_address
from pathlib import Path

from django import forms
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db import DatabaseError
from django.http import Http404, HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_http_methods, require_safe
from django_scopes import scope
from i18nfield.strings import LazyI18nString
from pretix.base.models import Checkin
from pretix.base.services.mail import mail
from pretix.control.permissions import event_permission_required
from pretix.helpers.http import get_client_ip
from pretix.helpers.ratelimit import rate_limit
from pretix.multidomain.urlreverse import eventreverse_absolute

from . import feedback_codes


TOPICS = (
    ("overall", gettext_lazy("Overall experience")),
    ("content", gettext_lazy("Content")),
    ("venue", gettext_lazy("Venue")),
    ("communication", gettext_lazy("Communication")),
    ("organization", gettext_lazy("Organization")),
)
SCORES = ("1", "2", "3", "4", "5")
MAX_LINES = 100
MAX_CHARACTERS = 16000
RESULTS_PERMISSION = "event.settings.general:write"
SETTINGS_KEY = "anonymous_feedback"
CODE_EMAIL = LazyI18nString({"en": (
    "Your verification code for anonymous feedback is:\n\n"
    "{code}\n\nThe code is valid for {minutes} minutes."
)})
SAVE_ERROR = gettext_lazy("Your feedback could not be saved. Please try again.")
GRANT_ERROR = gettext_lazy("Please verify your email address again to submit feedback.")


class FeedbackSettingsForm(forms.Form):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, label in TOPICS:
            self.fields[name] = forms.CharField(label=label, max_length=120)
        self.fields["force_login"] = forms.BooleanField(
            label=gettext_lazy("Force Login"),
            required=False,
            help_text=_("Require a successful entry check-in and a one-time code sent to the order email address."),
        )


def feedback_settings(event):
    saved = event.settings.get(SETTINGS_KEY, as_type=dict) or {}
    return {
        **{name: saved.get(name) or default for name, default in TOPICS},
        "force_login": saved.get("force_login") is True,
    }


@contextmanager
def connection(event):
    directory = Path(settings.DATA_DIR) / "anonymous-feedback"
    directory.mkdir(mode=0o700, exist_ok=True)
    with closing(sqlite3.connect(directory / f"{event.pk}.sqlite3")) as db:
        with db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS response (
                    id TEXT PRIMARY KEY,
                    overall INT,
                    content INT,
                    venue INT,
                    communication INT,
                    organization INT,
                    comment TEXT NOT NULL
                ) WITHOUT ROWID
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS answered_ip (
                    fingerprint BLOB PRIMARY KEY
                ) WITHOUT ROWID
            """)
            feedback_codes.create_tables(db)
            yield db


def ip_fingerprint(event, value):
    address = ip_address(value or "")
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return feedback_codes.fingerprint(f"event-{event.pk}-ip", address.compressed)


def control_url(event, view):
    return reverse(f"plugins:pretix_anonymous_feedback:{view}", kwargs={
        "organizer": event.organizer.slug,
        "event": event.slug,
    })


def require_enabled(event):
    if "pretix_anonymous_feedback" not in event.get_plugins():
        raise Http404


def save_response(event, client_ip, ratings, comment, *, grant=None):
    with connection(event) as db:
        if grant is None:
            claim = db.execute(
                "INSERT INTO answered_ip (fingerprint) VALUES (?) ON CONFLICT(fingerprint) DO NOTHING",
                (ip_fingerprint(event, client_ip),),
            )
        else:
            email = feedback_codes.consume(db, grant)
            if email is None:
                return None
            claim = db.execute(
                "INSERT INTO answered_email (email) VALUES (?) ON CONFLICT(email) DO NOTHING",
                email,
            )
        if not claim.rowcount:
            return False
        db.execute(
            "INSERT INTO response VALUES (?, ?, ?, ?, ?, ?, ?)",
            (secrets.token_hex(16), *ratings, comment),
        )
    return True


def has_entry_checkin(event, email):
    with scope(organizer=event.organizer):
        return Checkin.all.filter(
            list__event=event,
            position__order__event=event,
            position__order__email__iexact=email,
            successful=True,
            type=Checkin.TYPE_ENTRY,
        ).exists()


def request_code(request, context):
    try:
        email = forms.EmailField(max_length=254).clean(request.POST.get("email", "")).lower()
    except ValidationError:
        context["error"] = _("Enter a valid email address.")
        return 422
    context["email"] = email
    email_fingerprint = feedback_codes.fingerprint(f"event-{request.event.pk}-email", email)
    try:
        ip = ip_fingerprint(request.event, get_client_ip(request))
        if (
            rate_limit("anonymous-feedback-code-ip", request.event.pk, ip.hex(), max_num=15, expire_time=3600)
            or rate_limit("anonymous-feedback-code-email", request.event.pk, email_fingerprint.hex(), max_num=5, expire_time=3600)
        ):
            context["error"] = _("Too many code requests. Please try again later.")
            return 429
        checked_in = has_entry_checkin(request.event, email)
        with connection(request.event) as db:
            issued = feedback_codes.issue(db, email_fingerprint, checked_in=checked_in)
        if issued is None:
            context["error"] = _("Wait one minute before requesting another code.")
            return 429
        challenge, code = issued
        if code is not None:
            try:
                outgoing = mail(
                    email, _("Your anonymous feedback code"), CODE_EMAIL,
                    {"code": code, "minutes": feedback_codes.CODE_MINUTES},
                    event=request.event, sensitive=True, plain_text_only=True,
                )
            except (DatabaseError, OSError):
                outgoing = None
            if not outgoing:
                with connection(request.event) as db:
                    feedback_codes.cancel(db, challenge)
                context["error"] = _("The code could not be sent. Please try again.")
                return 503
    except (DatabaseError, OSError, ValueError, sqlite3.Error):
        context["error"] = _("A code could not be requested. Please try again later.")
        return 503
    context["challenge"] = challenge
    return 200


def verify_code(request, context):
    challenge = request.POST.get("challenge", "")
    code = request.POST.get("code", "").strip()
    if feedback_codes.TOKEN_PATTERN.fullmatch(challenge):
        context["challenge"] = challenge
    try:
        with connection(request.event) as db:
            grant = feedback_codes.verify(db, challenge, code)
    except (OSError, sqlite3.Error):
        context["error"] = _("The code could not be checked. Please try again.")
        return 503
    if not grant:
        context["error"] = _("The code is invalid or has expired. You can request another one.")
        return 422
    context["grant"] = grant
    return 200


def submit_response(request, context):
    grant = None
    if context["force_login"]:
        grant = request.POST.get("grant", "")
        try:
            with connection(request.event) as db:
                authorized = feedback_codes.valid_grant(db, grant)
        except (OSError, sqlite3.Error):
            context["error"] = SAVE_ERROR
            return 503
        if not authorized:
            context["error"] = GRANT_ERROR
            return 403
        context["grant"] = grant

    scores = [request.POST.get(name, "") for name, _ in TOPICS]
    comment = request.POST.get("comment", "").replace("\r\n", "\n").replace("\r", "\n")
    context["fields"] = [
        (name, label, score) for (name, label, _), score in zip(context["fields"], scores)
    ]
    context["comment"] = comment
    if any(value and value not in SCORES for value in scores):
        context["error"] = _("Choose between 1 and 5 stars.")
    elif comment.count("\n") + 1 > MAX_LINES or len(comment) > MAX_CHARACTERS:
        context["error"] = _("Your comment can contain up to 100 lines and 16,000 characters.")
    elif not (any(scores) or comment.strip()):
        context["error"] = _("Select at least one rating or leave a comment.")
    if context.get("error"):
        return 422

    try:
        ratings = [int(value) if value else None for value in scores]
        saved = save_response(request.event, get_client_ip(request), ratings, comment.strip(), grant=grant)
    except (OSError, ValueError, sqlite3.Error):
        context["error"] = SAVE_ERROR
        return 503
    if saved:
        return 303
    context.pop("grant", None)
    if saved is None:
        context["error"] = GRANT_ERROR
        return 403
    context["error"] = (
        _("Feedback has already been submitted using this email address.")
        if grant else _("Feedback has already been submitted from this IP address.")
    )
    return 409


@csrf_protect
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def survey(request, **kwargs):
    require_enabled(request.event)
    thanks = request.GET.get("submitted") == "1"
    config = feedback_settings(request.event)
    context = {
        "fields": [(name, config[name], "") for name, _ in TOPICS],
        "scores": SCORES,
        "force_login": config["force_login"],
        "thanks": request.method != "POST" and thanks,
        "form_path": request.path,
        "max_characters": MAX_CHARACTERS,
    }
    status = 200
    if request.method == "POST":
        if request.content_type != "application/x-www-form-urlencoded":
            return HttpResponse(_("Invalid form format."), status=415)

        action = request.POST.get("action", "submit")
        if action == "submit":
            status = submit_response(request, context)
        elif config["force_login"] and action == "request_code":
            status = request_code(request, context)
        elif config["force_login"] and action == "verify_code":
            status = verify_code(request, context)
        else:
            return HttpResponse(_("Invalid form submission."), status=400)
        if status == 303:
            return HttpResponse(status=303, headers={"Location": request.path + "?submitted=1"})

    return render(request, "pretixplugins/anonymousfeedback/anonymous.html", context, status=status)


@require_safe
@event_permission_required(RESULTS_PERMISSION)
def results(request, organizer, event):
    require_enabled(request.event)
    config = feedback_settings(request.event)
    with connection(request.event) as db:
        total, = db.execute("SELECT COUNT(*) FROM response").fetchone()
        averages = []
        for field, _ in TOPICS:
            # Column names come from the fixed definitions above.
            count, average = db.execute(f"SELECT COUNT({field}), AVG({field}) FROM response").fetchone()
            averages.append((config[field], count, average))
        comments = [comment for comment, in db.execute(
            "SELECT comment FROM response WHERE comment <> '' ORDER BY id"
        )]
    response = render(request, "pretixplugins/anonymousfeedback/anonymous-results.html", {
        "response_count": total,
        "averages": averages,
        "comments": comments,
        "reset_path": control_url(request.event, "reset"),
        "settings_path": control_url(request.event, "settings"),
        "survey_url": eventreverse_absolute(request.event, "plugins:pretix_anonymous_feedback:survey"),
    })
    response["Cache-Control"] = "private, no-store"
    return response


@require_http_methods(["GET", "HEAD", "POST"])
@event_permission_required(RESULTS_PERMISSION)
@csrf_protect
@never_cache
def edit_settings(request, organizer, event):
    require_enabled(request.event)
    form = FeedbackSettingsForm(
        request.POST if request.method == "POST" else None,
        initial=feedback_settings(request.event),
    )
    status = 200
    if request.method == "POST":
        status = 422
        if form.is_valid():
            try:
                request.event.settings.set(SETTINGS_KEY, form.cleaned_data)
            except DatabaseError:
                form.add_error(None, _("The settings could not be saved. Please try again."))
                status = 503
            else:
                messages.success(request, _("Feedback settings were saved."))
                return HttpResponse(status=303, headers={"Location": control_url(request.event, "results")})
    return render(request, "pretixplugins/anonymousfeedback/anonymous-settings.html", {
        "form": form,
        "results_path": control_url(request.event, "results"),
    }, status=status)


@require_http_methods(["GET", "HEAD", "POST"])
@event_permission_required(RESULTS_PERMISSION)
@csrf_protect
def reset_results(request, organizer, event):
    require_enabled(request.event)
    status = 200
    if request.method == "POST":
        try:
            with connection(request.event) as db:
                db.execute("DELETE FROM response")
                db.execute("DELETE FROM answered_ip")
                db.execute("DELETE FROM answered_email")
                db.execute("DELETE FROM feedback_code")
        except (OSError, sqlite3.Error):
            messages.error(request, _("Please try to reset the feedback again."))
            status = 503
        else:
            messages.success(request, _("Feedback was reset."))
            return HttpResponse(status=303, headers={"Location": control_url(request.event, "results")})
    response = render(request, "pretixplugins/anonymousfeedback/anonymous-reset.html", {
        "results_path": control_url(request.event, "results"),
    }, status=status)
    response["Cache-Control"] = "private, no-store"
    return response
