"""Django in one file, served by Gunicorn (WSGI): ``gunicorn django_app``."""

from django.conf import settings

settings.configure(
    DEBUG=False,
    SECRET_KEY="framework-test-only",
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["127.0.0.1", "localhost"],
    MIDDLEWARE=[],
    INSTALLED_APPS=[],
    DATABASES={},
)

from django.core.wsgi import get_wsgi_application  # noqa: E402 (after settings)
from django.http import HttpResponse  # noqa: E402
from django.urls import path  # noqa: E402

import common  # noqa: E402


def sign(request):
    return HttpResponse(common.work(request.GET.get("message", "hello")), content_type="text/plain")


def inherited(request):
    return HttpResponse(common.inherited(), content_type="text/plain")


urlpatterns = [path("sign", sign), path("inherited", inherited)]
application = get_wsgi_application()
