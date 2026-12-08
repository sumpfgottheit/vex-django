"""Minimaler Settings-Modul für CI und lokale Tests (nicht produktiv nutzen)."""

SECRET_KEY = "ci-only-not-secret"

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "csaf_vex",
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}

USE_TZ = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
