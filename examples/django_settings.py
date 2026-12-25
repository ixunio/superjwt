"""The settings to run the Django examples."""

import os


ROOT_URLCONF = os.environ.get("ROOT_URLCONF", "django_production")
SECRET_KEY = "not used by the examples"
ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
USE_TZ = True
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
]

# --8<-- [start:simple]
JWT_SECRET_KEY = os.environ["JWT_SECRET_KEY"]  # not the SECRET_KEY of Django
# --8<-- [end:simple]

# --8<-- [start:rest]
REST_FRAMEWORK = {
    # a view is closed, unless it says otherwise
    "DEFAULT_AUTHENTICATION_CLASSES": ["django_rest_access.TokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["django_rest_access.HasScope"],
}
# --8<-- [end:rest]
