"""
ASGI config for ids_system project.
"""
import os
from django.core.asgi import get_asgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ids_system.settings')
application = get_asgi_application()
