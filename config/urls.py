from django.contrib import admin
from django.urls import path, re_path, include

from salesapp.views import admin_login_view, protected_media_view

urlpatterns = [
    # The admin login goes through the same 5-tries lockout as the staff login.
    path('admin/login/', admin_login_view),
    path('admin/', admin.site.urls),
    # Attachments open only for logged-in users (in every mode, not just DEBUG).
    re_path(r'^media/(?P<path>.+)$', protected_media_view, name='protected_media'),
    path('', include('salesapp.urls')),
]
