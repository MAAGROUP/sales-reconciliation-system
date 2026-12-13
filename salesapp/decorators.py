from functools import wraps
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

MAX_UPLOAD_BYTES = 10 * 1024 * 1024   # one limit for every file uploaded anywhere in the system


def _too_big_uploads(request):
    """Names of the uploaded files that are over the limit (empty when the request has no files)."""
    if request.method != 'POST' or not request.FILES:
        return []
    return [f.name for _, files in request.FILES.lists() for f in files if f.size > MAX_UPLOAD_BYTES]


# File types the server accepts. Only pictures and PDFs: a page-like file (.html, .svg, ...)
# would run its own code when Audit opens it from a "View" link. HEIC/HEIF are iPhone photos.
ALLOWED_UPLOAD_EXT = ('.pdf', '.jpg', '.jpeg', '.png', '.heic', '.heif', '.webp', '.gif', '.bmp')
# The few upload fields that take other files (the branch import takes a spreadsheet).
UPLOAD_EXT_BY_FIELD = {'csv_file': ('.csv', '.xlsx')}


def _bad_type_uploads(request):
    """Names of the uploaded files whose type is not allowed for their field."""
    if request.method != 'POST' or not request.FILES:
        return []
    return [f.name for field, files in request.FILES.lists() for f in files
            if not f.name.lower().endswith(UPLOAD_EXT_BY_FIELD.get(field, ALLOWED_UPLOAD_EXT))]


def _back(request):
    back = request.META.get('HTTP_REFERER', '')
    if not back or not url_has_allowed_host_and_scheme(back, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        back = '/'
    return redirect(back)


def role_required(*allowed_roles):
    """Only allow the view if the logged-in user's profile role is in allowed_roles.
    Admin and IT (is_full_access) are always allowed, regardless of allowed_roles."""
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(request, *args, **kwargs):
            profile = getattr(request.user, 'profile', None)
            if profile is None:
                raise PermissionDenied('Your account does not have access to this page.')
            if profile.is_full_access or profile.role in allowed_roles:
                too_big = _too_big_uploads(request)
                if too_big:
                    messages.error(request, f'Not saved: {", ".join(too_big)} is larger than 10 MB. '
                                            'Please choose a smaller file (or a lower-quality photo) and send again.')
                    return _back(request)
                bad_type = _bad_type_uploads(request)
                if bad_type:
                    messages.error(request, f'Not saved: {", ".join(bad_type)} is not an allowed file type. '
                                            'Please attach a photo (JPG, PNG, HEIC) or a PDF and send again.')
                    return _back(request)
                return view_func(request, *args, **kwargs)
            raise PermissionDenied('Your account does not have access to this page.')
        return wrapped
    return decorator
