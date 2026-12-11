import libuser
import hashlib
import re
import secrets
import tempfile

from pathlib import Path

USERNAME_RE = re.compile(r'^[a-zA-Z0-9_.-]+$')
KEY_RE = re.compile(r'^[a-zA-Z0-9]+$')


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    if not USERNAME_RE.fullmatch(username):
        return None

    key = secrets.token_hex(32)

    for f in Path(tempfile.gettempdir()).glob('vulpy.apikey.' + username + '.*'):
        if f.is_file() and f.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()):
            print('removing', f)
            f.unlink()

    keyfile = Path(tempfile.gettempdir()) / 'vulpy.apikey.{}.{}'.format(username, key)
    keyfile.touch(mode=0o600)

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if not key or not KEY_RE.fullmatch(key):
        return None

    for f in Path(tempfile.gettempdir()).glob('vulpy.apikey.*.' + key):
        if f.is_file() and f.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()):
            return f.name.split('.')[2]

    return None

