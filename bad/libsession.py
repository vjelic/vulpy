import hmac
import json
import base64
import hashlib

from flask import current_app


def _sign(data):
    return hmac.new(current_app.config['SECRET_KEY'].encode(), data, hashlib.sha256).hexdigest()


def create(response, username):
    data = base64.b64encode(json.dumps({'username': username}).encode())
    session = data.decode() + '.' + _sign(data)
    response.set_cookie('vulpy_session', session, secure=True, httponly=True, samesite='Lax')
    return response


def load(request):

    session = {}
    cookie = request.cookies.get('vulpy_session')

    try:
        if cookie:
            data, sep, signature = cookie.rpartition('.')
            if sep and hmac.compare_digest(_sign(data.encode()), signature):
                session = json.loads(base64.b64decode(data))
    except Exception:
        pass

    return session


def destroy(response):
    response.set_cookie('vulpy_session', '', expires=0)
    return response

