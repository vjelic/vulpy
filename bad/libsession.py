import secrets

server_sessions = {}


def create(response, username):
    session_id = secrets.token_urlsafe(32)
    server_sessions[session_id] = {'username': username}
    response.set_cookie('vulpy_session', session_id, secure=True, httponly=True, samesite='Lax')
    return response


def load(request):

    session = {}
    cookie = request.cookies.get('vulpy_session')

    try:
        if cookie:
            session = server_sessions[cookie]
    except Exception:
        pass

    return session


def destroy(response):
    response.set_cookie('vulpy_session', '', expires=0)
    return response

