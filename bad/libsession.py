from itsdangerous import URLSafeTimedSerializer

serializer = URLSafeTimedSerializer('vulpy-session')
ttl = 7200 # seconds


def create(response, username):
    session = serializer.dumps({'username': username})
    response.set_cookie('vulpy_session', session, secure=True, httponly=True, samesite='Lax')
    return response


def load(request):

    session = {}
    cookie = request.cookies.get('vulpy_session')

    try:
        if cookie:
            session = serializer.loads(cookie, max_age=ttl)
    except Exception:
        pass

    return session


def destroy(response):
    response.set_cookie('vulpy_session', '', expires=0)
    return response

