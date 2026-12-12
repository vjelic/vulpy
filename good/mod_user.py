import secrets
import time
from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash
import libuser
import libsession
import libmfa

mod_user = Blueprint('mod_user', __name__, template_folder='templates')

login_failures = {}

LOGIN_MAX_FAILURES = 5
LOGIN_FAILURE_PERIOD = 300
LOGIN_FAILURE_DELAY = 1


@mod_user.route('/login', methods=['GET', 'POST'])
def do_login():

    session.pop('username', None)

    if request.method == 'POST':

        username = request.form.get('username')
        password = request.form.get('password')
        otp = request.form.get('otp')

        key = (request.remote_addr, username)
        now = time.time()
        failures = login_failures.get(key)
        if failures and now - failures[0] <= LOGIN_FAILURE_PERIOD and failures[1] >= LOGIN_MAX_FAILURES:
            flash("Too many failed attempts, please try again later.")
            return render_template('user.login.mfa.html')

        username = libuser.login(username, password)

        if not username:
            if failures and now - failures[0] <= LOGIN_FAILURE_PERIOD:
                failures[1] += 1
            else:
                login_failures[key] = [now, 1]
            time.sleep(LOGIN_FAILURE_DELAY)
            flash("Invalid user or password");
            return render_template('user.login.mfa.html')

        if libmfa.mfa_is_enabled(username):
            if not libmfa.mfa_validate(username, otp):
                if failures and now - failures[0] <= LOGIN_FAILURE_PERIOD:
                    failures[1] += 1
                else:
                    login_failures[key] = [now, 1]
                time.sleep(LOGIN_FAILURE_DELAY)
                flash("Invalid OTP");
                return render_template('user.login.mfa.html')

        login_failures.pop(key, None)

        response = make_response(redirect('/'))
        response = libsession.create(request=request, response=response, username=username)
        return response

    return render_template('user.login.mfa.html')


@mod_user.route('/create', methods=['GET', 'POST'])
def do_create():

    session.pop('username', None)

    if request.method == 'POST':

        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('password')

        key = (request.remote_addr, username)
        now = time.time()
        failures = login_failures.get(key)
        if failures and now - failures[0] <= LOGIN_FAILURE_PERIOD and failures[1] >= LOGIN_MAX_FAILURES:
            flash("Too many failed attempts, please try again later.")
            return render_template('user.create.html')

        session['username'] = libuser.login(username, password)

        if not session['username']:
            if failures and now - failures[0] <= LOGIN_FAILURE_PERIOD:
                failures[1] += 1
            else:
                login_failures[key] = [now, 1]
            time.sleep(LOGIN_FAILURE_DELAY)

        if session['username']:
            return redirect('/')

    return render_template('user.create.html')


@mod_user.route('/chpasswd', methods=['GET'])
def do_chpasswd_get():
    csrf_token = secrets.token_hex(32)
    session['chpasswd_csrf'] = csrf_token
    return render_template('user.chpasswd.html', csrf_token=csrf_token)


@mod_user.route('/chpasswd', methods=['POST'])
def do_chpasswd_post():

    if 'username' not in g.session:
        return redirect('/')

    csrf_token = session.pop('chpasswd_csrf', None)
    if not csrf_token or not secrets.compare_digest(csrf_token, request.form.get('csrf_token', '')):
        flash("Invalid or missing form token")
        csrf_token = secrets.token_hex(32)
        session['chpasswd_csrf'] = csrf_token
        return render_template('user.chpasswd.html', csrf_token=csrf_token)

    origin = request.headers.get('origin')
    if origin and origin != request.host_url.rstrip('/'):
        flash("Invalid request origin")
        csrf_token = secrets.token_hex(32)
        session['chpasswd_csrf'] = csrf_token
        return render_template('user.chpasswd.html', csrf_token=csrf_token)

    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    new_password_again = request.form.get('new_password_again')

    if not libuser.login(g.session['username'], current_password):
        flash("Invalid current password")
        csrf_token = secrets.token_hex(32)
        session['chpasswd_csrf'] = csrf_token
        return render_template('user.chpasswd.html', csrf_token=csrf_token)

    if new_password != new_password_again:
        flash("The passwords don't match")
        csrf_token = secrets.token_hex(32)
        session['chpasswd_csrf'] = csrf_token
        return render_template('user.chpasswd.html', csrf_token=csrf_token)

    if not libuser.is_password_allowed(new_password):
        flash("The password don't comply our requirements, please, choose another one.")
        csrf_token = secrets.token_hex(32)
        session['chpasswd_csrf'] = csrf_token
        return render_template('user.chpasswd.html', csrf_token=csrf_token)

    libuser.password_set(g.session['username'], new_password)
    return redirect('/')
    flash("Password changed")

