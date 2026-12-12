import sqlite3
import hmac
import secrets
from flask import Blueprint, render_template, redirect, request, g, session

import libposts
import libuser

mod_posts = Blueprint('mod_posts', __name__, template_folder='templates')


@mod_posts.route('/')
@mod_posts.route('/<username>')
def do_view(username=None):

    if not username:
        if 'username' in g.session:
            username = g.session['username']

    posts = libposts.get_posts(username)
    users = libuser.userlist()

    if not session.get('csrf_token'):
        session['csrf_token'] = secrets.token_hex(32)

    return render_template('posts.view.html', posts=posts, username=username, users=users, csrf_token=session['csrf_token'])


@mod_posts.route('/', methods=['POST'])
def do_create():

    if 'username' not in g.session:
        return redirect('/user/login')

    if request.method == 'POST':

        expected_token = session.get('csrf_token')
        if not expected_token or not hmac.compare_digest(expected_token, request.form.get('csrf_token', '')):
            return redirect('/')

        username = g.session['username']
        text = request.form.get('text')

        libposts.post(username, text)

    return redirect('/')

