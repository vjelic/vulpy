import secrets
import sqlite3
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

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)

    posts = libposts.get_posts(username)
    users = libuser.userlist()

    return render_template('posts.view.html', posts=posts, username=username, users=users, csrf_token=session['csrf_token'])


@mod_posts.route('/', methods=['POST'])
def do_create():

    if 'username' not in g.session:
        return redirect('/user/login')

    if request.method == 'POST':

        csrf_expected = session.get('csrf_token')
        if not csrf_expected or not secrets.compare_digest(request.form.get('csrf_token', ''), csrf_expected):
            return redirect('/')

        username = g.session['username']
        text = request.form.get('text')

        libposts.post(username, text)

    return redirect('/')

