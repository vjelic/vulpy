import sqlite3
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

    if 'posts_csrf' not in session:
        session['posts_csrf'] = secrets.token_hex(32)

    return render_template('posts.view.html', posts=posts, username=username, users=users, csrf_token=session['posts_csrf'])


@mod_posts.route('/', methods=['POST'])
def do_create():

    if 'username' not in g.session:
        return redirect('/user/login')

    if request.method == 'POST':

        csrf_token = session.get('posts_csrf')
        if not csrf_token or not secrets.compare_digest(csrf_token, request.form.get('csrf_token', '')):
            return redirect('/user/login')

        username = g.session['username']
        text = request.form.get('text')

        libposts.post(username, text)

    return redirect('/')

