import time

from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash, jsonify
import libuser
import libsession
import libposts
import libapi
from jsonschema import validate, ValidationError


mod_api = Blueprint('mod_api', __name__, template_folder='templates')

key_schema = {
    "type" : "object",
    "required": [ "username", "password" ],
    "properties" : {
        "username" : {"type" : "string", "pattern": "^[a-z]+$"},
        "password" : {"type" : "string"},
    },
    "additionalProperties": False,
}


post_schema = {
    "type" : "object",
    "required": [ "text" ],
    "properties" : {
        "text" : {"type" : "string"},
    },
    "additionalProperties": False,
}


login_attempts = {}
MAX_LOGIN_ATTEMPTS = 5
LOGIN_ATTEMPT_WINDOW = 60


@mod_api.route('/key', methods=['POST'])
def do_key_create():
    data = request.get_json()

    try:
        validate(data, key_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': key_schema}, 400)

    now = time.time()
    attempts = [ t for t in login_attempts.get(data['username'], []) if now - t < LOGIN_ATTEMPT_WINDOW ]
    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
        return jsonify({'error': 'too many login attempts'}), 429

    key = libapi.keygen(data['username'], data['password'])

    if key:
        login_attempts.pop(data['username'], None)
        return jsonify({'key': key}), 200
    else:
        attempts.append(now)
        login_attempts[data['username']] = attempts
        return jsonify({'error': 'invalid login'}), 200


@mod_api.route('/post/<username>', methods=['GET'])
def do_post_list(username):
    posts = libposts.get_posts(username)

    return jsonify(posts)


@mod_api.route('/post', methods=['POST'])
def do_post_create():

    username = libapi.authenticate(request)

    if not username:
        return jsonify({'error': 'invalid authentication'}), 401

    return "You are awesome! Post created."


