from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash, jsonify
import libuser
import libsession
import libposts
import libapi
from jsonschema import validate, ValidationError
from time import monotonic


mod_api = Blueprint('mod_api', __name__, template_folder='templates')

key_attempts = {}
key_attempts_window = 60
key_attempts_max = 5


def too_many_key_attempts(ip):
    now = monotonic()
    attempts = [t for t in key_attempts.get(ip, []) if now - t < key_attempts_window]
    if len(attempts) >= key_attempts_max:
        key_attempts[ip] = attempts
        return True
    attempts.append(now)
    key_attempts[ip] = attempts
    return False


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


@mod_api.route('/key', methods=['POST'])
def do_key_create():
    data = request.get_json()

    if too_many_key_attempts(request.remote_addr or 'unknown'):
        return jsonify({'error': 'too many requests'}), 429

    try:
        validate(data, key_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': key_schema}, 400)

    key = libapi.keygen(data['username'], data['password'])

    if key:
        return jsonify({'key': key}), 200
    else:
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


