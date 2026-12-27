"""All of the Bounce app."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from enum import auto, IntEnum
from functools import wraps
from itertools import chain
import json
import logging
import os
from pathlib import Path
import sys
from urllib.parse import urlencode, urljoin
from zoneinfo import ZoneInfo

from arroba import xrpc_repo
from arroba.datastore_storage import (
  AtpRemoteBlob,
  AtpRepo,
  DatastoreStorage,
  MemcacheSequences,
)
import arroba.server
import flask
from flask import Flask, redirect, render_template, request
import flask_gae_static
from google.api_core.exceptions import PermissionDenied
from google.cloud import ndb, storage
from google.cloud.ndb.key import Key
from google.protobuf.message import DecodeError
from granary import as2
from granary.bluesky import Bluesky
from granary.mastodon import Mastodon
from granary.pixelfed import Pixelfed
import humanize
import lexrpc.client
from markupsafe import Markup
import oauth_dropins
import oauth_dropins.bluesky
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.indieauth import IndieAuth
import oauth_dropins.mastodon
from oauth_dropins.mastodon import MastodonAuth
import oauth_dropins.pixelfed
from oauth_dropins.pixelfed import PixelfedAuth
import oauth_dropins.threads
from oauth_dropins.threads import ThreadsAuth
from requests import HTTPError, RequestException
from werkzeug.middleware.proxy_fix import ProxyFix
from webutil.appengine_info import DEBUG, LOCAL_SERVER
from webutil import (
    appengine_info,
    appengine_config,
    flask_util,
    util,
)
from webutil.flask_util import (
    canonicalize_domain,
    cloud_tasks_only,
    error,
    flash,
    FlashErrors,
    Found,
    get_required_param,
)
from webutil.models import EnumProperty, JsonProperty
from webutil.util import json_dumps, json_loads

# from Bridgy Fed
from activitypub import ActivityPub, NeedsAlias
import atproto
from atproto import ATProto, MAIN_PDS_DOMAINS
import common
import domains
import ids
from ids import translate_user_id
import memcache
import models
import nostr
from protocol import Protocol
from web import Web

logger = logging.getLogger(__name__)

PROTOCOLS = set(p for p in models.PROTOCOLS.values() if p and p.LABEL != 'ui')

BRIDGY_FED_PROJECT_ID = 'bridgy-federated'
bridgy_fed_ndb = ndb.Client(project=BRIDGY_FED_PROJECT_ID,
                            database=os.environ.get('DATASTORE_DB'))

# point ndb to bounce-migrate's datastore
BOUNCE_PROJECT_ID = 'bounce-migrate'
bounce_ndb = appengine_config.ndb_client = \
    appengine_config.thread_local.ndb_client = ndb.Client(project=BOUNCE_PROJECT_ID)

# Cache-Control header for static files
CACHE_CONTROL = {'Cache-Control': 'public, max-age=3600'}  # 1 hour
# review.html loads Google Charts from gstatic
REVIEW_CSP = {
    'Content-Security-Policy':
        flask_util.MODERN_HEADERS['Content-Security-Policy'].replace(
            "script-src 'self'", "script-src 'self' https://www.gstatic.com"),
}

TASK_REQUESTS_KWARGS = {
    'timeout': 60,  # seconds
}

FOLLOWERS_PREVIEW_LEN = 20

# https://atproto.com/specs/permission
BLUESKY_OAUTH_SCOPE = 'atproto repo:app.bsky.graph.follow?action=create'

# last time our Mastodon and Pixelfed OAuth redirect URIs changed
OAUTH_EXPIRE_APPS_BEFORE = datetime(2026, 12, 25, 18, 1)  # UTC

AUTH_TO_PROTOCOL = {
    BlueskyAuth: ATProto,
    IndieAuth: Web,
    MastodonAuth: ActivityPub,
    PixelfedAuth: ActivityPub,
    ThreadsAuth: ActivityPub,
}
BRIDGE_DOMAIN_TO_PROTOCOL = {
    'atproto.brid.gy': ATProto,
    'bsky.brid.gy': ATProto,
    'ap.brid.gy': ActivityPub,
    'fed.brid.gy': Web,
    'web.brid.gy': Web,
}
# used as the key id in oauth-dropins auth entities and Bridgy Fed user entities
# when we know the protocol someone's migrating to, but not the account yet, since
# it'll be a new account that we create
PROTOCOL_ONLY_ID = 'protocol-only'
SETTINGS_PATH_ALIAS = {
    MastodonAuth: '/settings/aliases',
    PixelfedAuth: '/settings/account/aliases/manage',
}
SETTINGS_PATH_MIGRATE = {
    MastodonAuth: '/settings/migration',
    PixelfedAuth: '/settings/account/migration/manage',
}
DOCS_URL_MIGRATE = {
    MastodonAuth: 'https://docs.joinmastodon.org/user/moving/#migration',
    PixelfedAuth: '/site/kb/your-profile#migration',
}

# if a Migration hasn't been touched in this long, we'll restart its review or
# migrate task on the next user request
STALE_TASK_AGE = timedelta(minutes=5)

CLOUD_STORAGE_BUCKET = 'bridgy-federated.appspot.com'
CLOUD_STORAGE_BASE_URL = 'https://storage.googleapis.com/'

USER_AGENT = 'Bounce (https://bounce.anew.social/)'
util.set_user_agent(USER_AGENT)
lexrpc.client.set_user_agent(USER_AGENT)

DOMAIN = 'bounce.anew.social'
APPSPOT_DOMAIN = 'bounce-migrate.appspot.com'


logger.info(f'DEBUG {DEBUG} LOCAL_SERVER {LOCAL_SERVER}')

#
# Flask app
#
app = Flask(__name__, static_folder=None)
app.template_folder = './templates'
app.jinja_options.update({
    'trim_blocks': True,
    'lstrip_blocks': True,
})
app.json.compact = False
app.config.from_pyfile(Path(__file__).parent / 'config.py')
app.url_map.converters['regex'] = flask_util.RegexConverter
app.before_request(canonicalize_domain(DOMAIN, from_domains=[APPSPOT_DOMAIN]))
# CSRF protection
app.before_request(flask_util.block_cross_origin())
app.after_request(flask_util.default_modern_headers)
app.after_request(flask_util.no_cache_sessions)
app.post(flask_util.CSP_REPORT_PATH)(flask_util.csp_report)
app.register_error_handler(Exception, flask_util.handle_exception)
app.register_error_handler(PermissionDenied, flask_util.handle_read_only_permission_denied)

if LOCAL_SERVER:
    flask_gae_static.init_app(app)

app.wsgi_app = flask_util.ndb_context_middleware(
    app.wsgi_app, client=appengine_config.ndb_client)

# make Flask's request info (request.url etc) reflect the actual end user's HTTP
# request (https, host, etc), based on X-Forwarded-* etc headers
#
# https://docs.cloud.google.com/functions/docs/reference/headers
# https://werkzeug.palletsprojects.com/en/stable/middleware/proxy_fix/
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_for=1)

models.reset_protocol_properties()

if DEBUG or LOCAL_SERVER:
    atproto.init(atproto.RemoteSequences)
else:
    atproto.init(MemcacheSequences)


#
# models
#
class State(IntEnum):
    # don't change these! they're stored in existing migrations in the datastore
    review_followers = 1
    review_follows = 2
    review_analyze = 3
    review_done = 4
    migrate_follows = 5
    migrate_in = 6
    migrate_in_blobs = 7
    migrate_out = 8
    migrate_out_blobs = 10
    migrate_done = 9


class Migration(ndb.Model):
    """Stores state for a migration.

    Key id is '[from auth entity id] [to protocol Bridgy Fed label]', eg
    'did:plc:alice activitypub'.
    """
    from_ = ndb.KeyProperty()  # auth entities
    to = ndb.KeyProperty()

    state = EnumProperty(State)

    # data for review. contents depend on state. if state is review_done, these
    # are template parameters for rendering review.html.
    review = JsonProperty(default={})

    # user ids to follow
    to_follow = ndb.StringProperty(repeated=True)
    followed = ndb.StringProperty(repeated=True)

    # unbridged follow targets, tracked so that we can DM the bouncing user via
    # Bridgy Fed if they eventually bridge. Keys point at Bridgy Fed Users.
    dormant_follows = ndb.KeyProperty(repeated=True)

    # required for migrating from Bluesky; unused for others
    plc_code = ndb.StringProperty()

    last_attempt = ndb.DateTimeProperty(tzinfo=timezone.utc)
    created = ndb.DateTimeProperty(auto_now_add=True, tzinfo=timezone.utc)
    updated = ndb.DateTimeProperty(auto_now=True, tzinfo=timezone.utc)

    @classmethod
    def _key_id(cls, from_auth, to_auth):
        return f'{from_auth.key.id()} {AUTH_TO_PROTOCOL[to_auth.__class__].LABEL}'

    @classmethod
    def get(cls, from_auth, to_auth):
        """
        Args:
          from_auth (oauth_dropins.models.BaseAuth)
          to_auth (oauth_dropins.models.BaseAuth)

        Returns:
          Migration:
        """
        id = cls._key_id(from_auth, to_auth)
        logger.info(f'get Migration {id}')
        return cls.get_by_id(id)

    @classmethod
    @ndb.transactional()
    def get_or_insert(cls, from_auth, to_auth, **kwargs):
        """
        Args:
          from_auth (oauth_dropins.models.BaseAuth)
          to_auth (oauth_dropins.models.BaseAuth)
          kwargs: passed to :meth:`ndb.Model.get_or_insert`

        Returns:
          Migration:
        """
        id = cls._key_id(from_auth, to_auth)
        logger.info(f'get_or_insert Migration {id} {kwargs}')

        if not (migration := cls.get_by_id(id)):
            migration = Migration(id=id, from_=from_auth.key, to=to_auth.key, **kwargs)
            migration.put()

        return migration

    def create_task(self, queue):
        """Creates a review or migrate task for this migration.

        Args:
          queue: 'review' or 'migrate'
        """
        assert queue in ('review', 'migrate'), queue
        common.create_task(queue, app_id=appengine_info.APP_ID, app=app, **{
            'from': self.from_.urlsafe().decode(),
            'to': self.to.urlsafe().decode(),
        })


def url(path, from_auth, to_auth=None, **params):
    """Simple helper to create URLs with from and optional to auth entities.

    Args:
      from_auth (oauth_dropins.models.BaseAuth)
      to_auth (oauth_dropins.models.BaseAuth)
      params (dict): query params to include

    Returns:
      str: URL with ``from`` and optionally ``to`` query params
    """
    # add from and to first, then rest of params, so that they come first in
    # the generated query param string
    vars = {'from': from_auth.key.urlsafe().decode()}
    if to_auth:
        vars['to'] = to_auth.key.urlsafe().decode()
    vars.update(params)

    return path + '?' + urlencode(vars)


def template_vars(logout_bridged=False):
    """Returns base template vars common to most views.

    Args:
      logout_bridged (bool): if True, logs out and omits any login that's a
        bridged copy of another account, ie :func:`is_bridged_copy` is True
    """
    auths = []
    for auth in ndb.get_multi(oauth_dropins.get_logins()):
        if auth:
            user_json = json.loads(auth.user_json)
            if not (source := granary_source(auth)):
                continue
            if logout_bridged and is_bridged_copy(auth):
                logger.info(f"logging out {auth.key.id()}, it's a bridged copy")
                oauth_dropins.logout(auth)
                continue
            auth.url = source.to_as1_actor(user_json).get('url')
            auths.append(auth)

    return {
        'appengine_info': appengine_info,
        'auths': auths,
        'humanize_number': util.humanize_number,
        'MAIN_PDS_DOMAINS': MAIN_PDS_DOMAINS,
        'request': request,
        'util': util,
    }


def render_read_only(template):
    return render_template(template, appengine_info=appengine_info, util=util)

disable_if_read_only = flask_util.disable_if_read_only(render_fn=render_read_only)


def require_accounts(from_params, to_params=None, logged_in=True, failures_to=None,
                     check_bridged=False):
    """Decorator that requires and loads both from and (optionally) to auth entities.

    Passes both entities as positional args to the function, as oauth-dropins auth
    entities. Also performs sanity checks:
    * Both must be logged in (if ``logged_in`` is True)
      * The to account doesn't need to be logged in if it's the bridged copy of the
        from account.
    * They must be different protocols
    * If a Bluesky account is involved, it can't be a did:web
    * Neither can be a bridged copy of another account (if ``check_bridged`` is
      True)

    Args:
      from_params (str or sequence of str): HTTP query param(s) with the url-safe ndb
        key for the from auth entity
      to_params (str or sequence of str): HTTP query param(s) with the url-safe ndb key
        for the to auth entity
      logged_in (bool): whether to require the auth entities are actually logged in
      failures_to (str): optional URL path to redirect to if the user declines or
        an error happens.
      check_bridged (bool): whether to reject accounts that are bridged copies of
        other accounts. Only for the views where the user picks their accounts;
        the from account becomes a bridged copy partway through migrating, so
        the later views have to keep working with it.
    """
    assert from_params
    if isinstance(from_params, str):
        from_params = [from_params]
    if isinstance(to_params, str):
        to_params = [to_params]

    def load(params):
        for param in params:
            if urlsafe_key := request.values.get(param):
                break
        else:
            error(f'missing one of required params: {params}')

        try:
            key = ndb.Key(urlsafe=urlsafe_key)
        except DecodeError as err:
            error(f'invalid {param}', exc_info=True)

        if key.id() == PROTOCOL_ONLY_ID:
            cls = ndb.Model._kind_map[key.kind()]
            return cls(id=PROTOCOL_ONLY_ID)

        return key.get()

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if request.values.get('declined'):
                flash("You'll need to approve the prompt to continue.")
                return redirect(failures_to or '/')

            logins = oauth_dropins.get_logins()

            from_auth = load(from_params)
            if logged_in and (not from_auth or from_auth.key not in logins):
                logger.warning(f'not logged in for {from_params}: {util.redact(request.values)}')
                raise Found(location='/')

            if check_bridged and is_bridged_copy(from_auth):
                logger.warning(f'{from_auth.key.id()} is a bridged copy')
                flash(f"{from_auth.user_display_name()} is a bridged copy of another account, so it can't be migrated.")
                oauth_dropins.logout(from_auth)
                return redirect('/from')

            args += (from_auth,)

            to_auth = None
            if to_params:
                if not (to_auth := load(to_params)):
                    logger.warning(f'not logged in for {to_params}: {util.redact(request.values)}')
                    raise Found(location='/')

                from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
                to_proto = AUTH_TO_PROTOCOL[to_auth.__class__]

                if from_proto == to_proto:
                    error(f"Can't migrate {from_proto.LABEL} to {to_proto.LABEL}")

                if (logged_in and to_auth.key not in logins
                        and to_auth.key.id() != PROTOCOL_ONLY_ID):
                    from_user = get_user(from_auth)
                    # check if we're migrating a bridged Bluesky account itself to a
                    # new PDS. note that this requires the auth entity key id to be
                    # the same as the Bridgy Fed user id for to_proto!
                    with ndb.context.Context(bridgy_fed_ndb).use():
                        from_bridged_id = from_user.id_as(to_proto)
                    if from_bridged_id != to_auth.key.id():
                        logger.warning(f'not logged in for {to_auth.key}')
                        raise Found(location='/')

                if check_bridged and is_bridged_copy(to_auth):
                    logger.warning(f'{to_auth.key.id()} is a bridged copy')
                    flash(f"{to_auth.user_display_name()} is a bridged copy of another account, so you can't migrate to it.")
                    oauth_dropins.logout(to_auth)
                    return redirect(url('/to', from_auth))

                args += (to_auth,)

            # Check for did:web in Bluesky accounts
            for auth in (from_auth, to_auth):
                if (isinstance(auth, BlueskyAuth)
                        and auth.key.id().startswith('did:web:')):
                    flash('Sorry, did:webs are not currently supported.')
                    return redirect('/')

            return fn(*args, **kwargs)
        return wrapper
    return decorator



def granary_source(auth, with_auth=False, **requests_kwargs):
    """Returns a granary source instance for a given auth entity.

    Args:
      auth (oauth_dropins.models.BaseAuth)
      with_auth (bool)
      requests_kwargs (dict): passed to :func:`requests.get`/:func:`requests.post`

    Returns:
      granary.source.Source:
    """
    if isinstance(auth, (MastodonAuth, PixelfedAuth)):
        try:
            instance = instance=auth.instance()
        except RuntimeError as e:
            # the MastodonApp entity probably got deleted manually. oauth-dropins
            # will have cleaned this up and logged out the bad login.
            return None

        cls = {
            MastodonAuth: Mastodon,
            PixelfedAuth: Pixelfed,
        }[auth.__class__]
        return cls(instance, access_token=auth.access_token_str,
                   user_id=auth.user_id(), **requests_kwargs)

    elif isinstance(auth, BlueskyAuth):
        if with_auth:
            return Bluesky.from_auth(auth, bluesky_oauth_client_metadata(),
                                     **requests_kwargs)
        return Bluesky(pds_url=auth.pds_url, handle=auth.user_display_name(),
                       did=auth.key.id(), **requests_kwargs)


def check_token(auth, failures_to):
    """Checks that a auth entity's token(s) are still valid.

    Right now, only supports Bluesky OAuth sessions. Their refresh tokens expire, so
    check them before starting tasks that use them. If expired, log out and redirect
    the user to log in again interactively.

    Args:
      auth (oauth_dropins.models.BaseAuth): no-op if it's not a
        :class:`BlueskyAuth`
      failures_to (str): URL path to redirect to if the session has expired

    Raises:
      werkzeug.exceptions.HTTPException: if the session has expired

    """
    if not isinstance(auth, BlueskyAuth):
        return

    try:
        granary_source(auth, with_auth=True).client.com.atproto.server.getSession()
    except BaseException as e:
        code, _ = util.interpret_http_exception(e)
        if code != '401':
            raise
        logger.info(f"{auth.key_id()}'s Bluesky session has expired, logging out")
        oauth_dropins.logout(auth)
        flash(f'Your Bluesky login for {auth.user_display_name()} has expired. Please log in again.')
        raise Found(location=failures_to)


def user_id(auth):
    """Returns the Bridgy Fed user id for a given auth entity.

    Args:
      auth (oauth_dropins.models.BaseAuth)

    Returns:
      str:
    """
    return (auth.actor_id() if AUTH_TO_PROTOCOL[auth.__class__] == ActivityPub
            else auth.key.id())


def get_user(auth):
    """Loads and returns the Bridgy Fed user for a given auth entity.

    Args:
      auth (oauth_dropins.models.BaseAuth)

    Returns:
      models.User:
    """
    proto = AUTH_TO_PROTOCOL[auth.__class__]

    if auth.key.id() == PROTOCOL_ONLY_ID:
        return proto(id=PROTOCOL_ONLY_ID)

    with ndb.context.Context(bridgy_fed_ndb).use():
        return proto.get_or_create(user_id(auth), allow_opt_out=True)


def is_bridged_copy(auth):
    """Returns True if an account is a bridged copy of another Bridgy Fed account.

    Eg a Bluesky account that Bridgy Fed created for a fediverse account, or one
    that's been migrated into Bridgy Fed and is now the bridged copy of the
    fediverse account it was migrated to. Migrating these is never what the user
    wants; they should use the original account instead.

    Args:
      auth (oauth_dropins.models.BaseAuth)

    Returns:
      bool:
    """
    if not auth or auth.key.id() == PROTOCOL_ONLY_ID:
        return False

    if not (id := user_id(auth)):
        return False

    with ndb.context.Context(bridgy_fed_ndb).use():
        # eg an ActivityPub actor on bsky.brid.gy
        if util.is_web(id) and Protocol.for_bridgy_subdomain(id):
            return True

        return bool(models.get_original_user_key(id))


def new_to_handle(from_user, to_user, to_auth):
    """Helper to determine a migrated user's new handle in the to protocol.

    Passes through to ``from_user.handle_as(to_proto)`` except:
    * if ``to_user`` is ATProto and ``from_user`` doesn't have a custom handle
      in ATProto, uses ``to_auth.user_json['handle']``

    Args:
      from_user (models.User)
      to_user (models.User)
      to_auth (oauth_dropins.models.BaseAuth)

    Returns:
      str: ``from_user``'s handle in ``to_proto``
    """
    to_proto = to_user.__class__

    with ndb.context.Context(bridgy_fed_ndb).use():
        handle = from_user.handle_as(to_proto)

    if to_proto.LABEL == 'atproto' and handle and handle.endswith(domains.SUPERDOMAIN):
        if to_auth.session and (session_handle := to_auth.session.get('handle')):
            return session_handle

    return handle


def new_from_handle(to_user, from_user, to_auth):
    """Helper to determine a migrated user's new handle in the from protocol.

    Passes through to ``to_user.handle_as(from_proto)`` except:
    * if ``to_user`` is ATProto and ``from_user`` doesn't have a custom handle
      in ATProto, uses ``to_auth.user_json['handle']``

    Args:
      to_user (models.User)
      from_user (models.User)
      to_auth (oauth_dropins.models.BaseAuth)

    Returns:
      str: ``to_user``'s handle in ``from_user``'s protocol
    """
    if isinstance(to_user, ATProto):
        return ids.translate_handle(handle=new_to_handle(from_user, to_user, to_auth),
                                    from_=ATProto, to=from_user)

    with ndb.context.Context(bridgy_fed_ndb).use():
        return to_user.handle_as(from_user.__class__)


#
# views
#
@app.get('/')
@flask_util.headers(CACHE_CONTROL)
def front_page():
    """View for the front page."""
    return render_template('index.html', **template_vars())


@app.get('/docs')
@flask_util.headers(CACHE_CONTROL)
def docs():
    """View for the docs page."""
    return render_template('docs.html', **template_vars())


@app.post('/logout')
def logout():
    """Logs the user out of all current login sessions."""
    oauth_dropins.logout()
    flash("OK, you're now logged out.")
    return redirect('/')


@app.get('/from')
@disable_if_read_only
def choose_from():
    """Choose account to migrate from."""
    vars = template_vars(logout_bridged=True)

    accounts = vars['auths']
    for acct in accounts:
        acct.url = url('/to', acct)

    return render_template(
        'accounts.html',
        body_id='from',
        accounts=accounts,
        bluesky_button=oauth_dropins.bluesky.Start.button_html(
            '/oauth/bluesky/start/from',
            image_prefix='/oauth_dropins_static/'),
        mastodon_button=oauth_dropins.mastodon.Start.button_html(
            '/oauth/mastodon/start/from',
            image_prefix='/oauth_dropins_static/'),
        pixelfed_button=oauth_dropins.pixelfed.Start.button_html(
            '/oauth/pixelfed/start/from',
            image_prefix='/oauth_dropins_static/'),
        # https://github.com/snarfed/bounce/issues/57
        # threads_button=oauth_dropins.threads.Start.button_html(
        #     '/oauth/threads/start/from',
        #     image_prefix='/oauth_dropins_static/'),
        **vars,
    )


@app.get('/to')
@disable_if_read_only
@require_accounts(('from', 'auth_entity'), failures_to='/from', check_bridged=True)
def choose_to(from_auth):
    """Choose account to migrate to."""
    if from_auth.key.id().startswith('did:web:'):
        flash('Sorry, did:webs are not currently supported.')
        return redirect('/')

    vars = template_vars(logout_bridged=True)

    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    accounts = [auth for auth in vars['auths']
                if from_proto != AUTH_TO_PROTOCOL[auth.__class__]]
    for acct in accounts:
        acct.url = url('/review', from_auth, acct)

    atproto_protocol_only_url = url('/review', from_auth,
                                    BlueskyAuth(id=PROTOCOL_ONLY_ID))

    state = Markup('<input type="hidden" name="state" value="{}" />').format(
        from_auth.key.urlsafe().decode())
    if from_proto != ATProto:
        vars['bluesky_button'] = oauth_dropins.bluesky.Start.button_html(
            '/oauth/bluesky/start/to',
            image_prefix='/oauth_dropins_static/', form_extra=state)
    if from_proto != ActivityPub:
        vars.update({
            'mastodon_button': oauth_dropins.mastodon.Start.button_html(
                '/oauth/mastodon/start/to',
                image_prefix='/oauth_dropins_static/', form_extra=state),
            'pixelfed_button': oauth_dropins.pixelfed.Start.button_html(
                '/oauth/pixelfed/start/to',
                image_prefix='/oauth_dropins_static/', form_extra=state),
            # https://github.com/snarfed/bounce/issues/57
            # 'threads_button': oauth_dropins.threads.Start.button_html(
            #     '/oauth/threads/start/to',
            #     image_prefix='/oauth_dropins_static/', form_extra=state),
        })

    return render_template(
        'accounts.html',
        body_id='to',
        from_auth=from_auth,
        from_proto=from_proto,
        accounts=accounts,
        atproto_protocol_only_url=atproto_protocol_only_url,
        offer_new_account=(from_proto != ATProto),
        **vars,
    )


@app.get('/review')
@flask_util.headers(REVIEW_CSP)
@disable_if_read_only
@require_accounts(('from', 'state'), ('to', 'auth_entity'), failures_to='/from',
                  check_bridged=True)
def review(from_auth, to_auth):
    """Reviews a "from" account's followers and follows."""
    force = 'force' in request.args

    migration = Migration.get_or_insert(from_auth, to_auth)

    if migration.state and migration.state >= State.migrate_follows:
        msg = f'{from_auth.user_display_name()} has already begun migrating to {migration.to.get().user_display_name()}.'
        if migration.to == to_auth.key:
            logger.info(msg)
            return redirect(url('/migrate', from_auth, to_auth))
        else:
            flash(msg)
            return redirect(url('/to', from_auth))

    # check that "to" user is eligible
    get_user(to_auth)

    if migration.to and migration.to != to_auth.key:
        logger.info(f'  overwriting existing to {migration.to} with {to_auth.key}')
        migration.to = to_auth.key

    if force:
        # restart from the beginning
        migration.state = State.review_followers
        migration.review = {}
        migration.followed = []
        migration.to_follow = []
        migration.dormant_follows = []

    new_task = force or util.now() - migration.updated >= STALE_TASK_AGE
    if not migration.state:
        migration.state = State.review_followers
        new_task = True

    if new_task:
        check_token(from_auth, '/from')

    migration.put()

    if new_task:
        migration.create_task('review')

    if force:
        # don't meta refresh reload with the force query param, since that would
        # create a new task on every refresh
        path, _ = util.remove_query_param(request.full_path, 'force')
        return redirect(path)

    next_path = '/confirm'
    if isinstance(to_auth, BlueskyAuth) and to_auth.key.id() == PROTOCOL_ONLY_ID:
        next_path = '/bluesky-new-pds'

    return render_template(
        ('review.html' if migration.state == State.review_done
         else 'review_progress.html'),
        from_auth=from_auth,
        to_auth=to_auth,
        migration=migration,
        next_path=next_path,
        State=State,
        **migration.review,
        **template_vars(),
    )


@app.post('/queue/review')
@cloud_tasks_only()
@require_accounts('from', 'to', logged_in=False)
def review_task(from_auth, to_auth):
    """Review a "from" account's followers and follows."""
    logger.info(f'Params: {list(request.values.items())}')
    logger.info(f'Reviewing {from_auth.key.id()} {from_auth.user_display_name()} => {to_auth.site_name()}')
    migration = Migration.get(from_auth, to_auth)
    assert migration, (from_auth, to_auth)

    logger.info(f'  {migration.key} {migration.state.name if migration.state else "new"}')
    if migration.state is None:
        migration.state = State.review_followers
    assert migration.state <= State.review_done

    source = granary_source(from_auth, with_auth=True, **TASK_REQUESTS_KWARGS)
    from_auth.url = source.to_as1_actor(json.loads(from_auth.user_json)).get('url')

    # Process based on migration state
    if migration.state == State.review_followers:
        logger.info('starting review_followers')
        review_followers(migration, from_auth)
        migration.state = State.review_follows
        migration.put()
        logger.info('finished, now at review_follows')

    if migration.state == State.review_follows:
        logger.info('starting review_follows')
        review_follows(migration, from_auth, to_auth)
        migration.state = State.review_analyze
        migration.put()
        logger.info('finished, now at review_analyze')

    if migration.state == State.review_analyze:
        logger.info('starting review_analyze')
        analyze_review(migration, from_auth)
        migration.state = State.review_done
        migration.put()
        logger.info('finished, now at review_done')

    return 'OK'


def review_followers(migration, from_auth):
    """Fetches followers for the account being reviewed.

    Args:
      migration (Migration)
      from_auth (oauth_dropins.models.BaseAuth)
    """
    logger.info(f'Fetching followers for {from_auth.key_id()}')
    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]

    source = granary_source(from_auth, with_auth=True, **TASK_REQUESTS_KWARGS)

    with ndb.context.Context(bridgy_fed_ndb).use():
        bot_user_ids = common.bot_user_ids()
    followers = [f for f in source.get_followers()
                 if f.get('id') and f['id'] not in bot_user_ids]

    if not followers:
        logger.info('no followers!')
        migration.review.update({
            'followers_preview_raw': [],
            'follower_counts': [],
        })
        return

    ids = [f['id'] for f in followers]

    for follower in followers:
        follower['image'] = util.get_first(follower, 'image')

    if from_proto.HAS_COPIES:
        follower_counts = []
        with ndb.context.Context(bridgy_fed_ndb).use():
            for proto in PROTOCOLS:
                if proto != from_proto:
                    count = proto.query(proto.copies.uri.IN(ids)).count()
                    follower_counts.append([proto.__name__, count])
        rest = sum(count for _, count in follower_counts)
        follower_counts.append([from_proto.__name__, len(followers) - rest])

    else:
        by_proto = defaultdict(list)
        for id in ids:
            domain = util.domain_from_link(id)
            by_proto[BRIDGE_DOMAIN_TO_PROTOCOL.get(domain, ActivityPub)].append(id)
        follower_counts = list((model.__name__, len(ids))
                               for model, ids in by_proto.items())

    logger.info(f'  {len(followers)} total, {follower_counts}')

    migration.review.update({
        'followers_preview_raw': followers[:FOLLOWERS_PREVIEW_LEN],
        'follower_counts': follower_counts,
    })


def review_follows(migration, from_auth, to_auth):
    """Fetches follows for the account being reviewed.

    Args:
      migration (Migration)
      from_auth (oauth_dropins.models.BaseAuth)
      to_auth (oauth_dropins.models.BaseAuth)
    """
    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    to_proto = AUTH_TO_PROTOCOL[to_auth.__class__]
    logger.info(f'Fetching follows for {from_auth.key_id()} with to proto {to_proto.LABEL}')

    source = granary_source(from_auth, with_auth=True, **TASK_REQUESTS_KWARGS)

    with ndb.context.Context(bridgy_fed_ndb).use():
        bot_user_ids = common.bot_user_ids()
    follows = [f for f in source.get_follows() if f.get('id') not in bot_user_ids]

    if not follows:
        logger.info('no follows!')
        migration.review.update({
            'follows_preview_raw': [],
            'follow_counts': [],
            'total_bridged_follows': 0,
        })
        return

    ids_by_proto = defaultdict(list)
    for followee in follows:
        followee['image'] = util.get_first(followee, 'image')
        id = domains.unwrap(followee.get('id'))
        proto = Protocol.for_id(id, remote=False) or from_proto
        ids_by_proto[proto].append(id)

    to_follow = []      # Users (with only key populated, no properties)
    to_follow_ids = []  # str user ids, in to_proto
    follow_counts = []  # (str protocol class, count)

    with ndb.context.Context(bridgy_fed_ndb).use():
        if from_proto.HAS_COPIES:
            ids = list(chain(*ids_by_proto.values()))
            for proto in PROTOCOLS:
                if proto == from_proto:
                    query = proto.query(proto.key.IN([proto(id=id).key for id in ids]))
                else:
                    # fetched as full entities (not keys) so their copies can
                    # be inspected below for the dormant_follows computation
                    query = proto.query(proto.copies.uri.IN(ids))
                if proto != to_proto:
                    query = query.filter(proto.enabled_protocols == to_proto.LABEL)
                users = query.fetch()
                to_follow.extend(users)
                follow_counts.append([f'{proto.__name__}', len(users)])

        else:
            for proto, ids in ids_by_proto.items():
                if proto == to_proto:
                    bridged = ids
                    to_follow_ids.extend(ids)
                else:
                    query = proto.query(
                        proto.key.IN([proto(id=id).key for id in ids]),
                        proto.enabled_protocols == to_proto.LABEL,
                    )
                    bridged = query.fetch(keys_only=True)
                    to_follow.extend(proto(key=key) for key in bridged)

                follow_counts.append([f'{proto.__name__}', len(bridged)])

        for user in to_follow:
            if id := user.id_as(to_proto):
                to_follow_ids.append(id)

        # any original follow that didn't end up bridged gets tracked as
        # dormant, so we can DM the bouncing user if it bridges later. user ids
        # are globally unique, so translated to_proto ids in to_follow_ids
        # can't collide with originals in ids_by_proto.
        bridged = (set(to_follow_ids)
                   | {u.key.id() for u in to_follow}
                   | {c.uri for u in to_follow for c in u.copies})

    # build dormant_follows keys outside the bridgy_fed_ndb context so they
    # can be stored in the bounce datastore
    # https://console.cloud.google.com/errors/detail/CO-fpZfMq_6ktgE;service=bounce;time=P7D;locations=global?project=bridgy-federated
    for proto, ids in ids_by_proto.items():
        for id in ids:
            key = ndb.Key(proto._get_kind(), id)
            if id not in bridged and key not in migration.dormant_follows:
                migration.dormant_follows.append(key)

    for id in to_follow_ids:
        if id not in migration.followed and id not in migration.to_follow:
            migration.to_follow.append(id)

    total_bridged_follows = sum(count for _, count in follow_counts)
    follow_counts.append(['not bridged', len(follows) - total_bridged_follows])

    logger.info(f'{len(follows)} total, {follow_counts}')

    migration.review.update({
        'follows_preview_raw': follows[:FOLLOWERS_PREVIEW_LEN],
        'follow_counts': follow_counts,
        'total_bridged_follows': total_bridged_follows,
    })


def analyze_review(migration, from_auth):
    """Analyzes the follow/follower data and generates previews.

    Args:
      migration (Migration)
    """
    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    logger.info(f'Generating review for {from_auth.key_id()}')

    # generate previews of individual follower and following users (BF Users)
    followers_preview = []
    follows_preview = []
    with ndb.context.Context(bridgy_fed_ndb).use():
        for raw, preview in (
                (migration.review['followers_preview_raw'], followers_preview),
                (migration.review['follows_preview_raw'], follows_preview),
        ):
            for actor in raw[:FOLLOWERS_PREVIEW_LEN]:
                user = None
                id = actor['id']
                if from_proto.HAS_COPIES:
                    if key := models.get_original_user_key(id):
                        user = key.get()
                    else:
                        user = from_proto.get_or_create(id, allow_opt_out=True)
                else:
                    if proto := Protocol.for_id(id):
                        if proto != from_proto:
                            id = translate_user_id(id=id, from_=from_proto, to=proto)
                        user = proto.get_or_create(id, allow_opt_out=True)

                if user:
                    preview.append(user.html_link(pictures=True))

    # total counts, percentage of follows that will be kept
    follow_counts = migration.review['follow_counts']
    total_follows = sum(count for _, count in follow_counts)

    follower_counts = migration.review['follower_counts']
    total_followers = sum(count for _, count in follower_counts)

    keep_follows_pct = 100
    if total_follows > 0:
        total_bridged_follows = migration.review['total_bridged_follows']
        assert total_bridged_follows <= total_follows
        keep_follows_pct = round(total_bridged_follows / total_follows * 100)

    migration.review.update({
        'followers_preview': followers_preview,
        'follows_preview': follows_preview,
        'total_followers': total_followers,
        'total_follows': total_follows,
        'follower_counts': [['type', 'count']] + sorted(follower_counts),
        'follow_counts': [['type', 'count']] + sorted(follow_counts),
        'keep_follows_pct': keep_follows_pct,
    })


@app.get('/bluesky-password')
@disable_if_read_only
@require_accounts('from', 'to')
def bluesky_password(from_auth, to_auth):
    """View for entering the user's Bluesky password."""
    if not isinstance(from_auth, BlueskyAuth):
        error(f'{from_auth.key.id()} is not Bluesky')

    return render_template(
        'bluesky_password.html',
        from_auth=from_auth,
        to_auth=to_auth,
        **template_vars(),
    )


# NOTE: the account migration flow below (PDS setup, account creation, the
# alsoKnownAs/NeedsAlias check) is largely duplicated in bridgy-fed's dms.py
# migrate-to DM commands and pages.py settings endpoints. Keep the three in sync.
@app.get('/bluesky-new-pds')
@disable_if_read_only
@require_accounts('from')
def bluesky_new_pds(from_auth):
    """View for choosing a new Bluesky PDS."""
    return render_template(
        'bluesky_new_pds.html',
        from_auth=from_auth,
        **template_vars(),
    )


@app.post('/bluesky-new-pds')
@disable_if_read_only
@require_accounts('from')
def bluesky_new_pds_post(from_auth):
    """Calls describeServer on the new PDS and shows details form."""
    pds = get_required_param('pds')

    if util.domain_or_parent_in(pds, MAIN_PDS_DOMAINS):
        flash(Markup("Sorry, we can't yet migrate to {}; it <a href=\"https://docs.bsky.app/blog/incoming-migration\">only allows accounts that it originally created</a>.").format(util.domain_from_link(pds)))
        return redirect(url('/bluesky-new-pds', from_auth))

    client = lexrpc.Client(pds, requests_session=util.session)

    try:
        desc = client.com.atproto.server.describeServer()
    except Exception as e:
        _, body = util.interpret_http_exception(e)
        flash(f"Couldn't connect to pds: {body}")
        return redirect(url('/bluesky-new-pds', from_auth))

    if not (user_domains := desc['availableUserDomains']):
        flash(f"{util.domain_from_link(pds)} doesn't advertise any handle domains")
        return redirect(url('/bluesky-new-pds', from_auth))

    handle_domain = user_domains[0]
    if not handle_domain.startswith('.'):
        handle_domain = '.' + handle_domain

    from_user = get_user(from_auth)
    with ndb.context.Context(bridgy_fed_ndb).use():
        at_handle = from_user.handle_as(ATProto)
    show_handle = not at_handle or at_handle.endswith(domains.SUPERDOMAIN)

    vars = {
        'pds': pds,
        'handle_domain': handle_domain,
        'show_handle': str(show_handle is True).lower(),
        'show_invite_code': str(desc.get('inviteCodeRequired') is True).lower(),
    }

    if phone_verif := desc.get('phoneVerificationRequired'):
        return redirect(url('/bluesky-phone-verification', from_auth, **vars))

    vars['show_phone_verification_code'] = str(bool(phone_verif)).lower()
    return redirect(url('/bluesky-create-account', from_auth, **vars))


@app.get('/bluesky-phone-verification')
@disable_if_read_only
@require_accounts('from')
def bluesky_phone_verification(from_auth):
    """View for entering phone number for PDS verification."""
    return render_template(
        'bluesky_phone_verification.html',
        from_auth=from_auth,
        **request.values,
        **template_vars(),
    )


@app.post('/bluesky-phone-verification')
@disable_if_read_only
@require_accounts('from')
def bluesky_phone_verification_post(from_auth):
    """Sends phone verification SMS via PDS and shows create account form."""
    pds = get_required_param('pds')
    phone_number = get_required_param('phone_number')
    client = lexrpc.Client(pds, requests_session=util.session)

    try:
        client.com.atproto.temp.requestPhoneVerification(
            {'phoneNumber': phone_number})
    except Exception as e:
        _, body = util.interpret_http_exception(e)
        flash(f'Error requesting phone verification: {body}')
        return render_template(
            'bluesky_phone_verification.html',
            from_auth=from_auth,
            **request.values,
            **template_vars(),
        )

    vals = request.values.to_dict(flat=True)
    vals.pop('from')
    vals['show_phone_verification_code'] = 'true'
    return redirect(url('/bluesky-create-account', from_auth, **vals))


@app.get('/bluesky-create-account')
@disable_if_read_only
@require_accounts('from')
def bluesky_create_account_get(from_auth):
    """View for entering email, password, etc. for a new Bluesky account."""
    vals = request.values.to_dict(flat=True)
    vals.setdefault('show_phone_verification_code', 'false')
    vals.setdefault('show_invite_code', 'false')
    return render_template(
        'bluesky_create_account.html',
        from_auth=from_auth,
        **vals,
        **template_vars(),
    )


@app.post('/bluesky-create-account')
@disable_if_read_only
@require_accounts('from')
def bluesky_create_account(from_auth):
    """Creates a new Bluesky account on a given PDS."""
    pds = get_required_param('pds')
    from_user = get_user(from_auth)

    # just check that these are there
    get_required_param('show_handle')
    get_required_param('show_invite_code')
    get_required_param('show_phone_verification_code')

    handle = request.values.get('handle')
    if handle:
        handle = handle + get_required_param('handle_domain')

    if not from_user.is_enabled(ATProto, explicit=True):
        try:
            with ndb.context.Context(bridgy_fed_ndb).use():
                from_user.enable_protocol(ATProto)
        except common.ErrorButDoNotRetryTask as e:
            msg = str(e)
            if (resp := e.get_response()) and resp.is_json:
                msg = resp.json['error']
            flash(f"Couldn't create a new Bluesky account: {msg}")
            return redirect(url('/to', from_auth))

    try:
        with ndb.context.Context(bridgy_fed_ndb).use():
            resp = ATProto.create_account_for_migrate_out(
                from_user, pds=pds, handle=handle,
                email=get_required_param('email'),
                password=get_required_param('password'),
                invite_code=request.values.get('invite_code'),
                phone_number=request.values.get('phone_number'),
                phone_verification_code=request.values.get('phone_verification_code'))
    except HTTPError as e:
        msg = str(e)
        if (e.response is not None
                and util.content_type(e.response) == 'application/json'):
            # https://atproto.com/specs/xrpc#error-responses
            msg = e.response.json().get('message') or e.response.json().get('error')
        flash(f'Error from {util.domain_from_link(pds)}: {msg}')

        vals = {k: v for k, v in request.values.items() if k != 'from'}
        return redirect(url('/bluesky-create-account', from_auth, **vals))

    # extract and store tokens from createAccount response
    did = from_user.get_copy(ATProto)
    with ndb.context.Context(bridgy_fed_ndb).use():
        user_json = {
            '$type': 'app.bsky.actor.defs#profileViewDetailed',
            'did': did,
            'handle': resp['handle'],
            # used by migrate_out_blobs
            'protocolOnly': True,
        }

    # make auth entity for new Bluesky account; point migration to it
    to_auth = BlueskyAuth(id=did, pds_url=pds, session=resp,
                          user_json=json_dumps(user_json))
    to_auth.put()

    migration = Migration.get(from_auth, to_auth)
    logger.info(f'updating migration {migration.key} with to auth {to_auth.key}')
    migration.to = to_auth.key
    migration.put()

    return redirect(url('/confirm', from_auth, to_auth))


@app.route('/confirm', methods=['GET', 'POST'])
@disable_if_read_only
@require_accounts('from', 'to')
def confirm(from_auth, to_auth):
    """View for the migration confirmation page."""
    migration = Migration.get(from_auth, to_auth)
    if not migration:
        return redirect(url('/to', from_auth))
    if migration.state and migration.state > State.review_done:
        return redirect(url('/migrate', from_auth, to_auth))

    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    to_proto = AUTH_TO_PROTOCOL[to_auth.__class__]
    to_user = get_user(to_auth)

    # first, do all the checks that don't add request params:
    # * if to user is already bridged back, need to disable that
    # * if to AP, and from user is already bridged, need to set alias
    if from_proto.HAS_COPIES and to_user.is_enabled(from_proto):
        return redirect(url('/disable-bridging', from_auth, to_auth))

    from_user = get_user(from_auth)
    if from_user.is_enabled(to_proto):
        try:
            with ndb.context.Context(bridgy_fed_ndb).use():
                to_proto.check_can_migrate_out(from_user, to_user.key.id())
        except NeedsAlias:
            return redirect(url('/set-alsoKnownAs', from_auth, to_auth))
        except ValueError as e:
            msg = str(e)
            logger.info(msg)
            flash(f"{from_auth.user_display_name()} isn't ready to migrate: {msg}")
            return redirect(url('/review', from_auth, to_auth))

    # now, the checks that add request params:
    # * from Bluesky needs password
    if isinstance(from_auth, BlueskyAuth):
        if not (password := request.values.get('password')):
            return redirect(url('/bluesky-password', from_auth, to_auth))

        # ask their PDS to email them a code that we'll need for it to sign the
        # PLC update operation
        bsky = Bluesky(pds_url=from_auth.pds_url, did=from_auth.key.id(),
                       handle=from_auth.user_display_name(), app_password=password)
        try:
            bsky.client.com.atproto.identity.requestPlcOperationSignature()
        except RequestException as e:
            _, body = util.interpret_http_exception(e)
            try:
                if json_loads(body).get('error') == 'AuthFactorTokenRequired':
                    flash(Markup("Sorry, we don't support Bluesky accounts with 2FA enabled yet. <a href='https://github.com/snarfed/bounce/issues/54'>Details here.</a> Feel free to disable 2FA on your account and try again!"))
                    return redirect(url('/bluesky-password', from_auth, to_auth))
            except ValueError:
                pass

            flash(f'Login failed: {body}')
            return redirect(url('/bluesky-password', from_auth, to_auth))

        # store password and session, we'll use them later in /migrate
        from_auth.password = password
        from_auth.session = bsky.client.session
        from_auth.put()

    vars = template_vars()
    with ndb.context.Context(bridgy_fed_ndb).use():
        vars['to_user_bridged_handle'] = new_from_handle(to_user, from_user, to_auth)

    return render_template(
        'confirm.html',
        from_auth=from_auth,
        from_user=from_user,
        to_auth=to_auth,
        to_user=to_user,
        **vars,
    )


@app.get('/set-alsoKnownAs')
@disable_if_read_only
@require_accounts('from', 'to')
def set_alsoKnownAs(from_auth, to_auth):
    """View for entering the user's Bluesky password."""
    if AUTH_TO_PROTOCOL[to_auth.__class__] != ActivityPub:
        error(f'{to_auth.key.id()} is not ActivityPub')

    from_user = get_user(from_auth)
    with ndb.context.Context(bridgy_fed_ndb).use():
        from_ap_handle = from_user.handle_as(ActivityPub)

    settings_url = urljoin(to_auth.instance(), SETTINGS_PATH_ALIAS[to_auth.__class__])

    return render_template(
        'set_alsoKnownAs.html',
        from_auth=from_auth,
        to_auth=to_auth,
        from_ap_handle=from_ap_handle,
        settings_url=settings_url,
        **template_vars(),
    )


@app.get('/disable-bridging')
@disable_if_read_only
@require_accounts('from', 'to')
def disable_bridging_get(from_auth, to_auth):
    """View for disabling existing bridging."""
    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    to_user = get_user(to_auth)

    with ndb.context.Context(bridgy_fed_ndb).use():
        follower_count = models.Follower.query(
            models.Follower.to == to_user.key,
            models.Follower.from_ >= ndb.Key(from_proto, chr(0)),
            models.Follower.from_ <= ndb.Key(from_proto, chr(255)),
        ).count()

    return render_template(
        'disable_bridging.html',
        from_auth=from_auth,
        to_auth=to_auth,
        to_user=to_user,
        from_proto=from_proto,
        follower_count=follower_count,
        **template_vars(),
    )


@app.post('/disable-bridging')
@disable_if_read_only
@require_accounts('from', 'to')
def disable_bridging_post(from_auth, to_auth):
    """Disable bridging for the to account."""
    from_proto = AUTH_TO_PROTOCOL[from_auth.__class__]
    to_user = get_user(to_auth)

    with ndb.context.Context(bridgy_fed_ndb).use():
        # TODO? for #50
        # to_user.delete(from_proto)
        to_user.disable_protocol(from_proto)

    return confirm()


@app.post('/migrate')
@disable_if_read_only
@require_accounts('from', 'to')
def migrate_post(from_auth, to_auth):
    """Migrate handler that starts a background task.

    Post body args:
      plc_code (str, optional)
    """
    logger.info(f'Params: {util.redact(request.values)}')
    logger.info(f'Migrating {from_auth.key.id()} to {to_auth.key.id()}')

    migration = Migration.get(from_auth, to_auth)

    if not migration:
        error('migration not found', status=404)
    elif not migration.state or migration.state < State.review_done:
        flash(f'Migration can only start after review is completed.')
        return redirect(url('/review', from_auth, to_auth))
    elif migration.to != to_auth.key:
        return redirect(url('/to', from_auth))

    if migration.state <= State.migrate_follows:
        check_token(from_auth, '/from')
        check_token(to_auth, url('/to', from_auth))

    migration.plc_code = request.values.get('plc_code')
    if migration.plc_code:
        migration.put()

    stale = util.now() - migration.updated >= STALE_TASK_AGE
    if migration.state != State.migrate_done or stale:
        if migration.state == State.review_done:
            migration.state = State.migrate_follows
        migration.put()
        migration.create_task('migrate')

    return redirect(url('/migrate', from_auth, to_auth))


@app.get('/migrate')
@disable_if_read_only
@require_accounts('from', 'to')
def migrate_get(from_auth, to_auth):
    """Migrate handler that shows progress or the final result."""
    migration = Migration.get(from_auth, to_auth)
    if not migration:
        error('migration not found', status=404)
    elif not migration.state or migration.state < State.review_done:
        flash(f'Migration can only start after review is completed.')
        return redirect(url('/review', from_auth, to_auth))

    template = 'migration_progress.html'
    vars = template_vars()

    if migration.state == State.migrate_done:
        if AUTH_TO_PROTOCOL[from_auth.__class__] == ActivityPub:
            template = 'activitypub_profile_move.html'
            vars.update({
                'settings_url': urljoin(from_auth.instance(),
                                        SETTINGS_PATH_MIGRATE[from_auth.__class__]),
                'docs_url': urljoin(from_auth.instance(),
                                    DOCS_URL_MIGRATE[from_auth.__class__]),
            })
        else:
            template = 'done.html'
            oauth_dropins.logout(from_auth)
            logger.info(f'logging out {from_auth.key.id()}')

    return render_template(
        template,
        ActivityPub=ActivityPub,
        from_auth=from_auth,
        to_auth=to_auth,
        to_user=get_user(to_auth),
        migration=migration,
        State=State,
        **vars,
    )


@app.post('/activitypub-profile-moved')
@disable_if_read_only
@require_accounts('from', 'to')
def activitypub_profile_moved(from_auth, to_auth):
    """Checks that a migration from ActivityPub started the profile move."""
    assert AUTH_TO_PROTOCOL[from_auth.__class__] == ActivityPub

    migration = Migration.get(from_auth, to_auth)
    if not migration:
        error('migration not found', status=404)
    elif not migration.state or migration.state != State.migrate_done:
        flash(f'Migration not done yet.')
        return redirect(url('/migrate', from_auth, to_auth))

    from_user = get_user(from_auth)
    with ndb.context.Context(bridgy_fed_ndb).use():
        from_user.reload_profile()

    moved_to = from_user.obj.as2.get('movedTo') if from_user.obj else None
    to_user = get_user(to_auth)
    if moved_to == to_user.id_as(ActivityPub):
        template = 'done.html'
    else:
        template = 'activitypub_profile_move.html'
        if moved_to:
            flash(f"It looks like you moved to {moved_to}. You'll need to undo that and try again.")
        elif not from_user.obj:
            flash(f"Couldn't fetch your profile from {util.domain_from_link(from_auth.instance())}")
        else:
            flash(f"{util.domain_from_link(from_auth.instance())} doesn't show that you've started the profile move yet. Try again?")

    vars = {
        **template_vars(),
        'settings_url': urljoin(from_auth.instance(),
                                SETTINGS_PATH_MIGRATE[from_auth.__class__]),
        'docs_url': urljoin(from_auth.instance(),
                            DOCS_URL_MIGRATE[from_auth.__class__]),
    }
    return render_template(
        template,
        ActivityPub=ActivityPub,
        from_auth=from_auth,
        to_auth=to_auth,
        to_user=get_user(to_auth),
        migration=migration,
        **vars,
    )


@app.post('/queue/migrate')
@cloud_tasks_only()
@require_accounts('from', 'to', logged_in=False)
def migrate_task(from_auth, to_auth):
    """Handle the migration background task."""
    logger.info(f'Params: {list(request.values.items())}')
    logger.info(f'Processing migration task for {from_auth.key.id()} {from_auth.user_display_name()} => {to_auth.user_display_name()}')
    migration = Migration.get(from_auth, to_auth)
    assert migration, (from_auth, to_auth)

    logger.info(f'  {migration.key} {migration.state.name}')
    assert migration.state >= State.migrate_follows
    if migration.state == State.migrate_done:
        return 'OK'

    migration.last_attempt = util.now()
    migration.put()

    from_user = get_user(from_auth)
    to_user = get_user(to_auth)

    # override spam filters
    with ndb.context.Context(bridgy_fed_ndb).use():
        for user in from_user, to_user:
            if user.manual_opt_out is not False:
                user.manual_opt_out = False
                user.put()

    # Process based on migration state
    if migration.state == State.migrate_follows:
        logger.info('starting migrate_follows')
        migrate_follows(migration, to_auth, to_user)
        migration.state = State.migrate_in_blobs
        migration.put()
        logger.info('finished, now at migrate_in_blobs')

    # need to migrate blobs before migrating the account, since after we've
    # deactivated the account, it no longer serves blobs or any other XRPC calls
    if migration.state == State.migrate_in_blobs:
        logger.info('starting migrate_in_blobs')
        migrate_in_blobs(from_auth)
        migration.state = State.migrate_in
        migration.put()
        logger.info('finished, now at migrate_in')

    if migration.state == State.migrate_in:
        logger.info('starting migrate_in')
        migrate_in(migration, from_auth, from_user, to_user)
        migration.state = State.migrate_out
        migration.put()
        logger.info('finished, now at migrate_out')

    if migration.state == State.migrate_out:
        logger.info('starting migrate_out')
        migrate_out(migration, from_user, to_auth, to_user)
        migration.state = State.migrate_out_blobs
        migration.put()
        logger.info('finished, now at migrate_out_blobs')

    if migration.state == State.migrate_out_blobs:
        logger.info('starting migrate_out_blobs')
        migrate_out_blobs(from_user, to_auth)
        migration.state = State.migrate_done
        migration.put()
        logger.info('finished, now at migrate_done')

    return 'OK'


def migrate_follows(migration, to_auth, to_user):
    """Creates follows in the destination account.

    Also creates dormant :class:`models.Follower` entities in Bridgy Fed for
    each unbridged follow recorded in :attr:`Migration.dormant_follows`, so the
    bouncing user gets notified if those users eventually bridge.

    Args:
      migration (Migration)
      to_auth (oauth_dropins.models.BaseAuth)
      to_user (models.User): the bouncing user's Bridgy Fed identity on the
        ``to`` side
    """
    logger.info(f'Creating follows for {to_auth.key_id()}')
    source = granary_source(to_auth, with_auth=True, **TASK_REQUESTS_KWARGS)

    for user_id in list(migration.to_follow):
        logger.info(f'Following {user_id}')
        try:
            # Use the granary source to create the follow
            result = source.create({
                'objectType': 'activity',
                'verb': 'follow',
                'object': user_id,
            })
            if result.error_plain:
                logger.warning(f'Failed: {result.error_plain}')
                continue

            migration.to_follow.remove(user_id)
            migration.followed.append(user_id)

        except BaseException as e:
            logger.warning(f'Failed: {e}')
            code, _ = util.interpret_http_exception(e)
            if code == '401':
                migration.put()
                error(f"{to_auth.key_id()}'s session has expired", status=299)
            elif not code:
                migration.put()
                raise

    logger.info(f'Creating {len(migration.dormant_follows)} dormant Followers')
    with ndb.context.Context(bridgy_fed_ndb).use():
        for followee in migration.dormant_follows:
            followee = ndb.Key(followee.kind(), followee.id())
            models.Follower.get_or_create(from_=to_user, to=followee,
                                          status='dormant', reason='bounce')
    migration.dormant_follows = []


def migrate_in(migration, from_auth, from_user, to_user):
    """Migrates a source native account into Bridgy Fed to be a bridged account.

    Args:
      migration (Migration)
      from_auth (oauth_dropins.models.BaseAuth)
      from_user (models.User)
      to_user (models.User)
    """
    logger.info(f'Migrating {from_user.key.id()} in')

    migrate_in_kwargs = {}

    if isinstance(from_auth, BlueskyAuth):
        # use the password-based session stored earlier in /confirm, since
        # signPlcOperation (below) doesn't support OAuth DPoP tokens
        old_pds_client = from_auth._api(
            session_callback=oauth_dropins.bluesky.make_session_callback(from_auth))

        # export repo from old PDS, import into BF
        #
        # note that this currently loads the repo into memory. to stream the output
        # from getRepo, we'd need to modify lexrpc.Client, but that's doable. the
        # harder part might be decoding the CAR streaming, in xrpc_repo.import_repo,
        # which currently uses carbox. maybe still doable though?
        resp = old_pds_client.com.atproto.sync.getRepo({}, did=from_auth.key.id())
        repo_car = resp.content

        logger.info(f'Importing repo from {from_auth.pds_url}')
        with ndb.context.Context(bridgy_fed_ndb).use(), \
             app.test_request_context('/migrate', headers={
                 'Authorization': f'Bearer {os.environ["REPO_TOKEN"]}',
             }):
            xrpc_repo.import_repo(repo_car)

        assert migration.plc_code
        migrate_in_kwargs = {
            'plc_code': migration.plc_code,
            'pds_client': old_pds_client,
        }

    with ndb.context.Context(bridgy_fed_ndb).use():
        from_user.migrate_in(to_user, from_user.key.id(), **migrate_in_kwargs)


def migrate_in_blobs(from_auth):
    """Migrates a Bluesky user's blobs into Bridgy Fed's Google Cloud Storage.

    https://atproto.com/guides/account-migration#migrating-data
    https://cloud.google.com/storage/docs/uploading-objects-from-memory#storage-upload-object-from-memory-python
    https://cloud.google.com/python/docs/reference/storage/latest/google.cloud.storage.blob.Blob.html#google_cloud_storage_blob_Blob_upload_from_string

    Args:
      from_auth (BlueskyAuth)
    """
    if not isinstance(from_auth, BlueskyAuth):
        return

    if not util.domain_or_parent_in(util.domain_from_link(from_auth.pds_url),
                                    MAIN_PDS_DOMAINS):
        logger.info(f"Not migrating blobs, PDS {from_auth.pds_url} isn't Bluesky co's")
        return

    source = granary_source(from_auth)

    did = from_auth.key.id()
    logger.info(f"Migrating Bluesky account {did}'s blobs into GCS")

    client = storage.Client()
    bucket = client.bucket(CLOUD_STORAGE_BUCKET)

    with ndb.context.Context(bridgy_fed_ndb).use():
        for cid in source.client.com.atproto.sync.listBlobs(did=did)['cids']:
            logger.info(f'importing {cid}')
            path = f'atproto-blobs/{cid}'
            url = urljoin(CLOUD_STORAGE_BASE_URL, f'/{CLOUD_STORAGE_BUCKET}/{path}')
            if blob := AtpRemoteBlob.get_by_id(url):
                assert blob.cid == cid
                logger.info('  already exists, skipping')
                continue

            resp = source.client.com.atproto.sync.getBlob(did=did, cid=cid)
            type = resp.headers.get('Content-Type')

            obj = bucket.blob(path)
            obj.upload_from_string(resp.content, content_type=type)
            obj.make_public()

            blob = AtpRemoteBlob(id=url, cid=cid, mime_type=type,
                                 size=len(resp.content))
            blob.generate_metadata(resp.content)
            blob.put()


def migrate_out(migration, from_user, to_auth, to_user):
    """Migrates a Bridgy Fed bridged account out to a native account.

    Args:
      migration (Migration)
      from_user (models.User)
      to_auth (oauth_dropins.models.BaseAuth)
      to_user (models.User)
    """
    logger.info(f'Migrating bridged account {from_user.key.id()} out to {to_user.key.id()}')
    to_existing_account = (isinstance(to_user, ATProto)
                           and from_user.get_copy(ATProto) != to_user.key.id())

    if to_existing_account:
        logger.info('Migrating to existing native account, skipping migrate_out')
    else:
        with ndb.context.Context(bridgy_fed_ndb).use():
            to_proto = to_user.__class__
            if from_user.is_enabled(to_proto):
                kwargs = {}
                if isinstance(to_user, ATProto):
                    assert to_auth.session
                    kwargs = {
                        'to_pds': to_auth.pds_url,
                        'handle': new_to_handle(from_user, to_user, to_auth),
                        'access_token': to_auth.session['accessJwt'],
                        'refresh_token': to_auth.session['refreshJwt'],
                    }
                to_user.migrate_out(from_user, to_user.key.id(), **kwargs)

    from_proto = from_user.__class__
    if from_proto.HAS_COPIES:
        # connect to account to from account
        while existing := to_user.get_copy(from_proto):
            copy = models.Target(protocol=from_proto.LABEL, uri=existing)
            logger.warning(f'Overwriting {to_user.key.id()} {copy}')
            to_user.remove('copies', copy)

        # TODO: will probably need to change for migrating from non-ATProto (ie
        # non-portable-identity) protocols
        logger.info(f'Setting {to_user.key.id()} {from_proto.LABEL} copy to {from_user.key.id()}')
        with ndb.context.Context(bridgy_fed_ndb).use():
            to_user.add('copies', models.Target(protocol=from_proto.LABEL,
                                                uri=from_user.key.id()))
            to_user.put()

    with ndb.context.Context(bridgy_fed_ndb).use():
        to_user.enable_protocol(from_proto)
        from_proto.bot_maybe_follow_back(to_user)


def migrate_out_blobs(from_user, to_auth):
    """Uploads blobs for a user bridged to Bluesky to their new PDS.

    Currently only runs when migrating to Bluesky to a new PDS. Otherwise, does
    nothing.

    Args:
      to_auth (oauth_dropins.models.BaseAuth)
      to_user (models.User)
    """
    if (isinstance(to_auth, BlueskyAuth) and to_auth.user_json
            and json_loads(to_auth.user_json).get('protocolOnly')):
        with ndb.context.Context(bridgy_fed_ndb).use():
            ATProto.migrate_out_blobs(from_user, to_auth)


@app.get('/admin/activity')
def admin_activity():
    # maps string platform to count
    login_counts = {
        cls.__name__.removesuffix('Auth'): cls.query().count()
        for cls in AUTH_TO_PROTOCOL.keys()
    }

    # list of auth entities
    recent_logins = sorted(
        MastodonAuth.query().order(-MastodonAuth.updated).fetch(10)
          + PixelfedAuth.query().order(-PixelfedAuth.updated).fetch(10)
          + BlueskyAuth.query().order(-BlueskyAuth.updated).fetch(10),
        key=lambda auth: auth.updated, reverse=True)[:10]

    # maps string state to count
    migration_counts = defaultdict(int)
    for m in Migration.query():
        migration_counts[m.state.name if m.state else 'not started'] += 1

    # list of Migrations
    recent_migrations = Migration.query().order(-Migration.updated).fetch(10)

    auth_keys = sum(([m.from_, m.to] for m in recent_migrations), start=[])
    auths = ndb.get_multi(auth_keys)

    # list of Migrations with from_auth, to_auth attrs
    for m in recent_migrations:
        m.from_auth = auths.pop(0)
        m.to_auth = auths.pop(0)
    assert not auths

    return render_template(
        'activity.html',
        login_counts=login_counts,
        recent_logins=recent_logins,
        migration_counts=migration_counts,
        recent_migrations=recent_migrations,
        ZoneInfo=ZoneInfo,
    )


#
# OAuth
#
class MastodonStart(FlashErrors, oauth_dropins.mastodon.Start):
    DEFAULT_SCOPE = 'read:accounts read:follows read:search write:follows'
    REDIRECT_PATHS = (
        '/oauth/mastodon/finish/from',
        '/oauth/mastodon/finish/to',
    )
    EXPIRE_APPS_BEFORE = OAUTH_EXPIRE_APPS_BEFORE
    ON_ERROR_REDIRECT_TO = '/from'

    def app_name(self):
        return 'Bounce'

    def app_url(self):
        return 'https://bounce.anew.social/'

class MastodonCallback(FlashErrors, oauth_dropins.mastodon.Callback):
    ON_ERROR_REDIRECT_TO = '/from'


class PixelfedStart(FlashErrors, oauth_dropins.pixelfed.Start):
    # no granular scopes yet. afaict the available scopes aren't documented at all :(
    # https://github.com/pixelfed/pixelfed/issues/2102#issuecomment-609474544
    DEFAULT_SCOPE = 'read write'
    REDIRECT_PATHS = (
        '/oauth/pixelfed/finish/from',
        '/oauth/pixelfed/finish/to',
    )
    EXPIRE_APPS_BEFORE = OAUTH_EXPIRE_APPS_BEFORE
    ON_ERROR_REDIRECT_TO = '/from'

    def app_name(self):
        return 'Bounce'

    def app_url(self):
        return 'https://bounce.anew.social/'

class PixelfedCallback(FlashErrors, oauth_dropins.pixelfed.Callback):
    ON_ERROR_REDIRECT_TO = '/from'


# class ThreadsStart(FlashErrors, oauth_dropins.threads.Start):
#     TODO: scopes

# class ThreadsCallback(FlashErrors, oauth_dropins.threads.Callback):
#     pass


app.add_url_rule('/oauth/mastodon/start/from', view_func=MastodonStart.as_view(
                     '/oauth/mastodon/start/from', '/oauth/mastodon/finish/from'),
                 methods=['POST'])
app.add_url_rule('/oauth/mastodon/finish/from', view_func=MastodonCallback.as_view(
                     '/oauth/mastodon/finish/from', '/to'))
app.add_url_rule('/oauth/mastodon/start/to', view_func=MastodonStart.as_view(
                     '/oauth/mastodon/start/to', '/oauth/mastodon/finish/to'),
                 methods=['POST'])
app.add_url_rule('/oauth/mastodon/finish/to', view_func=MastodonCallback.as_view(
                     '/oauth/mastodon/finish/to', '/review'))

app.add_url_rule('/oauth/pixelfed/start/from', view_func=PixelfedStart.as_view(
                     '/oauth/pixelfed/start/from', '/oauth/pixelfed/finish/from'),
                 methods=['POST'])
app.add_url_rule('/oauth/pixelfed/finish/from', view_func=PixelfedCallback.as_view(
                     '/oauth/pixelfed/finish/from', '/to'))
app.add_url_rule('/oauth/pixelfed/start/to', view_func=PixelfedStart.as_view(
                     '/oauth/pixelfed/start/to', '/oauth/pixelfed/finish/to'),
                 methods=['POST'])
app.add_url_rule('/oauth/pixelfed/finish/to', view_func=PixelfedCallback.as_view(
                     '/oauth/pixelfed/finish/to', '/review'))

# app.add_url_rule('/oauth/threads/start/from', view_func=ThreadsStart.as_view(
#                      '/oauth/threads/start/from', '/oauth/threads/finish/from'),
#                  methods=['POST'])
# app.add_url_rule('/oauth/threads/finish/from', view_func=ThreadsCallback.as_view(
#                      '/oauth/threads/finish/from', '/to'))
# app.add_url_rule('/oauth/threads/start/to', view_func=ThreadsStart.as_view(
#                      '/oauth/threads/start/to', '/oauth/threads/finish/to'),
#                  methods=['POST'])
# app.add_url_rule('/oauth/threads/finish/to', view_func=ThreadsCallback.as_view(
#                      '/oauth/threads/finish/to', '/review'))


#
# Bluesky OAuth
#
def bluesky_oauth_client_metadata():
    base = request.host_url if DEBUG or LOCAL_SERVER else f'https://{DOMAIN}/'

    return {
        **oauth_dropins.bluesky.CLIENT_METADATA_TEMPLATE,
        'scope': BLUESKY_OAUTH_SCOPE,
        'client_id': urljoin(base, '/oauth/bluesky/client-metadata.json'),
        'client_name': 'Bounce',
        'client_uri': base,
        'redirect_uris': [
            urljoin(base, '/oauth/bluesky/finish/from'),
            urljoin(base, '/oauth/bluesky/finish/to'),
        ],
    }

class BlueskyOAuthStart(FlashErrors, oauth_dropins.bluesky.OAuthStart):
    SCOPE = BLUESKY_OAUTH_SCOPE

    @property
    def CLIENT_METADATA(self):
        return bluesky_oauth_client_metadata()

class BlueskyOAuthCallback(FlashErrors, oauth_dropins.bluesky.OAuthCallback):
    @property
    def CLIENT_METADATA(self):
        return bluesky_oauth_client_metadata()


@app.get('/oauth/bluesky/client-metadata.json')
@flask_util.headers(CACHE_CONTROL)
def bluesky_oauth_client_metadata_handler():
    """https://docs.bsky.app/docs/advanced-guides/oauth-client#client-and-server-metadata"""
    return bluesky_oauth_client_metadata()


app.add_url_rule('/oauth/bluesky/start/from', view_func=BlueskyOAuthStart.as_view(
    '/oauth/bluesky/start/from', '/oauth/bluesky/finish/from'), methods=['POST'])
app.add_url_rule('/oauth/bluesky/finish/from', view_func=BlueskyOAuthCallback.as_view(
    '/oauth/bluesky/finish/from', '/to'))
app.add_url_rule('/oauth/bluesky/start/to', view_func=BlueskyOAuthStart.as_view(
    '/oauth/bluesky/start/to', '/oauth/bluesky/finish/to'), methods=['POST'])
app.add_url_rule('/oauth/bluesky/finish/to', view_func=BlueskyOAuthCallback.as_view(
    '/oauth/bluesky/finish/to', '/review'))
