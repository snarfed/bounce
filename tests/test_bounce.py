"""Unit tests for bounce.py."""
import copy
from datetime import timedelta
import json
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import ANY, call, create_autospec, patch
from urllib.parse import parse_qs, quote, urlencode

import arroba
from arroba import did, server
import arroba.util
from arroba.datastore_storage import AtpRemoteBlob, AtpRepo, MemcacheSequences
from arroba.storage import DEACTIVATED
from arroba.repo import Repo
from arroba.tests.test_xrpc_repo import (
    SNARFED2_CAR,
    SNARFED2_DID,
    SNARFED2_DID_DOC,
    SNARFED2_HEAD,
    SNARFED2_RECORDS,
)
from flask import get_flashed_messages, session
from google.api_core.exceptions import PermissionDenied
from google.cloud import ndb, storage
from granary import as2
from granary.source import html_to_text
import jwt
from markupsafe import Markup
import oauth_dropins
from oauth_dropins.bluesky import BlueskyAuth
from oauth_dropins.mastodon import MastodonApp, MastodonAuth
from oauth_dropins.pixelfed import PixelfedApp, PixelfedAuth
from oauth_dropins.views import LOGINS_SESSION_KEY
import requests
from requests import HTTPError
from requests_oauth2client import (
  DPoPKey,
  DPoPToken,
  InvalidGrant,
  TokenSerializer,
  OAuth2AccessTokenAuth,
  OAuth2Client,
)
from webutil import flask_util, testutil, util
from webutil.appengine_config import ndb_client, tasks_client
from webutil import appengine_info
from webutil.testutil import (
    Asserts,
    NOW,
    requests_response,
    suppress_warnings,
)
from webutil.util import json_dumps, json_loads

# from Bridgy Fed
import activitypub
from activitypub import ActivityPub
import atproto
from atproto import ATProto
import common
from common import TASKS_LOCATION
import config
import ids
import memcache
import models
from models import Follower, Object, Target
import protocol
from web import Web

import bounce
from bounce import (
    app,
    CLOUD_STORAGE_BASE_URL,
    CLOUD_STORAGE_BUCKET,
    PROTOCOL_ONLY_ID,
    bridgy_fed_context,
    Migration,
    State,
)

DPOP_TOKEN = DPoPToken(access_token='towkin', _dpop_key=DPoPKey.generate())
DPOP_TOKEN_STR = TokenSerializer().dumps(DPOP_TOKEN)
EXPIRED_DPOP_TOKEN_STR = TokenSerializer().dumps(DPoPToken(
    access_token='towkin', refresh_token='reefresh', expires_at=NOW,
    _dpop_key=DPoPKey.generate()))
SESSION_EXPIRED = InvalidGrant(
    requests_response({'error': 'invalid_grant'}, status=400), client=None,
    error='invalid_grant', description='Session expired')
OAUTH_CLIENT = OAuth2Client(token_endpoint='https://un/used', client_id='unused',
                            client_secret='unused')

DID_DOC = {
    'id': 'did:plc:alice',
    'alsoKnownAs': ['at://al.ice'],
    'verificationMethod': [{
        'id': 'did:plc:alice#atproto',
        'type': 'Multikey',
        'controller': 'did:plc:alice',
        'publicKeyMultibase': 'did:key:xyz',
    }],
    'service': [{
        'id': '#atproto_pds',
        'type': 'AtprotoPersonalDataServer',
        'serviceEndpoint': 'https://some.pds.bsky.network',
    }],
}
SNARFED2_DID_DOC = {  # add #atproto_pds
    **DID_DOC,
    **SNARFED2_DID_DOC,
}
ALICE_BSKY_PROFILE = {
    'uri': 'at://did:plc:alice/app.bsky.actor.profile/self',
    'cid': 'abcdefgh',
    'value': {
        '$type': 'app.bsky.actor.profile',
        'displayName': 'Alice',
        'avatar': {
            '$type': 'blob',
            'ref': {'$link': 'bafkreicqp'},
        },
    },
}
BOB_BSKY_PROFILE = copy.deepcopy(ALICE_BSKY_PROFILE)
BOB_BSKY_PROFILE['value']['displayName'] = 'Bawb'
ALICE_AP_ACTOR = {
    'type': 'Person',
    'id': 'http://in.st/users/alice',
    'image': 'http://in.st/@alice/pic',
    'inbox': 'http://in.st/users/alice/inbox',
}
ALICE_WEBFINGER = {
    'subject': '@alice@in.st',
}

ALICE_AP_HTML = '<span class="logo" title="ActivityPub"><img src="/static/fediverse_logo.svg"></span> <a class="h-card u-author mention" rel="me" href="http://in.st/users/alice" title="@alice@in.st"><img src="http://in.st/@alice/pic" class="profile"> @alice@in.st</a>'
ALICE_BS_HTML = '<span class="logo" title="ATProto"><img src="/oauth_dropins_static/bluesky.svg"></span> <a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/al.ice" title="al.ice">al.ice</a>'
BOB_AP_HTML = '<span class="logo" title="ActivityPub"><img src="/static/fediverse_logo.svg"></span> <a class="h-card u-author mention" rel="me" href="http://inst/bob" title="bawb"><span style="unicode-bidi: isolate">bawb</span></a>'
BOB_BS_HTML = '<span class="logo" title="ATProto"><img src="/oauth_dropins_static/bluesky.svg"></span> <a class="h-card u-author mention" rel="me" href="https://bsky.app/profile/ba.wb" title="Bawb &middot; ba.wb"><span style="unicode-bidi: isolate">Bawb</span> &middot; ba.wb</a>'
EVE_WEB_HTML = '<span class="logo" title="Web">🌐</span> <a class="h-card u-author mention" rel="me" href="https://e.ve/" title="e.ve">e.ve</a>'
REVIEW_DATA_MASTODON_TO_BLUESKY = {
    'followers_preview': [ALICE_AP_HTML, BOB_BS_HTML],
    'follows_preview': [ALICE_AP_HTML, BOB_BS_HTML, EVE_WEB_HTML],
    # 'followers_preview_raw': [ALICE_AS1, BOB_AS1],
    # 'follows_preview_raw': [ALICE_AS1, BOB_AS1, EVE_AS1],
    'total_followers': 2,
    'total_follows': 3,
    'total_bridged_follows': 2,
    'follower_counts': [
        ['type', 'count'],
        ['ATProto', 1],
        ['ActivityPub', 1],
    ],
    'follow_counts': [
        ['type', 'count'],
        ['ATProto', 1],
        ['ActivityPub', 0],
        ['Web', 1],
        ['not bridged', 1],
    ],
    'keep_follows_pct': 67,
}
REVIEW_DATA_BLUESKY_TO_MASTODON = {
    'followers_preview': [ALICE_BS_HTML, BOB_AP_HTML],
    'follows_preview': [ALICE_BS_HTML, BOB_AP_HTML, EVE_WEB_HTML],
    # 'followers_preview_raw': [ALICE_AS1, BOB_AS1],
    # 'follows_preview_raw': [ALICE_AS1, BOB_AS1, EVE_AS1],
    'total_followers': 2,
    'total_follows': 3,
    'total_bridged_follows': 2,
    'follower_counts': [
        ['type', 'count'],
        ['ATProto', 1],
        ['ActivityPub', 1],
        ['Nostr', 0],
        ['Web', 0],
    ],
    'follow_counts': [
        ['type', 'count'],
        ['ATProto', 1],
        ['ActivityPub', 1],
        ['Nostr', 0],
        ['Web', 0],
        ['not bridged', 1],
    ],
    'keep_follows_pct': 67,
}

KEYBOARD_PNG_BYTES = \
    (Path(arroba.__file__).with_name('tests') / 'keyboard.png').read_bytes()

K256_KEY = arroba.util.new_key(seed=1234)

# generating RSA keys is expensive, so we reuse this one
with ndb_client.context():
    global_user = Web(id='foo.xyz')
    global_user.public_pem()


class BounceTest(TestCase, Asserts):
    maxDiff = None

    def setUp(self):
        super().setUp()
        suppress_warnings()

        self.client = app.test_client()
        self.client.__enter__()

        # clear datastore
        requests.post(f'http://{ndb_client.host}/reset')
        self.ndb_context = ndb_client.context()
        self.ndb_context.__enter__()

        common.bot_user_ids.cache_clear()
        did.resolve_handle.cache.clear()
        did.resolve_plc.cache.clear()
        did.resolve_web.cache.clear()
        ids.web_ap_base_domain.cache.clear()
        memcache.memcache.clear()
        memcache.pickle_memcache.clear()
        memcache.global_cache.clear()
        models.get_original_object_key.cache_clear()
        models.get_original_user_key.cache_clear()
        protocol.Protocol.for_id.cache.clear()
        protocol.Protocol.for_handle.cache.clear()

        # use .invalid, not .local, so that unmocked fetches fail fast. (.local
        # goes to mDNS on macOS.)
        # https://www.rfc-editor.org/rfc/rfc6761#section-6.4
        os.environ.update({
            'APPVIEW_HOST': 'appview.invalid',
            'BGS_HOST': 'bgs.invalid',
            'PDS_HOST': 'pds.invalid',
            'PLC_HOST': 'plc.invalid',
            'MOD_SERVICE_HOST': 'mod.service.invalid',
            'MOD_SERVICE_DID': 'did:mod-service',
            'CHAT_HOST': 'chat.invalid',
            'CHAT_DID': 'did:chat',
            'REPO_TOKEN': 'reepow-towkin',
        })
        util.now = lambda **kwargs: NOW

        appengine_info.APP_ID = 'my-app'
        appengine_info.READ_ONLY = False

        atproto.appview.address = 'https://appview.invalid'
        atproto.init(MemcacheSequences)

    def tearDown(self):
        self.ndb_context.__exit__(None, None, None)
        self.client.__exit__(None, None, None)
        super().tearDown()

    @staticmethod
    def make_bot_users():
        with bridgy_fed_context():
            for subdomain in 'ap', 'bsky', 'fed':
                bot = Web(id=f'{subdomain}{common.SUPERDOMAIN}',
                          ap_subdomain=subdomain, keypairs=global_user.keypairs)
                if subdomain == 'ap':
                    bot.copies = [Target(protocol='atproto', uri='did:plc:ap')]
                bot.put()

    def make_mastodon(self, sess, name='alice', login=True, **kwargs):
        app = MastodonApp(instance='http://in.st/', data='{}').put()
        user_json = json_dumps({
            'id': '234',
            'uri': f'http://in.st/users/{name}',
            'avatar_static': f'http://in.st/@{name}/pic',
        })
        auth = MastodonAuth(id=f'@{name}@in.st', access_token_str='towkin', app=app,
                            user_json=user_json, **kwargs).put()

        if login:
            sess.setdefault(LOGINS_SESSION_KEY, []).append(
                ('MastodonAuth', f'@{name}@in.st'))

        return auth

    def make_pixelfed(self, sess, name='alice', login=True, **kwargs):
        app = PixelfedApp(instance='http://in.st/', data='{}').put()
        # https://github.com/pixelfed/pixelfed/discussions/6182
        user_json = json_dumps({
            'id': '234',
            'url': f'http://in.st/{name}',
            'acct': name,
            'avatar_static': f'http://in.st/@{name}/pic',
        })
        auth = PixelfedAuth(id=f'@{name}@in.st', access_token_str='towkin', app=app,
                            user_json=user_json, **kwargs).put()

        if login:
            sess.setdefault(LOGINS_SESSION_KEY, []).append(
                ('PixelfedAuth', f'@{name}@in.st'))

        return auth

    def make_bluesky(self, sess, did='did:plc:alice', login=True,
                     pds_url='https://some.pds.bsky.network/', user_json=None,
                     dpop_token=DPOP_TOKEN_STR, session=None, **kwargs):
        user_json = json_dumps({
            '$type': 'app.bsky.actor.defs#profileView',
            'handle': 'al.ice',
            'avatar': 'http://alice/pic',
            **(user_json or {}),
        })
        auth = BlueskyAuth(id=did, pds_url=pds_url, user_json=user_json,
                           session=session, dpop_token=dpop_token, **kwargs).put()

        if login:
            sess.setdefault(LOGINS_SESSION_KEY, []).append(('BlueskyAuth', did))

        return auth

    def _req(self, fn, path, from_key=None, to_key=None, **kwargs):
        data = kwargs
        if from_key:
            data['from'] = from_key.urlsafe().decode()
        if to_key:
            data['to'] = to_key.urlsafe().decode()

        param = 'query_string' if fn == self.client.get else 'data'

        return fn(path, headers={'X-AppEngine-TaskName': 'foo'}, **{param: data})

    def get(self, path, *args, **kwargs):
        return self._req(self.client.get, path, *args, **kwargs)

    def post(self, path, *args, **kwargs):
        return self._req(self.client.post, path, *args, **kwargs)

    def assert_task(self, mock_create_task, queue, app='my-app', only=True, **params):
        # somewhat duplicated from bridgy-fed.tests.testutil.TestCase. if it gets any
        # more complicated, switch to reusing that
        calls = mock_create_task.call_args_list
        if only:
            self.assertEqual(1, len(calls))

        if from_ := params.pop('from_', None):
            params['from'] = from_.urlsafe().decode()
        if to := params.pop('to', None):
            params['to'] = to.urlsafe().decode()
        params = {k: json_dumps(v, sort_keys=True) if isinstance(v, dict) else v
                  for k, v in params.items()}

        expected = (f'projects/{app}/locations/{TASKS_LOCATION}/queues/{queue}',
                    urlencode(sorted(params.items())).encode())
        self.assertIn(expected, [
            (kwargs['parent'], kwargs['task']['app_engine_http_request']['body'])
            for _, kwargs in calls])

    def assert_bot_follow_back(self, mock_create_task, user_id, url):
        with bridgy_fed_context():
            bot_key = ndb.Key(Web, 'bsky.brid.gy').urlsafe()

        id = f'https://bsky.brid.gy/#follow-back-{user_id}-{NOW.isoformat()}'
        self.assert_task(
            mock_create_task, 'send', only=False, app='bridgy-federated',
            id=id, url=url, source_protocol='web', protocol='activitypub',
            user=bot_key, our_as1={
                'objectType': 'activity',
                'verb': 'follow',
                'id': id,
                'actor': 'bsky.brid.gy',
                'object': user_id,
            })

    def test_front_page(self):
        got = self.client.get('/')
        self.assert_equals(200, got.status_code)

    def test_no_cache_logged_in(self):
        resp = self.client.get('/docs')
        self.assertEqual('public, max-age=3600', resp.headers['Cache-Control'])
        self.assertEqual('Cookie', resp.headers['Vary'])

        with self.client.session_transaction() as sess:
            self.make_bluesky(sess)

        resp = self.client.get('/docs')
        self.assertEqual('no-store', resp.headers['Cache-Control'])

    def test_csp_report(self):
        got = self.client.post('/csp-report', data='{}',
                               content_type='application/reports+json')
        self.assert_equals(204, got.status_code)

    def test_templates_have_no_inline_js(self):
        # inline event handlers, inline <script>s, and javascript: URLs would all
        # need 'unsafe-inline' in our Content-Security-Policy
        env = bounce.app.jinja_env
        for name in env.list_templates(extensions=['html']):
            source, _, _ = env.loader.get_source(env, name)
            with self.subTest(name):
                self.assertNotRegex(
                    source, r'(?i)\son[a-z]+=|<script(?![^>]*\ssrc=)[^>]*>|javascript:')

    def test_front_page_login_missing_app_gets_logged_out(self):
        with self.client.session_transaction() as sess:
            bsky = self.make_bluesky(sess)
            masto = self.make_mastodon(sess)

        self.assertEqual([
            ('BlueskyAuth', bsky.id()),
            ('MastodonAuth', masto.id()),
        ], sess[LOGINS_SESSION_KEY])

        masto.get().app.delete()

        got = self.client.get('/')
        self.assert_equals(200, got.status_code)
        self.assertEqual([
            ('BlueskyAuth', bsky.id()),
        ], session[LOGINS_SESSION_KEY])

    def test_logout(self):
        with self.client.session_transaction() as sess:
            sess[LOGINS_SESSION_KEY] = [('BlueskyAuth', 'did:abc')]

        resp = self.client.post('/logout')
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])
        self.assertNotIn(LOGINS_SESSION_KEY, session)

        cookie = self.client.get_cookie('__Host-session')
        self.assertTrue(cookie.secure)
        self.assertEqual('/', cookie.path)
        self.assertTrue(cookie.origin_only)

    def test_admin_activity(self):
        # just check that we don't crash
        got = self.client.get('/admin/activity')
        self.assert_equals(200, got.status_code)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    def test_granary_source_bluesky_dpop_token(self, _):
        auth = BlueskyAuth(
            id='did:plc:alice',
            pds_url='https://some.pds/',
            user_json=json_dumps({
                '$type': 'app.bsky.actor.defs#profileView',
                'handle': 'al.ice',
            }),
            dpop_token=DPOP_TOKEN_STR,
        )
        with app.test_request_context('/'):
            source = bounce.granary_source(auth, with_auth=True)
        self.assertEqual('https://some.pds/', source.client.address)
        self.assertEqual(
            'towkin', source._client.requests_kwargs['auth'].token.access_token)
        self.assertIsNotNone(source._client.session_callback)

    def test_granary_source_bluesky_session_with_tokens(self):
        auth = BlueskyAuth(
            id='did:plc:alice',
            pds_url='https://some.pds/',
            user_json=json_dumps({
                '$type': 'app.bsky.actor.defs#profileView',
                'handle': 'al.ice',
            }),
            session={'accessJwt': 'towkin', 'refreshJwt': 'reefresh'},
        )
        with app.test_request_context('/'):
            source = bounce.granary_source(auth, with_auth=True)
        self.assertEqual('https://some.pds/', source.client.address)
        self.assertEqual('towkin', source.client.session['accessJwt'])
        self.assertEqual('reefresh', source.client.session['refreshJwt'])
        self.assertIsNotNone(source.client.session_callback)

    def test_from(self):
        with self.client.session_transaction() as sess:
            self.make_bluesky(sess)
            self.make_mastodon(sess)

        resp = self.client.get('/from')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)

        self.assert_multiline_in("""\
<a id="logins" href="/from">
<nobr title="Bluesky: al.ice">""", body, ignore_blanks=True)
        self.assert_multiline_in("""\
<nobr title="Mastodon: @alice@in.st">""", body)
        self.assert_multiline_in("""\
<a class="actor" href="/to?from=agNhcHByHgsSC0JsdWVza3lBdXRoIg1kaWQ6cGxjOmFsaWNlDA">
<img src="/oauth_dropins_static/bluesky_icon.png"
class="logo" title="Bluesky" />
<img src="http://alice/pic" class="profile">
<span style="unicode-bidi: isolate">al.ice</span>""", body)
        self.assert_multiline_in("""\
<img src="http://in.st/@alice/pic" class="profile">
<span style="unicode-bidi: isolate">@alice@in.st</span>""", body)

    def test_from_omits_and_logs_out_bridged_copy(self):
        with self.client.session_transaction() as sess:
            self.make_bluesky(sess)
            self.make_mastodon(sess, name='bob')

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.client.get('/from')
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('al.ice', resp.get_data(as_text=True))
        self.assertEqual([('MastodonAuth', '@bob@in.st')],
                         session[LOGINS_SESSION_KEY])

    def test_handle_permission_denied(self):
        appengine_info.READ_ONLY = True

        with patch('bounce.render_template', side_effect=PermissionDenied('no')):
            resp = self.client.get('/')

        self.assertEqual(503, resp.status_code)
        self.assertIn('planned maintenance', resp.get_data(as_text=True))

    def test_read_only(self):
        appengine_info.READ_ONLY = True

        resp = self.client.get('/from')
        self.assertEqual(503, resp.status_code)
        self.assertIn('planned maintenance', resp.get_data(as_text=True))

    def test_flashed_messages(self):
        with self.client.session_transaction() as sess:
            sess['_flashes'] = [
                ('message', Markup('<a href="http://x/">y</a>')),
                ('message', 'a <b> c'),
            ]

        body = self.client.get('/docs').get_data(as_text=True)
        self.assert_multiline_in("""\
<p class="message shadow"><a href="http://x/">y</a></p>
<p class="message shadow">a &lt;b&gt; c</p>
""", body, ignore_blanks=True)

    def test_to(self):
        with self.client.session_transaction() as sess:
            self.make_bluesky(sess)
            auth = self.make_mastodon(sess)

        resp = self.get('/to', from_key=auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)

        self.assert_multiline_in("""\
<a class="actor" href="/review?from=agNhcHByHgsSDE1hc3RvZG9uQXV0aCIMQGFsaWNlQGluLnN0DA&amp;to=agNhcHByHgsSC0JsdWVza3lBdXRoIg1kaWQ6cGxjOmFsaWNlDA">
<img src="/oauth_dropins_static/bluesky_icon.png"
class="logo" title="Bluesky" />
<img src="http://alice/pic" class="profile">
<span style="unicode-bidi: isolate">al.ice</span>""", body)
        self.assertNotIn("""\
<img src="http://in.st/@alice/pic" class="profile">
<span style="unicode-bidi: isolate">@alice@in.st</span>""", body)
        self.assertIn(f'<input type="hidden" name="state" value="{auth.urlsafe().decode()}" /><input name="handle" type="text"', body)

    def test_to_did_web(self):
        with self.client.session_transaction() as sess:
            auth = self.make_bluesky(sess, did='did:web:alice.com')

        resp = self.get('/to', from_key=auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])
        self.assertEqual(['Sorry, did:webs are not currently supported.'],
                         get_flashed_messages())

    def test_to_bad_key(self):
        resp = self.get('/to', **{'from': 'not a urlsafe key'})
        self.assertEqual(400, resp.status_code)

    def test_to_from_is_bridged_copy(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            self.make_mastodon(sess, name='bob')

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.get('/to', from_key=from_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/from', resp.headers['Location'])
        self.assertEqual(
            ["al.ice is a bridged copy of another account, so it can&#39;t be migrated."],
            get_flashed_messages())
        self.assertEqual([('MastodonAuth', '@bob@in.st')],
                         session[LOGINS_SESSION_KEY])

    def test_to_omits_and_logs_out_bridged_copy(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            self.make_bluesky(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/bob',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.get('/to', from_key=from_auth)
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('al.ice', resp.get_data(as_text=True))
        self.assertEqual([('MastodonAuth', '@alice@in.st')],
                         session[LOGINS_SESSION_KEY])

    def test_review_not_logged_in(self):
        resp = self.get('/review', BlueskyAuth(id='did:foo').key,
                        MastodonAuth(id='@bar@ba.z').key)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])

    def test_review_no_auth_param(self):
        resp = self.get('/review')
        self.assertEqual(400, resp.status_code)

    def test_review_bad_to_key(self):
        resp = self.get('/to', to='not a urlsafe key')
        self.assertEqual(400, resp.status_code)

    def test_review_from_is_bridged_copy(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess, name='bob')

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/from', resp.headers['Location'])
        self.assertEqual(
            ["al.ice is a bridged copy of another account, so it can&#39;t be migrated."],
            get_flashed_messages())
        self.assertEqual([('MastodonAuth', '@bob@in.st')],
                         session[LOGINS_SESSION_KEY])
        self.assertIsNone(Migration.get_by_id('did:plc:alice activitypub'))

    def test_review_to_is_bridged_copy(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess, did='did:plc:bob',
                                        user_json={'handle': 'ba.wb'})

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/bob',
                        copies=[Target(protocol='atproto', uri='did:plc:bob')],
                        ).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(
            ["ba.wb is a bridged copy of another account, so you can&#39;t migrate to it."],
            get_flashed_messages())
        self.assertEqual([('MastodonAuth', '@alice@in.st')],
                         session[LOGINS_SESSION_KEY])
        self.assertIsNone(Migration.get_by_id('@alice@in.st atproto'))

    def test_review_to_is_from_bridged_copy_logged_in(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(
            ["al.ice is a bridged copy of another account, so you can&#39;t migrate to it."],
            get_flashed_messages())
        self.assertIsNone(Migration.get_by_id('@alice@in.st atproto'))

    def test_review_to_is_from_bridged_copy_not_logged_in(self):
        """Not logged in is allowed here, but it's still a bridged copy."""
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess, login=False)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(
            ["al.ice is a bridged copy of another account, so you can&#39;t migrate to it."],
            get_flashed_messages())
        self.assertIsNone(Migration.get_by_id('@alice@in.st atproto'))

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:plc:alice',
        'handle': 'al.ice',
    }))
    def test_review_to_account_ignore_ineligible_for_bridging(
            self, mock_get, mock_create_task, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            obj = Object(id='profile', as2={'displayName': 'alice'})
            ActivityPub(id='http://in.st/users/alice', obj_key=obj.put()).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertIn('<meta http-equiv="refresh" content="5">',
                      resp.get_data(as_text=True))

        migration = Migration.get_by_id('did:plc:alice activitypub')
        self.assertEqual(State.review_followers, migration.state)
        self.assert_task(mock_create_task, 'review', from_=from_auth, to=to_auth)

    def test_review_migration_in_progress_other_to(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            existing_to_auth = self.make_mastodon(sess, name='bob')
            new_to_auth = self.make_mastodon(sess)

        Migration(id='did:plc:alice activitypub', state=State.migrate_out,
                  to=existing_to_auth).put()

        resp = self.get('/review', from_auth, new_to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(['al.ice has already begun migrating to @bob@in.st.'],
                         get_flashed_messages())

    def test_review_migration_in_progress(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration(id='did:plc:alice activitypub', state=State.migrate_out,
                  to=to_auth).put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/migrate?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}',
                         resp.headers['Location'])

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response({  # getSession
            'did': 'did:plc:alice',
            'handle': 'al.ice',
        }),
    ])
    def test_review_starts_task(self, mock_get, mock_create_task, _):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertIn('<meta http-equiv="refresh" content="5">',
                      resp.get_data(as_text=True))

        migration = Migration.get_by_id('did:plc:alice activitypub')
        self.assertEqual(State.review_followers, migration.state)
        self.assert_task(mock_create_task, 'review', from_=from_auth, to=to_auth)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(OAuth2Client, 'refresh_token', side_effect=[SESSION_EXPIRED])
    @patch.object(tasks_client, 'create_task')
    def test_review_bluesky_session_expired(self, mock_create_task, _, __):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, dpop_token=EXPIRED_DPOP_TOKEN_STR)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/from', resp.headers['Location'])
        self.assertEqual(
            ['Your Bluesky login for al.ice has expired. Please log in again.'],
            get_flashed_messages())

        mock_create_task.assert_not_called()
        self.assertIsNone(
            Migration.get_by_id('did:plc:alice activitypub', use_cache=False).state)
        self.assertEqual([('MastodonAuth', '@alice@in.st')],
                         session[LOGINS_SESSION_KEY])

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response({  # getSession
            'did': 'did:plc:alice',
            'handle': 'al.ice',
        }),
    ])
    def test_review_with_stale_migration_starts_task(self, mock_get, mock_create_task, _):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        yesterday = NOW - timedelta(days=1)
        with patch('bounce.Migration.updated._now', return_value=yesterday):
            migration = Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                                state=State.review_analyze)

        self.assertEqual(yesterday, migration.key.get().updated)

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assert_task(mock_create_task, 'review', from_=from_auth, to=to_auth)
        self.assertGreater(migration.key.get().updated, yesterday)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # did:plc:alice
        requests_response(ALICE_BSKY_PROFILE),
    ])
    def test_review_done_mastodon_to_bluesky(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done,
                                review=REVIEW_DATA_MASTODON_TO_BLUESKY)

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        body = resp.get_data(as_text=True)
        self.assertNotIn('<meta http-equiv="refresh" content="5">', body)
        self.assertIn("""<div id="followers-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 1]]'></div>""", body)
        self.assertIn("""<div id="follows-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 0], ["Web", 1], ["not bridged", 1]]'></div>""", body)

        text = html_to_text(body)
        self.assert_multiline_in("""
When you migrate  @alice@in.st to  al.ice ...
### You'll keep _all_ of your 2 followers.
* @alice@in.st
* Bawb · ba.wb
### You'll keep _67%_ of your 3 follows.
* @alice@in.st
* Bawb · ba.wb
* 🌐 e.ve""", text, ignore_blanks=True)
        self.assertIn('<form action="/confirm" method="get">', body)

    def test_review_done_bluesky_to_mastodon(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done,
                                review=REVIEW_DATA_BLUESKY_TO_MASTODON)

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        body = resp.get_data(as_text=True)
        self.assertNotIn('<meta http-equiv="refresh" content="5">', body)
        self.assertIn("""<div id="followers-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 1], ["Nostr", 0], ["Web", 0]]'></div>""", body)
        self.assertIn("""<div id="follows-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 1], ["Nostr", 0], ["Web", 0], ["not bridged", 1]]'></div>""", body)

        # review.html loads Google Charts from gstatic
        self.assertIn("script-src 'self' https://www.gstatic.com;",
                      resp.headers['Content-Security-Policy'])

        text = html_to_text(body)
        self.assert_multiline_in("""
When you migrate  al.ice to  @alice@in.st ...
### You'll keep _all_ of your 2 followers.
* al.ice
* bawb
### You'll keep _67%_ of your 3 follows.
* al.ice
* bawb
* 🌐 e.ve""", text, ignore_blanks=True)
        self.assertIn('<form action="/confirm" method="get">', body)

    @patch.object(tasks_client, 'create_task')
    def test_review_in_progress_with_new_to(self, mock_create_task):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            orig_to_auth = self.make_mastodon(sess)
            new_to_auth = self.make_mastodon(sess, name='bob')

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/bob').put()

        orig_migration = Migration.get_or_insert(
            from_auth.get(), orig_to_auth.get(), state=State.review_analyze,
            followed=['x'], to_follow=['y'], review=REVIEW_DATA_MASTODON_TO_BLUESKY)

        resp = self.get('/review', from_auth, new_to_auth)
        self.assertEqual(200, resp.status_code)

        orig_migration.to = new_to_auth
        self.assert_entities_equal(orig_migration,
                                   Migration.get_by_id('did:plc:alice activitypub'),
                                   ignore=['updated'])

        mock_create_task.assert_not_called()

    def test_review_migration_done_redirects_to_migration_progress(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.migrate_done)

        resp = self.get('/review', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/migrate?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

    @patch.object(tasks_client, 'create_task')
    def test_review_protocol_only_starts_task(self, mock_create_task):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        to_key = BlueskyAuth(id=PROTOCOL_ONLY_ID).key
        resp = self.get('/review', from_auth, to_key)
        self.assertEqual(200, resp.status_code)

        migration = Migration.get_by_id(f'@alice@in.st atproto')
        self.assertEqual(State.review_followers, migration.state)
        self.assert_task(mock_create_task, 'review', from_=from_auth, to=to_key)

    def test_review_done_protocol_only(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        to_key = BlueskyAuth(id=PROTOCOL_ONLY_ID).key
        Migration(id=f'@alice@in.st atproto', from_=from_auth, to=to_key,
                  state=State.review_done,
                  review=REVIEW_DATA_MASTODON_TO_BLUESKY).put()

        resp = self.get('/review', from_auth, to_key)
        self.assertEqual(200, resp.status_code)

        body = resp.get_data(as_text=True)
        self.assertIn("""<div id="followers-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 1]]'></div>""", body)
        self.assertIn("""<div id="follows-chart" data-counts='[["type", "count"], ["ATProto", 1], ["ActivityPub", 0], ["Web", 1], ["not bridged", 1]]'></div>""", body)

        text = html_to_text(body)
        self.assert_multiline_in("""
When you migrate  @alice@in.st to  Bluesky  ...
### You'll keep _all_ of your 2 followers.
* @alice@in.st
* Bawb · ba.wb
### You'll keep _67%_ of your 3 follows.
* @alice@in.st
* Bawb · ba.wb
* 🌐 e.ve""", text, ignore_blanks=True)
        self.assertIn('<form action="/bluesky-new-pds" method="get">', body)

    def test_review_task_protocol_only_mastodon_to_bluesky(self):
        self.make_bot_users()
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)

        alice = {
            'id': '234',
            'uri': 'http://in.st/users/alice',
            'username': 'alice',
            'display_name': 'Ms Alice',
            'acct': 'alice@in.st',
            'url': 'http://in.st/users/alice',
            'avatar': 'http://in.st/alice/pic',
        }
        bob = {
            'uri': 'http://bsky.brid.gy/ap/did:plc:bob',
            'username': 'bo.b',
            'acct': 'bo.b@bsky.brid.gy',
            'url': 'https://bsky.brid.gy/r/https://bsky.app/profile/bo.b',
            'avatar': 'http://bsky.app/bo.b/pic',
        }
        eve = {
            'uri': 'http://web.brid.gy/e.ve',
            'username': 'e.ve',
            'acct': 'e.ve@web.brid.gy',
            'url': 'http://e.ve/',
            'avatar': 'http://e.ve/pic',
        }
        bot = {  # should be ignored
            'uri': 'https://bsky.brid.gy/bsky.brid.gy',
            'username': 'bsky.brid.gy',
            'acct': 'bsky.brid.gy@bsky.brid.gy',
        }

        to_auth = BlueskyAuth(id=PROTOCOL_ONLY_ID).key
        migration = self._test_review_task_activitypub_to_bluesky(
            from_auth=from_auth, to_auth=to_auth, followers=[alice, bob],
            follows=[alice, bob, eve, bot])
        self.assertEqual(State.review_done, migration.state)
        self.assertEqual(['did:plc:bob', 'did:plc:eve'], migration.to_follow)

    def test_get_user_protocol_only(self):
        to_auth = BlueskyAuth(id=PROTOCOL_ONLY_ID)
        user = bounce.get_user(to_auth)
        self.assertEqual(PROTOCOL_ONLY_ID, user.key.id())
        self.assertIsInstance(user, ATProto)

    def test_review_task_pixelfed_to_bluesky(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_pixelfed(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False)

        # background: https://github.com/pixelfed/pixelfed/discussions/6182
        alice = {  # local
            'id': '234',
            'url': 'http://in.st/alice',
            'username': 'alice',
            'acct': 'alice',
        }
        alan = {  # remote
            'id': '567',
            'url': 'http://oth.er/users/alan',
            'username': 'alan',
            'acct': 'alan@oth.er',
        }
        bob = {
            'url': 'http://bsky.brid.gy/ap/did:plc:bob',
            'username': 'bo.b',
            'acct': 'bo.b@bsky.brid.gy',
        }
        eve = {
            'url': 'http://web.brid.gy/e.ve',
            'username': 'e.ve',
            'acct': 'e.ve@web.brid.gy',
        }
        bot = {  # should be ignored
            'url': 'https://bsky.brid.gy/bsky.brid.gy',
            'username': 'bsky.brid.gy',
            'acct': 'bsky.brid.gy@bsky.brid.gy',
        }

        with bridgy_fed_context():
            ActivityPub(id='http://oth.er/users/alan', enabled_protocols=['atproto'],
                copies=[Target(protocol='atproto', uri='did:plc:alan')]).put()

        alan_ap_html = '<span class="logo" title="ActivityPub"><img src="/static/fediverse_logo.svg"></span> <a class="h-card u-author mention" rel="me" href="http://oth.er/users/alan" title="@alan@oth.er"><img src="http://oth.er/@alan/pic" class="profile"> @alan@oth.er</a>'
        alan_ap_actor = requests_response({
            'type': 'Person',
            'id': 'http://oth.er/users/alan',
            'image': 'http://oth.er/@alice/alan',
        })
        alan_webfinger = requests_response({
            'subject': '@alan@oth.er',
        })

        migration = self._test_review_task_activitypub_to_bluesky(
            from_auth=from_auth, to_auth=to_auth, followers=[alice, bob],
            follows=[alice, alan, bob, eve, bot],
            extra_gets=[
                alan_ap_actor,
                alan_ap_actor,
                alan_webfinger,
                alan_webfinger,
            ])

        self.assert_equals({
            **REVIEW_DATA_MASTODON_TO_BLUESKY,
            'total_follows': 4,
            'total_bridged_follows': 3,
            'keep_follows_pct': 75,
            'follow_counts': [
                ['type', 'count'],
                ['ATProto', 1],
                ['ActivityPub', 1],
                ['Web', 1],
                ['not bridged', 1],
            ],
        }, migration.review, ignore=['follows_preview_raw', 'followers_preview_raw'])
        self.assertEqual(['did:plc:bob', 'did:plc:alan', 'did:plc:eve'],
                         migration.to_follow)

    def test_review_task_mastodon_to_bluesky(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False)

        alice = {
            'id': '234',
            'uri': 'http://in.st/users/alice',
            'username': 'alice',
            'display_name': 'Ms Alice',
            'acct': 'alice@in.st',
            'url': 'http://in.st/users/alice',
            'avatar': 'http://in.st/alice/pic',
        }
        bob = {
            'uri': 'http://bsky.brid.gy/ap/did:plc:bob',
            'username': 'bo.b',
            'acct': 'bo.b@bsky.brid.gy',
            'url': 'https://bsky.brid.gy/r/https://bsky.app/profile/bo.b',
            'avatar': 'http://bsky.app/bo.b/pic',
        }
        eve = {
            'uri': 'http://web.brid.gy/e.ve',
            'username': 'e.ve',
            'acct': 'e.ve@web.brid.gy',
            'url': 'http://e.ve/',
            'avatar': 'http://e.ve/pic',
        }
        bot = {  # should be ignored
            'uri': 'https://bsky.brid.gy/bsky.brid.gy',
            'username': 'bsky.brid.gy',
            'acct': 'bsky.brid.gy@bsky.brid.gy',
        }

        migration = self._test_review_task_activitypub_to_bluesky(
            from_auth=from_auth, to_auth=to_auth, followers=[alice, bob],
            follows=[alice, bob, eve, bot])
        self.assertEqual(['did:plc:bob', 'did:plc:eve'], migration.to_follow)
        self.assertEqual([ndb.Key('ActivityPub', 'http://in.st/users/alice')],
                         migration.dormant_follows)
        self.assert_equals(REVIEW_DATA_MASTODON_TO_BLUESKY, migration.review,
                           ignore=['follows_preview_raw', 'followers_preview_raw'])

    @patch.object(util.session, 'get')
    def _test_review_task_activitypub_to_bluesky(self, mock_get, from_auth, to_auth,
                                                 followers, follows, extra_gets=()):
        self.make_bot_users()

        mock_get.side_effect = [
            # followers
            requests_response(followers, content_type='application/json'),
            # follows
            requests_response(follows, content_type='application/json'),
            # alice AP actor, webfinger
            requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
            requests_response(ALICE_WEBFINGER),
            # bob DID doc
            requests_response({
                # 'id': 'did:plc:alice',
                'alsoKnownAs': ['at://ba.wb'],
            }),
            # bob bsky profile
            requests_response(BOB_BSKY_PROFILE),
        ] + list(extra_gets)

        with bridgy_fed_context():
            Web(id='e.ve', enabled_protocols=['atproto'],
                copies=[Target(protocol='atproto', uri='did:plc:eve')]).put()
            # allow to accounts bridged elsewhere, just not to from protocol
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice', enabled_protocols=['web']).put()

        to_auth_entity = (ndb.Model._kind_map[to_auth.kind()](id=PROTOCOL_ONLY_ID)
                          if to_auth.id() == PROTOCOL_ONLY_ID
                          else to_auth.get())
        Migration.get_or_insert(from_auth.get(), to_auth_entity)
        resp = self.post('/queue/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        self.assertEqual(('http://in.st/api/v1/accounts/234/followers?limit=80',),
                         mock_get.call_args_list[0].args)
        self.assertEqual(('http://in.st/api/v1/accounts/234/following?limit=80',),
                         mock_get.call_args_list[1].args)

        mock_get.reset_mock()
        resp = self.post('/queue/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertEqual(0, mock_get.call_count)

        migration = Migration.get_by_id('@alice@in.st atproto')
        self.assertEqual(from_auth, migration.from_)
        self.assertEqual(to_auth, migration.to)
        self.assertEqual(State.review_done, migration.state)
        self.assertEqual([], migration.followed)
        return migration

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(util.session, 'get')
    def test_review_task_bluesky_to_mastodon(self, mock_get, mock_oauth2client):
        self.make_bot_users()
        alice = {
            '$type': 'app.bsky.actor.defs#profileView',
            'did': 'did:plc:alice',
            'handle': 'al.ice',
            'displayName': 'Ms Alice',
            'avatar': 'http://alice/pic',
        }
        bob = {
            '$type': 'app.bsky.actor.defs#profileView',
            'did': 'did:plc:bob',
            'handle': 'bo.b',
            'avatar': 'http://bob/pic',
        }
        eve = {
            '$type': 'app.bsky.actor.defs#profileView',
            'did': 'did:plc:eve',
            'handle': 'e.ve',
            'avatar': 'http://eve/pic',
        }
        bot = {  # should be ignored
            '$type': 'app.bsky.actor.defs#profileView',
            'did': 'did:plc:ap',
            'handle': 'ap.brid.gy',
        }
        mock_get.side_effect = [
            requests_response(DID_DOC),  # did:plc:alice
            requests_response({
                'subject': {'did': 'did:plc:alice', 'handle': 'al.ice'},
                'followers': [alice, bob],
            }),
            requests_response({
                'subject': {'did': 'did:plc:alice', 'handle': 'al.ice'},
                'follows': [alice, bob, eve],
            }),
        ]

        with bridgy_fed_context():
            ATProto(id='did:plc:alice', enabled_protocols=['activitypub']).put()
            ActivityPub(id='http://in.st/users/alice').put()
            obj_key = Object(id='bob', as2={'preferredUsername': 'bawb'}).put()
            ActivityPub(id='http://inst/bob', obj_key=obj_key,
                        copies=[Target(protocol='atproto', uri='did:plc:bob')]).put()
            Web(id='e.ve', enabled_protocols=['atproto'],  # not activitypub
                copies=[Target(protocol='atproto', uri='did:plc:eve')]).put()

        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, login=False)
            to_auth = self.make_mastodon(sess, login=False)

        Migration.get_or_insert(from_auth.get(), to_auth.get())
        resp = self.post('/queue/review', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        self.assertEqual(3, mock_get.call_count)
        self.assertEqual(
            ('https://api.bsky.app/xrpc/app.bsky.graph.getFollowers?actor=did%3Aplc%3Aalice&limit=100',),
            mock_get.call_args_list[1].args)
        self.assertEqual(
            ('https://api.bsky.app/xrpc/app.bsky.graph.getFollows?actor=did%3Aplc%3Aalice&limit=100',),
            mock_get.call_args_list[2].args)

        migration = Migration.get_by_id('did:plc:alice activitypub')
        self.assertEqual(from_auth, migration.from_)
        self.assertEqual(to_auth, migration.to)
        self.assertEqual(State.review_done, migration.state)
        self.assertEqual([], migration.followed)
        self.assertCountEqual(
            ['http://inst/bob', 'https://bsky.brid.gy/ap/did:plc:alice'],
            migration.to_follow)
        self.assert_equals(REVIEW_DATA_BLUESKY_TO_MASTODON, migration.review,
                           ignore=['follows_preview_raw', 'followers_preview_raw'])

    @patch.object(util.session, 'get', side_effect=[
        requests_response([], content_type='application/json'),  # followers
        requests_response([], content_type='application/json'),  # follows

    ])
    def test_review_task_from_mastodon_no_follows_followers(self, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False)

        Migration.get_or_insert(from_auth.get(), to_auth.get())

        resp = self.post('/queue/review', from_auth, to_auth)

        migration = Migration.get_by_id('@alice@in.st atproto')
        self.assertEqual(State.review_done, migration.state)
        self.assertEqual({
            'follower_counts': [['type', 'count']],
            'follow_counts': [['type', 'count']],
            'followers_preview_raw': [],
            'follows_preview_raw': [],
            'followers_preview': [],
            'follows_preview': [],
            'total_followers': 0,
            'total_follows': 0,
            'total_bridged_follows': 0,
            'keep_follows_pct': 100,
        }, migration.review)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(util.session, 'get', side_effect=[
            requests_response({
                'subject': {'did': 'did:plc:alice', 'handle': 'al.ice'},
                'followers': [],
            }),
            requests_response({
                'subject': {'did': 'did:plc:alice', 'handle': 'al.ice'},
                'follows': [],
            }),

    ])
    def test_review_task_from_bluesky_no_follows_followers(self, _, __):
        with self.client.session_transaction() as sess:
            to_auth = self.make_mastodon(sess, login=False)
            from_auth = self.make_bluesky(sess, login=False)

        Migration.get_or_insert(from_auth.get(), to_auth.get())

        resp = self.post('/queue/review', from_auth, to_auth)

        migration = Migration.get_by_id('did:plc:alice activitypub')
        self.assertEqual(State.review_done, migration.state)
        self.assertEqual({
            'follower_counts': [['type', 'count']],
            'follow_counts': [['type', 'count']],
            'followers_preview_raw': [],
            'follows_preview_raw': [],
            'followers_preview': [],
            'follows_preview': [],
            'total_followers': 0,
            'total_follows': 0,
            'total_bridged_follows': 0,
            'keep_follows_pct': 100,
        }, migration.review)

    def test_confirm_migration_done_redirects_to_migration_progress(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.migrate_done)

        resp = self.post('/confirm', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/migrate?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

    @patch.object(util.session, 'post', side_effect=[
        requests_response({  # createSession
            'handle': 'han.dull',
            'did': 'did:plc:alice',
            'accessJwt': 'towkin',
            'refreshJwt': 'reephrush',
        }),
        requests_response({}),  # requestPlcOperationSignature
    ])
    def test_confirm_from_bluesky_request_plc_code(self, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice').put()
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/confirm', from_auth, to_auth, password='hunter5')

        self.assertEqual(2, mock_post.call_count)
        self.assertEqual(
            ('https://some.pds.bsky.network/xrpc/com.atproto.server.createSession',),
            mock_post.call_args_list[0].args)
        self.assertEqual(
            {'identifier': 'did:plc:alice', 'password': 'hunter5'},
            mock_post.call_args_list[0].kwargs['json'])
        self.assertEqual(
            ('https://some.pds.bsky.network/xrpc/com.atproto.identity.requestPlcOperationSignature',),
            mock_post.call_args_list[1].args)
        stored = from_auth.get()
        self.assertEqual('towkin', stored.session['accessJwt'])
        self.assertEqual('hunter5', stored.password)

    def test_confirm_from_bluesky_without_password(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice').put()
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/confirm', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/bluesky-password?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

    def test_confirm_from_bluesky_currently_bridged_back_needs_disable(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        enabled_protocols=['atproto']).put()

        resp = self.post('/confirm', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            f'/disable-bridging?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}',
            resp.headers['Location'])

    @patch.object(util.session, 'get', return_value=requests_response(DID_DOC))  # did:plc:alice
    def test_confirm_ap_to_bluesky_new_pds_to_auth_is_bridged_not_logged_in(self, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess, did='did:plc:alice', login=False)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ActivityPub(id='http://in.st/users/alice', enabled_protocols=['atproto'],
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.post('/confirm', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('<form action="/migrate" method="post">', body)
        self.assertIn('to the fediverse as <code>@al.ice@bsky.brid.gy</code>', body)

    def test_confirm_from_mastodon_currently_bridged_back_ignore(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess, session={'handle': 'al.i.ce'})

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice', enabled_protocols=['activitypub']).put()
            obj_key = Object(id='profile', as2={'displayName': 'alice'}).put()
            ActivityPub(id='http://in.st/users/alice', obj_key=obj_key).put()

        resp = self.post('/confirm', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('<form action="/migrate" method="post">', body)
        self.assertIn('to the fediverse as <code>@al.i.ce@bsky.brid.gy</code>', body)

    @patch.object(util.session, 'post', side_effect=[
        requests_response({  # createSession
            'handle': 'al.ice',
            'did': 'did:plc:alice',
            'accessJwt': 'towkin',
            'refreshJwt': 'reephrush',
        }),
        requests_response({}),  # requestPlcOperationSignature
    ])
    def test_confirm_from_bluesky_to_mastodon(self, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice').put()
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/confirm', from_auth, to_auth, password='hunter5')

        self.assertEqual(200, resp.status_code)
        self.assertIn('<form action="/migrate" method="post">',
                      resp.get_data(as_text=True))

    @patch.object(util.session, 'post', side_effect=[
        requests_response({  # createSession
            'error': 'AuthenticationRequired',
            'message': 'Invalid identifier or password',
        }, status=401),
    ])
    def test_confirm_from_bluesky_bad_password(self, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice').put()
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/confirm', from_auth, to_auth, password='hunter5')

        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/bluesky-password?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])
        flashed = get_flashed_messages()
        self.assertTrue(flashed[0].startswith('Login failed: '), flashed)

        self.assertEqual(1, mock_post.call_count)
        self.assertEqual(('https://some.pds.bsky.network/xrpc/com.atproto.server.createSession',),
                         mock_post.call_args_list[0].args)
        self.assertEqual({'identifier': 'did:plc:alice', 'password': 'hunter5'},
                         mock_post.call_args_list[0].kwargs['json'])
        self.assertIsNone(from_auth.get().session)

    @patch.object(util.session, 'post', side_effect=[
        requests_response({  # createSession
            'error': 'AuthFactorTokenRequired',
            'message': 'A sign in code has been sent to your email address',
        }, status=401),
    ])
    def test_confirm_from_bluesky_2fa(self, mock_post):
        # https://github.com/bluesky-social/atproto/discussions/2435
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            ATProto(id='did:plc:alice').put()
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/confirm', from_auth, to_auth, password='hunter5')

        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/bluesky-password?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])
        flashed = get_flashed_messages()
        self.assertTrue(flashed[0].startswith("Sorry, we don't support Bluesky accounts with 2FA enabled yet."), flashed)

        self.assertEqual(1, mock_post.call_count)
        self.assertEqual(('https://some.pds.bsky.network/xrpc/com.atproto.server.createSession',),
                         mock_post.call_args_list[0].args)
        self.assertEqual({'identifier': 'did:plc:alice', 'password': 'hunter5'},
                         mock_post.call_args_list[0].kwargs['json'])
        self.assertIsNone(from_auth.get().session)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),  # did:plc:alice
        requests_response(ALICE_AP_ACTOR, content_type='application/activity+json'),
        requests_response(ALICE_WEBFINGER),
    ])
    def test_confirm_from_bluesky_to_activitypub_alsoKnownAs_not_set(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.review_done)

        self.make_bot_users()
        with bridgy_fed_context():
            profile = Object(id='at://did:profile', bsky=ALICE_BSKY_PROFILE['value'])
            ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                    obj_key=profile.put()).put()

        resp = self.post('/confirm', from_auth, to_auth, password='hunter5')

        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/set-alsoKnownAs?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

        self.assertEqual(('http://in.st/users/alice',),
                         mock_get.call_args_list[1].args)

    def test_bluesky_password(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        resp = self.get('/bluesky-password', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        text = html_to_text(resp.get_data(as_text=True))
        self.assert_multiline_in('Please enter your Bluesky password for  al.ice',
                                 text)

    def test_set_alsoKnownAs(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        self.make_bot_users()
        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            profile = Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                             bsky=ALICE_BSKY_PROFILE['value'])
            ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                    obj_key=profile.put()).put()

        resp = self.get('/set-alsoKnownAs', from_auth, to_auth)

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in(
            'is already bridged into the fediverse, so you\'ll need to <a target="_blank" href="http://in.st/settings/aliases">add it', body)

    def test_migrate_post_done(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.migrate_done)

        resp = self.post('/migrate', from_auth, to_auth, plc_code='unused')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/migrate?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

    def test_migrate_get_done(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.migrate_done)

        resp = self.get('/migrate', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('<meta http-equiv="refresh" content="5">',
                         resp.get_data(as_text=True))
        self.assertEqual([
            ('MastodonAuth', to_auth.id()),
        ], session[LOGINS_SESSION_KEY])

    def test_migrate_no_from(self):
        with self.client.session_transaction() as sess:
            auth = self.make_mastodon(sess)

        resp = self.post('/migrate', to_key=auth)
        self.assertEqual(400, resp.status_code)

    def test_migrate_no_to(self):
        with self.client.session_transaction() as sess:
            auth = self.make_mastodon(sess)

        resp = self.post('/migrate', from_key=auth)
        self.assertEqual(400, resp.status_code)

    def test_migrate_not_logged_in_from(self):
        from_auth = MastodonAuth(id='@alice@in.st').key
        to_auth = BlueskyAuth(id='did:foo').key

        resp = self.post('/migrate', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])

    def test_migrate_not_logged_in_to(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        to_auth = BlueskyAuth(id='did:foo').key

        resp = self.post('/migrate', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual('/', resp.headers['Location'])

    def test_migrate_no_stored_migration(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        resp = self.post('/migrate', from_auth, to_auth)
        self.assertEqual(404, resp.status_code)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:plc:alice',
        'handle': 'al.ice',
    }))
    def test_migrate_starts_task(self, mock_get, mock_create_task, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        migration = Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                            state=State.review_done)

        resp = self.post('/migrate', from_auth, to_auth, plc_code='kowd')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/migrate?from={from_auth.urlsafe().decode()}&to={to_auth.urlsafe().decode()}', resp.headers['Location'])

        self.assert_task(mock_create_task, 'migrate', from_=from_auth, to=to_auth)

        migration = migration.key.get()
        self.assertEqual(State.migrate_follows, migration.state)
        self.assertEqual('kowd', migration.plc_code)

        self.assertEqual(
            'https://some.pds.bsky.network/xrpc/com.atproto.server.getSession',
            mock_get.call_args.args[0])

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(OAuth2Client, 'refresh_token', side_effect=[SESSION_EXPIRED])
    @patch.object(tasks_client, 'create_task')
    def test_migrate_bluesky_session_expired(self, mock_create_task, _, __):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess, dpop_token=EXPIRED_DPOP_TOKEN_STR)

        migration = Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                            state=State.review_done)

        resp = self.post('/migrate', from_auth, to_auth)
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(
            ['Your Bluesky login for al.ice has expired. Please log in again.'],
            get_flashed_messages())

        mock_create_task.assert_not_called()
        self.assertEqual(State.review_done, migration.key.get().state)
        self.assertEqual([('MastodonAuth', '@alice@in.st')],
                         session[LOGINS_SESSION_KEY])

    @patch.object(tasks_client, 'create_task')
    def test_migrate_with_stale_migration_starts_task(self, mock_create_task):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        yesterday = NOW - timedelta(days=1)
        with patch('bounce.Migration.updated._now', return_value=yesterday):
            migration = Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                                state=State.migrate_out,
                                                plc_code='old kowd')

        self.assertEqual(yesterday, migration.key.get().updated)

        resp = self.post('/migrate', from_auth, to_auth, plc_code='new kowd')
        self.assertEqual(302, resp.status_code)

        self.assert_task(mock_create_task, 'migrate', from_=from_auth, to=to_auth)

        migration = migration.key.get()
        self.assertGreater(migration.updated, yesterday)
        self.assertEqual('new kowd', migration.plc_code)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'post', side_effect=[
        requests_response({
            'uri': 'at://did:plc:bob/fo.ll.ow/123',
            'cid': 'abcdefgh',
        }),
        requests_response({
            'uri': 'at://did:plc:eve/fo.ll.ow/456',
            'cid': 'xyzuvtsr',
        }),
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
        requests_response(ALICE_BSKY_PROFILE),
    ])
    def test_migrate_task_mastodon_to_bluesky(
            self, mock_get, mock_post, mock_create_task, mock_oauth2client):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False)

        with bridgy_fed_context():
            from_key = ActivityPub(id='http://in.st/users/alice').put()
            # ok if the Bluesky user is already bridged back
            obj_key = Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                             bsky=ALICE_BSKY_PROFILE['value']).put()
            to_key = ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                             obj_key=obj_key).put()

        dormant_key = ndb.Key('ActivityPub', 'http://other/bob')
        migration = Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                              to_follow=['did:bob', 'did:eve'],
                              dormant_follows=[dormant_key],
                              state=State.migrate_follows,
                              ).put()

        resp = self.post('/queue/migrate', from_auth, to_auth, plc_code='kowd')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('OK', resp.get_data(as_text=True))

        with bridgy_fed_context():
            self.assertEqual(False, from_key.get().manual_opt_out)
            self.assertEqual(False, to_key.get().manual_opt_out)

        mock_post.assert_has_calls([
            call('https://some.pds.bsky.network/xrpc/com.atproto.repo.createRecord', json={
                'repo': 'did:plc:alice',
                'collection': 'app.bsky.graph.follow',
                'record': {
                    '$type': 'app.bsky.graph.follow',
                    'subject': 'did:bob',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            }, data=None, headers=ANY, auth=ANY, timeout=60),
            call('https://some.pds.bsky.network/xrpc/com.atproto.repo.createRecord', json={
                'repo': 'did:plc:alice',
                'collection': 'app.bsky.graph.follow',
                'record': {
                    '$type': 'app.bsky.graph.follow',
                    'subject': 'did:eve',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            }, data=None, headers=ANY, auth=ANY, timeout=60),
        ], any_order=True)

        migration = migration.get()
        self.assertEqual(State.migrate_done, migration.state)
        self.assertEqual(['did:bob', 'did:eve'], migration.followed)
        self.assertEqual([], migration.to_follow)
        self.assertEqual([], migration.dormant_follows)

        with bridgy_fed_context():
            self.assert_entities_equal([Follower(
                from_=ATProto(id='did:plc:alice').key,
                to=ActivityPub(id='http://other/bob').key,
                status='dormant',
                reason='bounce',
            )], Follower.query().fetch(), ignore=['created', 'updated'])

    @patch('bounce.get_user')
    def test_migrate_task_keeps_other_changes_to_users(self, mock_get_user):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, login=False)
            to_auth = self.make_mastodon(sess, login=False)

        with bridgy_fed_context():
            from_user = ATProto(id='did:plc:alice')
            from_user.put()
            to_user = ActivityPub(id='http://in.st/users/alice')
            to_user.put()
            # another request changes these users after we load them
            for user in from_user, to_user:
                stored = user.key.get()
                stored.send_notifs = 'none'
                stored.put()

        Migration.get_or_insert(from_auth.get(), to_auth.get(),
                                state=State.migrate_out_blobs)

        mock_get_user.side_effect = [from_user, to_user]
        resp = self.post('/queue/migrate', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        with bridgy_fed_context():
            for user in from_user, to_user:
                stored = user.key.get()
                self.assertEqual(False, stored.manual_opt_out)
                self.assertEqual('none', stored.send_notifs)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds', return_value=OAUTH_CLIENT)
    @patch.object(OAuth2Client, 'refresh_token', side_effect=[SESSION_EXPIRED])
    def test_migrate_task_follows_bluesky_session_expired(self, _, __):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False,
                                        dpop_token=EXPIRED_DPOP_TOKEN_STR)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()
            ATProto(id='did:plc:alice').put()

        migration = Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                              to_follow=['did:bob', 'did:eve'],
                              state=State.migrate_follows,
                              ).put()

        resp = self.post('/queue/migrate', from_auth, to_auth)
        self.assertEqual(299, resp.status_code)

        migration = migration.get()
        self.assertEqual(State.migrate_follows, migration.state)
        self.assertEqual(['did:bob', 'did:eve'], migration.to_follow)
        self.assertEqual([], migration.followed)

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(util.session, 'post', side_effect=[
        requests_response({
            'uri': 'at://did:plc:alice/app.bsky.graph.follow/123',
            'cid': 'abcdefgh',
        }),
        ValueError('foo'),
    ])
    def test_migrate_task_follows_exception_keeps_remaining_to_follow(self, _, __):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, login=False)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()
            ATProto(id='did:plc:alice').put()

        migration = Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                              to_follow=['did:bob', 'did:eve', 'did:frank'],
                              state=State.migrate_follows,
                              ).put()

        resp = self.post('/queue/migrate', from_auth, to_auth)
        self.assertEqual(500, resp.status_code)

        migration = migration.get()
        self.assertEqual(State.migrate_follows, migration.state)
        self.assertEqual(['did:bob'], migration.followed)
        self.assertEqual(['did:eve', 'did:frank'], migration.to_follow)

    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'post', side_effect=[
        # createRecord for two follows
        requests_response({
            'uri': 'at://did:plc:bob/fo.ll.ow/123',
            'cid': 'abcdefgh',
        }),
        requests_response({
            'uri': 'at://did:plc:eve/fo.ll.ow/456',
            'cid': 'xyzuvtsr',
        }),
        requests_response(),  # importRepo
        requests_response(),  # PLC directory update
        requests_response(),  # activateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            **DID_DOC,
            'alsoKnownAs': ['at://alice.in.st.ap.brid.gy'],
        }),
        requests_response(ALICE_BSKY_PROFILE),
        requests_response({  # checkAccountStatus
            'activated': False,
            'validDid': True,
            'repoCommit': 'bafyreibjhbhznld7ogit',
            'repoRev': '123',
            'repoBlocks': 0,
            'indexedRecords': 0,
            'privateStateValues': 0,
            'expectedBlobs': 0,
            'importedBlobs': 0,
        }),
        requests_response({  # getRecommendedDidCredentials
            'rotationKeys': [did.encode_did_key(K256_KEY.public_key())],
            'verificationMethods': {
                'atproto': did.encode_did_key(K256_KEY.public_key()),
            },
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
        }),
        requests_response([{  # PLC audit log
            'cid': 'prev-cid',
            'operation': {
                'alsoKnownAs': ['at://alice.in.st.ap.brid.gy'],
                'rotationKeys': ['did:key:old'],
                'verificationMethods': {'atproto': 'did:key:old'},
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://atproto.brid.gy',
                    },
                },
            },
        }]),
        # reload_profile in migrate_in
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response(ALICE_WEBFINGER),
    ])
    def test_migrate_task_mastodon_to_bluesky_existing_bridged_account_to_new_pds_default_handle(
            self, mock_get, mock_post, mock_create_task):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, pds_url='https://new.pds.com/',
                                        login=False, dpop_token=None, session={
                                            'accessJwt': 'towkin',
                                            'refreshJwt': 'reefresh',
                                            'handle': 'alice.new.pds.com',
                                        })

        with bridgy_fed_context():
            from_key = ActivityPub(
                id='http://in.st/users/alice',
                copies=[Target(protocol='atproto', uri='did:plc:alice')],
                enabled_protocols=['atproto']).put()
            obj_key = Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                             bsky=ALICE_BSKY_PROFILE['value']).put()
            repo = Repo.create(server.storage, 'did:plc:alice',
                               handle='alice.in.st.ap.brid.gy',
                               signing_key=K256_KEY, rotation_key=K256_KEY)
            to_key = ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                             obj_key=obj_key).put()

        migration = Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                              to_follow=['did:bob', 'did:eve'],
                              state=State.migrate_follows).put()

        # default ATProto handle on ap.brid.gy
        with bridgy_fed_context():
            self.assertEqual('alice.in.st.ap.brid.gy',
                             from_key.get().handle_as(ATProto))

        resp = self.post('/queue/migrate', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)

        # PLC update should use the new PDS handle
        del mock_post.call_args_list[3][1]['json']['sig']
        self.assert_equals(call('https://plc.invalid/did:plc:alice', json={
                'type': 'plc_operation',
                'did': 'did:plc:alice',
                'rotationKeys': [did.encode_did_key(K256_KEY.public_key())],
                'verificationMethods': {
                    'atproto': did.encode_did_key(K256_KEY.public_key()),
                },
                'alsoKnownAs': ['at://alice.new.pds.com'],
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://new.pds.com',
                    },
                },
                'prev': 'prev-cid',
            }, timeout=15, stream=True, headers={'User-Agent': bounce.USER_AGENT}),
            mock_post.call_args_list[3])

    @patch.object(tasks_client, 'create_task')
    @patch.object(util.session, 'post', side_effect=[
        # createRecord for two follows
        requests_response({
            'uri': 'at://did:plc:bob/fo.ll.ow/123',
            'cid': 'abcdefgh',
        }),
        requests_response({
            'uri': 'at://did:plc:eve/fo.ll.ow/456',
            'cid': 'xyzuvtsr',
        }),
        requests_response(),  # importRepo
        requests_response(),  # PLC directory update
        requests_response(),  # activateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
        requests_response(ALICE_BSKY_PROFILE),
        requests_response({  # checkAccountStatus
            'activated': False,
            'validDid': True,
            'repoCommit': 'bafyreibjhbhznld7ogit',
            'repoRev': '123',
            'repoBlocks': 0,
            'indexedRecords': 0,
            'privateStateValues': 0,
            'expectedBlobs': 0,
            'importedBlobs': 0,
        }),
        requests_response({  # getRecommendedDidCredentials
            'rotationKeys': [did.encode_did_key(K256_KEY.public_key())],
            'verificationMethods': {
                'atproto': did.encode_did_key(K256_KEY.public_key()),
            },
            'services': {
                'atproto_pds': {
                    'type': 'AtprotoPersonalDataServer',
                    'endpoint': 'https://new.pds.com',
                },
            },
        }),
        requests_response([{  # PLC audit log
            'cid': 'prev-cid',
            'operation': {
                'alsoKnownAs': ['at://han.dull.brid.gy'],
                'rotationKeys': ['did:key:old'],
                'verificationMethods': {'atproto': 'did:key:old'},
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://atproto.brid.gy',
                    },
                },
            },
        }]),
        # reload_profile in migrate_in
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response(ALICE_WEBFINGER),
    ])
    def test_migrate_task_mastodon_to_bluesky_existing_bridged_account_to_new_pds(
            self, mock_get, mock_post, mock_create_task):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(sess, pds_url='https://new.pds.com/',
                                        login=False, dpop_token=None, session={
                                            'accessJwt': 'towkin',
                                            'refreshJwt': 'reefresh',
                                            'handle': 'alice.new.pds.com',
                                        })

        with bridgy_fed_context():
            from_key = ActivityPub(id='http://in.st/users/alice',
                                   copies=[Target(protocol='atproto',
                                                  uri='did:plc:alice')],
                                   enabled_protocols=['atproto'],
                                   ).put()
            obj_key = Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                             bsky=ALICE_BSKY_PROFILE['value']).put()
            repo = Repo.create(server.storage, 'did:plc:alice', handle='in.st.brid.gy',
                               signing_key=K256_KEY, rotation_key=K256_KEY)
            to_key = ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                             obj_key=obj_key).put()

        migration = Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                              to_follow=['did:bob', 'did:eve'],
                              state=State.migrate_follows).put()

        resp = self.post('/queue/migrate', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertEqual('OK', resp.get_data(as_text=True))

        with bridgy_fed_context():
            self.assertEqual(False, from_key.get().manual_opt_out)
            self.assertEqual(False, to_key.get().manual_opt_out)

        mock_post.assert_has_calls([
            call('https://new.pds.com/xrpc/com.atproto.repo.createRecord', json={
                'repo': 'did:plc:alice',
                'collection': 'app.bsky.graph.follow',
                'record': {
                    '$type': 'app.bsky.graph.follow',
                    'subject': 'did:bob',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            }, data=None, headers=ANY, auth=None, timeout=60),
            call('https://new.pds.com/xrpc/com.atproto.repo.createRecord', json={
                'repo': 'did:plc:alice',
                'collection': 'app.bsky.graph.follow',
                'record': {
                    '$type': 'app.bsky.graph.follow',
                    'subject': 'did:eve',
                    'createdAt': '2022-01-02T03:04:05.000Z',
                },
            }, data=None, headers=ANY, auth=None, timeout=60),
            call('https://new.pds.com/xrpc/com.atproto.repo.importRepo',
                 data=ANY, json=None, headers=ANY, auth=None),
            call('https://new.pds.com/xrpc/com.atproto.server.activateAccount',
                 data=ANY, json=None, headers=ANY, auth=None),
        ], any_order=True)

        del mock_post.call_args_list[3][1]['json']['sig']
        self.assert_equals(call('https://plc.invalid/did:plc:alice', json={
                'type': 'plc_operation',
                'did': 'did:plc:alice',
                'rotationKeys': [did.encode_did_key(K256_KEY.public_key())],
                'verificationMethods': {
                    'atproto': did.encode_did_key(K256_KEY.public_key()),
                },
                'alsoKnownAs': ['at://al.ice'],
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://new.pds.com',
                    },
                },
                'prev': 'prev-cid',
            }, timeout=15, stream=True, headers={'User-Agent': bounce.USER_AGENT}),
            mock_post.call_args_list[3])

        migration = migration.get()
        self.assertEqual(State.migrate_done, migration.state)
        self.assertEqual(['did:bob', 'did:eve'], migration.followed)
        self.assertEqual([], migration.to_follow)

        # our repo should be deactivated and user's bridging should be disabled
        with bridgy_fed_context():
            self.assertEqual(DEACTIVATED,
                             arroba.server.storage.load_repo('did:plc:alice').status)
            user = from_key.get()
            self.assertFalse(user.is_enabled(ATProto))
            self.assertEqual([], user.copies)

    @patch('google.cloud.storage.Client', autospec=True)
    @patch.object(tasks_client, 'create_task')
    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(util.session, 'post', side_effect=[
        # createRecords for follows
        requests_response(status=400),
        requests_response({'id': '456', 'following': True}),
        requests_response({'operation': {'foo': 'bar'}}),  # signPlcOperation
        requests_response(),    # PLC update
        requests_response({}),  # deactivateAccount
    ])
    @patch.object(util.session, 'get', side_effect=[
        requests_response(SNARFED2_DID_DOC),
        requests_response(ALICE_BSKY_PROFILE),
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        # http://in.st/api/v2/search for each follow
        requests_response({'accounts': [{'id': '123', 'uri': 'http://other/bob'}]}),
        requests_response({'accounts': [{'id': '456', 'uri': 'http://other/eve'}]}),
        requests_response({'cids': ['abc00000']}),  # listBlobs
        requests_response(b'abc00000 contents', content_type='foo/bar'),  # getBlob
        # getRepo
        requests_response(SNARFED2_CAR, content_type='application/vnd.ipld.car'),
        requests_response(SNARFED2_DID_DOC),  # importRepo
    ])
    def test_migrate_task_bluesky_to_mastodon(self, mock_get, mock_post,
                                              mock_oauth2client, mock_create_task,
                                              mock_storage_client_cls):
        self.make_bot_users()

        # set up users, GCS mocks
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, did=SNARFED2_DID, login=False)
            from_auth_entity = from_auth.get()
            from_auth_entity.session = {'accessJwt': 'towkin'}
            from_auth_entity.put()
            to_auth = self.make_mastodon(sess, login=False)

        migration = Migration.get_or_insert(
            from_auth_entity, to_auth.get(), plc_code='kowd',
            to_follow=['http://other/bob', 'http://other/eve'],
            followed=['http://other/zed'], state=State.migrate_follows).put()

        mock_storage_client = mock_storage_client_cls.return_value
        mock_bucket = mock_storage_client.bucket.return_value
        mock_blob = mock_bucket.blob.return_value

        # run task
        resp = self.post('/queue/migrate', from_auth, to_auth, plc_code='kowd')
        self.assertEqual(200, resp.status_code)
        self.assertEqual('OK', resp.get_data(as_text=True))

        with bridgy_fed_context():
            # check the repo import
            repo = server.storage.load_repo(SNARFED2_DID)
            self.assertIsNotNone(repo)
            self.assertEqual(SNARFED2_DID, repo.did)
            self.assertEqual(SNARFED2_RECORDS, repo.get_contents())

            # check the users
            ap_user = ActivityPub.get_by_id('http://in.st/users/alice')
            self.assertEqual(['atproto'], ap_user.enabled_protocols)
            self.assertEqual([Target(protocol='atproto', uri=SNARFED2_DID)],
                             ap_user.copies)
            profile_uri = f'at://{SNARFED2_DID}/app.bsky.actor.profile/self'
            self.assertEqual([Target(protocol='atproto', uri=profile_uri)],
                             ap_user.obj.copies)
            self.assertEqual(False, ap_user.manual_opt_out)

            bsky_user = ATProto.get_by_id(SNARFED2_DID)
            self.assertEqual([], bsky_user.enabled_protocols)
            self.assertEqual([], bsky_user.copies)
            self.assertEqual(False, bsky_user.manual_opt_out)

            # check migrated blob
            self.assert_entities_equal([
                AtpRemoteBlob(
                    id=f'{CLOUD_STORAGE_BASE_URL}{CLOUD_STORAGE_BUCKET}/atproto-blobs/abc00000',
                    cid='abc00000', mime_type='foo/bar', size=17),
            ], AtpRemoteBlob.query().fetch(), ignore=['created', 'updated'])

        mock_get.assert_has_calls([
            call('http://in.st/api/v2/search', params={
                'resolve': True,
                'q': 'http://other/bob',
            }, headers=ANY, timeout=60, stream=True),
            call('http://in.st/api/v2/search', params={
                'resolve': True,
                'q': 'http://other/eve',
            }, headers=ANY, timeout=60, stream=True),
            call(f'https://some.pds.bsky.network/xrpc/com.atproto.sync.getRepo?did={quote(SNARFED2_DID)}',
                 json=None, data=None, headers=ANY),
            call(f'https://some.pds.bsky.network/xrpc/com.atproto.sync.listBlobs?did={quote(SNARFED2_DID)}',
                 json=None, data=None, auth=None, headers=ANY),
            call(f'https://some.pds.bsky.network/xrpc/com.atproto.sync.getBlob?did={quote(SNARFED2_DID)}&cid=abc00000',
                 json=None, data=None, auth=None, headers=ANY),
        ], any_order=True)

        bsky_headers = {
            'Authorization': 'Bearer towkin',
            'User-Agent': 'Bounce (https://bounce.anew.social/)',
            'Content-Type': 'application/json',
            'atproto-proxy': 'did:web:api.bsky.app#bsky_appview',
        }
        mock_post.assert_has_calls([
            call('http://in.st/api/v1/accounts/123/follow',
                 headers=ANY, timeout=60, stream=True),
            call('http://in.st/api/v1/accounts/456/follow',
                 headers=ANY, timeout=60, stream=True),
            call('https://some.pds.bsky.network/xrpc/com.atproto.identity.signPlcOperation', json={
                'token': 'kowd',
                'alsoKnownAs': [
                    'at://snarfed2.bsky.social',
                    'http://in.st/users/alice',
                ],
                'rotationKeys': [did.encode_did_key(repo.rotation_key.public_key())],
                'verificationMethods': {
                    'atproto': did.encode_did_key(repo.signing_key.public_key()),
                },
                'services': {
                    'atproto_pds': {
                        'type': 'AtprotoPersonalDataServer',
                        'endpoint': 'https://atproto.brid.gy',
                    },
                },
            }, data=None, headers=bsky_headers),
            call(f'https://plc.invalid/{SNARFED2_DID}', json={'foo': 'bar'},
                 timeout=15, stream=True, headers=ANY),
            call('https://some.pds.bsky.network/xrpc/com.atproto.server.deactivateAccount',
                 json=None, data=None, headers=bsky_headers),
        ], any_order=True)

        migration = migration.get()
        self.assertEqual(NOW, migration.last_attempt)
        self.assertEqual('kowd', migration.plc_code)
        self.assertEqual(['http://other/bob'], migration.to_follow)
        self.assertEqual(['http://other/zed', 'http://other/eve'], migration.followed)

        # check blob upload
        mock_storage_client.bucket.assert_called_once_with(CLOUD_STORAGE_BUCKET)
        mock_bucket.blob.assert_called_once_with('atproto-blobs/abc00000')
        mock_blob.upload_from_string.assert_called_once_with(b'abc00000 contents',
                                                             content_type='foo/bar')
        mock_blob.make_public.assert_called_with()

        # check tasks
        self.assert_task(
            mock_create_task, 'receive', only=False, app='bridgy-federated',
            obj_id='http://in.st/users/alice', authed_as='http://in.st/users/alice')
        self.assert_bot_follow_back(mock_create_task, 'http://in.st/users/alice',
                                    'http://in.st/users/alice/inbox')

    @patch.object(tasks_client, 'create_task')
    @patch.object(ATProto, 'create_for')
    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', return_value=requests_response({
        **ALICE_AP_ACTOR,
        'alsoKnownAs': ['https://bsky.brid.gy/ap/did:plc:alice'],
    }, content_type=as2.CONTENT_TYPE))
    def test_migrate_out_bluesky_to_mastodon_already_bridged_sends_move_overwrites_copy(
            self, mock_get, mock_post, mock_create_for, mock_create_task):
        self.make_bot_users()

        # set up users
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, login=False).get()
            to_auth = self.make_mastodon(sess, login=False).get()

        with bridgy_fed_context():
            Object(id='did:plc:alice', raw=DID_DOC).put()
            from_profile = Object(id='at://did:plc:alice/app.bsky.actor.profile/self',
                                  bsky=ALICE_BSKY_PROFILE['value'])
            from_user = ATProto(id='did:plc:alice', enabled_protocols=['activitypub'],
                                obj_key=from_profile.put())
            from_user.put()

            actor = Object(id='http://in.st/users/alice', as2=ALICE_AP_ACTOR,
                           source_protocol='activitypub').put()
            to_user = ActivityPub(
                id='http://in.st/users/alice', obj_key=actor,
                copies=[Target(protocol='atproto', uri='did:plc:old')])
            to_user.put()

            # one AP follower of bridged ATProto user so that we test sending Move
            bob_profile = Object(id='http://in.st/users/bob', as2={
                'type': 'Person',
                'id': 'http://in.st/users/bob',
                'image': 'http://in.st/@bob/pic',
                'inbox': 'http://in.st/bob/inbox',
            })
            bob = ActivityPub(id='http://in.st/users/bob', obj_key=bob_profile.put())
            bob.put()
            Follower.get_or_create(from_=bob, to=from_user)

            # another request changes this user while we're migrating
            stored = to_user.key.get()
            stored.send_notifs = 'none'
            stored.put()

        migration = Migration.get_or_insert(from_auth, to_auth,
                                            state=State.migrate_out).put()

        with app.test_request_context('/'):
            bounce.migrate_out(migration, from_user, to_auth, to_user)

        with bridgy_fed_context():
            to_user = to_user.key.get()
            self.assertEqual(['atproto'], to_user.enabled_protocols)
            self.assertEqual([Target(protocol='atproto', uri='did:plc:alice')],
                             to_user.copies)
            self.assertEqual('none', to_user.send_notifs)

            obj_as1 = from_user.obj_key.get().as1
            self.assertEqual('http://in.st/users/alice', obj_as1['movedTo'])
            self.assertIn('http://in.st/users/alice', obj_as1['alsoKnownAs'])

        mock_create_for.assert_called_once()
        self.assertEqual(to_user.key, mock_create_for.call_args.args[0].key)

        _, task_kwargs = mock_create_task.call_args_list[0]
        self.assertEqual('projects/bridgy-federated/locations/us-central1/queues/send',
                         task_kwargs['parent'])
        move_id = 'https://bsky.brid.gy/ap/did:plc:alice#move-http://in.st/users/alice'
        send_task = task_kwargs['task']
        params = parse_qs(send_task['app_engine_http_request']['body'])
        self.assert_equals({
            b'id': [move_id.encode()],
            b'protocol': [b'activitypub'],
            b'url': [b'http://in.st/bob/inbox'],
            b'user': [from_user.key.urlsafe()],
            b'first': [b'True'],
        }, params, ignore=[b'as2'])
        self.assert_equals({
                'type': 'Move',
                'id': move_id,
                'actor': 'https://bsky.brid.gy/ap/did:plc:alice',
                'object': 'https://bsky.brid.gy/ap/did:plc:alice',
                'target': 'http://in.st/users/alice',
                'to': ['https://www.w3.org/ns/activitystreams#Public'],
        }, util.json_loads(params[b'as2'][0]))
        self.assert_bot_follow_back(mock_create_task, 'http://in.st/users/alice',
                                    'http://in.st/users/alice/inbox')

    @patch.object(tasks_client, 'create_task')
    @patch.object(ATProto, 'create_for')
    def test_migrate_out_bluesky_to_mastodon_to_user_has_external_id(
            self, mock_create_for, mock_create_task):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, login=False).get()
            to_auth = self.make_mastodon(sess, login=False).get()

        with bridgy_fed_context():
            from_user = ATProto(id='did:plc:alice')
            from_user.put()

            actor = Object(id='http://in.st/users/alice', as2={
                **ALICE_AP_ACTOR,
                'url': {
                    'type': 'Link',
                    'href': 'at://did:plc:other',
                    'rel': 'alternate',
                },
            }, source_protocol='activitypub').put()
            # migrate_in has already added atproto to enabled_protocols
            to_user = ActivityPub(id='http://in.st/users/alice', obj_key=actor,
                                  enabled_protocols=['atproto'])
            to_user.put()

        migration = Migration.get_or_insert(from_auth, to_auth,
                                            state=State.migrate_out).put()

        with app.test_request_context('/'):
            bounce.migrate_out(migration, from_user, to_auth, to_user)

        with bridgy_fed_context():
            to_user = to_user.key.get()
            self.assertEqual(['atproto'], to_user.enabled_protocols)
            self.assertEqual([Target(protocol='atproto', uri='did:plc:alice')],
                             to_user.copies)

        mock_create_for.assert_called_with(to_user)
        self.assert_bot_follow_back(mock_create_task, 'http://in.st/users/alice',
                                    'http://in.st/users/alice/inbox')

    @patch.object(util.session, 'get', side_effect=[
        # listBlobs
        requests_response({'cids': ['abc00000', 'def00000', 'ghi00000']}),
        # getBlobs
        requests_response(b'abc00000 contents', headers={'Content-Type': 'foo/bar'}),
        requests_response(KEYBOARD_PNG_BYTES, headers={'Content-Type': 'image/png'}),
    ])
    @patch('google.cloud.storage.Client', autospec=True)
    def test_migrate_in_blobs(self, mock_client_cls, mock_get):
        mock_client = mock_client_cls.return_value
        mock_bucket = mock_client.bucket.return_value
        mock_abc = create_autospec(storage.Blob)
        mock_ghi = create_autospec(storage.Blob)
        mock_bucket.blob.side_effect = [mock_abc, mock_ghi]

        with self.client.session_transaction() as sess:
            auth = self.make_bluesky(sess).get()

        def gcs_url(cid):
            return f'{CLOUD_STORAGE_BASE_URL}{CLOUD_STORAGE_BUCKET}/atproto-blobs/{cid}'

        # def00000 already exists
        with bridgy_fed_context():
            def00000 = AtpRemoteBlob(id=gcs_url('def00000'), cid='def00000', size=123)
            def00000.put()

        bounce.migrate_in_blobs(auth)

        # check GCS uploads
        mock_client.bucket.assert_called_once_with(CLOUD_STORAGE_BUCKET)
        mock_bucket.blob.assert_has_calls([call('atproto-blobs/abc00000'),
                                           call('atproto-blobs/ghi00000')])
        mock_abc.upload_from_string.assert_called_with(b'abc00000 contents',
                                                       content_type='foo/bar')
        mock_abc.make_public.assert_called_with()
        mock_ghi.upload_from_string.assert_called_with(KEYBOARD_PNG_BYTES,
                                                       content_type='image/png')
        mock_ghi.make_public.assert_called_with()

        # check blobs in datastore
        with bridgy_fed_context():
            self.assert_entities_equal([
                AtpRemoteBlob(id=gcs_url('abc00000'), cid='abc00000',
                              mime_type='foo/bar', size=17),
                def00000,
                AtpRemoteBlob(id=gcs_url('ghi00000'), cid='ghi00000',
                              mime_type='image/png', size=len(KEYBOARD_PNG_BYTES),
                              width=21, height=12),
            ], AtpRemoteBlob.query().fetch(), ignore=['created', 'updated'])

    @patch.object(util.session, 'get')
    def test_migrate_in_blobs_not_main_pds(self, mock_get):
        with self.client.session_transaction() as sess:
            auth = self.make_bluesky(sess, pds_url='https://some.pds').get()

        bounce.migrate_in_blobs(auth)
        mock_get.assert_not_called()
        self.assertEqual([], AtpRemoteBlob.query().fetch())

    @patch('oauth_dropins.bluesky.oauth_client_for_pds',
           return_value=OAuth2Client(token_endpoint='https://un/used',
                                     client_id='unused', client_secret='unused'))
    @patch.object(util.session, 'post', return_value=requests_response({
        'blob': {'$type': 'blob', 'ref': {'$link': 'baf000'}, 'size': 99},
    }))
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
        # requests_response(DID_DOC),
        # blob downloads
        requests_response(b'blob one', headers={'Content-Type': 'image/jpeg'}),
        requests_response(b'blob two', headers={'Content-Type': 'video/mp4'}),
    ])
    def test_migrate_out_blobs(self, mock_get, mock_post, mock_oauth2client):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess, login=False)
            to_auth = self.make_bluesky(
                sess, pds_url='https://new.pds.com/', login=False,
                session = {'accessJwt': 'towkin', 'refreshJwt': 'reefresh'},
                user_json={'protocolOnly': True})
            to_auth_entity = to_auth.get()

        did = 'did:plc:alice'
        with bridgy_fed_context():
            from_user = ActivityPub(id='http://in.st/users/alice',
                                    copies=[Target(protocol='atproto', uri=did)],
                                    enabled_protocols=['atproto']).put().get()
            to_user = ATProto(id=did).put().get()

            repo_key = ndb.Key(AtpRepo, did)
            AtpRemoteBlob(id='https://in.st/blob1', url='https://in.st/blob1',
                          mime_type='image/jpeg', repos=[repo_key]).put()
            AtpRemoteBlob(id='https://in.st/blob2', mime_type='video/mp4',
                          repos=[repo_key]).put()

        with app.test_request_context('/'):
            bounce.migrate_out_blobs(from_user, to_auth_entity)

        # check blob fetches
        mock_get.assert_has_calls([
            call('https://in.st/blob1', stream=True, timeout=15, headers=ANY),
            call('https://in.st/blob2', stream=True, timeout=15, headers=ANY),
        ], any_order=True)

        # check blob uploads
        self.assertEqual(2, mock_post.call_count)
        self.assertEqual([
            call('https://new.pds.com/xrpc/com.atproto.repo.uploadBlob',
                 json=None, auth=ANY, data=b'blob one', timeout=60, headers={
                     'Content-Type': 'image/jpeg',
                     'User-Agent': 'Bounce (https://bounce.anew.social/)',
                 }),
            call('https://new.pds.com/xrpc/com.atproto.repo.uploadBlob',
                 json=None, auth=ANY, data=b'blob two', timeout=60, headers={
                     'Content-Type': 'video/mp4',
                     'User-Agent': 'Bounce (https://bounce.anew.social/)',
                 }),
        ], mock_post.call_args_list)

    @patch.object(util.session, 'post')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(DID_DOC),
    ])
    def test_migrate_out_blobs_not_bluesky(self, _, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess, login=False)
            to_auth = self.make_mastodon(sess, login=False)

        with bridgy_fed_context():
            from_user = ATProto(id='did:plc:alice').put().get()
            to_user = ActivityPub(id='http://in.st/users/alice').put().get()

        with app.test_request_context('/'):
            bounce.migrate_out_blobs(from_user, to_auth.get())

        mock_post.assert_not_called()

    def test_disable_bridging_get(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            to_user = ActivityPub(id='http://in.st/users/alice',
                                  enabled_protocols=['atproto']).put()
            Follower(from_=ATProto(id='did:plc:bob').key, to=to_user).put()
            Follower(from_=ATProto(id='did:plc:eve').key, to=to_user).put()
            Follower(from_=Web(id='fra.nk').key, to=to_user).put()

        resp = self.get('/disable-bridging', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)

        self.assertIn('is <a href="https://fed.brid.gy/ap/@alice@in.st" target="_blank">already bridged to the Atmosphere (Bluesky)</a>', body)
        self.assertIn('It currently has <a href="https://fed.brid.gy/ap/@alice@in.st/followers" target="_blank">2 followers</a> on the Atmosphere (Bluesky)', body)

    @patch.object(tasks_client, 'create_task')
    @patch('bounce.confirm', return_value='okay')
    @patch.object(util.session, 'get', side_effect=[
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
    ])
    def test_disable_bridging_post(self, mock_get, mock_confirm, mock_create_task):
        with self.client.session_transaction() as sess:
            from_auth = self.make_bluesky(sess)
            to_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            to_profile = Object(
                id='http://in.st/users/alice', as2={'displayName': 'alice'},
                copies=[Target(protocol='atproto', uri='at://did:plc:existing/app.bsky.actor.profile/self')],
                source_protocol='activitypub',
            ).put()

            to_user = ActivityPub(
                id='http://in.st/users/alice', enabled_protocols=['atproto'],
                copies=[Target(protocol='atproto', uri='did:plc:existing')],
                obj_key=to_profile)
            to_user.put()
            activitypub.instance_actor()
            # populate Bridgy Fed's memcache
            self.assertEqual(['atproto'], to_user.key.get().enabled_protocols)

        mock_create_task.reset_mock()

        resp = self.post('/disable-bridging', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertEqual('okay', resp.get_data(as_text=True))
        mock_confirm.assert_called_once_with()

        with bridgy_fed_context():
            to_user = to_user.key.get()
            self.assertEqual([], to_user.enabled_protocols)

        # TODO? for #50
        # id = 'http://in.st/users/alice#bridgy-fed-delete-user-atproto-2022-01-02T03:04:05+00:00'
        # self.assert_task(
        #     mock_create_task, 'send', only=False, app='bridgy-federated',
        #     id=id,
        #     our_as1=json_dumps({
        #         'objectType': 'activity',
        #         'verb': 'delete',
        #         'id': id,
        #         'actor': 'http://in.st/users/alice',
        #         'object': 'http://in.st/users/alice',
        #     }, sort_keys=True),
        #     protocol='atproto',
        #     source_protocol='activitypub',
        #     url='https://atproto.brid.gy',
        #     user=to_user.key.urlsafe(),
        # )

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            **ALICE_AP_ACTOR,
            'movedTo': 'https://bsky.brid.gy/ap/did:plc:alice',
        }, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response(ALICE_WEBFINGER),
        requests_response(DID_DOC),  # did:plc:alice
        requests_response(ALICE_BSKY_PROFILE),
    ])
    def test_activitypub_profile_moved(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                  state=State.migrate_done).put()

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/activitypub-profile-moved', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertIn('Success!', resp.get_data(as_text=True))
        self.assertEqual([], get_flashed_messages())

    def test_bluesky_new_pds(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.get('/bluesky-new-pds', from_auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('@alice@in.st', body)

    def test_bluesky_new_pds_connection_failure(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.get('/bluesky-new-pds', from_auth)
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('@alice@in.st', body)

    def test_bluesky_new_pds_post_main_pds(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.post('/bluesky-new-pds', from_auth, pds='https://bsky.social')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/bluesky-new-pds?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertIn("can't yet migrate", get_flashed_messages()[0])

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            'did': 'did:web:pds.net',
            'availableUserDomains': ['.my.pds.net'],
            'inviteCodeRequired': True,
        }),
    ])
    def test_bluesky_new_pds_post_invite_code_required(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()
            Repo.create(server.storage, 'did:plc:alice',
                        handle='alice.in.st.ap.brid.gy', signing_key=K256_KEY,
                        rotation_key=K256_KEY)

        resp = self.post('/bluesky-new-pds', from_auth, pds='https://pds.net')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            f'/bluesky-create-account?from={from_auth.urlsafe().decode()}&pds=https%3A%2F%2Fpds.net&handle_domain=.my.pds.net&show_handle=true&show_invite_code=true&show_phone_verification_code=false',
            resp.headers['Location'])

    @patch.object(util.session, 'get', side_effect=[
        requests_response({  # describeServer
            'did': 'did:web:pds.net',
            'availableUserDomains': ['.my.pds.net'],
            'phoneVerificationRequired': True,
        }),
    ])
    def test_bluesky_new_pds_post_phone_verification_required(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()

        resp = self.post('/bluesky-new-pds', from_auth, pds='https://pds.net')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            f'/bluesky-phone-verification?from={from_auth.urlsafe().decode()}&pds=https%3A%2F%2Fpds.net&handle_domain=.my.pds.net&show_handle=true&show_invite_code=false',
            resp.headers['Location'])

    def test_bluesky_phone_verification_get(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.get('/bluesky-phone-verification', from_auth,
                        pds='https://pds.net', handle_domain='.my.pds.net',
                        show_handle='true', show_invite_code='false')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in(f"""\
<input type="hidden" name="from" value="{from_auth.urlsafe().decode()}" />
<input type="hidden" name="pds" value="https://pds.net" />
<input type="hidden" name="handle_domain" value=".my.pds.net" />
<input type="hidden" name="show_handle" value="true" />
<input type="hidden" name="show_invite_code" value="false" />
<input type="tel" name="phone_number" required placeholder="phone number"
       value="" />
""", body, ignore_blanks=True)

    # requestPhoneVerification
    @patch.object(util.session, 'post', return_value=requests_response({}))
    def test_bluesky_phone_verification_post(self, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.post('/bluesky-phone-verification', from_auth,
                         pds='https://pds.net', handle_domain='.my.pds.net',
                         show_handle='true', show_invite_code='false',
                         phone_number='+15551234567')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            f'/bluesky-create-account?from={from_auth.urlsafe().decode()}&pds=https%3A%2F%2Fpds.net&handle_domain=.my.pds.net&show_handle=true&show_invite_code=false&phone_number=%2B15551234567&show_phone_verification_code=true',
            resp.headers['Location'])

        mock_post.assert_called_once_with(
            'https://pds.net/xrpc/com.atproto.temp.requestPhoneVerification',
            json={'phoneNumber': '+15551234567'}, data=None, headers={
                'Content-Type': 'application/json',
                'User-Agent': bounce.USER_AGENT,
            })

    @patch.object(util.session, 'post',
                  return_value=requests_response({}, status=400))
    def test_bluesky_phone_verification_post_error(self, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.post('/bluesky-phone-verification', from_auth,
                         pds='https://pds.net', handle_domain='.my.pds.net',
                         show_handle='true', show_invite_code='false',
                         phone_number='+15551234567')
        self.assertEqual(200, resp.status_code)
        self.assertIn('+15551234567', resp.get_data(as_text=True))

    @patch.object(util.session, 'get', side_effect=[
        requests_response({
            'did': 'did:web:pds.net',
            'availableUserDomains': ['.my.pds.net'],
        }),
    ])
    def test_bluesky_new_pds_post_custom_handle(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()
            Object(id='did:plc:alice', raw={
                **DID_DOC,
                'alsoKnownAs': ['at://alice.custom.com'],
            }).put()
            Repo.create(server.storage, 'did:plc:alice', handle='alice.custom.com',
                        signing_key=K256_KEY, rotation_key=K256_KEY)

        resp = self.post('/bluesky-new-pds', from_auth, pds='https://pds.net')
        self.assertEqual(302, resp.status_code)
        self.assertEqual(
            f'/bluesky-create-account?from={from_auth.urlsafe().decode()}&pds=https%3A%2F%2Fpds.net&handle_domain=.my.pds.net&show_handle=false&show_invite_code=false&show_phone_verification_code=false',
            resp.headers['Location'])

    def test_bluesky_create_account_get(self):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        resp = self.get('/bluesky-create-account', from_auth,
                        pds='https://pds.net', handle_domain='.my.pds.net',
                        show_handle='true', show_invite_code='true',
                        show_phone_verification_code='false')
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assert_multiline_in(f"""\
<input type="hidden" name="from" value="{from_auth.urlsafe().decode()}" />
<input type="hidden" name="pds" value="https://pds.net" />
<input type="hidden" name="show_handle" value="true" />
<p>
<input type="text" name="handle" required maxlength="20"
       placeholder="handle (only a-z, 0-9, and -)" value=""
       pattern="[a-z][a-z0-9\\-]*" />.my.pds.net
<input type="hidden" name="handle_domain" value=".my.pds.net" />
<p>
<input type="email" name="email" required placeholder="email" value=""/>
<input type="password" name="password" required placeholder="password"
       value="" />
""", body, ignore_blanks=True)
        self.assert_multiline_in("""
<input type="text" name="invite_code" required placeholder="invite code"
       value="" />
""", body)

    @patch.object(tasks_client, 'create_task')  # user-enabled task
    @patch.object(util.session, 'post', return_value=requests_response({  # createAccount
        'accessJwt': 'towkin',
        'refreshJwt': 'reefresh',
        'handle': 'in.st.pds.net',
        'did': 'did:plc:alice',
    }))
    @patch.object(util.session, 'get', return_value=requests_response({  # describeServer
        'did': 'did:web:pds.net',
        'availableUserDomains': ['pds.net'],
    }))
    def test_bluesky_create_account(self, mock_get, mock_post, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()
            repo = Repo.create(server.storage, 'did:plc:alice',
                               handle='alice.in.st.brid.gy', signing_key=K256_KEY,
                               rotation_key=K256_KEY)

        migration_key = Migration(id='@alice@in.st atproto', from_=from_auth,
                                  state=State.review_done).put()

        resp = self.post('/bluesky-create-account', from_auth, pds='https://pds.net',
                         handle='myhandle', handle_domain='.pds.net',
                         email='alice@example.com', password='hunter2',
                         show_handle='true', show_invite_code='true',
                         show_phone_verification_code='false')
        self.assertEqual(302, resp.status_code)
        self.assertIn('/confirm', resp.headers['Location'])

        mock_post.assert_called_once_with(
            'https://pds.net/xrpc/com.atproto.server.createAccount',
            json={
                'handle': 'myhandle.pds.net',
                'did': 'did:plc:alice',
                'email': 'alice@example.com',
                'password': 'hunter2',
            },
            data=None, headers=ANY, auth=None)

        token = jwt.decode(
            mock_post.call_args[1]['headers']['Authorization'].removeprefix('Bearer '),
            repo.signing_key.public_key(), algorithms=['ES256K'],
            audience='did:web:pds.net',
            options={'verify_exp': False})

        auth = BlueskyAuth.get_by_id('did:plc:alice')
        self.assertEqual(mock_post.return_value.json(), auth.session)
        self.assertEqual(auth.key, migration_key.get().to)
        self.assertEqual({
            '$type': 'app.bsky.actor.defs#profileViewDetailed',
            'did': 'did:plc:alice',
            'handle': 'in.st.pds.net',
            'protocolOnly': True,
        }, json_loads(auth.user_json))

    @patch.object(tasks_client, 'create_task')  # user-enabled task
    @patch.object(util.session, 'post', return_value=requests_response({
        'accessJwt': 'towkin',
        'refreshJwt': 'reefresh',
        'handle': 'alice-in-st.pds.net',
        'did': 'did:plc:alice',
    }))
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:pds.net',
        'availableUserDomains': ['pds.net'],
    }))
    def test_bluesky_create_account_custom_handle(self, mock_get, mock_post, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()
            Repo.create(server.storage, 'did:plc:alice',
                        handle='alice.custom.com', signing_key=K256_KEY,
                        rotation_key=K256_KEY)

        migration_key = Migration(id='@alice@in.st atproto', from_=from_auth,
                                  state=State.review_done).put()

        resp = self.post('/bluesky-create-account', from_auth, pds='https://pds.net',
                         email='alice@example.com', password='hunter2',
                         show_handle='false', show_invite_code='false',
                         show_phone_verification_code='false')
        self.assertEqual(302, resp.status_code)
        self.assertIn('/confirm', resp.headers['Location'])

        mock_post.assert_called_once_with(
            'https://pds.net/xrpc/com.atproto.server.createAccount',
            json={
                'handle': 'alice-in-st.pds.net',
                'did': 'did:plc:alice',
                'email': 'alice@example.com',
                'password': 'hunter2',
            },
            data=None, headers=ANY, auth=None)

        auth = BlueskyAuth.get_by_id('did:plc:alice')
        self.assertEqual({
            '$type': 'app.bsky.actor.defs#profileViewDetailed',
            'did': 'did:plc:alice',
            'handle': 'alice-in-st.pds.net',
            'protocolOnly': True,
        }, json_loads(auth.user_json))

    @patch.object(util.session, 'post', return_value=requests_response({
        'accessJwt': 'towkin',
        'refreshJwt': 'reefresh',
        'handle': 'myhandle.pds.net',
        'did': 'did:plc:alice',
    }))
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:pds.net',
        'availableUserDomains': ['pds.net'],
    }))
    def test_bluesky_create_account_not_bridged(self, mock_get, mock_post):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            alice_key = ActivityPub(id='http://in.st/users/alice').put()

        migration_key = Migration(id='@alice@in.st atproto', from_=from_auth,
                                  state=State.review_done).put()

        def enable(self, to_proto):
            self.add('copies', Target(protocol='atproto', uri='did:plc:alice'))
            self.put()
            Repo.create(server.storage, 'did:plc:alice', signing_key=K256_KEY,
                        rotation_key=K256_KEY)

        with patch.object(ActivityPub, 'enable_protocol', autospec=True,
                          side_effect=enable) as mock_enable:
            resp = self.post('/bluesky-create-account', from_auth,
                             pds='https://pds.net', handle='myhandle',
                             handle_domain='.pds.net',
                             email='alice@example.com', password='hunter2',
                             show_handle='true', show_invite_code='false',
                             show_phone_verification_code='false')

        self.assertEqual(302, resp.status_code)
        self.assertIn('/confirm', resp.headers['Location'])

        mock_enable.assert_called_once()
        self.assertEqual(alice_key, mock_enable.call_args[0][0].key)
        self.assertEqual(ATProto, mock_enable.call_args[0][1])

    @patch.object(tasks_client, 'create_task')  # user-enabled task
    @patch.object(util.session, 'post', return_value= requests_response(
        {'error': 'InvalidInviteCode', 'message': 'foo bar'},
        status=400, headers={'Content-Type': 'application/json'},
    ))
    @patch.object(util.session, 'get', return_value=requests_response({
        'did': 'did:web:pds.net',
        'availableUserDomains': ['pds.net'],
    }))
    def test_bluesky_create_account_error(self, mock_get, mock_post, _):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice',
                        copies=[Target(protocol='atproto', uri='did:plc:alice')],
                        ).put()
            Repo.create(server.storage, 'did:plc:alice', handle='in.st.brid.gy',
                        signing_key=K256_KEY, rotation_key=K256_KEY)

        resp = self.post('/bluesky-create-account', from_auth, pds='https://pds.net',
                         handle='myhandle', handle_domain='.pds.net',
                         email='alice@example.com', password='hunter2',
                         show_handle='true', show_invite_code='true',
                         show_phone_verification_code='true')
        self.assertEqual(302, resp.status_code)
        self.assertIn('/bluesky-create-account', resp.headers['Location'])
        self.assertEqual(
            f'/bluesky-create-account?from={from_auth.urlsafe().decode()}&pds=https%3A%2F%2Fpds.net&handle=myhandle&handle_domain=.pds.net&email=alice%40example.com&password=hunter2&show_handle=true&show_invite_code=true&show_phone_verification_code=true',
            resp.headers['Location'])

    @patch.object(tasks_client, 'create_task')  # external-id DM
    @patch.object(util.session, 'post')
    def test_bluesky_create_account_external_id(self, mock_post, _):
        self.make_bot_users()

        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)

        with bridgy_fed_context():
            actor = Object(id='http://in.st/users/alice', as2={
                **ALICE_AP_ACTOR,
                'url': {
                    'type': 'Link',
                    'href': 'at://did:plc:other',
                    'rel': 'alternate',
                },
            }, source_protocol='activitypub').put()
            alice_key = ActivityPub(id='http://in.st/users/alice',
                                    obj_key=actor).put()

        resp = self.post('/bluesky-create-account', from_auth, pds='https://pds.net',
                         handle='myhandle', handle_domain='.pds.net',
                         email='alice@example.com', password='hunter2',
                         show_handle='true', show_invite_code='false',
                         show_phone_verification_code='false')

        self.assertEqual(302, resp.status_code)
        self.assertEqual(f'/to?from={from_auth.urlsafe().decode()}',
                         resp.headers['Location'])
        self.assertEqual(["Couldn&#39;t create a new Bluesky account: Nope, user http://in.st/users/alice is already on atproto as external id did:plc:other"],
                         get_flashed_messages())
        mock_post.assert_not_called()

        with bridgy_fed_context():
            self.assertEqual([], alice_key.get().enabled_protocols)

    @patch.object(util.session, 'get', side_effect=[
        requests_response(ALICE_AP_ACTOR, content_type=as2.CONTENT_TYPE),
        requests_response(ALICE_WEBFINGER),
        requests_response(ALICE_WEBFINGER),
        requests_response(DID_DOC),  # did:plc:alice
        requests_response(ALICE_BSKY_PROFILE),
    ])
    def test_activitypub_profile_not_moved(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                  state=State.migrate_done).put()

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/activitypub-profile-moved', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertIn("doesn&#39;t show that you&#39;ve started the profile move",
                      get_flashed_messages()[0])

    @patch.object(util.session, 'get', side_effect=[
        requests_response(status=400),
        requests_response(ALICE_WEBFINGER),
        requests_response(ALICE_WEBFINGER),
        requests_response(DID_DOC),  # did:plc:alice
        requests_response(ALICE_BSKY_PROFILE),
    ])
    def test_activitypub_profile_moved_actor_fetch_fails(self, mock_get):
        with self.client.session_transaction() as sess:
            from_auth = self.make_mastodon(sess)
            to_auth = self.make_bluesky(sess)

        Migration(id='@alice@in.st atproto', from_=from_auth, to=to_auth,
                  state=State.migrate_done).put()

        with bridgy_fed_context():
            ActivityPub(id='http://in.st/users/alice').put()

        resp = self.post('/activitypub-profile-moved', from_auth, to_auth)
        self.assertEqual(200, resp.status_code)
        self.assertIn("Couldn&#39;t fetch your profile", get_flashed_messages()[0])

    def test_bluesky_oauth_client_metadata(self):
        self._test_bluesky_oauth_client_metadata()

    def test_bluesky_oauth_client_metadata_forged_host(self):
        self._test_bluesky_oauth_client_metadata(headers={'Host': 'evil.example'})

    @patch('bounce.DEBUG', False)
    def _test_bluesky_oauth_client_metadata(self, **kwargs):
        resp = self.get('/oauth/bluesky/client-metadata.json', **kwargs)
        self.assertEqual(200, resp.status_code)
        self.assert_equals({
            'application_type': 'web',
            'client_id': 'https://bounce.anew.social/oauth/bluesky/client-metadata.json',
            'client_name': 'Bounce',
            'client_uri': 'https://bounce.anew.social/',
            'dpop_bound_access_tokens': True,
            'grant_types': ['authorization_code', 'refresh_token'],
            'redirect_uris': [
                'https://bounce.anew.social/oauth/bluesky/finish/to',
                'https://bounce.anew.social/oauth/bluesky/finish/from',
            ],
            'response_types': ['code'],
            'scope': 'atproto repo:app.bsky.graph.follow?action=create',
            'token_endpoint_auth_method': 'none',
        }, resp.json)
