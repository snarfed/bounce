"""Flask config."""
import logging
import os
import re
import traceback

from webutil import appengine_config, appengine_info, util

SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
# __Host- prefix stops sibling subdomains from setting this cookie
# https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes
SESSION_COOKIE_NAME = '__Host-session'
# Not strict because OAuth callbacks are cross-site redirects, and they read and
# write logins and flash messages in the session, which strict blocks.
SESSION_COOKIE_SAMESITE = 'Lax'
CACHE_THRESHOLD = 3000

if appengine_info.DEBUG:
    ENV = 'development'
    CACHE_TYPE = 'NullCache'
    SECRET_KEY = 'sooper seekret'

else:
    ENV = 'production'
    CACHE_TYPE = 'SimpleCache'
    SECRET_KEY = util.read('flask_secret_key')

    logging.getLogger().setLevel(logging.INFO)
    if logging_client := getattr(appengine_config, 'logging_client', None):
        logging_client.setup_logging(log_level=logging.INFO)

    logging.getLogger('lexrpc').setLevel(logging.DEBUG)

os.environ.setdefault('APPVIEW_HOST', 'api.bsky.local')
os.environ.setdefault('BGS_HOST', 'bgs.bsky.local')
os.environ.setdefault('PLC_HOST', 'plc.bsky.local')
os.environ.setdefault('REPO_TOKEN', util.read('repo_token') or '')
