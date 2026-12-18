"""Optional Firebase Cloud Messaging sender (HTTP v1). Enabled when FCM_SERVICE_ACCOUNT_JSON is set (needs google-auth)."""
import json, os, urllib.request
_cred = None

def configured(): return bool(os.environ.get('FCM_SERVICE_ACCOUNT_JSON'))

def _access():
    global _cred
    from google.oauth2 import service_account
    from google.auth.transport.requests import Request
    info = json.loads(os.environ['FCM_SERVICE_ACCOUNT_JSON'])
    if _cred is None:
        _cred = service_account.Credentials.from_service_account_info(info, scopes=['https://www.googleapis.com/auth/firebase.messaging'])
    if not _cred.valid: _cred.refresh(Request())
    return _cred.token, info['project_id']

def send(tokens, title, body, data=None):
    if not configured() or not tokens: return 0
    tok, pid = _access(); ok = 0
    for t in tokens:
        msg = {'message': {'token': t, 'notification': {'title': title, 'body': body or ''},
                           'data': {k: str(v) for k, v in (data or {}).items()}, 'android': {'priority': 'HIGH'}}}
        req = urllib.request.Request(f'https://fcm.googleapis.com/v1/projects/{pid}/messages:send', data=json.dumps(msg).encode(),
                                     headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'})
        try: urllib.request.urlopen(req, timeout=15); ok += 1
        except Exception as e: print('fcm send failed:', e)
    return ok
