#!/usr/bin/env python3
"""Tadayantum API server (Python stdlib http.server). All clients (Android app, Laravel admin panel) go through this API.
Run:  DATABASE_URL=mysql://user:pass@host:3306/db ADMIN_PASS='strong-password' python3 server.py"""
import json, os, re, secrets, hashlib, threading, time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from db import DB, now, init_schema, dump
import fcm

PORT = int(os.environ.get('PORT', '8080'))
SESSION_DAYS = 90
TYPES = {'general', 'private', 'subscription', 'update', 'maintenance', 'admin'}
AUD = {'all', 'user', 'segment'}; SEG = {'trial', 'paid', 'expired'}
PLANS = {'monthly': 30, 'quarterly': 90, 'yearly': 365}
SETTING_KEYS = {'default_trial_days', 'pay_number', 'price_yearly', 'price_monthly', 'currency', 'app_min_version', 'maintenance_message'}
ROUTES = []; FAILS = {}

class Err(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg

def route(method, pattern, role=None):
    def deco(f): ROUTES.append((method, re.compile('^' + pattern + '$'), role, f)); return f
    return deco

def hp(pw, salt): return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 150000).hex()
def th(t): return hashlib.sha256(t.encode()).hexdigest()
def jdefault(o): return float(o) if isinstance(o, Decimal) else str(o)
def s_(v, n): return str(v if v is not None else '').strip()[:n]

# ---------- domain helpers ----------
def setting(db, k, d=''):
    r = db.one('SELECT v FROM settings WHERE k=?', (k,)); return r['v'] if r else d

def sub_of(db, uid):
    r = db.one('SELECT plan, ends_at FROM subscriptions WHERE user_id=? ORDER BY ends_at DESC, id DESC LIMIT 1', (uid,)); n = now()
    if not r: return {'state': 'none', 'ends_at': None, 'plan': None, 'days_left': 0}
    st = 'expired' if r['ends_at'] <= n else ('trial' if r['plan'] == 'trial' else 'paid')
    return {'state': st, 'ends_at': r['ends_at'], 'plan': r['plan'], 'days_left': max(0, (r['ends_at'] - n + 86399) // 86400)}

def pub_user(db, u):
    s = sub_of(db, u['id'])
    t = db.one("SELECT MAX(ends_at) m FROM subscriptions WHERE user_id=? AND plan='trial'", (u['id'],))['m']
    p = db.one("SELECT MAX(ends_at) m FROM subscriptions WHERE user_id=? AND plan<>'trial'", (u['id'],))['m']
    return {'id': u['id'], 'username': u['username'], 'name': u['name'], 'phone': u['phone'], 'role': 'user', 'status': u['status'],
            'created': u['created_at'], 'last_seen': u['last_seen'], 'trial_days': u['trial_days'], 'trial_end': t, 'paid_until': p, 'subscription': s}

def pub_admin(a):
    return {'id': 1000000000 + a['id'], 'username': a['username'], 'name': a['name'], 'phone': a['phone'], 'role': 'admin', 'status': a['status'],
            'created': a['created_at'], 'trial_end': None, 'paid_until': None, 'subscription': {'state': 'admin', 'days_left': 9999}}

def add_sub(db, uid, plan, days, admin_id=None, amount=None, note=None):
    n = now(); last = db.one('SELECT MAX(ends_at) m FROM subscriptions WHERE user_id=?', (uid,))['m'] or 0
    start = max(n, last); end = start + days * 86400
    db.x('INSERT INTO subscriptions(user_id,plan,starts_at,ends_at,amount,note,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)', (uid, plan, start, end, amount, note, admin_id, n))
    return end

def approve_user(db, uid, admin_id):
    u = db.one('SELECT * FROM users WHERE id=?', (uid,)); n = now()
    db.x("UPDATE users SET status='active', approved_at=COALESCE(approved_at,?), updated_at=? WHERE id=?", (n, n, uid))
    db.x("UPDATE registration_requests SET status='approved', reviewed_by=?, reviewed_at=? WHERE user_id=? AND status='pending'", (admin_id, n, uid))
    if not db.one('SELECT id FROM subscriptions WHERE user_id=?', (uid,)):
        days = u['trial_days'] if u['trial_days'] is not None else int(setting(db, 'default_trial_days', '30'))
        add_sub(db, uid, 'trial', max(0, days), admin_id, None, 'trial')

def require_sub(db, uid):
    if sub_of(db, uid)['state'] not in ('trial', 'paid'): raise Err(402, 'subscription_expired')

def audience_users(db, nrow):
    if nrow['audience'] == 'user': U = db.q("SELECT * FROM users WHERE id=? AND status='active'", (nrow['target_user_id'],))
    else: U = db.q("SELECT * FROM users WHERE status='active'")
    if nrow['audience'] == 'segment': U = [u for u in U if sub_of(db, u['id'])['state'] == nrow['segment']]
    return U

# ---------- request context ----------
class Req:
    def __init__(s, h, db, body, q, ip): s.h, s.db, s.body, s.q, s.ip, s.me, s.kind, s.sess = h, db, body, q, ip, None, None, None
    def log(s, action, ttype=None, tid=None, detail=None):
        s.db.x('INSERT INTO admin_logs(admin_id,action,target_type,target_id,detail,ip,created_at) VALUES(?,?,?,?,?,?,?)', (s.me['id'] if s.kind == 'admin' else None, action, ttype, str(tid) if tid is not None else None, s_(detail, 500), s.ip, now()))

def authenticate(r, role):
    tok = (r.h.headers.get('Authorization') or '').replace('Bearer ', '').strip()
    if not tok: raise Err(401, 'auth')
    ss = r.db.one('SELECT * FROM user_sessions WHERE token_hash=? AND revoked=0 AND expires_at>?', (th(tok), now()))
    if not ss: raise Err(401, 'auth')
    tbl = 'admins' if ss['principal_type'] == 'admin' else 'users'
    p = r.db.one(f'SELECT * FROM {tbl} WHERE id=?', (ss['principal_id'],))
    if not p: raise Err(401, 'auth')
    if p['status'] != 'active': raise Err(403, p['status'])
    if role == 'admin' and ss['principal_type'] != 'admin': raise Err(403, 'forbidden')
    if role == 'user' and ss['principal_type'] != 'user': raise Err(403, 'forbidden')
    r.me, r.kind, r.sess = p, ss['principal_type'], ss
    if now() - ss['last_used'] > 60:
        r.db.x('UPDATE user_sessions SET last_used=? WHERE id=?', (now(), ss['id']))
        if r.kind == 'user': r.db.x('UPDATE users SET last_seen=? WHERE id=?', (now(), p['id']))

def throttle(key):
    n, until = FAILS.get(key, (0, 0))
    if time.time() < until: raise Err(429, 'محاولات كثيرة، حاول بعد دقيقة')

def new_session(r, kind, pid, device_id):
    t = secrets.token_urlsafe(32); n = now()
    r.db.x('INSERT INTO user_sessions(principal_type,principal_id,token_hash,device_id,ip,created_at,last_used,expires_at) VALUES(?,?,?,?,?,?,?,?)', (kind, pid, th(t), s_(device_id, 64), r.ip, n, n, n + SESSION_DAYS * 86400))
    return t

def touch_device(db, uid, d):
    did = s_(d.get('device_id'), 64)
    if not did: return
    n = now(); row = db.one('SELECT * FROM user_devices WHERE user_id=? AND device_id=?', (uid, did))
    if row and row['status'] == 'blocked': raise Err(403, 'device_blocked')
    vals = (s_(d.get('device_name'), 120), s_(d.get('platform') or 'android', 20), s_(d.get('app_version'), 20), s_(d.get('fcm_token'), 255) or (row['fcm_token'] if row else None), n)
    if row: db.x('UPDATE user_devices SET name=?,platform=?,app_version=?,fcm_token=?,last_seen=? WHERE id=?', vals + (row['id'],))
    else: db.x('INSERT INTO user_devices(name,platform,app_version,fcm_token,last_seen,user_id,device_id,created_at) VALUES(?,?,?,?,?,?,?,?)', vals + (uid, did, n))

# ---------- public ----------
@route('GET', '/api/health')
def health(r): return {'ok': True, 'time': now()}

@route('POST', '/api/register')
def register(r):
    d = r.body; un, nm, pw = s_(d.get('username'), 64), s_(d.get('name'), 120), str(d.get('password', ''))
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,30}', un): raise Err(400, 'اسم المستخدم: 3 أحرف أو أكثر، إنجليزي وأرقام فقط')
    if len(pw) < 6: raise Err(400, 'كلمة السر 6 أحرف على الأقل')
    if r.db.one('SELECT id FROM users WHERE username=?', (un,)) or r.db.one('SELECT id FROM admins WHERE username=?', (un,)): raise Err(409, 'اسم المستخدم مستخدم مسبقًا')
    n = now(); salt = secrets.token_hex(8)
    uid = r.db.x("INSERT INTO users(username,name,phone,salt,hash,status,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?)", (un, nm or un, s_(d.get('phone'), 30), salt, hp(pw, salt), n, n))
    r.db.x("INSERT INTO registration_requests(user_id,status,created_at) VALUES(?,'pending',?)", (uid, n))
    return {'ok': True, 'status': 'pending'}

@route('POST', '/api/login')
def login(r):
    d = r.body; un, pw = s_(d.get('username'), 64), str(d.get('password', '')); key = r.ip + '|' + un.lower(); throttle(key)
    kind, row = 'admin', r.db.one('SELECT * FROM admins WHERE username=?', (un,))
    if not row: kind, row = 'user', r.db.one('SELECT * FROM users WHERE username=?', (un,))
    if not row or hp(pw, row['salt']) != row['hash']:
        n = FAILS.get(key, (0, 0))[0] + 1; FAILS[key] = (n, time.time() + 60 if n >= 5 else 0)
        raise Err(401, 'اسم المستخدم أو كلمة السر غير صحيحة')
    FAILS.pop(key, None)
    if row['status'] != 'active': raise Err(403, row['status'])
    if kind == 'user': touch_device(r.db, row['id'], d)
    tok = new_session(r, kind, row['id'], d.get('device_id'))
    return {'token': tok, 'user': pub_admin(row) if kind == 'admin' else pub_user(r.db, row), 'now': now()}

@route('POST', '/api/logout', 'any')
def logout(r): r.db.x('UPDATE user_sessions SET revoked=1 WHERE id=?', (r.sess['id'],)); return {'ok': True}

# ---------- user ----------
@route('GET', '/api/me', 'any')
def me(r):
    return {'user': pub_admin(r.me) if r.kind == 'admin' else pub_user(r.db, r.me), 'now': now(), 'settings': {k: setting(r.db, k) for k in ('pay_number', 'price_yearly', 'price_monthly', 'currency')}}

@route('POST', '/api/device', 'user')
def device(r): touch_device(r.db, r.me['id'], r.body); return {'ok': True}

def visible(db, u, after, limit=100):
    st = sub_of(db, u['id'])['state']
    return db.q("SELECT n.*, (SELECT read_at FROM notification_recipients x WHERE x.notification_id=n.id AND x.user_id=?) AS read_at FROM notifications n WHERE n.id>? AND n.status='active' AND n.hidden=0 AND n.publish_at<=? AND n.publish_at>=? AND (n.audience='all' OR (n.audience='user' AND n.target_user_id=?) OR (n.audience='segment' AND n.segment=?)) ORDER BY n.id LIMIT ?",
                (u['id'], after, now(), u['created_at'], u['id'], st, limit))

@route('GET', '/api/notifications', 'user')
def my_notifs(r):
    after = int(r.q.get('after', 0) or 0)
    return {'items': [{'id': x['id'], 'type': x['type'], 'title': x['title'], 'body': x['body'], 'ts': x['publish_at'], 'read': bool(x['read_at'])} for x in visible(r.db, r.me, after)]}

@route('POST', '/api/notifications/read', 'user')
def notifs_read(r):
    ids = [int(i) for i in (r.body.get('ids') or []) if str(i).isdigit()][:200]; vis = {x['id'] for x in visible(r.db, r.me, 0, 1000)}
    for i in ids:
        if i in vis and not r.db.one('SELECT id FROM notification_recipients WHERE notification_id=? AND user_id=?', (i, r.me['id'])):
            r.db.x('INSERT INTO notification_recipients(notification_id,user_id,read_at) VALUES(?,?,?)', (i, r.me['id'], now()))
    return {'ok': True}

def tx_pub(x):
    return {'uuid': x['uuid'], 'name': x['name'], 'amt': float(x['amount']), 'phone': x['phone'] or '', 'due': x['due'] or '', 'note': x['note'] or '', 'date': x['tx_date'] or '',
            'deleted': bool(x['deleted']), 'version': x['version'], 'ts': x['client_ts'], 'device_id': x['device_id'], 'seq': x['seq']}

def upsert_person(db, uid, name, phone, t):
    p = db.one('SELECT id FROM persons WHERE user_id=? AND name=?', (uid, name))
    if p:
        if phone: db.x('UPDATE persons SET phone=?, updated_at=? WHERE id=?', (phone, t, p['id']))
        return p['id']
    return db.x('INSERT INTO persons(user_id,name,phone,created_at,updated_at) VALUES(?,?,?,?,?)', (uid, name, phone, t, t))

def apply_op(db, u, dev, o):
    oid, uuid, op = s_(o.get('op_id'), 100), s_(o.get('uuid'), 64), o.get('op')
    try: ts = int(o.get('ts') or 0)
    except Exception: raise Err(400, 'bad ts')
    if not oid or not uuid or op not in ('upsert', 'delete'): raise Err(400, 'bad op')
    if db.one('SELECT id FROM sync_logs WHERE op_id=?', (oid,)): return 'dup', None
    row = db.one('SELECT * FROM transactions WHERE user_id=? AND uuid=?', (u['id'], uuid))
    if row and ts < row['client_ts']: return 'conflict', tx_pub(row)
    t = now(); d = o.get('data') or {}
    if op == 'upsert':
        name = s_(d.get('name'), 160)
        try: amt = round(float(d.get('amt')), 2)
        except Exception: raise Err(400, 'bad amount')
        if not name or abs(amt) > 1e12: raise Err(400, 'bad data')
        phone, due, note, txd = s_(d.get('phone'), 30), s_(d.get('due'), 10), s_(d.get('note'), 500), s_(d.get('date'), 40)
        pid = upsert_person(db, u['id'], name, phone, t)
        if row: db.x('UPDATE transactions SET person_id=?,name=?,amount=?,phone=?,due=?,note=?,tx_date=?,deleted=0,version=version+1,client_ts=?,device_id=?,updated_at=? WHERE id=?', (pid, name, amt, phone, due, note, txd, ts, dev, t, row['id']))
        else: db.x('INSERT INTO transactions(user_id,uuid,person_id,name,amount,phone,due,note,tx_date,client_ts,device_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', (u['id'], uuid, pid, name, amt, phone, due, note, txd, ts, dev, t, t))
    elif row: db.x('UPDATE transactions SET deleted=1,version=version+1,client_ts=?,device_id=?,updated_at=? WHERE id=?', (ts, dev, t, row['id']))
    else: db.x("INSERT INTO transactions(user_id,uuid,name,amount,deleted,client_ts,device_id,created_at,updated_at) VALUES(?,?,'-',0,1,?,?,?,?)", (u['id'], uuid, ts, dev, t, t))
    seq = db.x('INSERT INTO sync_logs(user_id,device_id,entity,entity_uuid,op,op_id,created_at) VALUES(?,?,?,?,?,?,?)', (u['id'], dev, 'tx', uuid, op, oid, t))
    db.x('UPDATE transactions SET seq=? WHERE user_id=? AND uuid=?', (seq, u['id'], uuid))
    return 'applied', None

@route('POST', '/api/sync/push', 'user')
def sync_push(r):
    require_sub(r.db, r.me['id']); ops = r.body.get('ops') or []; dev = s_(r.body.get('device_id'), 64)
    if not isinstance(ops, list) or len(ops) > 500: raise Err(400, 'bad ops')
    out = {'applied': [], 'duplicates': [], 'conflicts': []}
    for o in ops:
        k, p = apply_op(r.db, r.me, dev, o)
        if k == 'applied': out['applied'].append(o['op_id'])
        elif k == 'dup': out['duplicates'].append(o['op_id'])
        else: out['conflicts'].append({'op_id': o['op_id'], 'uuid': o['uuid'], 'server': p})
    out['cursor'] = (r.db.one('SELECT MAX(seq) m FROM transactions WHERE user_id=?', (r.me['id'],))['m'] or 0)
    return out

@route('GET', '/api/sync/pull', 'user')
def sync_pull(r):
    cur = int(r.q.get('cursor', 0) or 0)
    rows = r.db.q('SELECT * FROM transactions WHERE user_id=? AND seq>? ORDER BY seq LIMIT 501', (r.me['id'], cur))
    more = len(rows) > 500; rows = rows[:500]
    return {'items': [tx_pub(x) for x in rows], 'cursor': rows[-1]['seq'] if rows else cur, 'more': more}

# ---------- admin: users, requests, subscriptions, devices ----------
@route('GET', '/api/admin/stats', 'admin')
def stats(r):
    db = r.db; U = db.q('SELECT * FROM users'); st = {}
    for u in U: k = u['status'] if u['status'] != 'active' else sub_of(db, u['id'])['state']; st[k] = st.get(k, 0) + 1
    c = lambda sql, a=(): db.one(sql, a)['n']
    return {'users': len(U), 'by_state': st, 'pending_requests': c("SELECT COUNT(*) n FROM registration_requests WHERE status='pending'"), 'devices': c('SELECT COUNT(*) n FROM user_devices'),
            'transactions': c('SELECT COUNT(*) n FROM transactions WHERE deleted=0'), 'notifications': c('SELECT COUNT(*) n FROM notifications'),
            'sync_24h': c('SELECT COUNT(*) n FROM sync_logs WHERE created_at>?', (now() - 86400,)), 'active_sessions': c('SELECT COUNT(*) n FROM user_sessions WHERE revoked=0 AND expires_at>?', (now(),))}

@route('GET', '/api/admin/users', 'admin')
def list_users(r):
    q = '%' + s_(r.q.get('q'), 60) + '%'; st = s_(r.q.get('status'), 16)
    rows = r.db.q('SELECT * FROM users WHERE (username LIKE ? OR name LIKE ?) ORDER BY id DESC LIMIT 1000', (q, q))
    out = [pub_user(r.db, u) for u in rows]
    if st: out = [u for u in out if u['status'] == st or u['subscription']['state'] == st]
    return {'users': out}

@route('POST', '/api/admin/users', 'admin')
def create_user(r):
    d = r.body; un, pw, role = s_(d.get('username'), 64), str(d.get('password', '')), d.get('role')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,30}', un) or len(pw) < 6: raise Err(400, 'بيانات غير صالحة')
    if r.db.one('SELECT id FROM users WHERE username=?', (un,)) or r.db.one('SELECT id FROM admins WHERE username=?', (un,)): raise Err(409, 'اسم المستخدم مستخدم مسبقًا')
    n = now(); salt = secrets.token_hex(8); nm = s_(d.get('name'), 120) or un
    if role == 'admin':
        aid = r.db.x("INSERT INTO admins(username,name,phone,salt,hash,status,created_at,updated_at) VALUES(?,?,?,?,?,'active',?,?)", (un, nm, s_(d.get('phone'), 30), salt, hp(pw, salt), n, n)); r.log('admin.create', 'admin', aid, un)
    else:
        td = d.get('trial_days'); td = int(td) if str(td or '').isdigit() else None
        uid = r.db.x("INSERT INTO users(username,name,phone,salt,hash,status,trial_days,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?,?)", (un, nm, s_(d.get('phone'), 30), salt, hp(pw, salt), td, n, n))
        approve_user(r.db, uid, r.me['id']); r.log('user.create', 'user', uid, un)
    return {'ok': True}

@route('GET', r'/api/admin/users/(\d+)', 'admin')
def user_detail(r, uid):
    u = r.db.one('SELECT * FROM users WHERE id=?', (uid,))
    if not u: raise Err(404, 'غير موجود')
    return {'user': pub_user(r.db, u), 'devices': r.db.q('SELECT id,device_id,name,platform,app_version,status,last_seen,created_at,CASE WHEN fcm_token IS NULL THEN 0 ELSE 1 END AS push FROM user_devices WHERE user_id=? ORDER BY last_seen DESC', (uid,)),
            'subscriptions': r.db.q('SELECT * FROM subscriptions WHERE user_id=? ORDER BY id DESC LIMIT 50', (uid,)), 'tx_count': r.db.one('SELECT COUNT(*) n FROM transactions WHERE user_id=? AND deleted=0', (uid,))['n'],
            'sessions': r.db.one('SELECT COUNT(*) n FROM user_sessions WHERE principal_type=? AND principal_id=? AND revoked=0 AND expires_at>?', ('user', uid, now()))['n']}

@route('POST', r'/api/admin/users/(\d+)', 'admin')
def user_action(r, uid):
    u = r.db.one('SELECT * FROM users WHERE id=?', (uid,)); d = r.body; a = d.get('action'); n = now()
    if not u: raise Err(404, 'غير موجود')
    if a == 'approve': approve_user(r.db, uid, r.me['id']); r.db.x('INSERT INTO notifications(type,title,body,audience,target_user_id,publish_at,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)', ('private', 'تمت الموافقة', 'تمت الموافقة على حسابك.', 'user', uid, n, 'active', r.me['id'], n, n))
    elif a == 'reject':
        r.db.x("UPDATE users SET status='rejected', updated_at=? WHERE id=?", (n, uid)); r.db.x("UPDATE registration_requests SET status='rejected', note=?, reviewed_by=?, reviewed_at=? WHERE user_id=? AND status='pending'", (s_(d.get('note'), 255), r.me['id'], n, uid))
    elif a == 'suspend': r.db.x("UPDATE users SET status='suspended', updated_at=? WHERE id=?", (n, uid))
    elif a == 'activate':
        r.db.x("UPDATE users SET status='active', updated_at=? WHERE id=?", (n, uid))
        if not r.db.one('SELECT id FROM subscriptions WHERE user_id=?', (uid,)): approve_user(r.db, uid, r.me['id'])
    elif a == 'delete': r.db.x("DELETE FROM user_sessions WHERE principal_type='user' AND principal_id=?", (uid,)); r.db.x('DELETE FROM users WHERE id=?', (uid,))
    elif a == 'update':
        td = d.get('trial_days'); td = int(td) if str(td or '').isdigit() else None
        r.db.x('UPDATE users SET name=?, phone=?, trial_days=?, updated_at=? WHERE id=?', (s_(d.get('name'), 120) or u['name'], s_(d.get('phone'), 30), td, n, uid))
    elif a == 'reset_password':
        pw = str(d.get('password', ''))
        if len(pw) < 6: raise Err(400, 'كلمة السر 6 أحرف على الأقل')
        s = secrets.token_hex(8); r.db.x('UPDATE users SET salt=?, hash=?, updated_at=? WHERE id=?', (s, hp(pw, s), n, uid)); r.db.x("UPDATE user_sessions SET revoked=1 WHERE principal_type='user' AND principal_id=?", (uid,))
    elif a == 'revoke_sessions': r.db.x("UPDATE user_sessions SET revoked=1 WHERE principal_type='user' AND principal_id=?", (uid,))
    elif a == 'subscribe':
        plan = d.get('plan') or 'custom'; days = PLANS.get(plan) or int(d.get('days') or 365)
        if not 1 <= days <= 3650: raise Err(400, 'مدة غير صالحة')
        end = add_sub(r.db, uid, plan if plan in PLANS else 'custom', days, r.me['id'], d.get('amount'), s_(d.get('note'), 255))
        r.db.x('INSERT INTO notifications(type,title,body,audience,target_user_id,publish_at,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)', ('subscription', 'تم تفعيل الاشتراك', 'تم تفعيل اشتراكك حتى ' + time.strftime('%Y-%m-%d', time.gmtime(end)), 'user', uid, n, 'active', r.me['id'], n, n))
    elif a == 'expire': r.db.x('UPDATE subscriptions SET ends_at=? WHERE user_id=? AND ends_at>?', (n, uid, n))
    else: raise Err(400, 'إجراء غير معروف')
    r.log('user.' + a, 'user', uid, s_(d.get('plan') or d.get('days') or u['username'], 100)); return {'ok': True}

@route('GET', '/api/admin/requests', 'admin')
def list_requests(r):
    st = s_(r.q.get('status'), 16) or 'pending'
    return {'requests': r.db.q('SELECT q.id, q.status, q.note, q.created_at, q.reviewed_at, u.id AS user_id, u.username, u.name, u.phone FROM registration_requests q JOIN users u ON u.id=q.user_id WHERE q.status=? ORDER BY q.id DESC LIMIT 500', (st,))}

@route('POST', r'/api/admin/requests/(\d+)', 'admin')
def request_action(r, rid):
    q = r.db.one('SELECT * FROM registration_requests WHERE id=?', (rid,))
    if not q: raise Err(404, 'غير موجود')
    a = r.body.get('action')
    if a not in ('approve', 'reject'): raise Err(400, 'إجراء غير معروف')
    r.body = {'action': a, 'note': r.body.get('note')}; user_action(r, q['user_id']); return {'ok': True}

@route('GET', '/api/admin/subscriptions', 'admin')
def list_subs(r):
    f = s_(r.q.get('filter'), 12); out = []
    for u in r.db.q("SELECT * FROM users WHERE status='active' ORDER BY id DESC LIMIT 2000"):
        p = pub_user(r.db, u); s = p['subscription']
        if f == 'expired' and s['state'] != 'expired': continue
        if f == 'expiring' and not (s['state'] in ('trial', 'paid') and s['days_left'] <= 7): continue
        if f == 'paid' and s['state'] != 'paid': continue
        if f == 'trial' and s['state'] != 'trial': continue
        out.append(p)
    return {'users': out}

@route('POST', r'/api/admin/devices/(\d+)', 'admin')
def device_action(r, did):
    a = r.body.get('action'); d = r.db.one('SELECT * FROM user_devices WHERE id=?', (did,))
    if not d: raise Err(404, 'غير موجود')
    if a == 'block': r.db.x("UPDATE user_devices SET status='blocked' WHERE id=?", (did,)); r.db.x("UPDATE user_sessions SET revoked=1 WHERE principal_type='user' AND principal_id=? AND device_id=?", (d['user_id'], d['device_id']))
    elif a == 'unblock': r.db.x("UPDATE user_devices SET status='active' WHERE id=?", (did,))
    elif a == 'delete': r.db.x('DELETE FROM user_devices WHERE id=?', (did,))
    else: raise Err(400, 'إجراء غير معروف')
    r.log('device.' + a, 'device', did, d['device_id']); return {'ok': True}

@route('GET', '/api/admin/devices', 'admin')
def list_devices(r):
    return {'devices': r.db.q('SELECT d.id,d.device_id,d.name,d.platform,d.app_version,d.status,d.last_seen,d.user_id,u.username,u.name AS user_name FROM user_devices d JOIN users u ON u.id=d.user_id ORDER BY d.last_seen DESC LIMIT 1000')}

# ---------- admin: notifications ----------
def notif_fields(d, cur=None):
    cur = cur or {}; g = lambda k, dflt=None: d[k] if d.get(k) is not None else cur.get(k, dflt)
    t, aud, seg = g('type', 'general'), g('audience', 'all'), g('segment')
    if t not in TYPES or aud not in AUD: raise Err(400, 'نوع أو جمهور غير صالح')
    if aud == 'segment' and seg not in SEG: raise Err(400, 'فئة غير صالحة')
    if aud == 'user' and not g('target_user_id'): raise Err(400, 'حدد المستخدم')
    title = s_(g('title'), 200)
    if not title: raise Err(400, 'العنوان مطلوب')
    pub = g('publish_at') or now()
    try: pub = int(pub)
    except Exception: raise Err(400, 'موعد غير صالح')
    status = g('status', 'active')
    if status not in ('active', 'disabled', 'draft'): raise Err(400, 'حالة غير صالحة')
    return dict(type=t, title=title, body=s_(g('body'), 4000), audience=aud, segment=seg if aud == 'segment' else None, target_user_id=int(g('target_user_id')) if aud == 'user' else None, publish_at=pub, status=status)

def notif_view(db, n):
    n = dict(n); n['audience_count'] = len(audience_users(db, n)); n['read_count'] = db.one('SELECT COUNT(*) c FROM notification_recipients WHERE notification_id=? AND read_at IS NOT NULL', (n['id'],))['c']
    n['state'] = 'hidden' if n['hidden'] else n['status']; n['scheduled'] = n['publish_at'] > now(); return n

@route('GET', '/api/admin/notifications', 'admin')
def list_notifs(r): return {'notifications': [notif_view(r.db, x) for x in r.db.q('SELECT * FROM notifications ORDER BY id DESC LIMIT 500')]}

@route('POST', '/api/admin/notifications/preview', 'admin')
def preview(r):
    f = notif_fields(r.body); U = audience_users(r.db, f)
    return {'count': len(U), 'sample': [u['name'] for u in U[:5]], 'will_publish_now': f['publish_at'] <= now() and f['status'] == 'active', 'notification': f}

@route('POST', '/api/admin/notifications', 'admin')
def create_notif(r):
    f = notif_fields(r.body); n = now()
    nid = r.db.x('INSERT INTO notifications(type,title,body,audience,segment,target_user_id,publish_at,status,hidden,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,0,?,?,?)', (f['type'], f['title'], f['body'], f['audience'], f['segment'], f['target_user_id'], f['publish_at'], f['status'], r.me['id'], n, n))
    r.log('notification.create', 'notification', nid, f['title']); return {'ok': True, 'id': nid}

@route('POST', r'/api/admin/notifications/(\d+)', 'admin')
def notif_action(r, nid):
    cur = r.db.one('SELECT * FROM notifications WHERE id=?', (nid,)); a = r.body.get('action', 'update'); n = now()
    if not cur: raise Err(404, 'غير موجود')
    if a == 'update':
        f = notif_fields(r.body, cur); r.db.x('UPDATE notifications SET type=?,title=?,body=?,audience=?,segment=?,target_user_id=?,publish_at=?,status=?,updated_at=? WHERE id=?', (f['type'], f['title'], f['body'], f['audience'], f['segment'], f['target_user_id'], f['publish_at'], f['status'], n, nid))
    elif a in ('hide', 'show'): r.db.x('UPDATE notifications SET hidden=?, updated_at=? WHERE id=?', (1 if a == 'hide' else 0, n, nid))
    elif a in ('enable', 'disable'): r.db.x('UPDATE notifications SET status=?, updated_at=? WHERE id=?', ('active' if a == 'enable' else 'disabled', n, nid))
    elif a == 'delete': r.db.x('DELETE FROM notification_recipients WHERE notification_id=?', (nid,)); r.db.x('DELETE FROM notifications WHERE id=?', (nid,))
    else: raise Err(400, 'إجراء غير معروف')
    r.log('notification.' + a, 'notification', nid, cur['title']); return {'ok': True}

@route('POST', '/api/admin/notify', 'admin')
def notify_compat(r):
    d = r.body; to = d.get('to'); body = {'title': d.get('title'), 'body': d.get('body'), 'type': 'admin' if to else 'general', 'audience': 'user' if to else 'all', 'target_user_id': to}
    r.body = body; return create_notif(r)

# ---------- admin: logs, reports, settings, backup, admins ----------
@route('GET', '/api/admin/logs', 'admin')
def logs(r):
    return {'logs': r.db.q('SELECT l.*, a.username AS admin_name FROM admin_logs l LEFT JOIN admins a ON a.id=l.admin_id ORDER BY l.id DESC LIMIT ?', (min(int(r.q.get('limit', 200) or 200), 1000),))}

@route('GET', '/api/admin/reports/sync', 'admin')
def rep_sync(r):
    rows = r.db.q('SELECT u.id,u.username,u.name,u.status,(SELECT COUNT(*) FROM transactions t WHERE t.user_id=u.id AND t.deleted=0) AS tx_count,(SELECT COUNT(*) FROM user_devices d WHERE d.user_id=u.id) AS devices,(SELECT MAX(created_at) FROM sync_logs s WHERE s.user_id=u.id) AS last_sync,(SELECT COUNT(*) FROM sync_logs s WHERE s.user_id=u.id AND s.created_at>?) AS sync_7d FROM users u ORDER BY u.id DESC LIMIT 1000', (now() - 7 * 86400,))
    return {'rows': rows}

@route('GET', '/api/admin/settings', 'admin')
def get_settings(r): return {'settings': {x['k']: x['v'] for x in r.db.q('SELECT k,v FROM settings')}, 'fcm': fcm.configured()}

@route('POST', '/api/admin/settings', 'admin')
def set_settings(r):
    for k, v in (r.body.get('settings') or {}).items():
        if k in SETTING_KEYS:
            if r.db.one('SELECT k FROM settings WHERE k=?', (k,)): r.db.x('UPDATE settings SET v=? WHERE k=?', (s_(v, 500), k))
            else: r.db.x('INSERT INTO settings(k,v) VALUES(?,?)', (k, s_(v, 500)))
    r.log('settings.update', 'settings', None, ','.join((r.body.get('settings') or {}).keys())); return {'ok': True}

@route('GET', '/api/admin/backup', 'admin')
def backup(r): r.log('backup.download'); return {'created_at': now(), 'data': dump(r.db)}

@route('GET', '/api/admin/admins', 'admin')
def list_admins(r): return {'admins': r.db.q('SELECT id,username,name,phone,status,created_at FROM admins ORDER BY id')}

@route('POST', r'/api/admin/admins/(\d+)', 'admin')
def admin_action(r, aid):
    a = r.body.get('action'); row = r.db.one('SELECT * FROM admins WHERE id=?', (aid,))
    if not row: raise Err(404, 'غير موجود')
    if a == 'reset_password':
        pw = str(r.body.get('password', ''))
        if len(pw) < 8: raise Err(400, 'كلمة سر المشرف 8 أحرف على الأقل')
        s = secrets.token_hex(8); r.db.x('UPDATE admins SET salt=?, hash=?, updated_at=? WHERE id=?', (s, hp(pw, s), now(), aid)); r.db.x("UPDATE user_sessions SET revoked=1 WHERE principal_type='admin' AND principal_id=?", (aid,))
    elif a in ('suspend', 'activate'):
        if aid == r.me['id']: raise Err(400, 'لا يمكنك إيقاف حسابك')
        r.db.x('UPDATE admins SET status=?, updated_at=? WHERE id=?', ('suspended' if a == 'suspend' else 'active', now(), aid))
    else: raise Err(400, 'إجراء غير معروف')
    r.log('admin.' + a, 'admin', aid); return {'ok': True}

# ---------- HTTP plumbing ----------
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def send_json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False, default=jdefault).encode()
        self.send_response(code)
        for k, v in (('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(b))), ('Access-Control-Allow-Origin', '*'), ('Access-Control-Allow-Headers', 'Authorization, Content-Type'), ('Access-Control-Allow-Methods', 'GET, POST, OPTIONS'), ('X-Content-Type-Options', 'nosniff')): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def do_OPTIONS(self): self.send_json(204, {})
    def do_GET(self): self.handle_req('GET')
    def do_POST(self): self.handle_req('POST')
    def handle_req(self, m):
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}; db = None
        try:
            n = int(self.headers.get('Content-Length') or 0)
            if n > 2_000_000: raise Err(413, 'too large')
            raw = self.rfile.read(n) if n else b''
            try: body = json.loads(raw or b'{}')
            except Exception: body = {}
            if not isinstance(body, dict): body = {}
            for mm, rx, role, f in ROUTES:
                g = rx.match(u.path)
                if mm == m and g:
                    db = DB(); r = Req(self, db, body, q, (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip())
                    if role: authenticate(r, None if role == 'any' else role)
                    res = f(r, *[int(x) for x in g.groups()]); db.commit(); return self.send_json(200, res)
            self.send_json(404, {'error': 'not found'})
        except Err as e:
            if db: db.rollback()
            self.send_json(e.code, {'error': e.msg})
        except Exception as e:
            if db: db.rollback()
            print('ERROR', m, self.path, repr(e)); self.send_json(500, {'error': 'server'})
        finally:
            if db: db.close()

def seed_admin():
    db = DB(); init_schema(db)
    if not db.one('SELECT id FROM admins LIMIT 1'):
        un = os.environ.get('ADMIN_USER', 'WQALHUSSAM'); pw = os.environ.get('ADMIN_PASS') or secrets.token_urlsafe(12)
        if not os.environ.get('ADMIN_PASS'): print('!!! ADMIN_PASS not set. Generated one-time admin password:', pw)
        n = now(); s = secrets.token_hex(8)
        db.x("INSERT INTO admins(username,name,salt,hash,status,created_at,updated_at) VALUES(?,?,?,?,'active',?,?)", (un, 'المشرف العام', s, hp(pw, s), n, n)); db.commit(); print('Admin created:', un)
    db.close()

def push_loop():
    while True:
        time.sleep(30)
        try:
            db = DB()
            for n in db.q("SELECT * FROM notifications WHERE status='active' AND hidden=0 AND pushed_at IS NULL AND publish_at<=?", (now(),)):
                ids = [u['id'] for u in audience_users(db, n)]
                toks = [d['fcm_token'] for i in ids for d in db.q("SELECT fcm_token FROM user_devices WHERE user_id=? AND status='active' AND fcm_token IS NOT NULL", (i,))]
                if fcm.configured(): fcm.send(toks, n['title'], n['body'], {'notification_id': n['id'], 'type': n['type']})
                db.x('UPDATE notifications SET pushed_at=? WHERE id=?', (now(), n['id'])); db.commit()
            db.close()
        except Exception as e: print('push loop error', repr(e))

if __name__ == '__main__':
    seed_admin(); threading.Thread(target=push_loop, daemon=True).start()
    print('Tadayantum API on port', PORT, '| FCM:', 'on' if fcm.configured() else 'off')
    ThreadingHTTPServer(('0.0.0.0', PORT), H).serve_forever()
