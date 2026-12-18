"""Database adapter: MySQL in production (DATABASE_URL=mysql://user:pass@host:3306/dbname), SQLite for local tests."""
import os, sqlite3, time
from urllib.parse import urlparse, unquote

def now(): return int(time.time())

class DB:
    def __init__(self, url=None):
        url = url or os.environ.get('DATABASE_URL', 'sqlite:///tadayantum.db')
        self.my = url.startswith('mysql')
        if self.my:
            import pymysql
            u = urlparse(url)
            kw = dict(host=u.hostname, port=u.port or 3306, user=unquote(u.username or ''), password=unquote(u.password or ''),
                      database=u.path.lstrip('/'), charset='utf8mb4', autocommit=False,
                      cursorclass=pymysql.cursors.DictCursor, connect_timeout=20)
            if os.environ.get('DB_SSL', '1') == '1' and u.hostname not in ('localhost', '127.0.0.1'):
                kw['ssl'] = {'ca': os.environ.get('DB_SSL_CA', '/etc/ssl/certs/ca-certificates.crt')}
            self.c = pymysql.connect(**kw)
        else:
            self.c = sqlite3.connect(url.replace('sqlite:///', '', 1), timeout=30)
            self.c.row_factory = sqlite3.Row
            self.c.execute('PRAGMA foreign_keys=ON')

    def _s(self, sql): return sql.replace('?', '%s') if self.my else sql
    def q(self, sql, a=()):
        cur = self.c.cursor(); cur.execute(self._s(sql), tuple(a)); rows = cur.fetchall(); cur.close()
        return [dict(r) for r in rows]
    def one(self, sql, a=()):
        r = self.q(sql, a); return r[0] if r else None
    def x(self, sql, a=()):
        cur = self.c.cursor(); cur.execute(self._s(sql), tuple(a)); i = cur.lastrowid; cur.close(); return i
    def commit(self): self.c.commit()
    def rollback(self): self.c.rollback()
    def close(self):
        try: self.c.close()
        except Exception: pass

TABLES = ['admins', 'users', 'registration_requests', 'subscriptions', 'user_devices', 'persons', 'transactions',
          'notifications', 'notification_recipients', 'sync_logs', 'admin_logs', 'user_sessions', 'settings']

def ddl(my):
    PK = 'BIGINT AUTO_INCREMENT PRIMARY KEY' if my else 'INTEGER PRIMARY KEY AUTOINCREMENT'
    CI = '' if my else ' COLLATE NOCASE'
    E = ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4' if my else ''
    fk = lambda col, t: f'FOREIGN KEY({col}) REFERENCES {t}(id) ON DELETE CASCADE'
    return [
     f"CREATE TABLE IF NOT EXISTS admins(id {PK}, username VARCHAR(64) NOT NULL UNIQUE{CI}, name VARCHAR(120) NOT NULL, phone VARCHAR(30), salt VARCHAR(32) NOT NULL, hash VARCHAR(128) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'active', created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL){E}",
     f"CREATE TABLE IF NOT EXISTS users(id {PK}, username VARCHAR(64) NOT NULL UNIQUE{CI}, name VARCHAR(120) NOT NULL, phone VARCHAR(30), salt VARCHAR(32) NOT NULL, hash VARCHAR(128) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending', trial_days INT NULL, approved_at BIGINT NULL, last_seen BIGINT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL){E}",
     f"CREATE TABLE IF NOT EXISTS registration_requests(id {PK}, user_id BIGINT NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending', note VARCHAR(255), reviewed_by BIGINT NULL, reviewed_at BIGINT NULL, created_at BIGINT NOT NULL, {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS subscriptions(id {PK}, user_id BIGINT NOT NULL, plan VARCHAR(16) NOT NULL, starts_at BIGINT NOT NULL, ends_at BIGINT NOT NULL, amount DECIMAL(14,2) NULL, note VARCHAR(255), created_by BIGINT NULL, created_at BIGINT NOT NULL, {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS user_devices(id {PK}, user_id BIGINT NOT NULL, device_id VARCHAR(64) NOT NULL, name VARCHAR(120), platform VARCHAR(20), app_version VARCHAR(20), fcm_token VARCHAR(255), status VARCHAR(16) NOT NULL DEFAULT 'active', last_seen BIGINT, created_at BIGINT NOT NULL, UNIQUE(user_id, device_id), {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS persons(id {PK}, user_id BIGINT NOT NULL, name VARCHAR(160) NOT NULL, phone VARCHAR(30), created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL, UNIQUE(user_id, name), {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS transactions(id {PK}, user_id BIGINT NOT NULL, uuid VARCHAR(64) NOT NULL, person_id BIGINT NULL, name VARCHAR(160) NOT NULL, amount DECIMAL(16,2) NOT NULL, phone VARCHAR(30), due VARCHAR(10), note VARCHAR(500), tx_date VARCHAR(40), deleted TINYINT NOT NULL DEFAULT 0, version INT NOT NULL DEFAULT 1, client_ts BIGINT NOT NULL DEFAULT 0, device_id VARCHAR(64), seq BIGINT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL, UNIQUE(user_id, uuid), {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS notifications(id {PK}, type VARCHAR(16) NOT NULL DEFAULT 'general', title VARCHAR(200) NOT NULL, body TEXT, audience VARCHAR(10) NOT NULL DEFAULT 'all', segment VARCHAR(16) NULL, target_user_id BIGINT NULL, publish_at BIGINT NOT NULL, status VARCHAR(10) NOT NULL DEFAULT 'active', hidden TINYINT NOT NULL DEFAULT 0, pushed_at BIGINT NULL, created_by BIGINT NULL, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL){E}",
     f"CREATE TABLE IF NOT EXISTS notification_recipients(id {PK}, notification_id BIGINT NOT NULL, user_id BIGINT NOT NULL, read_at BIGINT NULL, UNIQUE(notification_id, user_id), {fk('notification_id','notifications')}, {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS sync_logs(id {PK}, user_id BIGINT NOT NULL, device_id VARCHAR(64), entity VARCHAR(20) NOT NULL, entity_uuid VARCHAR(64) NOT NULL, op VARCHAR(10) NOT NULL, op_id VARCHAR(100) NULL, created_at BIGINT NOT NULL, UNIQUE(op_id), {fk('user_id','users')}){E}",
     f"CREATE TABLE IF NOT EXISTS admin_logs(id {PK}, admin_id BIGINT NULL, action VARCHAR(60) NOT NULL, target_type VARCHAR(30), target_id VARCHAR(40), detail VARCHAR(500), ip VARCHAR(60), created_at BIGINT NOT NULL){E}",
     f"CREATE TABLE IF NOT EXISTS user_sessions(id {PK}, principal_type VARCHAR(8) NOT NULL, principal_id BIGINT NOT NULL, token_hash VARCHAR(64) NOT NULL UNIQUE, device_id VARCHAR(64), ip VARCHAR(60), created_at BIGINT NOT NULL, last_used BIGINT NOT NULL, expires_at BIGINT NOT NULL, revoked TINYINT NOT NULL DEFAULT 0){E}",
     f"CREATE TABLE IF NOT EXISTS settings(k VARCHAR(64) PRIMARY KEY, v VARCHAR(500) NOT NULL){E}",
    ]

INDEXES = ["CREATE INDEX ix_tx_seq ON transactions(user_id, seq)", "CREATE INDEX ix_sync_user ON sync_logs(user_id, id)",
           "CREATE INDEX ix_sub_user ON subscriptions(user_id, ends_at)", "CREATE INDEX ix_notif_pub ON notifications(status, publish_at)",
           "CREATE INDEX ix_alog_time ON admin_logs(created_at)", "CREATE INDEX ix_sess_p ON user_sessions(principal_type, principal_id)"]

def init_schema(db):
    for s in ddl(db.my): db.x(s)
    db.commit()
    for s in INDEXES:
        try: db.x(s); db.commit()
        except Exception: db.rollback()
    for k, v in {'default_trial_days': '30', 'pay_number': '781321678', 'price_yearly': '3000', 'price_monthly': '300', 'currency': 'ريال يمني'}.items():
        if not db.one('SELECT v FROM settings WHERE k=?', (k,)): db.x('INSERT INTO settings(k,v) VALUES(?,?)', (k, v))
    db.commit()

def dump(db):
    return {t: db.q(f'SELECT * FROM {t}') for t in TABLES if t != 'user_sessions'}
