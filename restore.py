#!/usr/bin/env python3
"""Restore a backup into an EMPTY database:  python restore.py backups/tadayantum-....json --yes
Refuses to run if the users/admins tables already contain rows."""
import json, sys
from db import DB, init_schema, TABLES

def main():
    if len(sys.argv) < 3 or sys.argv[2] != '--yes': sys.exit('usage: python restore.py <backup.json> --yes')
    data = json.load(open(sys.argv[1], encoding='utf-8'))['data']; db = DB(); init_schema(db)
    if db.one('SELECT id FROM admins LIMIT 1') or db.one('SELECT id FROM users LIMIT 1'): sys.exit('database is not empty - aborting')
    db.x('DELETE FROM settings'); 
    for t in TABLES:
        for row in data.get(t, []):
            cols = list(row.keys()); db.x(f"INSERT INTO {t}({','.join(cols)}) VALUES({','.join('?' * len(cols))})", [row[c] for c in cols])
        print('restored', t, len(data.get(t, [])))
    db.commit(); db.close()

if __name__ == '__main__': main()
