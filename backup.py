#!/usr/bin/env python3
"""Periodic backup. Run as a cron job (e.g. a Render Cron Job every day):  python backup.py
Writes backups/tadayantum-YYYYmmdd-HHMMSS.json (keeps the last KEEP files, default 14).
Optional off-site copy to a PRIVATE GitHub repo: set GITHUB_TOKEN (contents:write) and GITHUB_REPO=owner/repo.
WARNING: the dump contains password hashes - never use a public repo."""
import base64, glob, json, os, sys, time, urllib.request
from db import DB, dump

def main():
    d = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('BACKUP_DIR', 'backups'); keep = int(os.environ.get('BACKUP_KEEP', '14'))
    os.makedirs(d, exist_ok=True); db = DB(); data = {'created_at': int(time.time()), 'data': dump(db)}; db.close()
    name = time.strftime('tadayantum-%Y%m%d-%H%M%S.json'); path = os.path.join(d, name)
    with open(path, 'w', encoding='utf-8') as f: json.dump(data, f, ensure_ascii=False, default=str)
    for old in sorted(glob.glob(os.path.join(d, 'tadayantum-*.json')))[:-keep]: os.remove(old)
    print('backup written:', path, {k: len(v) for k, v in data['data'].items()})
    tok, repo = os.environ.get('GITHUB_TOKEN'), os.environ.get('GITHUB_REPO')
    if tok and repo:
        body = json.dumps({'message': 'backup ' + name, 'content': base64.b64encode(open(path, 'rb').read()).decode()}).encode()
        req = urllib.request.Request(f'https://api.github.com/repos/{repo}/contents/backups/{name}', data=body, method='PUT', headers={'Authorization': 'Bearer ' + tok, 'Accept': 'application/vnd.github+json'})
        try: urllib.request.urlopen(req, timeout=60); print('uploaded to GitHub:', repo)
        except Exception as e: print('GitHub upload failed:', e)

if __name__ == '__main__': main()
