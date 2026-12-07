import os, sqlite3
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'backend', 'codesentinel.db')

def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db

def init_db():
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
          email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          repository TEXT NOT NULL, source TEXT NOT NULL, score INTEGER NOT NULL,
          potential_score INTEGER NOT NULL, summary TEXT NOT NULL, report TEXT NOT NULL,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        ''')

def create_user(name, email, password_hash):
    with connect() as db:
        cur = db.execute('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)', (name,email,password_hash))
        return cur.lastrowid

def user_by_email(email):
    with connect() as db:
        row = db.execute('SELECT * FROM users WHERE email=?', (email.lower(),)).fetchone()
        return dict(row) if row else None

def user_by_id(uid):
    with connect() as db:
        row = db.execute('SELECT id,name,email,created_at FROM users WHERE id=?', (uid,)).fetchone()
        return dict(row) if row else None

def save_scan(uid, repository, source, score, potential, summary, report):
    import json
    with connect() as db:
        cur = db.execute('INSERT INTO scans(user_id,repository,source,score,potential_score,summary,report) VALUES(?,?,?,?,?,?,?)',
                         (uid,repository,source,score,potential,json.dumps(summary),json.dumps(report)))
        return cur.lastrowid

def history(uid):
    with connect() as db:
        rows = db.execute('SELECT id,repository,source,score,potential_score,created_at,summary FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 100', (uid,)).fetchall()
        result=[]
        for r in rows:
            item=dict(r); item['summary']=__import__('json').loads(item['summary']); result.append(item)
        return result

def get_scan(uid, scan_id):
    import json
    with connect() as db:
        row=db.execute('SELECT * FROM scans WHERE id=? AND user_id=?',(scan_id,uid)).fetchone()
        if not row: return None
        item=dict(row); item['summary']=json.loads(item['summary']); item['report']=json.loads(item['report']); return item


def previous_scan(uid, repository):
    """Most recent earlier report for the same account and repository label."""
    import json
    with connect() as db:
        row=db.execute('SELECT id,score,potential_score,summary,created_at FROM scans WHERE user_id=? AND repository=? ORDER BY id DESC LIMIT 1',(uid,repository)).fetchone()
        if not row: return None
        item=dict(row); item['summary']=json.loads(item['summary']); return item
