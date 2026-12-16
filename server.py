"""Run: python server.py  then open http://localhost:8000"""
import hashlib, hmac, json, secrets, sqlite3
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

HERE = Path(__file__).parent
DB = HERE / 'territory.db'
sessions = {}  # token -> username; restarting the server logs everyone out

def db(sql, args=()):
    con = sqlite3.connect(DB)
    try:
        with con:
            return con.execute(sql, args).fetchone()
    finally:
        con.close()

def scramble(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600_000)

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, kind='application/json', cookie=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        if cookie is not None:
            age = '' if cookie else '; Max-Age=0'
            self.send_header('Set-Cookie', f'session={cookie}; HttpOnly; SameSite=Strict; Path=/{age}')
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        c = SimpleCookie(self.headers.get('Cookie', ''))
        return c['session'].value if 'session' in c else ''

    def body(self):
        size = int(self.headers.get('Content-Length', 0))
        if self.headers.get('Content-Type') != 'application/json' or size > 30_000_000:
            raise ValueError
        data = json.loads(self.rfile.read(size))
        if not isinstance(data, dict):
            raise ValueError
        return data

    def do_GET(self):
        if self.path in ('/', '/index.html'):
            return self.reply(200, (HERE / 'index.html').read_bytes(), 'text/html; charset=utf-8')
        if self.path != '/api/data':
            return self.reply(404, {'error': 'Not found'})
        user = sessions.get(self.token())
        if not user:
            return self.reply(401, {'error': 'Log in first'})
        saved = db('SELECT data FROM users WHERE name=?', (user,))[0]
        self.reply(200, {'user': user, **json.loads(saved)})

    def do_POST(self):
        try:
            data = self.body()
            if self.path == '/api/logout':
                sessions.pop(self.token(), None)
                return self.reply(200, {}, cookie='')
            if self.path == '/api/data':
                user = sessions.get(self.token())
                if not user or data.get('user') != user:
                    return self.reply(401, {'error': 'Log in first'})
                saved = {'owned': data['owned'], 'colours': data['colours']}
                db('UPDATE users SET data=? WHERE name=?', (json.dumps(saved), user))
                return self.reply(200, {})
            name, password = data['name'].strip().lower(), data['password']
            if self.path == '/api/register':
                if not name or len(password) < 8:
                    return self.reply(400, {'error': 'Enter a username and a password of 8 or more characters.'})
                salt = secrets.token_bytes(16)
                try:
                    db('INSERT INTO users VALUES (?,?,?,?)',
                       (name, salt, scramble(password, salt), '{"owned":[],"colours":{}}'))
                except sqlite3.IntegrityError:
                    return self.reply(400, {'error': 'That username is taken.'})
            elif self.path == '/api/login':
                row = db('SELECT salt, hash FROM users WHERE name=?', (name,))
                if not row or not hmac.compare_digest(scramble(password, row[0]), row[1]):
                    return self.reply(400, {'error': 'Wrong username or password.'})
            else:
                return self.reply(404, {'error': 'Not found'})
            token = secrets.token_urlsafe(32)
            sessions[token] = name
            self.reply(200, {}, cookie=token)
        except (ValueError, KeyError, TypeError, AttributeError):
            self.reply(400, {'error': 'Bad request'})

db('CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt BLOB, hash BLOB, data TEXT)')
print('Open http://localhost:8000  (Ctrl+C to stop)')
ThreadingHTTPServer(('127.0.0.1', 8000), Handler).serve_forever()
