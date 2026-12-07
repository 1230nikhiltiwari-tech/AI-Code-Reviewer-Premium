import base64, hashlib, hmac, json, os, time
from fastapi import HTTPException, Request

_SECRET = os.getenv('CODESENTINEL_SECRET', 'change-this-secret-before-deployment').encode()

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def make_token(user_id: int, email: str) -> str:
    payload = _b64(json.dumps({'uid': user_id, 'email': email, 'exp': int(time.time()) + 60*60*24*7}).encode())
    sig = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
    return payload + '.' + sig

def read_token(token: str):
    try:
        payload, signature = token.split('.', 1)
        expected = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected): return None
        data = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
        if data.get('exp', 0) < time.time(): return None
        return data
    except Exception:
        return None

def current_user(request: Request):
    data = read_token(request.cookies.get('codesentinel_session', ''))
    if not data: raise HTTPException(status_code=401, detail='Please log in to continue.')
    return data

def hash_password(password: str, salt: bytes | None = None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 240_000)
    return _b64(salt) + '$' + _b64(digest)

def verify_password(password: str, stored: str) -> bool:
    try:
        salt_s, digest_s = stored.split('$', 1)
        salt = base64.urlsafe_b64decode(salt_s + '=' * (-len(salt_s) % 4))
        return hmac.compare_digest(hash_password(password, salt).split('$', 1)[1], digest_s)
    except Exception:
        return False
