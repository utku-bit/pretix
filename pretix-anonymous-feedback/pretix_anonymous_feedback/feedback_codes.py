import re
import secrets
import time

from django.utils.crypto import constant_time_compare, salted_hmac


CODE_MINUTES = 10
GRANT_SECONDS = 30 * 60
RESEND_SECONDS = 60
MAX_ATTEMPTS = 5
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


def fingerprint(kind, value):
    return salted_hmac(f"pretix-anonymous-feedback-{kind}", value, algorithm="sha256").digest()


def token_fingerprint(value):
    return fingerprint("checked-in-token", value)


def create_tables(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS feedback_code (
            token BLOB PRIMARY KEY,
            email BLOB NOT NULL,
            code BLOB,
            issued INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            attempts INTEGER NOT NULL
        ) WITHOUT ROWID
    """)
    db.execute("CREATE INDEX IF NOT EXISTS feedback_code_email_issued ON feedback_code (email, issued)")
    db.execute("""
        CREATE TABLE IF NOT EXISTS answered_email (
            email BLOB PRIMARY KEY
        ) WITHOUT ROWID
    """)


def issue(db, email, *, checked_in):
    now = int(time.time())
    challenge = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.execute("DELETE FROM feedback_code WHERE expires <= ?", (now,))
    inserted = db.execute("""
        INSERT INTO feedback_code (email, token, code, issued, expires, attempts)
        SELECT ?, ?, ?, ?, ?, ?
        WHERE NOT EXISTS (SELECT 1 FROM feedback_code WHERE email = ? AND issued > ?)
    """, (email, token_fingerprint(challenge), fingerprint("code", challenge + code),
          now, now + CODE_MINUTES * 60, MAX_ATTEMPTS if checked_in else 0, email, now - RESEND_SECONDS))
    # Keep the same form and cooldown for all addresses to protect attendance information.
    return (challenge, code if checked_in else None) if inserted.rowcount else None


def cancel(db, challenge):
    db.execute("DELETE FROM feedback_code WHERE token = ?", (token_fingerprint(challenge),))


def verify(db, challenge, code):
    if not TOKEN_PATTERN.fullmatch(challenge) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    now = int(time.time())
    token = token_fingerprint(challenge)
    row = db.execute("""
        UPDATE feedback_code SET attempts = attempts - 1
        WHERE token = ? AND code IS NOT NULL AND expires > ? AND attempts > 0
        RETURNING code
    """, (token, now)).fetchone()
    if row is None or not constant_time_compare(row[0], fingerprint("code", challenge + code)):
        return None
    grant = secrets.token_urlsafe(32)
    db.execute("""
        UPDATE feedback_code SET token = ?, code = NULL, expires = ? WHERE token = ?
    """, (token_fingerprint(grant), now + GRANT_SECONDS, token))
    return grant


def valid_grant(db, grant):
    return bool(TOKEN_PATTERN.fullmatch(grant) and db.execute("""
        SELECT 1 FROM feedback_code WHERE token = ? AND code IS NULL AND expires > ?
    """, (token_fingerprint(grant), int(time.time()))).fetchone())


def consume(db, grant):
    if not TOKEN_PATTERN.fullmatch(grant):
        return None
    return db.execute("""
        DELETE FROM feedback_code WHERE token = ? AND code IS NULL AND expires > ?
        RETURNING email
    """, (token_fingerprint(grant), int(time.time()))).fetchone()
