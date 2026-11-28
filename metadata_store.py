"""Authenticated metadata snapshots, with SQLite queries confined to memory in vault mode."""
import contextlib
import json
import os
from pathlib import Path
import sqlite3

import privacy_store as security

EXPOSURE = "privacy_exposure.sqlite3"
MONITOR = "privacy_monitor.sqlite3"
NAMES = (EXPOSURE, MONITOR)
FORMAT = "fdb-metadata-v1"
HEADER = b"SQLite format 3\x00"
MAX_ROWS = 100000
MAX_PAYLOAD = 40 * 1024 * 1024
SCHEMAS = {
    EXPOSURE: {
        "events": ("id,broker,status,evidence_type,evidence_host,recorded_at",
                   "CREATE TABLE events (id INTEGER PRIMARY KEY, broker TEXT NOT NULL, status TEXT NOT NULL, evidence_type TEXT NOT NULL, evidence_host TEXT NOT NULL, recorded_at TEXT NOT NULL)", "id")},
    MONITOR: {
        "meta": ("key,value", "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)", "key"),
        "registry": ("id,fingerprint", "CREATE TABLE registry (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)", "id"),
        "alerts": ("id,kind,broker,target,severity,message,due_at,first_seen,last_seen,active,acknowledged,persistent",
                   "CREATE TABLE alerts (id TEXT PRIMARY KEY, kind TEXT NOT NULL, broker TEXT NOT NULL, target TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL, due_at REAL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, active INTEGER NOT NULL, acknowledged INTEGER NOT NULL, persistent INTEGER NOT NULL)", "id")},
}

def path_for(home, name):
    if name not in SCHEMAS:
        raise security.SecurityError("Unknown metadata store")
    return security.checked_file(Path(home) / name)

def storage(home, name):
    path = path_for(home, name)
    if path.parent.is_symlink():
        raise security.SecurityError("Refusing symlinked metadata directory")
    if not path.exists():
        return "absent"
    with path.open("rb") as stream:
        header = stream.read(len(HEADER))
    if header == HEADER:
        return "legacy"
    if header.startswith(b"{"):
        return "encrypted"
    raise security.SecurityError("Unrecognized metadata format; nothing overwritten")

def sidecars(path):
    for suffix in ("-wal", "-shm", "-journal"):
        extra = Path(str(path) + suffix)
        if extra.exists() or extra.is_symlink():
            raise security.SecurityError("SQLite sidecar present; close older applications and recover/checkpoint the database before migration")

def memory(name):
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA temp_store=MEMORY")
    for _, schema, _ in SCHEMAS[name].values():
        db.execute(schema)
    db.commit()
    return db

def rows_from(db, name):
    output = {}
    for table, (columns, _, order) in SCHEMAS[name].items():
        cursor = db.execute("SELECT " + columns + " FROM " + table + " ORDER BY " + order + " LIMIT ?", (MAX_ROWS + 1,))
        rows = [list(row) for row in cursor]
        if len(rows) > MAX_ROWS:
            raise security.SecurityError("Metadata row limit exceeded; existing data retained")
        output[table] = rows
    return output

def load_rows(name, payload):
    if not isinstance(payload, dict) or set(payload) != set(SCHEMAS[name]):
        raise security.SecurityError("Invalid metadata schema")
    db = memory(name)
    try:
        for table, (columns, _, _) in SCHEMAS[name].items():
            rows = payload[table]
            width = len(columns.split(","))
            if not isinstance(rows, list) or len(rows) > MAX_ROWS or any(
                    not isinstance(row, list) or len(row) != width or
                    any(type(v) not in (str, int, float, type(None)) for v in row) for row in rows):
                raise security.SecurityError("Invalid metadata rows")
            db.executemany("INSERT INTO " + table + "(" + columns + ") VALUES (" +
                           ",".join("?" for _ in range(width)) + ")", rows)
        db.commit()
        return db
    except BaseException:
        db.close()
        raise

def aad(name, salt):
    return FORMAT.encode("ascii") + b":" + name.encode("ascii") + b":" + salt

def seal(name, rows, key, salt):
    raw = json.dumps(rows, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(raw) > MAX_PAYLOAD:
        raise security.SecurityError("Metadata size limit exceeded; existing data retained")
    value = {"format": FORMAT}
    value.update(security.encrypt(key, raw, aad(name, salt)))
    return json.dumps(value, separators=(",", ":")).encode("utf-8")

def unseal(name, raw, key, salt):
    value = security.decode(raw)
    if value.get("format") != FORMAT:
        raise security.SecurityError("Unsupported metadata envelope")
    payload = security.decrypt(key, value, aad(name, salt))
    if len(payload) > MAX_PAYLOAD:
        raise security.SecurityError("Metadata size limit exceeded")
    return load_rows(name, security.decode(payload))

def legacy_read(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA temp_store=MEMORY")
    return db

@contextlib.contextmanager
def connect(home, name, write=False):
    """Cooperating writers serialize whole transactions; encrypted commits publish atomically."""
    home = Path(home)
    lock = security.writer_lock(home, name + ".lock") if write else contextlib.nullcontext()
    with lock:
        path = path_for(home, name)
        mode = storage(home, name)
        vaulted = security.is_vault(home)
        if vaulted and mode == "legacy":
            raise security.SecurityError("Plaintext metadata migration required: vault migrate-metadata")
        if mode == "encrypted" and not vaulted:
            raise security.SecurityError("Encrypted metadata requires its original identity vault")
        if not write and mode == "absent":
            yield None
            return
        if vaulted:
            sidecars(path)
            key, salt = security.session_key(home)
            db = unseal(name, security.read_bytes(path), key, salt) if mode == "encrypted" else memory(name)
            try:
                if not write:
                    db.execute("PRAGMA query_only=ON")
                yield db
                if write:
                    db.commit()
                    security.atomic_write(path, seal(name, rows_from(db, name), key, salt))
            finally:
                db.close()
        elif write:
            security.private_dir(home)
            fd = os.open(str(path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
            if os.name == "posix":
                os.chmod(path, 0o600)
            db = sqlite3.connect(str(path), timeout=30)
            try:
                for _, schema, _ in SCHEMAS[name].values():
                    db.execute(schema.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1))
                db.commit()
                yield db
                db.commit()
            finally:
                db.close()
        else:
            db = legacy_read(path)
            try:
                yield db
            finally:
                db.close()

def status(home):
    return {name: storage(home, name) for name in NAMES}

def migrate(home):
    """Caller holds identity writer lock; each store is independently atomic and retryable."""
    key, salt = security.session_key(home)
    result = {}
    for name in NAMES:
        with security.writer_lock(home, name + ".lock"):
            path = path_for(home, name)
            mode = storage(home, name)
            if mode == "absent":
                result[name] = "absent"
                continue
            if mode == "encrypted":
                db = unseal(name, security.read_bytes(path), key, salt)
                db.close()
                result[name] = "already encrypted"
                continue
            sidecars(path)
            if path.stat().st_size > security.MAX_BYTES:
                raise security.SecurityError("Legacy database exceeds migration limit")
            db = legacy_read(path)
            try:
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise security.SecurityError("Legacy database failed integrity check")
                expected = set(SCHEMAS[name])
                actual = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if expected != actual:
                    raise security.SecurityError("Unexpected legacy database schema; nothing overwritten")
                for table, (columns, _, _) in SCHEMAS[name].items():
                    actual_columns = [row[1] for row in db.execute("PRAGMA table_info(" + table + ")")]
                    if actual_columns != columns.split(","):
                        raise security.SecurityError("Unexpected legacy database columns; nothing overwritten")
                rows = rows_from(db, name)
            finally:
                db.close()
            encrypted = seal(name, rows, key, salt)
            check = unseal(name, encrypted, key, salt)
            try:
                if rows_from(check, name) != rows:
                    raise security.SecurityError("Migration verification failed")
            finally:
                check.close()
            sidecars(path)
            security.atomic_write(path, encrypted)
            result[name] = "encrypted"
    return result
