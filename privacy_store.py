"""Optional authenticated state/outbox encryption and private local file primitives."""
import base64
import contextlib
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import warnings

FORMAT = "fdb-vault-v1"
N, R, P = 2**17, 8, 1
MAX_BYTES = 64 * 1024 * 1024
_keys = {}

class SecurityError(ValueError):
    pass

def crypto():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        from cryptography.exceptions import InvalidTag
        return AESGCM, Scrypt, InvalidTag
    except ImportError:
        raise SecurityError("Install optional vault support: python -m pip install -r requirements-vault.txt") from None

def private_dir(path):
    path = Path(path)
    if path.is_symlink():
        raise SecurityError("Refusing a symlinked private directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir():
        raise SecurityError("Expected a private directory")
    return path

def checked_file(path):
    path = Path(path)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SecurityError("Refusing a symlink or non-regular private file")
    return path

def read_bytes(path):
    path = checked_file(path)
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise SecurityError("Expected a regular file")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SecurityError("Private file exceeds size limit")
    return raw

def atomic_write(path, raw):
    path = checked_file(path)
    private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=".private-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        checked_file(path)
        os.replace(tmp, path)
        if os.name == "posix":
            # Sync directory metadata when supported.
            try:
                dfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

@contextlib.contextmanager
def writer_lock(home, lock_name='writer.lock'):
    """Serialize cooperating CLI/MCP state writers; kernel releases lock on exit."""
    folder = private_dir(private_dir(home) / ".security")
    path = checked_file(folder / safe_name(lock_name))
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_BINARY", 0), 0o600)
    acquired = False
    try:
        if os.name == "nt":
            import msvcrt
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise SecurityError("Another state writer is active; retry after it exits") from None
        else:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise SecurityError("Another state writer is active; retry after it exits") from None
        acquired = True
        yield
    finally:
        if acquired:
            if os.name == "nt":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

def empty():
    return {"profile": None, "brokers": {}, "requests": {}}

def decode(raw):
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise SecurityError("Private state is unreadable; nothing overwritten") from None
    if not isinstance(value, dict):
        raise SecurityError("Invalid private state")
    return value

def envelope(home):
    path = checked_file(Path(home) / "state.json")
    return decode(read_bytes(path)) if path.exists() else empty()

def is_vault(home):
    value = envelope(home)
    if "format" in value:
        if value["format"] != FORMAT:
            raise SecurityError("Unsupported vault format")
        return True
    return False

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

def unb64(value):
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise SecurityError("Malformed encrypted vault") from None

def parameters(value):
    if (value.get("format") != FORMAT or value.get("kdf") != "scrypt" or
            (value.get("n"), value.get("r"), value.get("p")) != (N, R, P)):
        raise SecurityError("Unsupported vault parameters")
    salt = unb64(value.get("salt"))
    if len(salt) != 16:
        raise SecurityError("Malformed encrypted vault")
    return salt

def derive(passphrase, salt):
    _, Scrypt, _ = crypto()
    if not isinstance(passphrase, str) or not passphrase or len(passphrase) > 1024:
        raise SecurityError("Invalid vault passphrase")
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(passphrase.encode("utf-8"))

def prompt(text):
    if not sys.stdin.isatty():
        raise SecurityError("Vault is locked; unlock in a private interactive terminal")
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            return getpass.getpass(text)
        except getpass.GetPassWarning:
            raise SecurityError('Secure hidden input unavailable; use a private terminal') from None

def session_id(home, salt):
    return (str(Path(home).resolve()), salt)

def clear():
    # Best-effort key lifetime; Python cannot guarantee memory zeroization.
    _keys.clear()

def encrypt(key, raw, aad):
    AESGCM, _, _ = crypto()
    nonce = secrets.token_bytes(12)
    return {"nonce": b64(nonce), "ciphertext": b64(AESGCM(key).encrypt(nonce, raw, aad))}

def decrypt(key, value, aad):
    AESGCM, _, InvalidTag = crypto()
    nonce, ciphertext = unb64(value.get("nonce")), unb64(value.get("ciphertext"))
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise SecurityError("Malformed encrypted vault")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise SecurityError("Wrong passphrase or altered encrypted data; nothing overwritten") from None

def state_aad(salt):
    return FORMAT.encode("ascii") + b":state:" + salt

def pack_state(state, key, salt):
    value = {"format": FORMAT, "kdf": "scrypt", "n": N, "r": R, "p": P, "salt": b64(salt)}
    value.update(encrypt(key, json.dumps(state, ensure_ascii=False).encode("utf-8"), state_aad(salt)))
    return json.dumps(value, separators=(",", ":")).encode("utf-8")

def read_state(home, passphrase=None, allow_prompt=True):
    value = envelope(home)
    if "format" not in value:
        return value
    salt = parameters(value)
    sid = session_id(home, salt)
    key = _keys.get(sid) if passphrase is None else None
    if key is None:
        if passphrase is None and not allow_prompt:
            raise SecurityError('Vault is locked; restart and unlock the local dashboard')
        key = derive(passphrase if passphrase is not None else prompt("Vault passphrase: "), salt)
    state = decode(decrypt(key, value, state_aad(salt)))
    _keys[sid] = key
    return state

def session_key(home):
    """Return an already authenticated vault key without prompting."""
    value = envelope(home)
    salt = parameters(value)
    key = _keys.get(session_id(home, salt))
    if key is None:
        raise SecurityError("Vault is locked; unlock it before accessing encrypted metadata")
    decrypt(key, value, state_aad(salt))
    return key, salt


def write_state(home, state):
    path = private_dir(home) / "state.json"
    if is_vault(home):
        current = envelope(home)
        salt = parameters(current)
        key = _keys.get(session_id(home, salt))
        if key is None:
            raise SecurityError("Vault is locked; read and unlock it before writing")
        # Authenticate current envelope before replacement.
        decrypt(key, current, state_aad(salt))
        raw = pack_state(state, key, salt)
    else:
        raw = json.dumps(state, indent=1, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise SecurityError("Private state exceeds size limit")
    atomic_write(path, raw)

def enable(home, passphrase):
    """Caller holds writer_lock. Refuse migration while plaintext outbox files remain."""
    home = private_dir(home)
    if os.name == "posix" and stat.S_IMODE(home.stat().st_mode) & 0o077:
        raise SecurityError("Use a private application directory (chmod 700) before enabling the vault")
    if is_vault(home):
        raise SecurityError("Vault is already enabled")
    outbox = home / "outbox"
    if outbox.is_symlink() or (outbox.exists() and (not outbox.is_dir() or any(outbox.iterdir()))):
        raise SecurityError("Move existing plaintext outbox files to protected storage or delete them after review before enabling")
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise SecurityError("Use a unique passphrase of at least 12 characters")
    salt = secrets.token_bytes(16)
    key = derive(passphrase, salt)
    raw = pack_state(envelope(home), key, salt)
    if len(raw) > MAX_BYTES:
        raise SecurityError("Encrypted state exceeds size limit")
    atomic_write(home / "state.json", raw)
    _keys[session_id(home, salt)] = key

def safe_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}", name):
        raise SecurityError("Invalid private file name")
    # Refuse Windows device names and trailing dots on every OS for portable recovery.
    if name.endswith(".") or name.split(".")[0].upper() in (
            {"CON", "PRN", "AUX", "NUL"} | {"COM" + str(i) for i in range(1, 10)} |
            {"LPT" + str(i) for i in range(1, 10)}):
        raise SecurityError("Invalid private file name")
    return name

def write_outbox(home, name, raw):
    name = safe_name(name)
    folder = private_dir(Path(home) / "outbox")
    if is_vault(home):
        salt = parameters(envelope(home))
        key = _keys.get(session_id(home, salt))
        if key is None:
            raise SecurityError("Vault is locked")
        value = encrypt(key, raw, FORMAT.encode("ascii") + b":outbox:" + name.encode("ascii"))
        value["format"] = FORMAT
        path = folder / (name + ".vault")
        atomic_write(path, json.dumps(value).encode("utf-8"))
    else:
        path = folder / name
        atomic_write(path, raw)
    return str(path)

def export_outbox(home, name):
    """Explicit plaintext export to a dedicated private directory; no overwrite."""
    name = safe_name(name)
    if not is_vault(home):
        raise SecurityError("Enable the vault first")
    salt = parameters(envelope(home))
    key = _keys.get(session_id(home, salt))
    if key is None:
        raise SecurityError("Vault is locked")
    value = decode(read_bytes(private_dir(Path(home) / "outbox") / (name + ".vault")))
    if value.get("format") != FORMAT:
        raise SecurityError("Unsupported encrypted draft")
    raw = decrypt(key, value, FORMAT.encode("ascii") + b":outbox:" + name.encode("ascii"))
    return exclusive_write(private_dir(Path(home) / "plaintext-exports") / name, raw)

def exclusive_write(path, raw):
    path = checked_file(path)
    private_dir(path.parent)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink()
        raise
    return str(path)

def backup(home, name):
    name = safe_name(name)
    raw = read_bytes(Path(home) / "state.json")
    value = decode(raw)
    salt = parameters(value)
    key = _keys.get(session_id(home, salt))
    if key is None:
        raise SecurityError("Vault is locked")
    decrypt(key, value, state_aad(salt))
    return exclusive_write(private_dir(Path(home) / "vault-backups") / (name + ".vault"), raw)

def vault_command(home, args):
    action = args.vault_action
    if action == "status":
        import metadata_store as metadata
        return {"enabled": is_vault(home), "encryption": "AES-256-GCM / scrypt" if is_vault(home) else "none",
                "metadata": metadata.status(home)}
    if action == "restore":
        import vault_recovery
        phrase = prompt("Recovery snapshot passphrase: ")
        if prompt("Restore to a new directory only. Type RESTORE to approve: ") != "RESTORE":
            return {"restored": False}
        return vault_recovery.restore(read_bytes(args.file), args.destination, phrase)
    with writer_lock(home):
        if action == "enable":
            phrase = prompt("New vault passphrase (12+ characters): ")
            if phrase != prompt("Repeat passphrase: "):
                raise SecurityError("Passphrases did not match")
            enable(home, phrase)
            return {"enabled": True, "warning": "Old copies/backups are not erased; run vault migrate-metadata for existing databases"}
        if not is_vault(home):
            raise SecurityError("Enable the vault first")
        read_state(home)
        if action == "migrate-metadata":
            import metadata_store as metadata
            if prompt("Close other application versions and protect a backup first. Type MIGRATE to approve: ") != "MIGRATE":
                return {"migrated": False}
            return metadata.migrate(home)
        if action == "full-backup":
            import vault_recovery
            return {"encrypted_recovery_snapshot": vault_recovery.backup(home, args.name)}
        if action == "backup":
            return {"encrypted_backup": backup(home, args.name)}
        if action == "export":
            if prompt("Plaintext export is sensitive. Type EXPORT to approve: ") != "EXPORT":
                return {"exported": False}
            return {"plaintext_export": export_outbox(home, args.name)}
        raise SecurityError("Unknown vault action")
