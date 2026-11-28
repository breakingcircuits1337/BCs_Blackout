"""Authenticated recovery snapshots; restore only to a newly created directory."""
import contextlib
import json
import os
from pathlib import Path
import shutil

import metadata_store as metadata
import privacy_store as security

FORMAT = "fdb-recovery-v1"
MAX_RAW = 40 * 1024 * 1024

def aad(salt):
    return FORMAT.encode("ascii") + b":" + salt

def backup(home, name):
    name = security.safe_name(name)
    home = Path(home)
    key, salt = security.session_key(home)
    with contextlib.ExitStack() as stack:
        for db in metadata.NAMES:
            stack.enter_context(security.writer_lock(home, db + ".lock"))
        files = {"state.json": security.b64(security.read_bytes(home / "state.json"))}
        for db in metadata.NAMES:
            mode = metadata.storage(home, db)
            if mode == "legacy":
                raise security.SecurityError("Migrate plaintext metadata before creating a recovery snapshot")
            if mode == "encrypted":
                raw = security.read_bytes(home / db)
                opened = metadata.unseal(db, raw, key, salt)
                opened.close()
                files[db] = security.b64(raw)
        # Encrypted outbox only, never copy plaintext exports or unrelated evidence.
        outbox = home / "outbox"
        if outbox.exists() or outbox.is_symlink():
            security.private_dir(outbox)
            for path in sorted(outbox.iterdir()):
                if not path.name.endswith(".vault"):
                    raise security.SecurityError("Move plaintext outbox files to protected storage before backup")
                original = security.safe_name(path.name[:-6])
                raw = security.read_bytes(path)
                value = security.decode(raw)
                if value.get("format") != security.FORMAT:
                    raise security.SecurityError("Unexpected outbox format")
                security.decrypt(key, value, security.FORMAT.encode("ascii") + b":outbox:" + original.encode("ascii"))
                files["outbox/" + path.name] = security.b64(raw)
                if sum(len(v) for v in files.values()) > MAX_RAW:
                    raise security.SecurityError("Recovery snapshot exceeds size limit")
        raw = json.dumps(files, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_RAW:
            raise security.SecurityError("Recovery snapshot exceeds size limit")
        value = {"format": FORMAT, "salt": security.b64(salt)}
        value.update(security.encrypt(key, raw, aad(salt)))
        encoded = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return security.exclusive_write(security.private_dir(home / "vault-backups") /
                                        (name + ".recovery.vault"), encoded)

def validated(raw, passphrase):
    value = security.decode(raw)
    if value.get("format") != FORMAT:
        raise security.SecurityError("Unsupported recovery format")
    salt = security.unb64(value.get("salt"))
    if len(salt) != 16:
        raise security.SecurityError("Invalid recovery salt")
    key = security.derive(passphrase, salt)
    payload = security.decrypt(key, value, aad(salt))
    if len(payload) > MAX_RAW:
        raise security.SecurityError("Recovery snapshot exceeds size limit")
    contents = security.decode(payload)
    if "state.json" not in contents:
        raise security.SecurityError("Recovery snapshot has no state")
    files = {}
    for name, encoded in contents.items():
        if name not in ("state.json",) + metadata.NAMES:
            if not name.startswith("outbox/") or not name.endswith(".vault"):
                raise security.SecurityError("Unexpected recovery member")
            original = security.safe_name(name[7:-6])
        data = security.unb64(encoded)
        if name == "state.json":
            state = security.decode(data)
            if security.parameters(state) != salt:
                raise security.SecurityError("Recovery state salt mismatch")
            security.decode(security.decrypt(key, state, security.state_aad(salt)))
        elif name in metadata.NAMES:
            db = metadata.unseal(name, data, key, salt)
            db.close()
        else:
            item = security.decode(data)
            if item.get("format") != security.FORMAT:
                raise security.SecurityError("Unexpected outbox format")
            security.decrypt(key, item, security.FORMAT.encode("ascii") + b":outbox:" + original.encode("ascii"))
        files[name] = data
    return files

def restore(raw, destination, passphrase):
    files = validated(raw, passphrase)
    destination = Path(destination)
    if destination.parent.is_symlink():
        raise security.SecurityError("Refusing a symlinked recovery parent")
    # Never overwrite or merge with an existing installation.
    destination.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, data in files.items():
            security.exclusive_write(destination / name, data)
    except BaseException:
        # Only remove the fresh directory created by this invocation.
        shutil.rmtree(destination)
        raise
    return {"restored_files": len(files), "destination": str(destination)}
