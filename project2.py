#!/usr/bin/env python3
# pip install cryptography

import base64
import getpass
import json
import secrets
import sys
import uuid
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    print("Run: pip install cryptography", file=sys.stderr)
    sys.exit(1)

VAULT_FILE = Path(__file__).resolve().parent / "vault.enc.json"
PBKDF2_ITERATIONS = 310_000
SALT_LEN = 16


def derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def save_vault(path: Path, salt: bytes, fernet: Fernet, inner: dict) -> None:
    blob = fernet.encrypt(json.dumps(inner).encode("utf-8"))
    outer = {
        "salt": base64.b64encode(salt).decode("ascii"),
        "iterations": PBKDF2_ITERATIONS,
        "ciphertext": blob.decode("ascii"),
    }
    path.write_text(json.dumps(outer), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def open_vault(path: Path, master_password: str):
    try:
        outer = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    try:
        salt = base64.b64decode(outer["salt"])
        token = outer["ciphertext"].encode("ascii")
        iters = int(outer.get("iterations", PBKDF2_ITERATIONS))
    except (KeyError, ValueError, TypeError):
        return None
    key = derive_key(master_password, salt, iters)
    f = Fernet(key)
    try:
        plain = f.decrypt(token).decode("utf-8")
        inner = json.loads(plain)
    except (InvalidToken, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if "entries" not in inner:
        return None
    return f, salt, inner


def main() -> None:
    if not VAULT_FILE.exists():
        p1 = getpass.getpass("New master password: ")
        p2 = getpass.getpass("Confirm: ")
        if p1 != p2 or not p1:
            print("Passwords must match and be non-empty.")
            sys.exit(1)
        salt = secrets.token_bytes(SALT_LEN)
        f = Fernet(derive_key(p1, salt, PBKDF2_ITERATIONS))
        inner = {"entries": {}}
        save_vault(VAULT_FILE, salt, f, inner)
        print("Vault created.")
    else:
        mp = getpass.getpass("Master password: ")
        opened = open_vault(VAULT_FILE, mp)
        if opened is None:
            print("Wrong password or bad vault file.")
            sys.exit(1)
        f, salt, inner = opened

    while True:
        print("\n1 add  2 get  3 delete  4 search  5 quit")
        c = input("> ").strip()

        if c == "5":
            print("Bye.")
            break

        if c == "1":
            title = input("Title: ").strip()
            user = input("Username: ").strip()
            pw = getpass.getpass("Password: ")
            eid = uuid.uuid4().hex
            inner["entries"][eid] = {"title": title, "username": user, "password": pw}
            save_vault(VAULT_FILE, salt, f, inner)
            print("Saved. id:", eid)

        elif c == "2":
            eid = input("Entry id (empty = list all): ").strip()
            if not eid:
                for k, v in inner["entries"].items():
                    print(k, "|", v.get("title", ""), "|", v.get("username", ""))
            else:
                row = inner["entries"].get(eid)
                print(row if row else "Not found.")

        elif c == "3":
            eid = input("Entry id: ").strip()
            if eid in inner["entries"]:
                del inner["entries"][eid]
                save_vault(VAULT_FILE, salt, f, inner)
                print("Deleted.")
            else:
                print("Not found.")

        elif c == "4":
            q = input("Search: ").strip().lower()
            for k, v in inner["entries"].items():
                blob = f"{v.get('title','')} {v.get('username','')}".lower()
                if q in blob:
                    print(k, "|", v.get("title", ""), "|", v.get("username", ""))

        else:
            print("Pick 1–5.")


if __name__ == "__main__":
    main()
