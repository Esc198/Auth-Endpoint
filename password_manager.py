import json
import os

import hashlib
import hmac

class PasswordManager:
    def __init__(self, path: str):
        self.path = path
        if os.path.exists(self.path):
            with open(self.path, "r") as f:
                self.pass_dict = json.load(f)
        else:
            self.pass_dict = {}

    def set_password(self, username: str, password: str):
        print(f"Password before salt {password}")
        salt = os.urandom(64).hex()
        encrypted_password = encrypt_password(salt, password)

        self.pass_dict[username] = (salt, encrypted_password)

        with open(self.path, "w") as f:
            json.dump(self.pass_dict, f)
            os.chmod(self.path, 0o600)


    def check_password(self, username: str, password: str):
        if username in self.pass_dict:
            salt, stored_password = self.pass_dict[username]

            return hmac.compare_digest(stored_password, encrypt_password(salt, password))
        return False

def encrypt_password(salt: str, password: str):
    return hashlib.pbkdf2_hmac(hash_name="sha-256", password=password.encode() ,salt=bytes.fromhex(salt), iterations=600_000).hex()