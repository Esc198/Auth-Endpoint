import json
import os

import hashlib
import hmac


import pyotp

class PasswordManager:
    def __init__(self, path: str):
        self.path = path
        if os.path.exists(self.path):
            with open(self.path, "r") as f:
                self.pass_dict = json.load(f)
        else:
            self.pass_dict = {}
    #
    # def set_password(self, username: str, password: str):
    #     salt = os.urandom(64).hex()
    #     encrypted_password = encrypt_password(salt, password)
    #
    #     self.pass_dict[username] = (salt, encrypted_password)
    #
    #     with open(self.path, "w") as f:
    #         json.dump(self.pass_dict, f)
    #         os.chmod(self.path, 0o600)

    def register(self, username: str, password: str):
        salt = os.urandom(64).hex()
        encrypted_password = encrypt_password(salt, password)

        totp_secret = pyotp.random_base32()


        self.pass_dict[username] = (salt, encrypted_password, totp_secret)

        with open(self.path, "w") as f:
            json.dump(self.pass_dict, f)
            os.chmod(self.path, 0o600)


        return totp_secret
    # def check_password(self, username: str, password: str):
    #     if username in self.pass_dict:
    #         salt, stored_password = self.pass_dict[username]
    #
    #         return hmac.compare_digest(stored_password, encrypt_password(salt, password))
    #     return False


    def check_credentials(self, username: str, password: str, totp_code: str):
        if username in self.pass_dict:
            salt, stored_password, totp_secret = self.pass_dict[username]

            return hmac.compare_digest(stored_password, encrypt_password(salt, password)) and pyotp.TOTP(totp_secret).verify(totp_code)
        return False





def encrypt_password(salt: str, password: str):
    return hashlib.pbkdf2_hmac(hash_name="sha-256", password=password.encode() ,salt=bytes.fromhex(salt), iterations=600_000).hex()