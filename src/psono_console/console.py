import binascii
import json
import os
import socket
from typing import Any, Optional

import nacl.encoding
import nacl.secret
import nacl.signing
import requests
from dotenv import load_dotenv
from nacl.public import Box, PrivateKey, PublicKey


class PsonoConsole:

    api_key_id: str
    api_key_private_key: str
    api_key_secret_key: str
    server_url: str
    server_public_key: str
    server_signature: str
    SSL_VERIFY: bool

    def __init__(
        self,
        api_key_id: Optional[str] = None,
        api_key_private_key: Optional[str] = None,
        api_key_secret_key: Optional[str] = None,
        server_url: Optional[str] = None,
        server_public_key: Optional[str] = None,
        server_signature: Optional[str] = None,
        SSL_VERIFY: Optional[bool] = None,
    ) -> None:
        if api_key_id is None:
            api_key_id = os.environ.get("API_KEY_ID")
        if api_key_private_key is None:
            api_key_private_key = os.environ.get("API_KEY_PRIVATE_KEY")
        if api_key_secret_key is None:
            api_key_secret_key = os.environ.get("API_KEY_SECRET_KEY")
        if server_url is None:
            server_url = os.environ.get("SERVER_URL")
        if server_public_key is None:
            server_public_key = os.environ.get("SERVER_PUBLIC_KEY")
        if server_signature is None:
            server_signature = os.environ.get("SERVER_SIGNATURE")
        if SSL_VERIFY is None:
            ssl_verify_env = os.environ.get("SSL_VERIFY")
            if ssl_verify_env is not None:
                SSL_VERIFY = ssl_verify_env.lower() in ("true", "1", "yes")
            else:
                SSL_VERIFY = None

        if not all(
            [
                api_key_id,
                api_key_private_key,
                api_key_secret_key,
                server_url,
                server_public_key,
                server_signature,
            ]
        ):
            raise ValueError("Missing required environment variables. All must be non-None.")

        # All variables are guaranteed to be str here
        self.api_key_id = str(api_key_id)
        self.api_key_private_key = str(api_key_private_key)
        self.api_key_secret_key = str(api_key_secret_key)
        self.server_url = str(server_url)
        self.server_public_key = str(server_public_key)
        self.server_signature = str(server_signature)
        self.SSL_VERIFY = bool(SSL_VERIFY)

    def get_device_description(self) -> str:
        """
        This info is later shown in the "Open sessions" overview in the client.
        Should be something so the user knows where this session is coming from.

        :return:
        :rtype:
        """
        return "Console Client " + socket.gethostname()

    def generate_client_login_info(self) -> tuple[str, dict[str, str]]:
        """
        Generates and signs the login info
        Returns a tuple of the session private key and the login info

        :return:
        :rtype:
        """

        box = PrivateKey.generate()
        session_private_key = box.encode(encoder=nacl.encoding.HexEncoder).decode()
        session_public_key = box.public_key.encode(encoder=nacl.encoding.HexEncoder).decode()

        info = {
            "api_key_id": self.api_key_id,
            "session_public_key": session_public_key,
            "device_description": self.get_device_description(),
        }

        info_json = json.dumps(info)
        signing_box = nacl.signing.SigningKey(
            binascii.unhexlify(self.api_key_private_key), encoder=nacl.encoding.HexEncoder
        )
        signed = signing_box.sign(info_json.encode())
        signature = binascii.hexlify(signed.signature)
        return session_private_key, {
            "info": info_json,
            "signature": signature.decode(),
        }

    def decrypt_server_login_info(
        self,
        login_info_hex: str,
        login_info_nonce_hex: str,
        session_public_key: str,
        session_private_key: str,
    ) -> dict[str, Any]:
        """
        Takes the login info and nonce together with the session public and private key.
        Will decrypt the login info and interpret it as json and return the json parsed object.
        :param login_info:
        :type login_info:
        :param login_info_nonce:
        :type login_info_nonce:
        :param session_public_key:
        :type session_public_key:
        :param session_private_key:
        :type session_private_key:

        :return:
        :rtype: dict[str, any]
        """

        crypto_box = Box(
            PrivateKey(binascii.unhexlify(session_private_key), encoder=nacl.encoding.HexEncoder),
            PublicKey(binascii.unhexlify(session_public_key), encoder=nacl.encoding.HexEncoder),
        )

        login_info = binascii.unhexlify(login_info_hex)
        login_info_nonce = binascii.unhexlify(login_info_nonce_hex)

        decrypted = crypto_box.decrypt(login_info, login_info_nonce).decode()
        result: dict[str, Any] = json.loads(decrypted)
        return result

    def verify_signature(self, login_info: dict, login_info_signature: str) -> None:
        """
        Takes the login info and the provided signature and will validate it
        with the help of server_signature.

        Will raise an exception if it does not match.

        :param login_info:
        :type login_info:
        :param login_info_signature:
        :type login_info_signature:

        :return:
        :rtype:
        """
        verify_key = nacl.signing.VerifyKey(binascii.unhexlify(login_info_signature))
        verify_key.verify(json.dumps(login_info).encode(), binascii.unhexlify(login_info_signature))

    def decrypt_symmetric(self, text_hex: str, nonce_hex: str, secret: bytes) -> bytes:
        """
        Decryts an encrypted text with nonce with the given secret

        :param text_hex:
        :type text_hex:
        :param nonce_hex:
        :type nonce_hex:
        :param secret:
        :type secret:
        :return:
        :rtype:
        """
        text: bytes = binascii.unhexlify(text_hex)
        nonce: bytes = binascii.unhexlify(nonce_hex)
        secret_box: nacl.secret.SecretBox = nacl.secret.SecretBox(secret)
        result: bytes = secret_box.decrypt(text, nonce)
        return result

    def decrypt_with_api_secret_key(self, secret_hex: str, secret_nonce_hex: str) -> bytes:
        """
        take anything that is encrypted with the api keys secret and decrypts it. e.g.
        the users secret and private key

        :param secret_hex:
        :type secret_hex:
        :param secret_nonce_hex:
        :type secret_nonce_hex:

        :return:
        :rtype:
        """
        return self.decrypt_symmetric(
            secret_hex, secret_nonce_hex, binascii.unhexlify(self.api_key_secret_key)
        )

    def api_request(
        self,
        method: str,
        endpoint: str,
        data: Optional[str] = None,
        token: Optional[str] = None,
        session_secret_key: Optional[str] = None,
    ) -> dict:
        """
        API Request helper that will also automatically decrypt the content if a session secret
        was provided.
        Will return the decrypted content.

        :param method:
        :type method:
        :param endpoint:
        :type endpoint:
        :param data:
        :type data:
        :param token:
        :type token:
        :param session_secret_key:
        :type session_secret_key:

        :return:
        :rtype:
        """

        result: dict[str, Any]

        if token:
            headers = {"content-type": "application/json", "authorization": "Token " + token}
        else:
            headers = {"content-type": "application/json"}

        r = requests.request(
            method, self.server_url + endpoint, data=data, headers=headers, verify=self.SSL_VERIFY
        )

        if not session_secret_key:
            result = r.json()
            return result
        else:
            encrypted_content = r.json()
            decrypted_content = self.decrypt_symmetric(
                encrypted_content["text"],
                encrypted_content["nonce"],
                binascii.unhexlify(session_secret_key),
            )
            result = json.loads(decrypted_content)
            return result

    def api_login(self, client_login_info: dict) -> dict:
        """
        API Request: Sends the actual login

        :param client_login_info:
        :type client_login_info:

        :return:
        :rtype:
        """

        method = "POST"
        endpoint = "/api-key/login/"
        data = json.dumps(client_login_info)

        return self.api_request(method, endpoint, data)

    def api_read_datastores(self, token: str, session_secret_key: str) -> dict:
        """
        Reads all datastores

        :param token:
        :type token:
        :param session_secret_key:
        :type session_secret_key:
        :return:
        :rtype:
        """

        method = "GET"
        endpoint = "/datastore/"

        return self.api_request(
            method, endpoint, token=token, session_secret_key=session_secret_key
        )

    def api_read_datastore(self, token: str, session_secret_key: str, datastore_id: str) -> dict:
        """
        Reads the content of a specific datastore

        :param token:
        :type token:
        :param session_secret_key:
        :type session_secret_key:
        :param datastore_id:
        :type datastore_id:
        :return:
        :rtype:
        """

        method = "GET"
        endpoint = "/datastore/" + datastore_id + "/"

        return self.api_request(
            method, endpoint, token=token, session_secret_key=session_secret_key
        )

    def main(self) -> None:
        # 1. Generate the login info including the private key for PFS
        session_private_key, client_login_info = self.generate_client_login_info()

        # 2. Send the login request and handle eventual exceptions, problems and so on ...
        json_response = self.api_login(client_login_info)

        # 3. Verify the signature in order to proof that we are really communicating with the server
        # (or someone who is in the posession of the servers private key :D)
        self.verify_signature(json_response["login_info"], json_response["login_info_signature"])

        # 4. Decrypt the actual login info with the token and session_secret_key for
        # the transport encryption
        decrypted_sever_login_info = self.decrypt_server_login_info(
            json_response["login_info"],
            json_response["login_info_nonce"],
            json_response["server_session_public_key"],
            session_private_key,
        )

        token = decrypted_sever_login_info["token"]  # Token that we have to send always as header
        session_secret_key = decrypted_sever_login_info[
            "session_secret_key"
        ]  # symmetric secret for the transport encryption

        if decrypted_sever_login_info["api_key_restrict_to_secrets"]:
            print("api key is restricted. it should only be used to read specific secrets")
            return

        # if the api key is unrestricted then the request will also return the encrypted secret
        # and private key
        # of the user, symmetric encrypted with the api secret key
        # user_private_key = self.decrypt_with_api_secret_key(
        #     decrypted_sever_login_info['user']['private_key'],
        #     decrypted_sever_login_info['user']['private_key_nonce']
        # ) # The user's private key

        user_secret_key = self.decrypt_with_api_secret_key(
            decrypted_sever_login_info["user"]["secret_key"],
            decrypted_sever_login_info["user"]["secret_key_nonce"],
        )  # The user's secret key

        # 5. Now we can start actual reading the datastore and secrets e.g. to read the datastore:
        content = self.api_read_datastores(token, session_secret_key)

        # 6. Read content of all password datastores
        for datastore in content["datastores"]:
            if datastore["type"] != "password":
                continue
            datastore_read_result = self.api_read_datastore(
                token, session_secret_key, datastore["id"]
            )
            datastore_secret = self.decrypt_symmetric(
                datastore_read_result["secret_key"],
                datastore_read_result["secret_key_nonce"],
                user_secret_key,
            )
            datastore_content = self.decrypt_symmetric(
                datastore_read_result["data"], datastore_read_result["data_nonce"], datastore_secret
            )

            print(datastore_content)

        # 7. Read content of all shares recursive

        # 8. Read a secret


if __name__ == "__main__":
    load_dotenv()  # Load environment variables from .env file
    console = PsonoConsole()
    console.main()
