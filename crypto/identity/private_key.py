from binascii import hexlify
from hashlib import sha256

from coincurve import PrivateKey as PvtKey


class PrivateKey(object):

    def __init__(self, private_key):
        """TODO: Implement this function"""
        if isinstance(private_key, bytes):
            self._private_key = PvtKey(private_key)
        elif isinstance(private_key, str):
            self._private_key = PvtKey(bytes.fromhex(private_key))
        else:
            raise ValueError("Private key must be bytes or hex string")

    def sign(self, message):
        """Sign a message with this private key object

        Args:
            message (bytes): bytes data you want to sign

        Returns:
            str: signature of the signed message
        """
        signature = self._private_key.sign(message)
        return hexlify(signature).decode('utf-8')

    def to_hex(self):
        """Returns a private key in hex format

        Returns:
            str: private key in hex format
        """
        return hexlify(self._private_key.secret).decode('utf-8')

    @classmethod
    def from_passphrase(cls, passphrase):
        """Create PrivateKey object from a given passphrase

        Args:
            passphrase (str):

        Returns:
            PrivateKey: Private key object
        """
        passphrase_bytes = passphrase.encode('utf-8')
        private_key_bytes = sha256(passphrase_bytes).digest()
        return cls(private_key_bytes)

    @classmethod
    def from_hex(cls, private_key):
        """Create PrivateKey object from a given hex private key

        Args:
            private_key (str):

        Returns:
            PrivateKey: Private key object
        """
        return cls(private_key)
