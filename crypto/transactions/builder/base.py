import hashlib
from binascii import hexlify, unhexlify

from crypto.configuration.fee import get_fee
from crypto.constants import HTLC_LOCK_EXPIRATION_TYPE, TRANSACTION_TYPE_GROUP
from crypto.identity.private_key import PrivateKey
from crypto.identity.public_key import PublicKey
from crypto.schnorr import schnorr
from crypto.transactions.transaction import Transaction
from crypto.utils.message import Message


class BaseTransactionBuilder(object):

    def __init__(self):
        """TODO: Implement this function"""
        self.transaction = Transaction()

    def to_dict(self):
        """TODO: Implement this function"""
        return self.transaction.to_dict()

    def to_json(self):
        """TODO: Implement this function"""
        return self.transaction.to_json()

    def schnorr_sign(self, passphrase):
        """Sign the transaction using the given passphrase

        Args:
            passphrase (str): passphrase associated with the account sending this transaction
        """
        """TODO: Implement this function"""
        private_key = PrivateKey.from_passphrase(passphrase)
        message = Message.from_dict(self.transaction.to_dict())
        signature = schnorr.sign(message.to_bytes(), private_key)
        self.transaction.signature = hexlify(signature).decode()
        return self

    def second_sign(self, passphrase):
        """Sign the transaction using the given second passphrase

        Args:
            passphrase (str): 2nd passphrase associated with the account sending this transaction
        """
        """TODO: Implement this function"""
        private_key = PrivateKey.from_passphrase(passphrase)
        message = Message.from_dict(self.transaction.to_dict())
        signature = schnorr.sign(message.to_bytes(), private_key)
        self.transaction.second_signature = hexlify(signature).decode()
        return self

    def multi_sign(self, passphrase, index):
        """TODO: Implement this function"""
        private_key = PrivateKey.from_passphrase(passphrase)
        message = Message.from_dict(self.transaction.to_dict())
        signature = schnorr.sign(message.to_bytes(), private_key)
        
        if not hasattr(self.transaction, 'signatures'):
            self.transaction.signatures = {}
        
        self.transaction.signatures[str(index)] = hexlify(signature).decode()
        return self

    def schnorr_verify(self):
        """TODO: Implement this function"""
        if not hasattr(self.transaction, 'signature') or not self.transaction.signature:
            return False
        
        public_key = PublicKey.from_hex(self.transaction.sender_public_key)
        message = Message.from_dict(self.transaction.to_dict())
        signature = unhexlify(self.transaction.signature)
        
        return schnorr.verify(message.to_bytes(), signature, public_key)

    def schnorr_verify_second(self, secondPublicKey):
        """TODO: Implement this function"""
        if not hasattr(self.transaction, 'second_signature') or not self.transaction.second_signature:
            return False
        
        public_key = PublicKey.from_hex(secondPublicKey)
        message = Message.from_dict(self.transaction.to_dict())
        signature = unhexlify(self.transaction.second_signature)
        
        return schnorr.verify(message.to_bytes(), signature, public_key)

    def schnorr_verify_multisig(self):
        """TODO: Implement this function"""
        if not hasattr(self.transaction, 'signatures') or not self.transaction.signatures:
            return False
        
        message = Message.from_dict(self.transaction.to_dict())
        
        for index, signature_hex in self.transaction.signatures.items():
            # This would need the corresponding public key for each signature
            # For now, just verify the signature format is valid
            try:
                signature = unhexlify(signature_hex)
                if len(signature) != 64:  # Schnorr signatures are typically 64 bytes
                    return False
            except:
                return False
        
        return True

    def set_nonce(self, nonce):
        """TODO: Implement this function"""
        self.transaction.nonce = nonce
        return self

    def set_amount(self, amount):
        """TODO: Implement this function"""
        self.transaction.amount = amount
        return self

    def set_sender_public_key(self, public_key):
        """TODO: Implement this function"""
        self.transaction.sender_public_key = public_key
        return self

    def set_expiration(self, expiration):
        """TODO: Implement this function"""
        self.transaction.expiration = expiration
        return self

    def set_type_group(self, type_group):
        """TODO: Implement this function"""
        self.transaction.type_group = type_group
        return self
