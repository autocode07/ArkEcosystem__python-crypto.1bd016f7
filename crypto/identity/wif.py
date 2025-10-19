import hashlib

from base58 import b58encode_check

from binary.unsigned_integer.writer import write_bit8

from crypto.configuration.network import get_network


def wif_from_passphrase(passphrase, network_wif=None):
    """Get wif from passphrase

    Args:
        passphrase (bytes):
        network_wif (int, optional):

    Returns:
        string: wif
    """
    """TODO: Implement this function"""
    pass
