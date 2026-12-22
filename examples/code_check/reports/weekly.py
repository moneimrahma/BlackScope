"""Send the weekly numbers to the fictional accountant, signed."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def sign(key, report):
    return key.sign(report, ec.ECDSA(hashes.SHA256()))
