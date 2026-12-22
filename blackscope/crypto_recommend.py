"""Recommend changes by fixed rules, with their sources.

The rules read only the fixed names in the items of a report: classes, algorithm,
purpose, parameters, language and api. Nothing here opens, runs or contacts anything.
Every rule and every line about a language cites entries of SOURCES. Each entry was
opened and read on the date in CHECKED. Check them again before that date is changed.
"""

import re
from typing import NamedTuple

from .crypto_catalog import (
    ALGORITHMS,
    CERTIFICATE,
    CURVE_BITS,
    DRAFTS,
    EXCHANGE,
    FALLBACK,
    OUTDATED,
    POST_QUANTUM,
    SIGNATURE,
    SMALLEST,
    UNKNOWN,
    VULNERABLE,
    WEAK_HASHES,
)

CHECKED = "2026-12-22"
OUTDATED_TODAY, EXCHANGE_FIRST, LONG_LIVED, OTHER_SIGNATURES, NO_RANK = range(1, 6)

CSRC = "https://csrc.nist.gov/pubs/"
RFC = "https://www.rfc-editor.org/rfc/rfc"
DRAFT = "https://datatracker.ietf.org/doc/"
# id: (title with status, address)
SOURCES = {
    "nist-fips-203": (
        "NIST FIPS 203, ML-KEM. Final, August 2024",
        CSRC + "fips/203/final",
    ),
    "nist-fips-204": (
        "NIST FIPS 204, ML-DSA. Final, August 2024",
        CSRC + "fips/204/final",
    ),
    "nist-fips-205": (
        "NIST FIPS 205, SLH-DSA. Final, August 2024",
        CSRC + "fips/205/final",
    ),
    "nist-ir-8547": (
        "NIST IR 8547, transition to post-quantum standards. Final, October 2026",
        CSRC + "ir/8547/final",
    ),
    "nist-sp-800-208": (
        "NIST SP 800-208, LMS and XMSS. Final, October 2020",
        CSRC + "sp/800/208/final",
    ),
    "nist-sp-800-227": (
        "NIST SP 800-227, use of key encapsulation. Final, September 2025",
        CSRC + "sp/800/227/final",
    ),
    "nist-sp-800-131a": (
        "NIST SP 800-131A revision 2, algorithms and key lengths. Final, March 2019",
        CSRC + "sp/800/131/a/r2/final",
    ),
    "nist-sp-800-57": (
        "NIST SP 800-57 part 1 revision 5, key management. Final, May 2020",
        CSRC + "sp/800/57/pt1/r5/final",
    ),
    "nist-sp-800-63b": (
        "NIST SP 800-63B-4, passwords and authentication. Final, 2025",
        "https://pages.nist.gov/800-63-4/sp800-63b.html",
    ),
    "nist-sha-1": (
        "NIST retires SHA-1. News, December 2022",
        "https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm",
    ),
    "rfc-2104": ("RFC 2104, HMAC. February 1997", RFC + "2104"),
    "rfc-6149": ("RFC 6149, MD2 to historic status. March 2011", RFC + "6149"),
    "rfc-6150": ("RFC 6150, MD4 to historic status. March 2011", RFC + "6150"),
    "rfc-6151": ("RFC 6151, security of MD5. March 2011", RFC + "6151"),
    "rfc-6176": ("RFC 6176, no SSL 2.0. March 2011", RFC + "6176"),
    "rfc-7914": ("RFC 7914, scrypt. August 2016", RFC + "7914"),
    "rfc-7465": ("RFC 7465, no RC4 in TLS. February 2015", RFC + "7465"),
    "rfc-7518": ("RFC 7518, algorithms for JSON tokens. May 2015", RFC + "7518"),
    "rfc-7568": ("RFC 7568, no SSL 3.0. June 2015", RFC + "7568"),
    "rfc-8996": ("RFC 8996, no TLS 1.0 and 1.1. March 2021", RFC + "8996"),
    "rfc-9106": ("RFC 9106, Argon2. September 2021", RFC + "9106"),
    "rfc-9155": (
        "RFC 9155, no MD5 and SHA-1 signatures in TLS 1.2. December 2021",
        RFC + "9155",
    ),
    "rfc-9325": ("RFC 9325, recommendations for TLS. November 2022", RFC + "9325"),
    "tls-1.3": ("RFC 9846, TLS 1.3. July 2026", RFC + "9846"),
    "rfc-9881": ("RFC 9881, ML-DSA in certificates. Final, October 2025", RFC + "9881"),
    "rfc-9909": (
        "RFC 9909, SLH-DSA in certificates. Final, 2025",
        RFC + "9909",
    ),
    "rfc-9936": ("RFC 9936, ML-KEM in CMS. Final, March 2026", RFC + "9936"),
    "rfc-9964": ("RFC 9964, ML-DSA in JOSE and COSE. Final, May 2026", RFC + "9964"),
    "rfc-10024": (
        "RFC 10024, ML-KEM hybrids for TLS 1.3. Final, August 2026",
        RFC + "10024",
    ),
    "rfc-10042": (
        "RFC 10042, ML-KEM hybrids for SSH. Final, informational, August 2026",
        RFC + "10042",
    ),
    "draft-tls-mldsa": (
        "ML-DSA in TLS 1.3. Draft, approved but not yet an RFC",
        DRAFT + "draft-ietf-tls-mldsa/",
    ),
    "draft-hpke-pq": (
        "Post-quantum and hybrid algorithms for HPKE. Draft",
        DRAFT + "draft-ietf-hpke-pq/",
    ),
    "draft-jose-hpke-pq": (
        "Post-quantum algorithms for HPKE in JSON Web Encryption. Draft",
        DRAFT + "draft-ietf-jose-hpke-pq-pqt/",
    ),
    "cabf-br": (
        "CA/Browser Forum requirements for public TLS certificates 2.3.2, December 2026",
        "https://github.com/cabforum/servercert/blob/main/docs/BR.md",
    ),
    "openssl-3.5": (
        "OpenSSL 3.5 release notes",
        "https://openssl-library.org/news/openssl-3.5-notes/",
    ),
    "openssl-conf": (
        "OpenSSL 3.5, SSL_CONF_cmd",
        "https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/",
    ),
    "openssl-genpkey": (
        "OpenSSL 3.5, openssl genpkey",
        "https://docs.openssl.org/3.5/man1/openssl-genpkey/",
    ),
    "openssh-notes": (
        "OpenSSH release notes",
        "https://www.openssh.com/releasenotes.html",
    ),
    "openssh-pq": (
        "OpenSSH, post-quantum cryptography",
        "https://www.openssh.com/pq.html",
    ),
    "openssh-config": (
        "OpenSSH, sshd_config",
        "https://man.openbsd.org/sshd_config",
    ),
    "nginx-ssl": (
        "nginx, ngx_http_ssl_module",
        "https://nginx.org/en/docs/http/ngx_http_ssl_module.html",
    ),
    "apache-ssl": (
        "Apache HTTP Server 2.4, mod_ssl",
        "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html",
    ),
    "python-ssl": ("Python, ssl", "https://docs.python.org/3/library/ssl.html"),
    "python-hashlib": (
        "Python, hashlib",
        "https://docs.python.org/3/library/hashlib.html",
    ),
    "python-hmac": ("Python, hmac", "https://docs.python.org/3/library/hmac.html"),
    "pyca-changes": (
        "Python cryptography, changelog",
        "https://cryptography.io/en/latest/changelog/",
    ),
    "pyca-hpke": (
        "Python cryptography, HPKE",
        "https://cryptography.io/en/latest/hazmat/primitives/hpke/",
    ),
    "pyca-mlkem": (
        "Python cryptography, ML-KEM",
        "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/",
    ),
    "pyca-x25519": (
        "Python cryptography, X25519",
        "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/",
    ),
    "pyca-rsa": (
        "Python cryptography, RSA",
        "https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/",
    ),
    "pyca-aead": (
        "Python cryptography, authenticated encryption",
        "https://cryptography.io/en/latest/hazmat/primitives/aead/",
    ),
    "pyca-old-ciphers": (
        "Python cryptography, decrepit ciphers",
        "https://cryptography.io/en/latest/hazmat/decrepit/ciphers/",
    ),
    "node-crypto": ("Node.js, crypto", "https://nodejs.org/api/crypto.html"),
    "node-webcrypto": ("Node.js, Web Crypto", "https://nodejs.org/api/webcrypto.html"),
    "node-24-webcrypto": (
        "Node.js 24, Web Crypto",
        "https://nodejs.org/docs/latest-v24.x/api/webcrypto.html",
    ),
    "node-tls": ("Node.js, tls", "https://nodejs.org/api/tls.html"),
    "go-1.24": ("Go 1.24 release notes, February 2025", "https://go.dev/doc/go1.24"),
    "go-1.25": ("Go 1.25 release notes", "https://go.dev/doc/go1.25"),
    "go-1.26": ("Go 1.26 release notes, February 2026", "https://go.dev/doc/go1.26"),
    "go-1.27": ("Go 1.27 release notes, August 2026", "https://go.dev/doc/go1.27"),
    "go-hpke": ("Go, crypto/hpke", "https://pkg.go.dev/crypto/hpke"),
    "go-tls": ("Go, crypto/tls", "https://pkg.go.dev/crypto/tls"),
    "go-rsa": ("Go, crypto/rsa", "https://pkg.go.dev/crypto/rsa"),
    "go-cipher": ("Go, crypto/cipher", "https://pkg.go.dev/crypto/cipher"),
    "go-sha256": ("Go, crypto/sha256", "https://pkg.go.dev/crypto/sha256"),
    "go-hmac": ("Go, crypto/hmac", "https://pkg.go.dev/crypto/hmac"),
    "jep-496": ("JEP 496, ML-KEM in JDK 24", "https://openjdk.org/jeps/496"),
    "jep-497": ("JEP 497, ML-DSA in JDK 24", "https://openjdk.org/jeps/497"),
    "jep-527": ("JEP 527, hybrid TLS 1.3 in JDK 27", "https://openjdk.org/jeps/527"),
    "jdk-25.0.5": (
        "JDK 25.0.5 release notes, October 2026",
        "https://www.oracle.com/java/technologies/javase/25-0-5-relnotes.html",
    ),
    "java-names": (
        "Java 25, standard algorithm names",
        "https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html",
    ),
}

LANGUAGES = {
    "python": "Python",
    "javascript": "JavaScript and TypeScript",
    "typescript": "JavaScript and TypeScript",
    "go": "Go",
    "java": "Java",
    "certificate": "Certificate and key files",
    "nginx": "nginx",
    "apache": "Apache",
    "openssl": "OpenSSL settings",
    "openssh": "OpenSSH",
}

OWN = "Do not write your own version of an algorithm or of the step that joins two keys. Use a maintained library."
KEEP_CLASSICAL = "Do not drop the classical half of the hybrid without a reason. It still protects you if a flaw is found in the newer half."
KEEP_AES = "Do not replace AES-256 or SHA-2 because of quantum computers. They need no replacement."
KEYS = "Do not print, copy or commit private keys while you work."
BEFORE = "Do the same before the change. If the connection was already refused then, this test shows nothing about your change, so also read the setting itself."


class Rule(NamedTuple):
    """One recommendation. languages maps a language to (text, sources)."""

    order: int
    title: str
    why: str
    replacement: str
    first_step: str
    also_change: tuple
    check: str
    avoid: tuple
    sources: tuple
    languages: dict
    other: str


# The order of this table is only a fixed way to list ties.
RULES = {
    "replace-old-tls-version": Rule(
        OUTDATED_TODAY,
        "Turn off TLS versions below 1.2",
        "SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 must no longer be used, because attacks on them are known today.",
        "TLS 1.3, with TLS 1.2 as the lowest version for partners that cannot do 1.3 yet. The post-quantum hybrid groups exist for TLS 1.3 only.",
        "Find out who still connects with an old version. If no log shows it, write the version of each connection to a log for a while. Then set the lowest version to TLS 1.2 in a test system.",
        (
            "Partners, devices and old clients that only speak the old version must be updated or will no longer connect.",
            "Look for the same setting in load balancers, proxies and hosting panels in front of this code.",
        ),
        "Connect with TLS 1.2 and TLS 1.3 and confirm that both work. Then connect with TLS 1.1 and confirm that it is refused. For a server, with OpenSSL: openssl s_client -connect HOST:443 -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' must show Cipher is (NONE). For a client, use a test server of your own. "
        + BEFORE,
        (
            "Do not lower the security level of the library to keep an old client working.",
            "Do not turn off certificate checks to make a connection work.",
        ),
        ("rfc-8996", "rfc-7568", "rfc-6176", "rfc-9325", "rfc-10024"),
        {
            "python": (
                "Set context.minimum_version = ssl.TLSVersion.TLSv1_2 on the context that the code already has, and remove maximum_version if it names an old version. A context made for one version, such as ssl.PROTOCOL_TLSv1, does not allow this and needs a new one: ssl.create_default_context(ssl.Purpose.CLIENT_AUTH) in a server, then load_cert_chain as before, and ssl.create_default_context() in a client. With the wrong one of the two, every connection fails. The new client context also checks the certificate and the host name. For an authority of your own, give it the certificate with load_verify_locations. version() of the connected socket shows what is in use.",
                ("python-ssl",),
            ),
            "javascript": (
                "In Node.js, set minVersion to 'TLSv1.2' or remove the option, because that is the default. Remove secureProtocol, which cannot stand next to minVersion, and maxVersion if it names an old version. This is the same in a server and a client. getProtocol() of the connected socket shows what is in use.",
                ("node-tls",),
            ),
            "go": (
                "Set MinVersion: tls.VersionTLS12 in tls.Config.",
                ("go-tls",),
            ),
            "java": (
                'Ask for the protocols "TLSv1.3" and "TLSv1.2" only.',
                ("java-names",),
            ),
            "nginx": ("ssl_protocols TLSv1.2 TLSv1.3;", ("nginx-ssl",)),
            "apache": ("SSLProtocol -all +TLSv1.2 +TLSv1.3", ("apache-ssl",)),
            "openssl": ("MinProtocol = TLSv1.2", ("openssl-conf",)),
        },
        "Set the lowest version to TLS 1.2 where this program chooses it.",
    ),
    "remove-suites-without-encryption": Rule(
        OUTDATED_TODAY,
        "Remove connection settings without encryption",
        "A suite with NULL does not encrypt, so everybody who can see the connection can read what is sent.",
        "The default list of a current library or server, without the names with NULL. In TLS 1.3 all ciphers are AES-GCM, AES-CCM or ChaCha20-Poly1305.",
        "Find out why the suite is in the list, for example for a test or an old device. Check whether real connections use it.",
        (
            "Treat passwords, keys and tokens that were sent over such a connection as known to others, and replace them.",
            "Partners and devices that know only this suite must be updated or will no longer connect.",
            "Look for the same setting in load balancers and proxies in front of this code.",
        ),
        "Offer only suites without encryption and confirm that the connection is refused. With OpenSSL: openssl s_client -connect HOST:443 -tls1_2 -cipher 'eNULL:@SECLEVEL=0' must end with a handshake failure. "
        + BEFORE,
        (
            "Do not keep the suite in the settings of a running system to look at its traffic.",
            "Do not lower the security level of the library to keep an old client working.",
        ),
        ("rfc-9325", "tls-1.3"),
        {
            "python": (
                "Take the names with NULL out of set_ciphers, or remove the call. Keep the context that the code already has: its default list has no such names.",
                ("python-ssl",),
            ),
            "javascript": (
                "In Node.js, remove the option ciphers. The default list leaves out suites without encryption, written as !eNULL.",
                ("node-tls",),
            ),
            "java": (
                "Take the names with _WITH_NULL_ out of the list of cipher suites, or remove the list to use the defaults of the JDK.",
                ("java-names",),
            ),
            "nginx": ("Take the names with NULL out of ssl_ciphers.", ("nginx-ssl",)),
            "apache": (
                "Take the names with NULL out of SSLCipherSuite.",
                ("apache-ssl",),
            ),
            "openssl": (
                "Take the names with NULL out of CipherString.",
                ("openssl-conf",),
            ),
        },
        "Take the names with NULL out of the list, or remove the list to use the default.",
    ),
    "remove-old-protocol-algorithm": Rule(
        OUTDATED_TODAY,
        "Remove outdated algorithms from TLS and SSH settings",
        "A connection may still agree on an algorithm whose weaknesses matter today, without any quantum computer.",
        "The default list of a current library or server, without the outdated names. In TLS 1.3 all ciphers are AES-GCM, AES-CCM or ChaCha20-Poly1305.",
        "Find out which clients still use the outdated names. If no log shows it, write the cipher of each connection to a log for a while. Then remove the names in a test system.",
        (
            "Old partners and devices that know only the outdated algorithm must be updated or will no longer connect.",
            "Look for the same setting in load balancers and proxies in front of this code.",
        ),
        "Connect with a current client and confirm that it works. Offer only the outdated algorithm and confirm that the connection is refused. "
        + BEFORE,
        (
            "Do not lower the security level of the library to keep an old client working.",
            "Do not write a longer list of your own if the default of the library is enough.",
        ),
        ("rfc-9325", "rfc-7465", "nist-sp-800-131a", "tls-1.3"),
        {
            "python": (
                "Remove set_ciphers and set_ecdh_curve to use the defaults, or take the outdated names out of the list. Keep the context that the code already has.",
                ("python-ssl",),
            ),
            "javascript": (
                "In Node.js, remove the options ciphers, dhparam and ecdhCurve to use the defaults, or take the outdated names out.",
                ("node-tls",),
            ),
            "go": (
                "Remove CipherSuites and CurvePreferences from tls.Config to use the defaults of Go.",
                ("go-tls",),
            ),
            "java": (
                "Remove the fixed lists of cipher suites and groups to use the defaults of the JDK, or take the outdated names out.",
                ("java-names",),
            ),
            "nginx": (
                "Take the outdated names out of ssl_ciphers and ssl_ecdh_curve. Without these settings nginx uses its own defaults.",
                ("nginx-ssl",),
            ),
            "apache": (
                "Take the outdated names out of SSLCipherSuite and SSLOpenSSLConfCmd.",
                ("apache-ssl",),
            ),
            "openssl": (
                "Take the outdated names out of CipherString and Groups.",
                ("openssl-conf",),
            ),
            "openssh": (
                "Take the outdated names out of Ciphers, MACs and KexAlgorithms, or remove the lines to use the defaults of OpenSSH.",
                ("openssh-config",),
            ),
        },
        "Take the outdated names out of the list, or remove the list to use the default.",
    ),
    "replace-old-cipher": Rule(
        OUTDATED_TODAY,
        "Replace outdated ciphers",
        "DES, 3DES, RC4 and other ciphers of their time have weaknesses that matter today, without any quantum computer.",
        "AES-256 in GCM mode, or ChaCha20-Poly1305. Both also notice when the data was changed.",
        "Find out whether the data is only sent or also stored. For stored data, write the code that can read the old format and write the new one before you change anything else.",
        (
            "Stored data: read it with the old cipher, encrypt it again with a new key, then remove the old copies, also in backups.",
            "The partner that reads the data must support the new cipher first.",
            "The format: a nonce of 12 bytes and a tag of 16 bytes are stored with each message, so fields may need more room. Mark each record with its format.",
        ),
        "Encrypt and decrypt test data. Change one byte of the encrypted data and confirm that decryption fails. Confirm that old records can still be read until all are converted.",
        (
            "Do not use the same nonce twice with one key.",
            "Do not use ECB mode.",
            "Do not delete the old key before all stored data is converted and checked.",
            OWN,
        ),
        ("nist-sp-800-131a", "nist-ir-8547", "rfc-7465", "pyca-old-ciphers"),
        {
            "python": (
                "cryptography.hazmat.primitives.ciphers.aead.AESGCM with AESGCM.generate_key(bit_length=256) and a new os.urandom(12) for each message.",
                ("pyca-aead",),
            ),
            "javascript": (
                "In Node.js, crypto.createCipheriv('aes-256-gcm', key, nonce) with a key from crypto.randomBytes(32) and a new crypto.randomBytes(12) for each message. Store getAuthTag() with it, and give it to setAuthTag() before you decrypt.",
                ("node-crypto",),
            ),
            "go": (
                "crypto/aes with cipher.NewGCMWithRandomNonce, from Go 1.24. It makes the nonce for you.",
                ("go-cipher",),
            ),
            "java": (
                'Cipher.getInstance("AES/GCM/NoPadding") with a new 12 byte nonce for each message.',
                ("java-names",),
            ),
        },
        "Choose AES-256 in GCM mode where this file or program chooses the cipher.",
    ),
    "replace-old-hash": Rule(
        OUTDATED_TODAY,
        "Replace MD5, SHA-1 and older hashes",
        "Two different inputs with the same MD5 or SHA-1 value can be made today, so these hashes cannot show that data is unchanged.",
        "SHA-256. If a secret goes into the hash, for example to sign a link, use HMAC with SHA-256: with a plain hash of secret and text, somebody who does not know the secret can make a valid value for a longer text. For stored passwords a plain hash is the wrong tool: use a password hashing function such as scrypt or Argon2id.",
        "For each place, write down what the hash is for: passwords, a signature with a secret, a check against tampering, a name for a cache entry, or something a protocol fixes. Change the first three first.",
        (
            "Stored values must be calculated again from the original data.",
            "Passwords: replace the value at the next login. Set a date after which the old values of everybody who did not log in are deleted, and those people choose a new password.",
            "The result is longer: 32 bytes instead of 16 for MD5 or 20 for SHA-1. Check database columns and file formats.",
            "Everybody who compares the value must change at the same time, or accept both for a while.",
            "Values already sent out, such as signed links, cannot be calculated again. Set a date after which the old value is refused. Until then the scan still reports the place that checks it.",
            "If a protocol or file format fixes the hash, it changes only with that protocol.",
        ),
        "Run the tests that compare stored values. Search for places that still expect 32 or 40 hexadecimal characters.",
        (
            "Do not cut the new value to the old length.",
            "Do not use SHA-256 alone for passwords, and do not use one salt for all of them.",
            "Do not mark a use as not for security just to silence a result.",
            KEEP_AES,
        ),
        (
            "nist-sha-1",
            "rfc-6151",
            "rfc-6150",
            "rfc-6149",
            "rfc-2104",
            "nist-sp-800-63b",
            "rfc-7914",
            "rfc-9106",
        ),
        {
            "python": (
                "hashlib.sha256(data). With a secret: hmac.new(secret, data, hashlib.sha256), compared with hmac.compare_digest. Secret, data and both compared values are bytes: compare_digest raises an error for text with characters outside ASCII. For passwords: hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1) with a new salt for each password. Store the salt, n, r and p with the value. Choose n as high as your server can bear. Above 2**14 it needs more memory: maxmem=min(2 * 128 * n * r, 2**31 - 1). If the value is truly not for security, usedforsecurity=False says so in the code.",
                ("python-hashlib", "python-hmac"),
            ),
            "javascript": (
                "In Node.js, crypto.createHash('sha256'). With a secret: crypto.createHmac('sha256', secret), compared with crypto.timingSafeEqual, which needs two values of the same length. For passwords: crypto.scrypt(password, crypto.randomBytes(16), 32, { N: 2 ** 14, r: 8, p: 1 }, callback) with a new salt for each password. Store the salt, N, r and p with the value. Choose N as high as your server can bear. Above 2 ** 14 it needs more memory: maxmem: 2 * 128 * N * r.",
                ("node-crypto",),
            ),
            "go": (
                "crypto/sha256. With a secret: hmac.New(sha256.New, secret) of crypto/hmac, compared with hmac.Equal.",
                ("go-sha256", "go-hmac"),
            ),
            "java": (
                'MessageDigest.getInstance("SHA-256"). With a secret: Mac.getInstance("HmacSHA256").',
                ("java-names",),
            ),
        },
        "Choose SHA-256 where this file or program chooses the hash.",
    ),
    "replace-old-signature-hash": Rule(
        OUTDATED_TODAY,
        "Stop signing with MD5 or SHA-1",
        "A signature over an MD5 or SHA-1 value can be moved to another document that has the same value.",
        "The same kind of signature with SHA-256. If you can move to ML-DSA at the same time, do both in one change.",
        "Find out who checks these signatures and confirm that they accept SHA-256.",
        (
            "Certificates signed with the old hash must be issued again.",
            "Documents, packages and tokens that must stay valid must be signed again.",
            "The partner that checks the signature must accept the new one first.",
        ),
        "Sign and check test data. Confirm that a signature with the old hash is refused once the change is complete.",
        (
            "Do not keep accepting old signatures without an end date.",
            OWN,
        ),
        ("nist-sp-800-131a", "nist-sha-1", "rfc-9155", "nist-fips-204"),
        {
            "python": (
                "With the cryptography package, pass hashes.SHA256() instead of hashes.SHA1() or hashes.MD5().",
                ("pyca-rsa",),
            ),
            "javascript": (
                "In Node.js, crypto.sign('sha256', data, key).",
                ("node-crypto",),
            ),
            "go": ("Pass crypto.SHA256 and a crypto/sha256 value.", ("go-sha256",)),
            "java": ('"SHA256withRSA" or "SHA256withECDSA".', ("java-names",)),
            "openssh": (
                "Use rsa-sha2-256 or rsa-sha2-512 in place of ssh-rsa. OpenSSH turned RSA signatures with SHA-1 off by default in 8.8.",
                ("openssh-notes",),
            ),
            "certificate": (
                "Ask for a new certificate that is signed with SHA-256.",
                ("nist-sha-1",),
            ),
        },
        "Choose SHA-256 for signatures where this file or program chooses the hash.",
    ),
    "replace-short-key": Rule(
        OUTDATED_TODAY,
        "Replace keys that are too short",
        "RSA, DSA and Diffie-Hellman below 2048 bits, and curves below 224 bits, are below the smallest size NIST accepts today.",
        "If the post-quantum change for the same place can be made now, make only that change. Otherwise use a classical key of about 128 bits of strength for now: 3072 bits for RSA and Diffie-Hellman, or the curve P-256.",
        "Find out where the short key is used and who holds the other side. Then create a new key next to the old one.",
        (
            "Certificates and public keys that partners have stored must be replaced.",
            "Data encrypted to the old key must be decrypted and encrypted again.",
            "Things signed with the old key that must stay valid must be signed again.",
        ),
        "Read the size of the new key with the library or with OpenSSL. Confirm that the old key is no longer accepted.",
        (
            "Do not stop here. A longer classical key does not help against a quantum computer.",
            KEYS,
            OWN,
        ),
        ("nist-sp-800-131a", "nist-sp-800-57"),
        {
            "python": (
                "With the cryptography package, key_size=3072 for RSA or ec.SECP256R1() for a curve.",
                ("pyca-rsa",),
            ),
            "javascript": (
                "In Node.js, modulusLength: 3072 for RSA or namedCurve: 'P-256'.",
                ("node-crypto",),
            ),
            "go": (
                "rsa.GenerateKey(rand.Reader, 3072) or elliptic.P256().",
                ("go-rsa",),
            ),
            "java": (
                'KeyPairGenerator with initialize(3072) for "RSA", or the curve secp256r1.',
                ("java-names",),
            ),
        },
        "Create the new key with the tool that made the old one, and choose the larger size.",
    ),
    "hybrid-key-exchange-tls": Rule(
        EXCHANGE_FIRST,
        "Use a hybrid post-quantum key exchange in TLS",
        "Somebody can record this traffic now and read it later, once a large quantum computer exists.",
        "TLS 1.3 with the group X25519MLKEM768 first. It joins X25519 with ML-KEM-768. Keep X25519 and P-256 after it for partners that cannot do it yet.",
        "Find out which OpenSSL, Node.js, Go or Java version runs in production. In many cases an update and the removal of a fixed list of curves is the whole change.",
        (
            "Both sides must support the group. Until the partner does, the connection uses the classical group.",
            "TLS 1.3 must be allowed. TLS 1.2 cannot use these groups.",
            "The first message grows by about 1200 bytes and the answer by about 1100. Test through your firewalls and proxies.",
            "A load balancer or content network in front of this code ends the connection, so it needs the change too.",
        ),
        "Connect with OpenSSL 3.5 or later: openssl s_client -connect HOST:443 must print X25519MLKEM768 as the negotiated group. A connection with X25519 only must still work while you support older partners.",
        (
            KEEP_CLASSICAL,
            "Do not use the names with Kyber768Draft00. They are obsolete.",
            KEEP_AES,
        ),
        ("nist-fips-203", "rfc-10024", "nist-ir-8547", "openssl-3.5"),
        {
            "python": (
                "Python uses the OpenSSL it was built with, shown by ssl.OPENSSL_VERSION. From OpenSSL 3.5 the hybrid is in the default, so remove set_ecdh_curve. From Python 3.15, set_groups sets a list and SSLSocket.group() shows the result.",
                ("python-ssl", "openssl-3.5"),
            ),
            "javascript": (
                "Node.js uses the OpenSSL in process.versions.openssl. From 3.5 the hybrid is in the default, so remove ecdhCurve or put X25519MLKEM768 first in it. getEphemeralKeyInfo() on the client shows the result.",
                ("node-tls", "openssl-3.5"),
            ),
            "go": (
                "From Go 1.24 the hybrid is on by default if CurvePreferences in tls.Config is not set. Remove the setting, or add tls.X25519MLKEM768 to it. From Go 1.25, ConnectionState.CurveID shows the result.",
                ("go-1.24", "go-1.25"),
            ),
            "java": (
                "On by default in JDK 27 and in JDK 25.0.5. Remove a fixed list in jdk.tls.namedGroups or setNamedGroups, or put X25519MLKEM768 first in it.",
                ("jep-527", "jdk-25.0.5"),
            ),
            "nginx": (
                'With OpenSSL 3.5 or later: ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1"; and TLSv1.3 in ssl_protocols. nginx -V shows the OpenSSL version.',
                ("nginx-ssl", "openssl-3.5"),
            ),
            "apache": (
                "With OpenSSL 3.5 or later: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1",
                ("apache-ssl", "openssl-conf", "openssl-3.5"),
            ),
            "openssl": (
                "With OpenSSL 3.5 or later: Groups = X25519MLKEM768:X25519:prime256v1, or remove the line to use the default.",
                ("openssl-conf", "openssl-3.5"),
            ),
        },
        "Update the TLS library to a version that supports X25519MLKEM768, and remove a fixed list of groups.",
    ),
    "hybrid-key-exchange-ssh": Rule(
        EXCHANGE_FIRST,
        "Use a hybrid post-quantum key exchange in SSH",
        "Somebody can record this session now and read it later, once a large quantum computer exists.",
        "The key exchange mlkem768x25519-sha256. It joins X25519 with ML-KEM-768.",
        "Run ssh -V on both sides. OpenSSH 9.9 and later support this key exchange, and 10.0 and later prefer it.",
        (
            "Client and server must both support it. Update the older side first.",
            "Programs that use another SSH library need their own update.",
        ),
        "ssh -v HOST must show mlkem768x25519-sha256 as the key exchange algorithm. OpenSSH 10.1 and later warn if a connection is not post-quantum.",
        (
            "Do not remove all classical methods before every client is updated, or you can lock yourself out. Keep one session open while you test.",
            "Do not turn off the warning with WarnWeakCrypto instead of updating the server.",
        ),
        ("nist-fips-203", "rfc-10042", "openssh-pq", "openssh-notes"),
        {
            "openssh": (
                "Remove a fixed KexAlgorithms line to use the default, or add mlkem768x25519-sha256 to it. Put it first on the client, because the order of the client decides.",
                ("openssh-pq", "openssh-config"),
            ),
        },
        "Check in the documentation of your SSH library whether it supports mlkem768x25519-sha256. If it does not, keep it up to date and ask its maintainers.",
    ),
    "hybrid-token-encryption": Rule(
        EXCHANGE_FIRST,
        "Plan the change of encrypted tokens",
        "Somebody can keep an encrypted token now and read it later, once a large quantum computer exists.",
        "Do not invent a format. The document that brings ML-KEM to JSON Web Encryption was still a draft on the date checked. Until it is final and your library supports it, send tokens only over TLS with a hybrid of X25519 and ML-KEM-768, and keep secrets out of them. If the same party encrypts and decrypts, a shared AES-256 key does the job without a public key.",
        "Write down what each encrypted token contains and how long that must stay secret. If the answer is nothing or minutes, this can wait.",
        (
            "The party that issues tokens and all parties that read them must change together.",
            "Tokens already issued stay as they are. Let them expire.",
        ),
        "Decrypt a new token with every party that reads it. Confirm that tokens with the old algorithm are refused after the last one expired.",
        (
            "Do not build your own token format with ML-KEM.",
            "Do not let the token choose its algorithm. Accept only the one you expect.",
            OWN,
        ),
        ("nist-fips-203", "draft-jose-hpke-pq", "rfc-10024", "nist-ir-8547"),
        {},
        "Follow the release notes of your token library for ML-KEM support.",
    ),
    "keep-hybrid-drop-fallback": Rule(
        EXCHANGE_FIRST,
        "Keep the hybrid first and plan the end of the classical fallback",
        "Connections that fall back to the classical method can be recorded now and read later, once a large quantum computer exists.",
        "Nothing new is needed. The setting already offers a post-quantum hybrid, such as one with ML-KEM-768. Keep it first, and remove the classical entries beside it when your clients allow that.",
        "Measure how many connections still use the classical entries, for example by logging the negotiated group or key exchange.",
        (
            "Clients that cannot do the hybrid will no longer connect once the classical entries are gone. Tell them before.",
            "With TLS 1.2 an ECDSA certificate needs its curve in the list, so remove that curve only together with TLS 1.2.",
        ),
        "Connect with a current client and confirm that the hybrid is used. After the removal, confirm that a client with classical methods only is refused.",
        (
            "Do not remove the classical entries at once. Older partners may still need them.",
            "Do not remove the hybrid if an old client has trouble with it. Update the client.",
        ),
        ("nist-fips-203", "rfc-10024", "rfc-10042", "nist-ir-8547", "nginx-ssl"),
        {},
        "Leave the order as it is, with the hybrid first.",
    ),
    "replace-own-hybrid": Rule(
        EXCHANGE_FIRST,
        "Check classical key exchange next to ML-KEM, and prefer a ready hybrid",
        "ML-KEM is used in the same file, and the scan cannot tell whether both keys are joined, and joined correctly.",
        "A ready hybrid of ML-KEM-768 and a classical algorithm from a maintained library, or TLS 1.3 with the group X25519MLKEM768 if this code only protects a connection.",
        "Find out whether the two keys are joined. If a library joins them as one ready hybrid, nothing is needed. If the classical key only reads data from before a change, remove it once all of that data is converted. If it still protects new data alone, change it.",
        (
            "Both sides must change to the ready hybrid together.",
            "Stored data that only the classical key protects must be encrypted again.",
        ),
        "Encrypt on one side and decrypt on the other. Confirm that it fails if either of the two keys is wrong.",
        (
            "Do not remove the classical half on its own. Replace the whole construction.",
            OWN,
            KEYS,
        ),
        ("nist-fips-203", "nist-sp-800-227", "rfc-10024", "draft-hpke-pq"),
        {
            "python": (
                "cryptography 48.0.0 or later: KEM.MLKEM768_X25519 in cryptography.hazmat.primitives.hpke. It follows a draft.",
                ("pyca-changes", "pyca-hpke"),
            ),
            "javascript": (
                "Node.js has 'MLKEM768-X25519' in Web Crypto from 24.22.0 and 26.10.0, still marked as in development.",
                ("node-webcrypto", "node-24-webcrypto"),
            ),
            "go": (
                "From Go 1.26, crypto/hpke with MLKEM768X25519(). It follows a draft.",
                ("go-1.26", "go-hpke"),
            ),
            "java": (
                "JDK 27 and JDK 25.0.5 have the hybrid for TLS. For your own data ask the maintainers of your library for a ready hybrid.",
                ("jep-527", "jdk-25.0.5"),
            ),
        },
        "Find the program that uses both keys and change it there.",
    ),
    "hybrid-encryption-in-code": Rule(
        EXCHANGE_FIRST,
        "Use a hybrid with ML-KEM for encryption and key agreement in your code",
        "Data that somebody copies now can be opened later, once a large quantum computer exists.",
        "A ready hybrid of ML-KEM-768 and a classical algorithm from a maintained library, then AES-256 in GCM mode for the data. ML-KEM itself is final. The general format for such hybrids, HPKE with ML-KEM, was still a draft on the date checked, so store the version of the format with the data. If this code only protects a connection, use TLS 1.3 with a hybrid group in place of your own exchange.",
        "Write down what is encrypted to this key and how long it must stay secret. Start with stored data that must stay secret for years.",
        (
            "Stored data: decrypt it with the old key, encrypt it again in the new way, then remove the old copies, also in backups. Copies that somebody else already took cannot be repaired.",
            "The protocol: ML-KEM is not a drop-in for RSA encryption or Diffie-Hellman. The receiver publishes a key, the sender gets a shared secret and a ciphertext, and sends the ciphertext along.",
            "Sizes: the hybrid of ML-KEM-768 and X25519 has a public key of 1216 bytes and a ciphertext of 1120. ML-KEM-768 alone has 1184 and 1088. RSA with 2048 bits has 256. Leave room for the encrypted data and the 16 bytes of its check value as well. Base64 makes everything a third longer. Check columns, headers and message limits.",
            "Everybody who sends to this key needs the new public key.",
            "The real private key: its owner makes it outside the project and decides where it is kept and who has a copy. Whoever loses it loses the data.",
            "If the same key also signs, make a separate key for signatures and plan that change as its own step.",
        ),
        "Encrypt on one side and decrypt on the other. Change one byte and confirm that it fails. Confirm that nothing writes the old format any more and that old data can still be read until it is converted.",
        (
            OWN,
            KEEP_CLASSICAL,
            "Do not delete the old private key before all stored data is converted and checked.",
            KEEP_AES,
            KEYS,
        ),
        (
            "nist-fips-203",
            "nist-sp-800-227",
            "nist-ir-8547",
            "nist-sp-800-57",
            "rfc-9936",
            "draft-hpke-pq",
        ),
        {
            "python": (
                "cryptography 48.0.0 or later has ML-KEM in its ready packages. The hybrid is Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM) in cryptography.hazmat.primitives.hpke. Its private key is MLKEM768X25519PrivateKey(mlkem_key, x25519_key) and cannot be saved as one. Save the two parts, each with private_bytes_raw(), and read them with MLKEM768PrivateKey.from_seed_bytes() and X25519PrivateKey.from_private_bytes(). Node.js cannot open what this makes with its Web Crypto alone. If two languages share the data, choose a library that does HPKE in both and test it first.",
                ("pyca-changes", "pyca-hpke", "pyca-mlkem", "pyca-x25519"),
            ),
            "javascript": (
                "The ready hybrid is 'MLKEM768-X25519' in the Web Crypto of Node.js, from 24.22.0 and 26.10.0, still marked as in development. encapsulateBits gives a shared secret of 32 bytes for AES-256 and a ciphertext to send along. The functions are asynchronous, so the callers change too. The TypeScript types may not know them yet. If the type check fails, declare encapsulateBits and decapsulateBits for SubtleCrypto in a .d.ts file of the project, and do not turn the check off. This is not the HPKE format, so the Python package cryptography cannot open what it makes. If two languages share the data, choose a library that does HPKE in both and test it first. crypto.encapsulate with 'ml-kem-768' is ML-KEM alone, without the classical half, so it is not a replacement for the hybrid.",
                ("node-crypto", "node-webcrypto", "node-24-webcrypto"),
            ),
            "go": (
                "From Go 1.26, crypto/hpke with MLKEM768X25519(), HKDFSHA256() and AES256GCM().",
                ("go-1.26", "go-hpke"),
            ),
            "java": (
                'JDK 24 and later have KEM.getInstance("ML-KEM") and KeyPairGenerator.getInstance("ML-KEM-768"), but no ready hybrid for your own data. Get advice from the maintainers of your library before you join two keys.',
                ("jep-496", "java-names"),
            ),
        },
        "Files alone do not change this. Find the program that encrypts to this key and change it there. For CMS messages, RFC 9936 describes ML-KEM.",
    ),
    "long-lived-signatures": Rule(
        LONG_LIVED,
        "Plan new roots, code signing and firmware keys first among signatures",
        "These keys must be trusted for many years, so they may still be in use when a large quantum computer can forge their signatures.",
        "ML-DSA-65 or ML-DSA-87 for most uses. SLH-DSA if signatures may be large and rarely made, because it depends only on hash functions. LMS or XMSS only for firmware and only if a device keeps count of every used key.",
        "List every device, program and person that trusts this key, and how each one can get a new key.",
        (
            "The new public key must reach devices while the old signature can still be trusted. This is often the slowest part.",
            "Set up the new root or signing key next to the old one, and let both sign for a while.",
            "Certificates below this root must be issued again.",
            "Sizes: ML-DSA-65 has a public key of 1952 bytes and a signature of 3309. SLH-DSA signatures have 7856 to 49856 bytes. Check boot loaders and hardware modules.",
        ),
        "Check a new signature on the oldest device or program you support. Change one byte of the signed data and confirm that it is refused.",
        (
            "Do not use LMS or XMSS without a sure way to keep their state. One reused key breaks them.",
            "Do not remove the old key before every device trusts the new one.",
            KEYS,
            OWN,
        ),
        ("nist-fips-204", "nist-fips-205", "nist-sp-800-208", "nist-ir-8547"),
        {
            "python": (
                "cryptography 48.0.0 or later has ML-DSA in its ready packages, and 49.0.0 or later signs certificates with it.",
                ("pyca-changes",),
            ),
            "javascript": (
                "Node.js with OpenSSL 3.5 has 'ml-dsa-65' from 24.6 and SLH-DSA from 24.8, with crypto.sign(null, data, key).",
                ("node-crypto",),
            ),
            "go": (
                "From Go 1.27, crypto/mldsa, also in crypto/x509.",
                ("go-1.27",),
            ),
            "java": (
                'JDK 24 and later have Signature.getInstance("ML-DSA"). JEP 497 left the signing of JAR files out, so check your version.',
                ("jep-497",),
            ),
            "certificate": (
                "OpenSSL 3.5 or later makes an ML-DSA key with openssl genpkey -algorithm ML-DSA-65. RFC 9881 describes ML-DSA in certificates.",
                ("openssl-genpkey", "rfc-9881"),
            ),
        },
        "Ask the maker of the program or device that checks this signature when it will accept ML-DSA.",
    ),
    "post-quantum-certificates": Rule(
        OTHER_SIGNATURES,
        "Prepare certificates with ML-DSA",
        "A large quantum computer could forge these signatures, but only from the day it exists, so recorded traffic is not at risk from them.",
        "ML-DSA-65 in certificates of your own authority. For public websites wait: the rules for public TLS certificates allowed only RSA and ECDSA keys on the date checked. SLH-DSA is an alternative if larger signatures are acceptable.",
        "Make a list of certificates: who issued each, who checks it and when it ends. Automate the renewal, so that a later change is a setting.",
        (
            "The authority above must also sign with a post-quantum algorithm, or the chain is only as strong as its classical part.",
            "Everybody who checks the certificate needs a library that knows ML-DSA. Its use in TLS 1.3 was approved but not yet published as an RFC on the date checked.",
            "Sizes: ML-DSA-65 has a public key of 1952 bytes and a signature of 3309, for every certificate in the chain.",
        ),
        "Check the new chain with every client you support, in a test system. Confirm that the old certificate still works for the others.",
        (
            "Do not start here. The key exchange comes first, because recorded traffic can be read later.",
            "Do not replace a public certificate with one that browsers refuse.",
            KEYS,
        ),
        (
            "nist-fips-204",
            "nist-fips-205",
            "rfc-9881",
            "rfc-9909",
            "draft-tls-mldsa",
            "cabf-br",
            "nist-ir-8547",
        ),
        {
            "python": (
                "cryptography 49.0.0 or later signs and reads certificates with ML-DSA.",
                ("pyca-changes",),
            ),
            "go": (
                "From Go 1.27, crypto/x509 and crypto/tls support ML-DSA.",
                ("go-1.27",),
            ),
            "java": (
                "JDK 24 and later have ML-DSA. JEP 497 left TLS out, so check your version before you plan for it.",
                ("jep-497",),
            ),
            "certificate": (
                "OpenSSL 3.5 or later: openssl genpkey -algorithm ML-DSA-65, then request the certificate from your own authority as before.",
                ("openssl-genpkey", "rfc-9881"),
            ),
        },
        "Nothing to change in this file yet. The change comes with the next certificate.",
    ),
    "post-quantum-tokens": Rule(
        OTHER_SIGNATURES,
        "Prepare signed tokens with ML-DSA",
        "A large quantum computer could forge signed tokens, but only from the day it exists, so short-lived tokens are less urgent.",
        'ML-DSA-65, with the algorithm name "ML-DSA-65" of RFC 9964. If the same party signs and checks, HMAC with SHA-256 needs no public key and no change for quantum computers. It needs its own random secret of at least 32 bytes in place of the key pair.',
        "Read in the documentation of your token library whether it supports RFC 9964. If it does not, plan the change and keep the library up to date.",
        (
            "Everybody who checks tokens must accept the new algorithm and have the new public key before the first token is signed with it.",
            "Tokens already issued stay valid until they expire. Keep the old public key until then, and no longer. Meanwhile, check each kind with its own key and a list of exactly one algorithm.",
            "Size: the signature has 3309 bytes, more in the token. That is too large for many cookies and close to header limits. Test your proxies.",
        ),
        "Make a real token with your library first. If it refuses the new name, the change is not possible yet. Then check a new token with every party that reads tokens. Confirm that a changed token and a token with another algorithm are refused.",
        (
            "Do not let the token choose its algorithm. Accept only the one you expect.",
            "Do not change only the name of the algorithm. The key must fit it.",
            "Do not use a public key or a password as an HMAC key.",
            OWN,
        ),
        ("nist-fips-204", "rfc-9964", "rfc-7518", "nist-ir-8547"),
        {},
        "The algorithm name is set where the token is signed and in the list of accepted names where it is checked.",
    ),
    "post-quantum-ssh-keys": Rule(
        OTHER_SIGNATURES,
        "Prepare SSH keys with ML-DSA",
        "A large quantum computer could forge these signatures, but only from the day it exists, so recorded sessions are not at risk from them.",
        "The hybrid key type ssh-mldsa44-ed25519, which joins ML-DSA-44 with Ed25519. OpenSSH has it on by default from 10.6.",
        "Change the key exchange first. Then run ssh -V on both sides to see which can use the new key type.",
        (
            "Add the new public key to authorized_keys next to the old one. Clients must learn a new host key.",
            "Hosted services and devices may not accept the new type yet.",
        ),
        "Log in with only the new key while another session stays open. Then remove the old key.",
        (
            "Do not remove the old key before you have logged in with the new one.",
            KEYS,
        ),
        ("nist-fips-204", "openssh-notes", "openssh-pq"),
        {
            "openssh": (
                "ssh-keygen -t mldsa44-ed25519 makes a key, from OpenSSH 10.6 on both sides.",
                ("openssh-notes",),
            ),
        },
        "Check in the documentation of your SSH library whether it supports ssh-mldsa44-ed25519.",
    ),
    "post-quantum-signatures": Rule(
        OTHER_SIGNATURES,
        "Prepare signatures with ML-DSA",
        "A large quantum computer could forge these signatures, but only from the day it exists.",
        "ML-DSA-65 for most uses. SLH-DSA if larger signatures are acceptable and you want one that depends only on hash functions.",
        "Find every place that checks these signatures. Teach those places to accept the old and the new kind before anybody signs with the new one.",
        (
            "Everybody who checks the signature needs the new public key and a library that knows ML-DSA.",
            "Signatures that must stay valid for years must be made again, or be stored with proof of when they were made.",
            "Sizes: ML-DSA-65 has a public key of 1952 bytes and a signature of 3309. Check columns and message limits.",
        ),
        "Sign and check test data on both sides. Change one byte and confirm that it is refused. Confirm that old signatures are still accepted as long as you planned.",
        (
            OWN,
            "Do not stop accepting the old kind before every signer has changed.",
            KEYS,
            KEEP_AES,
        ),
        ("nist-fips-204", "nist-fips-205", "nist-ir-8547"),
        {
            "python": (
                "cryptography 48.0.0 or later: MLDSA65PrivateKey in cryptography.hazmat.primitives.asymmetric.mldsa.",
                ("pyca-changes",),
            ),
            "javascript": (
                "Node.js 24.6 or later with OpenSSL 3.5: a key of type 'ml-dsa-65' and crypto.sign(null, data, key).",
                ("node-crypto",),
            ),
            "go": ("From Go 1.27, crypto/mldsa with MLDSA65().", ("go-1.27",)),
            "java": (
                'JDK 24 and later: KeyPairGenerator.getInstance("ML-DSA-65") and Signature.getInstance("ML-DSA").',
                ("jep-497", "java-names"),
            ),
        },
        "Files alone do not change this. Find the program that signs with this key and change it there.",
    ),
    "find-out-purpose": Rule(
        NO_RANK,
        "Find out what these keys are for",
        "The scan sees a key or algorithm that a large quantum computer would break, but not what it is used for, and that decides how urgent it is.",
        "It depends on the answer. For encryption or key exchange: a hybrid with ML-KEM-768, and it comes before all signatures. For signatures: ML-DSA-65, and first where the key must be trusted for many years.",
        "Follow the key from the place shown to where it is used. Write down whether it encrypts, agrees on a key or signs, and for how long that matters.",
        (
            "Until you know, treat it as encryption. That is the careful choice.",
            "A key used for both purposes should become two keys.",
        ),
        "Scan again after the code shows the use. If the scan still cannot see it, keep the answer in a findings record. Make it first with blackscope findings init and findings import, as docs/crypto-scan.md shows under Track a fix. The items there have their own IDs, which begin with F-. blackscope findings show FINDINGS_ID ITEM names the file. Then: blackscope findings confirm FINDINGS_ID ITEM --by NAME --reason 'what the key is for' --evidence REFERENCE",
        (
            "Do not guess from the name of the key.",
            KEYS,
        ),
        ("nist-fips-203", "nist-fips-204", "nist-ir-8547"),
        {
            "certificate": (
                "A key file does not show its use. Search the code and the server settings for the name of the file, and see what the program that reads it does with the key.",
                ("nist-ir-8547",),
            ),
        },
        "Look for calls that encrypt, decrypt, exchange, sign or verify with this key.",
    ),
    "find-out-algorithm": Rule(
        NO_RANK,
        "Find out which algorithm runs here",
        "The algorithm is chosen outside the place shown, so the scan cannot say whether it needs a change.",
        "None yet. First find the value. Then compare it with the other recommendations and the inventory of this report.",
        "Follow the variable or setting to its source and list every value it can have, also in production settings.",
        (
            "If a user or a message can choose the algorithm, limit the choice to a short list in the code.",
        ),
        "Write the algorithm as a fixed name or a short list in the code and scan again.",
        (
            "Do not treat this as fine. The algorithm was not examined.",
            "Do not print keys or data while you look for the value.",
        ),
        ("nist-ir-8547",),
        {},
        "Look at default values, settings files and environment variables that this program reads.",
    ),
    "move-from-draft-algorithm": Rule(
        NO_RANK,
        "Move from a draft algorithm to the final standard",
        "Kyber, Dilithium and SPHINCS+ are the versions from before the standards, and they do not work together with the final ones.",
        "ML-KEM in place of Kyber, ML-DSA in place of Dilithium, and SLH-DSA in place of SPHINCS+. Keep the parameter level, for example ML-KEM-768 for Kyber768.",
        "Read which version of the library is in use and whether a newer one has the final algorithm under its new name.",
        (
            "Both sides must change together, because the final version does not understand the draft.",
            "Keys must be created again. Data encrypted with the draft version must be encrypted again.",
        ),
        "Test against another program that uses the final standard, not only against yourself.",
        (
            "Do not only rename the algorithm in the code.",
            KEEP_CLASSICAL,
        ),
        ("nist-fips-203", "nist-fips-204", "nist-fips-205", "rfc-10024", "jep-496"),
        {
            "go": (
                "crypto/mlkem from Go 1.24. Go 1.24 removed the draft X25519Kyber768Draft00.",
                ("go-1.24",),
            ),
            "javascript": (
                "In Node.js with OpenSSL 3.5, 'ml-kem-768' and 'ml-dsa-65'.",
                ("node-crypto",),
            ),
            "python": (
                "cryptography 48.0.0 or later has ML-KEM and ML-DSA.",
                ("pyca-changes",),
            ),
            "java": (
                "JDK 24 and later have ML-KEM and ML-DSA.",
                ("jep-496", "jep-497"),
            ),
        },
        "In TLS use X25519MLKEM768. RFC 10024 made the draft names with Kyber obsolete.",
    ),
    "prefer-standard-ssh-hybrid": Rule(
        NO_RANK,
        "Prefer the SSH hybrid with a NIST standard",
        "sntrup761x25519 already protects against recording now and reading later, but its post-quantum half is not a NIST standard.",
        "The key exchange mlkem768x25519-sha256 first, which joins X25519 with ML-KEM-768. sntrup761x25519-sha512 can stay as the second choice.",
        "Run ssh -V on both sides. OpenSSH 9.9 and later support it, and 10.0 and later prefer it.",
        ("Client and server must both support it.",),
        "ssh -v HOST must show mlkem768x25519-sha256 as the key exchange algorithm.",
        ("Do not go back to a classical method in between.",),
        ("nist-fips-203", "rfc-10042", "openssh-pq"),
        {
            "openssh": (
                "Remove a fixed KexAlgorithms line to use the default, or add mlkem768x25519-sha256 to it. Put it first on the client, because the order of the client decides.",
                ("openssh-pq", "openssh-config"),
            ),
        },
        "Check in the documentation of your SSH library whether it supports mlkem768x25519-sha256.",
    ),
}

VERSIONS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
CIPHERS = tuple(
    name
    for name, (classes, _) in ALGORITHMS.items()
    if classes == (OUTDATED,) and name not in (*VERSIONS, *WEAK_HASHES)
)
# How the analyzers name what they found. agessh encrypts files and is not a protocol.
SSH = re.compile(r"(?i)(?<!age)ssh|paramiko|jsch")
TOKEN = re.compile(r"(?i)jw[taesk]|jose|jsonwebtoken")
TLS = re.compile(
    r"(?i:(?<![a-z])(?:ssl|tls|https|http2|undici))|Tls\b|^Diffie-Hellman parameters$"
)


def _protocol(item):
    """Whether the item belongs to SSH or TLS, or None."""
    if item["language"] == "openssh" or SSH.search(item["api"]):
        return "ssh"
    if item["language"] in ("nginx", "apache", "openssl") or TLS.search(item["api"]):
        return "tls"
    return None


def _outdated(item):
    """What is weak today. Empty if the item does not show the reason."""
    algorithm, parameters = item["algorithm"], item["parameters"]
    signs = item["purpose"] in (SIGNATURE, CERTIFICATE)
    protocol = _protocol(item) and not signs
    if algorithm in VERSIONS:
        return ["replace-old-tls-version"]
    if algorithm == "NULL cipher":
        return ["remove-suites-without-encryption"]
    if algorithm in CIPHERS:
        return ["remove-old-protocol-algorithm" if protocol else "replace-old-cipher"]
    if algorithm in WEAK_HASHES:
        if protocol:
            return ["remove-old-protocol-algorithm"]
        return ["replace-old-signature-hash" if signs else "replace-old-hash"]
    found = []
    if parameters.get("signature_hash") in WEAK_HASHES:
        found.append("replace-old-signature-hash")
    bits = parameters.get("key_bits")
    short = bits is not None and bits < SMALLEST.get(algorithm, 0)
    if short or CURVE_BITS.get(parameters.get("curve"), 256) < 224:
        setting = protocol and item["language"] != "certificate"
        choice = setting and item["purpose"] == EXCHANGE
        found.append("remove-old-protocol-algorithm" if choice else "replace-short-key")
    return found


def _vulnerable(item):
    """The one step for the quantum part, or the question that comes before it."""
    only = ALGORITHMS.get(item["algorithm"], ((), None))[1]
    purpose, api = item["purpose"], item["api"]
    fits = only is None or purpose == only
    if only == SIGNATURE and purpose == CERTIFICATE:
        fits = True
    if purpose == UNKNOWN or not fits:
        return "find-out-purpose"
    ssh, tls = _protocol(item) == "ssh", _protocol(item) == "tls"
    if purpose == EXCHANGE:
        if ssh:
            return "hybrid-key-exchange-ssh"
        if TOKEN.search(api):
            return "hybrid-token-encryption"
        if tls:
            return "hybrid-key-exchange-tls"
        return "hybrid-encryption-in-code"
    if item["parameters"].get("long_lived"):
        return "long-lived-signatures"
    if ssh:
        return "post-quantum-ssh-keys"
    if TOKEN.search(api):
        return "post-quantum-tokens"
    if purpose == CERTIFICATE or tls:
        return "post-quantum-certificates"
    return "post-quantum-signatures"


STEPS_BESIDE_HYBRID = ("hybrid-key-exchange-tls", "hybrid-key-exchange-ssh")


def _setting(item):
    return item["path"], item["line"], item["column"], item["api"]


def _beside(items):
    """Where a post-quantum key exchange is in use: its setting, and ML-KEM's file."""
    result = set()
    for item in items:
        if POST_QUANTUM in item["classes"] and item["purpose"] == EXCHANGE:
            result.add(_setting(item))
            if item["algorithm"] == "ML-KEM":
                result.add(item["path"])
    return result


def choose(item, beside=frozenset()):
    """The rules for one item, most urgent first. Empty for a final standard.

    beside holds the settings that offer a hybrid and the files that use ML-KEM.
    """
    classes = item["classes"]
    found = []
    if OUTDATED in classes:
        found += _outdated(item) or ["find-out-algorithm"]
    if VULNERABLE in classes:
        step = _vulnerable(item)
        fallback = item["note"] == FALLBACK or _setting(item) in beside
        if step in STEPS_BESIDE_HYBRID and fallback:
            step = "keep-hybrid-drop-fallback"
        elif step == "hybrid-encryption-in-code" and item["path"] in beside:
            step = "replace-own-hybrid"
        found.append(step)
    if item["algorithm"] in DRAFTS:
        found.append("move-from-draft-algorithm")
    if item["algorithm"].startswith("sntrup761x25519"):
        found.append("prefer-standard-ssh-hybrid")
    if UNKNOWN in classes:
        found.append("find-out-algorithm")
    return list(dict.fromkeys(found))


def _list(words):
    *first, last = words
    return f"{', '.join(first)} and {last}" if first else last


def _places(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def _found(items):
    names = dict.fromkeys(
        "an algorithm that is not visible"
        if i["algorithm"] == UNKNOWN
        else i["algorithm"]
        for i in items
    )
    languages = dict.fromkeys(LANGUAGES[i["language"]] for i in items)
    files = len({i["path"] for i in items})
    text = (
        f"{_list(sorted(names))} in {_places(len(items), 'place')}"
        f" in {_places(files, 'file')} ({_list(sorted(languages))})."
    )
    tests = sum(i["test_code"] for i in items)
    if tests == len(items):
        text += " All of them are in test code."
    elif tests:
        text += f" {tests} of them in test code."
    return text[0].upper() + text[1:] if text.startswith("an ") else text


def recommend(items):
    """Return (recommendations, sources) for the items of a report.

    items is the items list of a report without the field recommendations. The result
    is sorted by order. Entries of the same order are ties. sources holds only what the
    recommendations cite.
    """
    groups = {name: [] for name in RULES}
    beside = _beside(items)
    for item in items:
        for name in choose(item, beside):
            groups[name].append(item)
    groups = {name: found for name, found in groups.items() if found}
    result, cited = [], set()
    for name in sorted(groups, key=lambda n: RULES[n].order):
        rule, found = RULES[name], groups[name]
        libraries, sources = {}, set(rule.sources)
        for language in LANGUAGES:
            if any(item["language"] == language for item in found):
                text, extra = rule.languages.get(
                    "javascript" if language == "typescript" else language,
                    (rule.other, ()),
                )
                libraries[f"{LANGUAGES[language]}: {text}"] = None
                sources.update(extra)
        cited |= sources
        result.append(
            {
                "id": name,
                "order": rule.order,
                "tied_with": [
                    other
                    for other in groups
                    if other != name and RULES[other].order == rule.order
                ],
                "title": rule.title,
                "found": _found(found),
                "why": rule.why,
                "replacement": rule.replacement,
                "first_step": rule.first_step,
                "also_change": list(rule.also_change),
                "check": rule.check,
                "avoid": list(rule.avoid),
                "libraries": list(libraries),
                "sources": [s for s in SOURCES if s in sources],
                "items": [item["id"] for item in found],
            }
        )
    return result, [
        {"id": name, "title": title, "url": url, "checked": CHECKED}
        for name, (title, url) in SOURCES.items()
        if name in cited
    ]
