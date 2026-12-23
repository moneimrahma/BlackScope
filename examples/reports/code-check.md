# BlackScope · Private code check

Record 00000000000000000000000000000001, 2026-01-05T09:17:00Z

Private. This report says where your code may be weak.

## Summary

**Checked:** code\_check

**Result:** No problem was found that the code itself shows. BlackScope finds only a part of all weaknesses. It can miss, for example, a record that is not tied to its owner, in Supabase queries or in FastAPI with SQLAlchemy. Check yourself who may read and change each record.

**Cryptography:** 8 quantum-vulnerable, 3 outdated. Also 1 with a post-quantum name.

**Coverage:** Examined 6 of 7 files of code and settings, and 1 only in part. 1 other file left out on purpose, such as packages and pictures. Not all code and settings were read, so there may be more.

## Fix, the most serious first

No problem was found that the code itself shows. BlackScope finds only a part of all weaknesses. It can miss, for example, a record that is not tied to its owner, in Supabase queries or in FastAPI with SQLAlchemy. Check yourself who may read and change each record.

## Cryptography

### What to do, in order

Outdated cryptography comes first, then what protects secrets, then signatures.

#### Step 1: Turn off TLS versions below 1.2

Equal rank with step 2. The order among them says nothing.

**Found:** TLS 1.1 in 1 place in 1 file \(JavaScript and TypeScript\).

**Why it matters:** SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 must no longer be used, because attacks on them are known today.

**Change to:** TLS 1.3, with TLS 1.2 as the lowest version for partners that cannot do 1.3 yet. The post-quantum hybrid groups exist for TLS 1.3 only.

**Start with:** Find out who still connects with an old version. If no log shows it, write the version of each connection to a log for a while. Then set the lowest version to TLS 1.2 in a test system.

**How to check the change:** Connect with TLS 1.2 and TLS 1.3 and confirm that both work. Then connect with TLS 1.1 and confirm that it is refused. For a server, with OpenSSL: openssl s\_client -connect HOST:443 -tls1\_1 -cipher 'DEFAULT:&#64;SECLEVEL=0' must show Cipher is \(NONE\). For a client, use a test server of your own. Do the same before the change. If the connection was already refused then, this test shows nothing about your change, so also read the setting itself.

**What else must change:**

- Partners, devices and old clients that only speak the old version must be updated or will no longer connect.
- Look for the same setting in load balancers, proxies and hosting panels in front of this code.

**Do not:**

- Do not lower the security level of the library to keep an old client working.
- Do not turn off certificate checks to make a connection work.

**Library support:**

- JavaScript and TypeScript: In Node.js, set minVersion to 'TLSv1.2' or remove the option, because that is the default. Remove secureProtocol, which cannot stand next to minVersion, and maxVersion if it names an old version. This is the same in a server and a client. getProtocol\(\) of the connected socket shows what is in use.

**Places:** 1 use

- src/server.ts, line 10: TLS 1.1

Sources: rfc-6176, rfc-7568, rfc-8996, rfc-9325, rfc-10024, node-tls, listed at the end.

#### Step 2: Replace MD5, SHA-1 and older hashes

Equal rank with step 1. The order among them says nothing.

**Found:** MD5 in 2 places in 2 files \(JavaScript and TypeScript\). 1 of them in test code.

**Why it matters:** Two different inputs with the same MD5 or SHA-1 value can be made today, so these hashes cannot show that data is unchanged.

**Change to:** SHA-256. If a secret goes into the hash, for example to sign a link, use HMAC with SHA-256: with a plain hash of secret and text, somebody who does not know the secret can make a valid value for a longer text. For stored passwords a plain hash is the wrong tool: use a password hashing function such as scrypt or Argon2id.

**Start with:** For each place, write down what the hash is for: passwords, a signature with a secret, a check against tampering, a name for a cache entry, or something a protocol fixes. Change the first three first.

**How to check the change:** Run the tests that compare stored values. Search for places that still expect 32 or 40 hexadecimal characters.

**What else must change:**

- Stored values must be calculated again from the original data.
- Passwords: replace the value at the next login. Set a date after which the old values of everybody who did not log in are deleted, and those people choose a new password.
- The result is longer: 32 bytes instead of 16 for MD5 or 20 for SHA-1. Check database columns and file formats.
- Everybody who compares the value must change at the same time, or accept both for a while.
- Values already sent out, such as signed links, cannot be calculated again. Set a date after which the old value is refused. Until then the scan still reports the place that checks it.
- If a protocol or file format fixes the hash, it changes only with that protocol.

**Do not:**

- Do not cut the new value to the old length.
- Do not use SHA-256 alone for passwords, and do not use one salt for all of them.
- Do not mark a use as not for security just to silence a result.
- Do not replace AES-256 or SHA-2 because of quantum computers. They need no replacement.

**Library support:**

- JavaScript and TypeScript: In Node.js, crypto.createHash\('sha256'\). With a secret: crypto.createHmac\('sha256', secret\), compared with crypto.timingSafeEqual, which needs two values of the same length. For passwords: crypto.scrypt\(password, crypto.randomBytes\(16\), 32, \{ N: 2 \*\* 14, r: 8, p: 1 \}, callback\) with a new salt for each password. Store the salt, N, r and p with the value. Choose N as high as your server can bear. Above 2 \*\* 14 it needs more memory: maxmem: 2 \* 128 \* N \* r.

**Places:** 2 uses

- src/notes.ts, line 13: MD5
- tests/notes.test.ts, line 6: MD5

Sources: nist-sp-800-63b, nist-sha-1, rfc-2104, rfc-6149, rfc-6150, rfc-6151, rfc-7914, rfc-9106, node-crypto, listed at the end.

#### Step 3: Use a hybrid post-quantum key exchange in TLS

Equal rank with steps 4 and 5. The order among them says nothing.

**Found:** ECDH and RSA in 2 places in 1 file \(nginx\).

**Why it matters:** Somebody can record this traffic now and read it later, once a large quantum computer exists.

**Change to:** TLS 1.3 with the group X25519MLKEM768 first. It joins X25519 with ML-KEM-768. Keep X25519 and P-256 after it for partners that cannot do it yet.

**Start with:** Find out which OpenSSL, Node.js, Go or Java version runs in production. In many cases an update and the removal of a fixed list of curves is the whole change.

**How to check the change:** Connect with OpenSSL 3.5 or later: openssl s\_client -connect HOST:443 must print X25519MLKEM768 as the negotiated group. A connection with X25519 only must still work while you support older partners.

**What else must change:**

- Both sides must support the group. Until the partner does, the connection uses the classical group.
- TLS 1.3 must be allowed. TLS 1.2 cannot use these groups.
- The first message grows by about 1200 bytes and the answer by about 1100. Test through your firewalls and proxies.
- A load balancer or content network in front of this code ends the connection, so it needs the change too.

**Do not:**

- Do not drop the classical half of the hybrid without a reason. It still protects you if a flaw is found in the newer half.
- Do not use the names with Kyber768Draft00. They are obsolete.
- Do not replace AES-256 or SHA-2 because of quantum computers. They need no replacement.

**Library support:**

- nginx: With OpenSSL 3.5 or later: ssl\_ecdh\_curve "X25519MLKEM768 / X25519:prime256v1"; and TLSv1.3 in ssl\_protocols. nginx -V shows the OpenSSL version.

**Places:** 2 uses

- deploy/nginx.conf, line 5: ECDH
- deploy/nginx.conf, line 5: RSA

Sources: nist-fips-203, nist-ir-8547, rfc-10024, openssl-3.5, nginx-ssl, listed at the end.

#### Step 4: Keep the hybrid first and plan the end of the classical fallback

Equal rank with steps 3 and 5. The order among them says nothing.

**Found:** X25519 in 1 place in 1 file \(JavaScript and TypeScript\).

**Why it matters:** Connections that fall back to the classical method can be recorded now and read later, once a large quantum computer exists.

**Change to:** Nothing new is needed. The setting already offers a post-quantum hybrid, such as one with ML-KEM-768. Keep it first, and remove the classical entries beside it when your clients allow that.

**Start with:** Measure how many connections still use the classical entries, for example by logging the negotiated group or key exchange.

**How to check the change:** Connect with a current client and confirm that the hybrid is used. After the removal, confirm that a client with classical methods only is refused.

**What else must change:**

- Clients that cannot do the hybrid will no longer connect once the classical entries are gone. Tell them before.
- With TLS 1.2 an ECDSA certificate needs its curve in the list, so remove that curve only together with TLS 1.2.

**Do not:**

- Do not remove the classical entries at once. Older partners may still need them.
- Do not remove the hybrid if an old client has trouble with it. Update the client.

**Library support:**

- JavaScript and TypeScript: Leave the order as it is, with the hybrid first.

**Places:** 1 use

- src/server.ts, line 11: X25519

Sources: nist-fips-203, nist-ir-8547, rfc-10024, rfc-10042, nginx-ssl, listed at the end.

#### Step 5: Use a hybrid with ML-KEM for encryption and key agreement in your code

Equal rank with steps 3 and 4. The order among them says nothing.

**Found:** RSA in 1 place in 1 file \(JavaScript and TypeScript\).

**Why it matters:** Data that somebody copies now can be opened later, once a large quantum computer exists.

**Change to:** A ready hybrid of ML-KEM-768 and a classical algorithm from a maintained library, then AES-256 in GCM mode for the data. ML-KEM itself is final. The general format for such hybrids, HPKE with ML-KEM, was still a draft on the date checked, so store the version of the format with the data. If this code only protects a connection, use TLS 1.3 with a hybrid group in place of your own exchange.

**Start with:** Write down what is encrypted to this key and how long it must stay secret. Start with stored data that must stay secret for years.

**How to check the change:** Encrypt on one side and decrypt on the other. Change one byte and confirm that it fails. Confirm that nothing writes the old format any more and that old data can still be read until it is converted.

**What else must change:**

- Stored data: decrypt it with the old key, encrypt it again in the new way, then remove the old copies, also in backups. Copies that somebody else already took cannot be repaired.
- The protocol: ML-KEM is not a drop-in for RSA encryption or Diffie-Hellman. The receiver publishes a key, the sender gets a shared secret and a ciphertext, and sends the ciphertext along.
- Sizes: the hybrid of ML-KEM-768 and X25519 has a public key of 1216 bytes and a ciphertext of 1120. ML-KEM-768 alone has 1184 and 1088. RSA with 2048 bits has 256. Leave room for the encrypted data and the 16 bytes of its check value as well. Base64 makes everything a third longer. Check columns, headers and message limits.
- Everybody who sends to this key needs the new public key.
- The real private key: its owner makes it outside the project and decides where it is kept and who has a copy. Whoever loses it loses the data.
- If the same key also signs, make a separate key for signatures and plan that change as its own step.

**Do not:**

- Do not write your own version of an algorithm or of the step that joins two keys. Use a maintained library.
- Do not drop the classical half of the hybrid without a reason. It still protects you if a flaw is found in the newer half.
- Do not delete the old private key before all stored data is converted and checked.
- Do not replace AES-256 or SHA-2 because of quantum computers. They need no replacement.
- Do not print, copy or commit private keys while you work.

**Library support:**

- JavaScript and TypeScript: The ready hybrid is 'MLKEM768-X25519' in the Web Crypto of Node.js, from 24.22.0 and 26.10.0, still marked as in development. encapsulateBits gives a shared secret of 32 bytes for AES-256 and a ciphertext to send along. The functions are asynchronous, so the callers change too. The TypeScript types may not know them yet. If the type check fails, declare encapsulateBits and decapsulateBits for SubtleCrypto in a .d.ts file of the project, and do not turn the check off. This is not the HPKE format, so the Python package cryptography cannot open what it makes. If two languages share the data, choose a library that does HPKE in both and test it first. crypto.encapsulate with 'ml-kem-768' is ML-KEM alone, without the classical half, so it is not a replacement for the hybrid.

**Places:** 1 use

- src/notes.ts, line 9: RSA

Sources: nist-fips-203, nist-ir-8547, nist-sp-800-227, nist-sp-800-57, rfc-9936, draft-hpke-pq, node-crypto, node-webcrypto, node-24-webcrypto, listed at the end.

#### Step 6: Prepare signed tokens with ML-DSA

Equal rank with step 7. The order among them says nothing.

**Found:** RSA in 2 places in 1 file \(JavaScript and TypeScript\).

**Why it matters:** A large quantum computer could forge signed tokens, but only from the day it exists, so short-lived tokens are less urgent.

**Change to:** ML-DSA-65, with the algorithm name "ML-DSA-65" of RFC 9964. If the same party signs and checks, HMAC with SHA-256 needs no public key and no change for quantum computers. It needs its own random secret of at least 32 bytes in place of the key pair.

**Start with:** Read in the documentation of your token library whether it supports RFC 9964. If it does not, plan the change and keep the library up to date.

**How to check the change:** Make a real token with your library first. If it refuses the new name, the change is not possible yet. Then check a new token with every party that reads tokens. Confirm that a changed token and a token with another algorithm are refused.

**What else must change:**

- Everybody who checks tokens must accept the new algorithm and have the new public key before the first token is signed with it.
- Tokens already issued stay valid until they expire. Keep the old public key until then, and no longer. Meanwhile, check each kind with its own key and a list of exactly one algorithm.
- Size: the signature has 3309 bytes, more in the token. That is too large for many cookies and close to header limits. Test your proxies.

**Do not:**

- Do not let the token choose its algorithm. Accept only the one you expect.
- Do not change only the name of the algorithm. The key must fit it.
- Do not use a public key or a password as an HMAC key.
- Do not write your own version of an algorithm or of the step that joins two keys. Use a maintained library.

**Library support:**

- JavaScript and TypeScript: The algorithm name is set where the token is signed and in the list of accepted names where it is checked.

**Places:** 2 uses

- src/session.ts, line 6: RSA
- src/session.ts, line 13: RSA

Sources: nist-fips-204, nist-ir-8547, rfc-7518, rfc-9964, listed at the end.

#### Step 7: Prepare signatures with ML-DSA

Equal rank with step 6. The order among them says nothing.

**Found:** ECDSA in 1 place in 1 file \(Python\).

**Why it matters:** A large quantum computer could forge these signatures, but only from the day it exists.

**Change to:** ML-DSA-65 for most uses. SLH-DSA if larger signatures are acceptable and you want one that depends only on hash functions.

**Start with:** Find every place that checks these signatures. Teach those places to accept the old and the new kind before anybody signs with the new one.

**How to check the change:** Sign and check test data on both sides. Change one byte and confirm that it is refused. Confirm that old signatures are still accepted as long as you planned.

**What else must change:**

- Everybody who checks the signature needs the new public key and a library that knows ML-DSA.
- Signatures that must stay valid for years must be made again, or be stored with proof of when they were made.
- Sizes: ML-DSA-65 has a public key of 1952 bytes and a signature of 3309. Check columns and message limits.

**Do not:**

- Do not write your own version of an algorithm or of the step that joins two keys. Use a maintained library.
- Do not stop accepting the old kind before every signer has changed.
- Do not print, copy or commit private keys while you work.
- Do not replace AES-256 or SHA-2 because of quantum computers. They need no replacement.

**Library support:**

- Python: cryptography 48.0.0 or later: MLDSA65PrivateKey in cryptography.hazmat.primitives.asymmetric.mldsa.

**Places:** 1 use

- reports/weekly.py, line 12: ECDSA

Sources: nist-fips-204, nist-fips-205, nist-ir-8547, pyca-changes, listed at the end.

#### Step 8: Find out what these keys are for

Not ranked. Do it when it helps you with another step.

**Found:** EC in 1 place in 1 file \(Python\).

**Why it matters:** The scan sees a key or algorithm that a large quantum computer would break, but not what it is used for, and that decides how urgent it is.

**Change to:** It depends on the answer. For encryption or key exchange: a hybrid with ML-KEM-768, and it comes before all signatures. For signatures: ML-DSA-65, and first where the key must be trusted for many years.

**Start with:** Follow the key from the place shown to where it is used. Write down whether it encrypts, agrees on a key or signs, and for how long that matters.

**How to check the change:** Scan again after the code shows the use. If the scan still cannot see it, keep the answer in a findings record. Make it first with blackscope findings init and findings import, as docs/crypto-scan.md shows under Track a fix. The items there have their own IDs, which begin with F-. blackscope findings show FINDINGS\_ID ITEM names the file. Then: blackscope findings confirm FINDINGS\_ID ITEM --by NAME --reason 'what the key is for' --evidence REFERENCE

**What else must change:**

- Until you know, treat it as encryption. That is the careful choice.
- A key used for both purposes should become two keys.

**Do not:**

- Do not guess from the name of the key.
- Do not print, copy or commit private keys while you work.

**Library support:**

- Python: Look for calls that encrypt, decrypt, exchange, sign or verify with this key.

**Places:** 1 use

- reports/weekly.py, line 8: EC

Sources: nist-fips-203, nist-fips-204, nist-ir-8547, listed at the end.

### Every result

- deploy/nginx.conf, line 5, column 5: **ECDH**, quantum-vulnerable, purpose key-exchange-or-encryption. Found as ssl\_ciphers. (C-b34cd05a2a225ac0)
- deploy/nginx.conf, line 5, column 5: **RSA**, quantum-vulnerable, purpose key-exchange-or-encryption. Found as ssl\_ciphers. The same setting also allows it for signatures. (C-397182e27bfb6f7f)
- reports/weekly.py, line 8, column 12: **EC on P-256**, quantum-vulnerable, purpose unknown. Found as cryptography.hazmat.primitives.asymmetric.ec.generate\_private\_key. (C-62a419a811c745c8)
- reports/weekly.py, line 12, column 12: **ECDSA and SHA-2**, quantum-vulnerable, purpose signature. Found as cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey.sign. (C-e48fee08aae58196)
- src/notes.ts, line 9, column 53: **RSA**, quantum-vulnerable, purpose key-exchange-or-encryption. Found as crypto.publicEncrypt. (C-8a747e2d5b124702)
- src/notes.ts, line 13, column 10: **MD5**, outdated, purpose unknown. Found as crypto.createHash. The author may not mean this for security. The code does not say so. (C-e46a9a06df95ec25)
- src/server.ts, line 10, column 9: **TLS 1.1**, outdated, purpose key-exchange-or-encryption. Found as https.createServer.minVersion. (C-0c7b96735fb9a90f)
- src/server.ts, line 11, column 9: **X25519**, quantum-vulnerable, purpose key-exchange-or-encryption. Found as https.createServer.ecdhCurve. It may be a fallback for older clients. Keep the hybrid first, and remove this when clients allow it. (C-2d0cbf2417e8040b)
- src/server.ts, line 11, column 9: **X25519MLKEM768**, post-quantum, purpose key-exchange-or-encryption. Found as https.createServer.ecdhCurve. (C-3be7eb868a142ebc)
- src/session.ts, line 6, column 10: **RSA**, quantum-vulnerable, purpose signature. Found as jsonwebtoken.sign. (C-5cd80edd939362d0)
- src/session.ts, line 13, column 10: **RSA**, quantum-vulnerable, purpose signature. Found as jsonwebtoken.verify. (C-74faffa11d561f95)

### Results in test code

- tests/notes.test.ts, line 6, column 33: **MD5**, outdated, purpose unknown. Found as crypto.createHash. The author may not mean this for security. The code does not say so. (C-54f16fbc1ef9664a)

### Inventory

All cryptography that was seen, also what needs no change.

- AES: 2 uses, not a finding
- EC: 1 use, quantum-vulnerable
- ECDH: 1 use, quantum-vulnerable
- ECDSA: 1 use, quantum-vulnerable
- MD5: 2 uses, outdated
- RSA: 4 uses, quantum-vulnerable
- TLS 1.1: 1 use, outdated
- TLS 1.2: 1 use, not a finding
- TLS 1.3: 1 use, not a finding
- X25519: 1 use, quantum-vulnerable
- X25519MLKEM768: 1 use, post-quantum

### Hints

Worth a look, but not results, because no use or no algorithm was visible.

- deploy/nginx.conf, line 2: OpenSSL default groups, The result depends on the installed version.
- package.json, line 6: jsonwebtoken, a package that can do cryptography is listed

## Not read, or not judged

- Packages not checked for known weaknesses in 1 file: nothing says which exact versions are used
- 1 file left out on purpose: neither code nor known settings

- package.json: lists of packages that do not say which exact versions are used

## Limits

- Each result is an observation by BlackScope, not a confirmed vulnerability. A person has to decide.
- Nothing found does not mean that nothing is there. BlackScope knows certain frameworks and kinds of weaknesses, and it does not see how the program runs.
- Files that were skipped or read only in part can hold more.
- Test code is searched for some kinds of weaknesses only. In test files of Go and Java, for example, input that reaches a dangerous place is not looked for. The report does not list what is left out there.
- A result that is missing from a later scan is not present in that scan. That does not show that it was fixed.
- A post-quantum algorithm is listed when the code names it. Whether the installed library can use it was not tried.
- Code that calls cryptography through a library or a framework without a rule here is not seen.
- Hints are packages and imports without a visible use. They are not results.

## Sources

- nist-fips-203: NIST FIPS 203, ML-KEM. Final, August 2024, https://csrc.nist.gov/pubs/fips/203/final, checked 2026-12-22
- nist-fips-204: NIST FIPS 204, ML-DSA. Final, August 2024, https://csrc.nist.gov/pubs/fips/204/final, checked 2026-12-22
- nist-fips-205: NIST FIPS 205, SLH-DSA. Final, August 2024, https://csrc.nist.gov/pubs/fips/205/final, checked 2026-12-22
- nist-ir-8547: NIST IR 8547, transition to post-quantum standards. Final, October 2026, https://csrc.nist.gov/pubs/ir/8547/final, checked 2026-12-22
- nist-sp-800-227: NIST SP 800-227, use of key encapsulation. Final, September 2025, https://csrc.nist.gov/pubs/sp/800/227/final, checked 2026-12-22
- nist-sp-800-57: NIST SP 800-57 part 1 revision 5, key management. Final, May 2020, https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final, checked 2026-12-22
- nist-sp-800-63b: NIST SP 800-63B-4, passwords and authentication. Final, 2025, https://pages.nist.gov/800-63-4/sp800-63b.html, checked 2026-12-22
- nist-sha-1: NIST retires SHA-1. News, December 2022, https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm, checked 2026-12-22
- rfc-2104: RFC 2104, HMAC. February 1997, https://www.rfc-editor.org/rfc/rfc2104, checked 2026-12-22
- rfc-6149: RFC 6149, MD2 to historic status. March 2011, https://www.rfc-editor.org/rfc/rfc6149, checked 2026-12-22
- rfc-6150: RFC 6150, MD4 to historic status. March 2011, https://www.rfc-editor.org/rfc/rfc6150, checked 2026-12-22
- rfc-6151: RFC 6151, security of MD5. March 2011, https://www.rfc-editor.org/rfc/rfc6151, checked 2026-12-22
- rfc-6176: RFC 6176, no SSL 2.0. March 2011, https://www.rfc-editor.org/rfc/rfc6176, checked 2026-12-22
- rfc-7914: RFC 7914, scrypt. August 2016, https://www.rfc-editor.org/rfc/rfc7914, checked 2026-12-22
- rfc-7518: RFC 7518, algorithms for JSON tokens. May 2015, https://www.rfc-editor.org/rfc/rfc7518, checked 2026-12-22
- rfc-7568: RFC 7568, no SSL 3.0. June 2015, https://www.rfc-editor.org/rfc/rfc7568, checked 2026-12-22
- rfc-8996: RFC 8996, no TLS 1.0 and 1.1. March 2021, https://www.rfc-editor.org/rfc/rfc8996, checked 2026-12-22
- rfc-9106: RFC 9106, Argon2. September 2021, https://www.rfc-editor.org/rfc/rfc9106, checked 2026-12-22
- rfc-9325: RFC 9325, recommendations for TLS. November 2022, https://www.rfc-editor.org/rfc/rfc9325, checked 2026-12-22
- rfc-9936: RFC 9936, ML-KEM in CMS. Final, March 2026, https://www.rfc-editor.org/rfc/rfc9936, checked 2026-12-22
- rfc-9964: RFC 9964, ML-DSA in JOSE and COSE. Final, May 2026, https://www.rfc-editor.org/rfc/rfc9964, checked 2026-12-22
- rfc-10024: RFC 10024, ML-KEM hybrids for TLS 1.3. Final, August 2026, https://www.rfc-editor.org/rfc/rfc10024, checked 2026-12-22
- rfc-10042: RFC 10042, ML-KEM hybrids for SSH. Final, informational, August 2026, https://www.rfc-editor.org/rfc/rfc10042, checked 2026-12-22
- draft-hpke-pq: Post-quantum and hybrid algorithms for HPKE. Draft, https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/, checked 2026-12-22
- openssl-3.5: OpenSSL 3.5 release notes, https://openssl-library.org/news/openssl-3.5-notes/, checked 2026-12-22
- nginx-ssl: nginx, ngx\_http\_ssl\_module, https://nginx.org/en/docs/http/ngx_http_ssl_module.html, checked 2026-12-22
- pyca-changes: Python cryptography, changelog, https://cryptography.io/en/latest/changelog/, checked 2026-12-22
- node-crypto: Node.js, crypto, https://nodejs.org/api/crypto.html, checked 2026-12-22
- node-webcrypto: Node.js, Web Crypto, https://nodejs.org/api/webcrypto.html, checked 2026-12-22
- node-24-webcrypto: Node.js 24, Web Crypto, https://nodejs.org/docs/latest-v24.x/api/webcrypto.html, checked 2026-12-22
- node-tls: Node.js, tls, https://nodejs.org/api/tls.html, checked 2026-12-22
