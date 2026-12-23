# BlackScope · Private code check

Record 00000000000000000000000000000001, 2026-01-05T09:17:00Z

Private. This report says where your code may be weak.

## Summary

**Checked:** code\_check

**Result:** Found 2 probable weaknesses, please check them: 2 high. Found 1 problem to fix: 1 medium. 1 more point needs an answer from a person. The most serious is high.

**Cryptography:** 1 quantum-vulnerable, 1 outdated.

**Coverage:** Examined 3 of 4 files of code and settings, and 1 only in part. 1 other file was not read, for example packages or pictures. Not all code and settings were read, so there may be more.

## Probably a weakness, please check

An input seems to reach a dangerous call. BlackScope can miss a check on the way, so read each way before you change something.

### 1. High: Keep input out of the text of SQL commands

**What a stranger could do:** A stranger could read the data of all customers, change or delete it, or sign in as somebody else.

**1 place:**

**The input seems to reach this call without a check. Does something stop it that the scan did not see?**

- src/shop.ts, line 14: Input becomes part of the text of an SQL command. Severity high: A stranger can read or change the database. (W-524ac8bde46a7466)
  - src/shop.ts, line 14: Input: part of the address of the request
  - src/shop.ts, line 14: Input becomes part of the text of an SQL command

**What is wrong:** What a visitor types becomes part of the command that your app sends to the database.

**Change to:** Write the command as fixed text with placeholders, and give the values to the database library separately. Placeholders stand for values only. If a visitor chooses a column or the sort order, look it up in a fixed list in the code.

**Start with:** Where a place has a question, answer it first. That it is meant to be so is not enough. The place may stay as it is only if every part from outside is a value in a placeholder, a number or a name from a fixed list. A tool that exists to run whole commands may stay if a check on the server lets in only people who may read and change the whole database anyway. Then write the reason next to the code. If that is not so, or if nobody knows, repair it. Code that nothing uses any more can be removed instead. Mark in each command which parts come from outside. Values become placeholders, names come from a fixed list.

**How to check the change:** Search for a name with an apostrophe, such as O'Brien. It must be found and must not cause an error. Then test every sort order and filter. Test only your own copy, with made-up data. Never try this on a system of somebody else.

**node-postgres:** Put \$1, \$2 and so on into the text and the values into the second argument.

```
const { rows } = await pool.query(
  'SELECT id, title FROM notes WHERE owner_id = $1 AND title = $2',
  [user.id, title],
);

// A name of a column cannot be a placeholder. Take it from a fixed list.
const orders = { newest: 'created_at DESC', title: 'title ASC' };
const order = Object.hasOwn(orders, sort) ? orders[sort] : orders.newest;
```

**What else must change:**

- Search for the same way of building commands in the rest of the project, also in reports, exports and admin pages.
- Give the app a database user that can do only what the app needs.
- Look in the logs for signs that somebody already used it. Keep the logs before you change anything.

**Do not:**

- Do not remove or replace single characters in the input instead. Such lists always miss something.
- Do not put quotes around a placeholder. It would become plain text.
- Do not escape values by hand.

Sources: cwe-89, node-postgres, listed at the end.

### 2. High: Keep file names from input inside one folder

**What a stranger could do:** A stranger could read settings and secrets of the server, or overwrite files of the app.

**1 place:**

**The input seems to reach this call without a check. Does something stop it that the scan did not see?**

- src/shop.ts, line 21: Input chooses the path of a file. Severity high: A stranger can read or write files outside the folder. (W-8576097d7a6cc65c)
  - src/shop.ts, line 21: Input: part of the address of the request
  - src/shop.ts, line 21: Input chooses the path of a file

**What is wrong:** A visitor, or a name inside an archive, chooses which file your app opens.

**Change to:** Give files your own names, such as a random ID kept in the database. If the name must come from outside, work out the full path first and check that it is still inside the one folder that is meant for it.

**Start with:** Where a place has a question, answer it first. That it is meant to be so is not enough. The place may stay as it is only if the code checks that the full path stays inside one folder, and everybody who gets here may read every file in it and, if this place writes, replace each of them. A tool that exists to open any file may stay if a check on the server lets in only people who may read and change all files of this machine anyway. Then write the reason next to the code. If that is not so, or if nobody knows, repair it. Code that nothing uses any more can be removed instead. Decide which folder the files belong to. It must hold nothing else, above all no code and no settings.

**How to check the change:** Ask for a normal file: it must work. Ask for ../ followed by a file you made one folder higher: it must be refused. Try the same written as %2e%2e%2f and with a full path. Test only your own copy, with made-up data. Never try this on a system of somebody else.

**JavaScript and TypeScript:** Resolve the path and compare it with the folder and a separator at its end. Use the same check for every name in an archive before you write the file.

```
import path from 'node:path';

const folder = path.resolve('files');
function inside(name) {
  const file = path.resolve(folder, String(name));
  if (!file.startsWith(folder + path.sep)) throw new Error('Not allowed');
  return file;
}
```

**What else must change:**

- Links inside the folder can lead out of it. Do not let visitors create links there.
- For archives, also limit the number of files and the total size after unpacking.
- Check also who may read which file. A path inside the folder can still be a file of somebody else.
- Look in the logs for signs that somebody already used it. Keep the logs before you change anything.

**Do not:**

- Do not remove or replace single characters in the input instead. Such lists always miss something.
- Do not compare only the beginning of the path as text. The folder /data/files also begins /data/files-private.

Sources: cwe-22, node-path, listed at the end.

## Fix, the most serious first

### 1. Medium: Switch the check of certificates on again

**What a stranger could do:** Somebody in the network between could pretend to be the other side, read passwords and data and change the answers.

**1 place:**

- src/shop.ts, line 9: The check of the server certificate is switched off. Severity medium: Somebody must be between your server and the other side, for example in the same network. (W-79916ed212064870)

**What is wrong:** The app does not check that it talks to the right server.

**Change to:** Take out only the one value that switches the check off, and keep the setting around it that switches the encryption on, such as ssl or tls. If the other side uses a certificate of its own authority, give the app that certificate to trust. Then the check still works.

**Start with:** Find out why the check was switched off. Mostly it is a certificate made by yourself or an expired one.

**How to check the change:** Connect to the real service: it must work. In a test, connect to a server of your own with a certificate that the app does not know: it must be refused. Also ask a database whether the connection is encrypted. In PostgreSQL, SELECT ssl FROM pg\_stat\_ssl WHERE pid = pg\_backend\_pid\(\) must answer true.

**JavaScript and TypeScript:** Take out only rejectUnauthorized: false and NODE\_TLS\_REJECT\_UNAUTHORIZED=0. Keep the object around it, such as ssl or tls, even if it is then empty. For an authority of your own, set NODE\_EXTRA\_CA\_CERTS to its certificate file when you start Node.js. It is added to the normal ones.

```
NODE_EXTRA_CA_CERTS=/etc/app/company-ca.pem node server.js
```

**For a connection to a database:** Keep ssl, or the connection is no longer encrypted. Put the certificate of the authority of your database in place of rejectUnauthorized: false. Then look at the connection address of the database: take out sslmode and every other ssl setting there, because in node-postgres they replace this object and cancel the repair. The provider of the database offers the certificate for download. If the provider uses a well-known authority, an empty ssl: \{\} is enough. The example is for node-postgres. MySQL2 takes the same ssl, and compares the name of the server only with verifyIdentity: true. In ioredis the object is called tls.

```
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { ca: fs.readFileSync('certs/database-ca.pem', 'utf8') },
});
```

**What else must change:**

- Treat passwords and tokens that were sent this way over a foreign network as known, and replace them.
- Look for the same setting in environment variables, Docker files and scripts.

**Do not:**

- Do not take out ssl or tls as a whole, also not when the connection fails after the change. Many libraries for databases then connect without encryption and say nothing.
- Do not switch the check off only for some errors, such as the wrong name.

Sources: cwe-295, node-postgres-ssl, mysql2-ssl, ioredis, node-tls, node-cli, listed at the end.

## Only a person can answer these

BlackScope cannot tell alone whether these are right on purpose. Each can be a real weakness.

### Question 1: Check the sign-in inside every route that needs one

**Is this meant to work for people who are not signed in?**

- src/shop.ts, line 33: This route changes stored records, and no sign-in check was seen on the way there. Severity high: Other routes ask before they touch the same records. (W-d45ac8139c3b5d35)
  - src/shop.ts, line 33: The request arrives here
  - src/shop.ts, line 34: A stored record is deleted here

**What a stranger could do if this is a mistake:** A stranger who knows or guesses the address could do the same without an account.

**What is wrong:** This route or action reads or changes private data, starts a program or writes a file, and no check of who is asking was seen.

**Change to:** Check the session on the server at the start of the route or action, or in one place that all private routes pass. Hiding a button or redirecting in the page is no protection, because the address can be called directly.

**Start with:** Where a place has a question, answer it first. Does another service, such as one for payments, send messages to this address? Then it stays open for that service, but it must check the signature of every message before it does anything else. Use the library of that service and the raw body, and refuse a wrong signature with 401. That it is meant to be so is not enough. The place may stay as it is only if every visitor may really do this without an account and see everything that it sends, or if the sign-in is checked in another place that every request passes. Then write the reason next to the code. If that is not so, or if nobody knows, repair it. Code that nothing uses any more can be removed instead. Write down for each route who may use it: everybody, every signed-in person, or admins only.

**How to check the change:** Call the route without a session: the answer must be 401 or a redirect to the sign-in, and nothing may have changed. Call it with a session: it must work as before. Keep both as tests. Test only your own copy, with made-up data. Never try this on a system of somebody else.

**Express:** Write one function that checks the session, and put it in front of all private routes. The order counts: app.use must stand before the routes it protects.

```
function requireUser(req, res, next) {
  if (!req.session?.userId) return res.status(401).json({ error: 'Sign in first' });
  next();
}

app.use('/api/notes', requireUser, notesRouter);
```

**What else must change:**

- A check of who is asking is only half of it. Then check that this person may see or change this record.
- Admin routes need a check of the role as well, read from your own database or the checked session.
- Sign-in, sign-up and health checks stay open on purpose. A webhook has no sign-in, but it must check the signature of the sender. For the rest, close everything by default and open single routes.
- Look in the logs for signs that somebody already used it. Keep the logs before you change anything.

**Do not:**

- Do not trust a user ID, role or email that comes in the body, the address or a plain cookie.
- Do not close routes that must stay open, such as the sign-in itself or a webhook with its own signature.

Sources: cwe-862, express-security, express-session, listed at the end.

## Cryptography

### What to do, in order

Outdated cryptography comes first, then what protects secrets, then signatures.

#### Step 1: Turn off TLS versions below 1.2

**Found:** TLS 1.1 in 1 place in 1 file \(nginx\).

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

- nginx: ssl\_protocols TLSv1.2 TLSv1.3;

**Places:** 1 use

- deploy/nginx.conf, line 4: TLS 1.1

Sources: rfc-6176, rfc-7568, rfc-8996, rfc-9325, rfc-10024, nginx-ssl, listed at the end.

#### Step 2: Prepare signed tokens with ML-DSA

**Found:** RSA in 1 place in 1 file \(JavaScript and TypeScript\).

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

**Places:** 1 use

- src/session.ts, line 9: RSA

Sources: nist-fips-204, nist-ir-8547, rfc-7518, rfc-9964, listed at the end.

### Every result

- deploy/nginx.conf, line 4, column 5: **TLS 1.1**, outdated, purpose key-exchange-or-encryption. Found as ssl\_protocols. (C-0d079874b40edd83)
- src/session.ts, line 9, column 27: **RSA**, quantum-vulnerable, purpose signature. Found as jsonwebtoken.verify. (C-74faffa11d561f95)

### Inventory

All cryptography that was seen, also what needs no change.

- RSA: 1 use, quantum-vulnerable
- TLS 1.1: 1 use, outdated
- TLS 1.2: 1 use, not a finding
- TLS 1.3: 1 use, not a finding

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

- cwe-89: CWE-89, SQL injection, https://cwe.mitre.org/data/definitions/89.html, checked 2026-12-22
- cwe-22: CWE-22, path traversal, https://cwe.mitre.org/data/definitions/22.html, checked 2026-12-22
- cwe-862: CWE-862, missing authorization, https://cwe.mitre.org/data/definitions/862.html, checked 2026-12-22
- cwe-295: CWE-295, certificate not checked, https://cwe.mitre.org/data/definitions/295.html, checked 2026-12-22
- node-postgres: node-postgres, queries, https://node-postgres.com/features/queries, checked 2026-12-22
- node-postgres-ssl: node-postgres, SSL, https://node-postgres.com/features/ssl, checked 2026-12-22
- mysql2-ssl: MySQL2, SSL, https://sidorares.github.io/node-mysql2/docs/documentation/ssl, checked 2026-12-22
- ioredis: ioredis, https://github.com/redis/ioredis, checked 2026-12-22
- node-path: Node.js, path, https://nodejs.org/api/path.html, checked 2026-12-22
- node-tls: Node.js, tls, https://nodejs.org/api/tls.html, checked 2026-12-22
- node-cli: Node.js, command line and environment, https://nodejs.org/api/cli.html, checked 2026-12-22
- express-security: Express, security in production, https://expressjs.com/en/advanced/best-practice-security/, checked 2026-12-22
- express-session: express-session, https://github.com/expressjs/session, checked 2026-12-22
- nist-fips-204: NIST FIPS 204, ML-DSA. Final, August 2024, https://csrc.nist.gov/pubs/fips/204/final, checked 2026-12-22
- nist-ir-8547: NIST IR 8547, transition to post-quantum standards. Final, October 2026, https://csrc.nist.gov/pubs/ir/8547/final, checked 2026-12-22
- rfc-6176: RFC 6176, no SSL 2.0. March 2011, https://www.rfc-editor.org/rfc/rfc6176, checked 2026-12-22
- rfc-7518: RFC 7518, algorithms for JSON tokens. May 2015, https://www.rfc-editor.org/rfc/rfc7518, checked 2026-12-22
- rfc-7568: RFC 7568, no SSL 3.0. June 2015, https://www.rfc-editor.org/rfc/rfc7568, checked 2026-12-22
- rfc-8996: RFC 8996, no TLS 1.0 and 1.1. March 2021, https://www.rfc-editor.org/rfc/rfc8996, checked 2026-12-22
- rfc-9325: RFC 9325, recommendations for TLS. November 2022, https://www.rfc-editor.org/rfc/rfc9325, checked 2026-12-22
- rfc-9964: RFC 9964, ML-DSA in JOSE and COSE. Final, May 2026, https://www.rfc-editor.org/rfc/rfc9964, checked 2026-12-22
- rfc-10024: RFC 10024, ML-KEM hybrids for TLS 1.3. Final, August 2026, https://www.rfc-editor.org/rfc/rfc10024, checked 2026-12-22
- nginx-ssl: nginx, ngx\_http\_ssl\_module, https://nginx.org/en/docs/http/ngx_http_ssl_module.html, checked 2026-12-22
