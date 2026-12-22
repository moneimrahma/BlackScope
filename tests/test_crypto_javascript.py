"""The code scan on fictional JavaScript and TypeScript files."""

import random
import textwrap
import time
import unittest

from blackscope import crypto_javascript, crypto_scan
from blackscope.crypto_javascript_reader import Reader
from blackscope.crypto_javascript_tokens import Tokens

SHORT = {"quantum-vulnerable": "Q", "outdated": "O", "post-quantum": "P"}


def scan(code, path="src/app.ts"):
    if isinstance(code, str):
        code = textwrap.dedent(code).strip("\n").encode()
    return crypto_scan.examine(path, code)


def shown(entry):
    marks = "".join(SHORT.get(name, "?") for name in entry["classes"])
    return f"{entry['line']} {entry['algorithm']} {marks} {entry['purpose']}"


# Each case: what it shows, the code, and the results as
# "line algorithm classes purpose". Q: quantum-vulnerable, O: outdated,
# P: post-quantum, ?: unknown. No list means that nothing may be found.
FOUND = (
    (
        "a hash by its name",
        """
        import crypto from "node:crypto";
        crypto.createHash("md5").update("fictional").digest("hex");
        """,
        "2 MD5 O unknown",
    ),
    (
        "every way to load a module",
        """
        import { createHash as make } from "crypto";
        import * as all from "node:crypto";
        const { createHash: other, webcrypto } = require("crypto");
        const later = await import("node:crypto");
        make("sha1"); all.createHash("sha1"); other("sha1");
        later.createHash("sha1");
        webcrypto.subtle.digest("SHA-1", data);
        import old = require("crypto");
        old.createHash("md5");
        import("crypto").then((c) => c.createHash("md4"));
        """,
        *["5 SHA-1 O unknown"] * 3,
        "6 SHA-1 O unknown",
        "7 SHA-1 O unknown",
        "9 MD5 O unknown",
        "10 MD4 O unknown",
    ),
    (
        "code that a compiler wrote",
        """
        const crypto_1 = __importDefault(require("crypto"));
        const crypto_2 = require("crypto");
        crypto_1.default.createHash("md5");
        (0, crypto_2.createHash)("sha1");
        """,
        "3 MD5 O unknown",
        "4 SHA-1 O unknown",
    ),
    (
        "require made from the address of the module",
        """
        import { createRequire } from "node:module";
        const require = createRequire(import.meta.url);
        const { createHash } = require("crypto");
        createHash("md5");
        """,
        "4 MD5 O unknown",
    ),
    (
        "names that arrive through constants, tables, enums and text",
        """
        import { createHash, createCipheriv } from "crypto";
        const NAME = "sha" + 1;
        enum Old { Fast = "md5" }
        const settings = { hash: { name: "MD4" } } as const;
        createHash(NAME);
        createHash(Old.Fast);
        createHash(settings.hash.name.toLowerCase());
        createHash(`md${5}`); createHash("\\x73ha\\u0031");
        createCipheriv(`des-ede3-${"cbc"}`, key, iv);
        """,
        "5 SHA-1 O unknown",
        "6 MD5 O unknown",
        "7 MD4 O unknown",
        "8 MD5 O unknown",
        "8 SHA-1 O unknown",
        "9 3DES O key-exchange-or-encryption",
    ),
    (
        "either of two names",
        """
        import { createHash } from "crypto";
        createHash(old ? "md5" : "sha256");
        let name;
        if (old) { name = "sha1"; } else { name = "sha512"; }
        createHash(name);
        """,
        "2 MD5 O unknown",
        "5 SHA-1 O unknown",
    ),
    (
        "a wrapper is reported at the call that names the algorithm",
        """
        import { createHash } from "crypto";
        const digest = (name: string, data: Buffer) => createHash(name).update(data);
        class Store {
          sum(name: string) { return createHash(name); }
          load() { return this.sum("sha1"); }
        }
        digest("md5", data);
        digest("sha256", data);
        """,
        "5 SHA-1 O unknown",
        "7 MD5 O unknown",
    ),
    (
        "a class member does not hide an import of the same name",
        """
        import { createHash } from "crypto";
        export class Store {
          private readonly name = "md5";
          static OLD = "sha1";
          #inner = "md4";
          createHash(data: string): string { return createHash(this.name).update(data); }
          old() { createHash(Store.OLD); createHash(this.#inner); }
        }
        """,
        "6 MD5 O unknown",
        "7 SHA-1 O unknown",
        "7 MD4 O unknown",
    ),
    (
        "lists and loops",
        """
        import { createHash } from "crypto";
        for (const name of ["md5", "sha512"]) createHash(name);
        ["sha1", "sha384"].forEach((name) => createHash(name));
        """,
        "2 MD5 O unknown",
        "3 SHA-1 O unknown",
    ),
    (
        "names that are not in the file",
        """
        import { createHash, createCipheriv, generateKeyPairSync } from "crypto";
        import { ALGORITHM } from "./settings";
        createHash(ALGORITHM);
        createHash(process.env.HASH || "sha256");
        createCipheriv(options.cipher, key, iv);
        generateKeyPairSync(kind, {});
        const TABLE = { a: "md5", b: "sha256" };
        createHash(TABLE[choice]);
        const names = new Map([["a", "sha1"], ["b", "sha256"]]);
        createHash(names.get(choice)); createHash(names.get("a"));
        """,
        "10 unknown ? unknown",
        "10 SHA-1 O unknown",
        "3 unknown ? unknown",
        "4 unknown ? unknown",
        "5 unknown ? key-exchange-or-encryption",
        "6 unknown ? unknown",
        "8 unknown ? unknown",
    ),
    (
        "keys of node:crypto and what they are for",
        """
        import * as c from "crypto";
        const rsa = c.generateKeyPairSync("rsa", { modulusLength: 1024 });
        c.publicEncrypt({ key: rsa.publicKey, oaepHash: "sha1" }, data);
        const { privateKey } = c.generateKeyPairSync("ec", { namedCurve: "P-256" });
        c.sign("sha256", data, privateKey);
        c.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        c.generateKeyPair("ed25519", {}, (error, publicKey, privateKey) => {
          c.sign(null, data, privateKey);
        });
        c.generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
        c.generateKeyPairSync("x25519");
        c.createECDH("secp384r1").generateKeys();
        c.getDiffieHellman("modp5");
        c.createDiffieHellman(2048);
        """,
        "2 RSA QO key-exchange-or-encryption",
        "4 ECDSA Q signature",
        "6 EC Q unknown",
        "7 Ed25519 Q signature",
        "10 DSA Q signature",
        "11 X25519 Q key-exchange-or-encryption",
        "12 ECDH Q key-exchange-or-encryption",
        "13 DH QO key-exchange-or-encryption",
        "14 DH Q key-exchange-or-encryption",
    ),
    (
        "signatures whose key is or is not in the file",
        """
        import * as c from "crypto";
        c.createSign("RSA-SHA1").update(data).sign(pem);
        c.createSign("SHA256").update(data).sign(pem);
        const { privateKey } = c.generateKeyPairSync("rsa", { modulusLength: 3072 });
        const signer = c.createSign("SHA256");
        signer.update(data);
        signer.sign(privateKey);
        c.sign("sha1", data, privateKey);
        c.verify("sha256", data, { key, padding: c.constants.RSA_PKCS1_PSS_PADDING }, s);
        const loaded = c.createPrivateKey(readFileSync("rsa-key.pem"));
        c.sign("sha256", data, loaded);
        c.privateDecrypt(loaded, data);
        c.diffieHellman({ privateKey: mine, publicKey: theirs });
        """,
        "2 RSA QO signature",
        "3 unknown ? signature",
        "4 RSA Q signature",
        "8 SHA-1 O signature",
        "9 RSA Q signature",
        "11 unknown ? signature",
        "12 RSA Q key-exchange-or-encryption",
        "13 unknown ? key-exchange-or-encryption",
    ),
    (
        "ciphers",
        """
        const { createCipheriv, createDecipheriv } = require("crypto");
        createCipheriv("des-ede3-cbc", key, iv);
        createDecipheriv("rc4", key, null);
        createCipheriv("bf-cbc", key, iv);
        """,
        "2 3DES O key-exchange-or-encryption",
        "3 RC4 O key-exchange-or-encryption",
        "4 Blowfish O key-exchange-or-encryption",
    ),
    (
        "Web Crypto",
        """
        const { subtle } = globalThis.crypto;
        await subtle.digest({ name: "SHA-1" }, data);
        const pair = await window.crypto.subtle.generateKey(
          { name: "RSA-OAEP", modulusLength: 2048, hash: "SHA-256" }, true, ["encrypt"]);
        await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pair.publicKey, data);
        await crypto.subtle.importKey("spki", bytes, { name: "ECDSA", namedCurve: "P-256" });
        await subtle.sign({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, given, data);
        await subtle.deriveBits({ name: "X25519", public: theirs }, mine, 256);
        await subtle.sign(algorithm, given, data);
        async function sum(api: SubtleCrypto) { return api.digest("SHA-1", data); }
        """,
        "2 SHA-1 O unknown",
        "3 RSA Q key-exchange-or-encryption",
        "6 ECDSA Q signature",
        "7 RSA QO signature",
        "8 X25519 Q key-exchange-or-encryption",
        "9 unknown ? signature",
        "10 SHA-1 O unknown",
    ),
    (
        "TLS settings",
        """
        import https from "https";
        import tls from "node:tls";
        const shared = { minVersion: "TLSv1" };
        https.createServer({ ...shared, key, cert });
        new https.Agent({ secureProtocol: "TLSv1_1_method" });
        tls.connect({ port: 1, ciphers: ["DES-CBC3-SHA", "!RC4"].join(":") });
        tls.connect({ ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256" });
        tls.createServer({ ecdhCurve: "P-256" });
        tls.DEFAULT_MAX_VERSION = "TLSv1.1";
        """,
        "3 TLS 1.0 O key-exchange-or-encryption",
        "5 TLS 1.1 O key-exchange-or-encryption",
        "6 3DES O key-exchange-or-encryption",
        "6 RSA Q key-exchange-or-encryption",
        "7 ECDH Q key-exchange-or-encryption",
        "7 ECDSA Q signature",
        "8 ECDH Q key-exchange-or-encryption",
        "9 TLS 1.1 O key-exchange-or-encryption",
    ),
    (
        "jsonwebtoken",
        """
        import jwt, { verify } from "jsonwebtoken";
        const options = { algorithm: "RS256" as const, expiresIn: "1h" };
        jwt.sign(claims, key, options);
        verify(token, key, { algorithms: ["ES256", "HS256"] });
        jwt.verify(token, key);
        jwt.sign(claims, key, given);
        """,
        "3 RSA Q signature",
        "4 ECDSA Q signature",
        "5 unknown ? signature",
        "6 unknown ? signature",
    ),
    (
        "jose",
        """
        import * as jose from "jose";
        await new jose.SignJWT(claims)
          .setProtectedHeader({ alg: "PS256" })
          .setIssuedAt()
          .sign(key);
        await jose.jwtVerify(token, key, { algorithms: ["EdDSA"] });
        const pair = await jose.generateKeyPair("RSA-OAEP", { modulusLength: 1024 });
        await jose.importPKCS8(pem, "ES384");
        await jose.jwtDecrypt(token, key, { keyManagementAlgorithms: ["ECDH-ES"] });
        await jose.jwtVerify(token, jose.createRemoteJWKSet(address));
        """,
        "2 RSA Q signature",
        "6 EdDSA Q signature",
        "7 RSA QO key-exchange-or-encryption",
        "8 ECDSA Q signature",
        "9 ECDH Q key-exchange-or-encryption",
        "10 unknown ? signature",
    ),
    (
        "tokens in a web framework",
        """
        import { JwtModule, JwtService } from "@nestjs/jwt";
        import { PassportStrategy } from "@nestjs/passport";
        import { Strategy } from "passport-jwt";
        import { sign } from "hono/jwt";
        @Module({ imports: [JwtModule.register({ signOptions: { algorithm: "RS512" } })] })
        export class AuthModule {}
        @Injectable()
        export class JwtStrategy extends PassportStrategy(Strategy, "jwt") {
          constructor(private readonly tokens: JwtService) {
            super({ secretOrKey: key, algorithms: ["ES256"] });
          }
          issue(claims: Claims) { return this.tokens.sign(claims, { algorithm: "PS256" }); }
        }
        await sign(claims, key, "EdDSA");
        """,
        "5 RSA Q signature",
        "10 ECDSA Q signature",
        "12 RSA Q signature",
        "14 EdDSA Q signature",
    ),
    (
        "node-forge",
        """
        const forge = require("node-forge");
        const keys = forge.pki.rsa.generateKeyPair({ bits: 1024 });
        const encrypted = keys.publicKey.encrypt(data, "RSA-OAEP", {
          md: forge.md.sha1.create(),
        });
        const certificate = forge.pki.createCertificate();
        certificate.sign(caKey, forge.md.sha256.create());
        certificate.sign(caKey);
        forge.cipher.createCipher("3DES-CBC", key);
        forge.md.md5.create().update(data);
        """,
        "2 RSA QO key-exchange-or-encryption",
        "7 RSA Q certificate",
        "8 RSA QO certificate",
        "9 3DES O key-exchange-or-encryption",
        "10 MD5 O unknown",
    ),
    (
        "elliptic, tweetnacl and libsodium",
        """
        import { ec as EC, eddsa } from "elliptic";
        import nacl from "tweetnacl";
        import sodium from "libsodium-wrappers";
        const curve = new EC("secp256k1");
        curve.genKeyPair().sign(hash);
        new EC("p256").keyFromPrivate(key).derive(point);
        new eddsa("ed25519");
        nacl.box.keyPair();
        nacl.sign.detached(message, key);
        sodium.crypto_box_seal(message, key);
        sodium.crypto_sign_detached(message, key);
        """,
        "4 ECDSA Q signature",
        "6 ECDH Q key-exchange-or-encryption",
        "7 Ed25519 Q signature",
        "8 X25519 Q key-exchange-or-encryption",
        "9 Ed25519 Q signature",
        "10 X25519 Q key-exchange-or-encryption",
        "11 Ed25519 Q signature",
    ),
    (
        "noble",
        """
        import { secp256k1, schnorr } from "@noble/curves/secp256k1.js";
        import { p256 } from "@noble/curves/nist.js";
        import { x25519 } from "@noble/curves/ed25519";
        import * as ed from "@noble/ed25519";
        import { sha1 } from "@noble/hashes/legacy.js";
        secp256k1.sign(hash, key);
        p256.getSharedSecret(key, theirs);
        x25519.getSharedSecret(key, theirs);
        await ed.signAsync(message, key);
        sha1(message);
        """,
        "6 ECDSA Q signature",
        "7 ECDH Q key-exchange-or-encryption",
        "8 X25519 Q key-exchange-or-encryption",
        "9 Ed25519 Q signature",
        "10 SHA-1 O unknown",
    ),
    (
        "crypto-js and packages with one hash function",
        """
        import CryptoJS from "crypto-js";
        import SHA1 from "crypto-js/sha1";
        import md5 from "md5";
        import objectHash from "object-hash";
        CryptoJS.MD5(message);
        SHA1(message);
        CryptoJS.TripleDES.encrypt(message, key);
        md5(message);
        names.map(md5);
        objectHash(value);
        objectHash(value, { algorithm: "md5" });
        """,
        "5 MD5 O unknown",
        "6 SHA-1 O unknown",
        "7 3DES O key-exchange-or-encryption",
        "8 MD5 O unknown",
        "9 MD5 O unknown",
        "10 SHA-1 O unknown",
        "11 MD5 O unknown",
    ),
    (
        "RSA packages, certificates and OpenPGP",
        """
        const NodeRSA = require("node-rsa");
        const selfsigned = require("selfsigned");
        const openpgp = require("openpgp");
        const { KJUR, KEYUTIL } = require("jsrsasign");
        const key = new NodeRSA({ b: 512 });
        key.encrypt(data);
        selfsigned.generate(names, { keySize: 2048, algorithm: "sha256" });
        openpgp.generateKey({ type: "rsa", rsaBits: 4096, userIDs });
        KEYUTIL.generateKeypair("EC", "secp256r1");
        new KJUR.crypto.Signature({ alg: "SHA1withRSA" });
        """,
        "5 RSA QO key-exchange-or-encryption",
        "7 RSA Q certificate",
        "8 RSA Q unknown",
        "9 EC Q unknown",
        "10 RSA QO signature",
    ),
    (
        "TLS settings inside the options of other packages, and SSH",
        """
        import { Pool } from "pg";
        import Fastify from "fastify";
        import fastifyJwt from "@fastify/jwt";
        import { Client } from "ssh2";
        new Pool({ ssl: { minVersion: "TLSv1" } });
        const app = Fastify({ https: { key, cert, maxVersion: "TLSv1.1" } });
        app.register(fastifyJwt, { secret, sign: { algorithm: "RS256" } });
        const client = new Client();
        const kex = ["diffie-hellman-group1-sha1", "curve25519-sha256"];
        client.on("ready", go).connect({ algorithms: {
          kex,
          serverHostKey: ["ssh-rsa"],
          cipher: ["3des-cbc", "aes128-ctr"],
        } });
        """,
        "5 TLS 1.0 O key-exchange-or-encryption",
        "6 TLS 1.1 O key-exchange-or-encryption",
        "7 RSA Q signature",
        "11 DH QO key-exchange-or-encryption",
        "11 X25519 Q key-exchange-or-encryption",
        "12 RSA QO signature",
        "13 3DES O key-exchange-or-encryption",
    ),
    (
        "a var in an inner block belongs to the whole function",
        """
        const c = require("crypto");
        { var name = "md5"; }
        c.createHash(name);
        function run(algorithm) {
          if (ready) { var lib = require("crypto"), algorithm = algorithm || "sha1"; }
          for (var other of ["md4"]) go();
          lib.createHash(other);
        }
        { let hidden = "md5"; }
        c.createHash(hidden);
        if (ready) { var late; late = require("crypto"); }
        late.createHash("sha1");
        """,
        "3 MD5 O unknown",
        "7 MD4 O unknown",
        "10 unknown ? unknown",
        "12 SHA-1 O unknown",
    ),
    (
        "Object.assign changes its target",
        """
        const tls = require("tls"), https = require("https");
        const options = {}, same = options;
        Object.assign(options, { minVersion: "TLSv1" }, { ciphers: "RC4-SHA" });
        tls.connect(same);
        Object.assign(https.globalAgent.options, { maxVersion: "TLSv1.1" });
        const names = {};
        Object.assign(names, { hash: "md5" });
        require("crypto").createHash(names.hash);
        """,
        "8 MD5 O unknown",
        "3 TLS 1.0 O key-exchange-or-encryption",
        "3 RC4 O key-exchange-or-encryption",
        "3 RSA Q key-exchange-or-encryption",
        "5 TLS 1.1 O key-exchange-or-encryption",
    ),
    (
        "a TLS setting counts on any object",
        """
        import type { SecureContextOptions } from "tls";
        export function harden(options: SecureContextOptions) { options.minVersion = "TLSv1"; }
        export const agent = { secureProtocol: "TLSv1_1_method", port: 443 };
        settings.ciphers = "ECDHE-RSA-DES-CBC3-SHA";
        this.options.ecdhCurve = "P-256:X448";
        connect({ maxVersion: "TLSv1.1" });
        """,
        "2 TLS 1.0 O key-exchange-or-encryption",
        "3 TLS 1.1 O key-exchange-or-encryption",
        "4 3DES O key-exchange-or-encryption",
        "4 ECDH Q key-exchange-or-encryption",
        "4 RSA Q signature",
        "5 ECDH Q key-exchange-or-encryption",
        "5 X448 Q key-exchange-or-encryption",
        "6 TLS 1.1 O key-exchange-or-encryption",
    ),
    (
        "a declared type says what a value is",
        """
        import * as crypto from "crypto";
        import { type JwtService } from "@nestjs/jwt";
        import NodeRSA from "node-rsa";
        import forge from "node-forge";
        class Tokens {
          private key?: NodeRSA;
          constructor(private readonly jwt: JwtService, private readonly old: forge.pki.rsa.PrivateKey) {}
          issue(claims: Claims) { return this.jwt.sign(claims, { algorithm: "RS256" }); }
          seal(text: string) { return this.key.encrypt(text); }
          open(text: string) { return this.old.decrypt(text); }
        }
        const share = (mine: crypto.ECDH | undefined) => mine?.computeSecret(theirs);
        const signature = (given as crypto.Sign).sign(key);
        function check(key: crypto.KeyObject, api: SubtleCrypto) {
          crypto.verify("sha256", data, key, signature);
          return api.sign({ name: "ECDSA", hash: "SHA-256" }, other, data);
        }
        function load(): NodeRSA { return cache.get("a"); }
        load().sign(text);
        const read = (): crypto.ECDH => cache.get("b");
        read().computeSecret(theirs);
        const either = (one: NodeRSA | crypto.ECDH | null) => one.sign(text) || one.computeSecret(theirs);
        const several = (keys: NodeRSA[], one: string | NodeRSA) => one.encrypt(keys);
        """,
        "8 RSA Q signature",
        "9 RSA Q key-exchange-or-encryption",
        "10 RSA Q key-exchange-or-encryption",
        "12 ECDH Q key-exchange-or-encryption",
        "13 unknown ? signature",
        "15 unknown ? signature",
        "16 ECDSA Q signature",
        "19 RSA Q signature",
        "21 ECDH Q key-exchange-or-encryption",
        "22 RSA Q signature",
        "22 ECDH Q key-exchange-or-encryption",
        "23 RSA Q key-exchange-or-encryption",
    ),
    (
        "a value that is set again on one of several paths",
        """
        import * as c from "crypto";
        import tls from "tls";
        let name = "sha1";
        if (ready) { name = "sha256"; c.createHash(name); }
        c.createHash(name);
        let late = "sha256";
        for (const part of parts) { c.createHash(late); late = "md5"; }
        let tried = "sha1";
        try { tried = "sha256"; go(); } catch { c.createHash(tried); }
        let guarded = "md4";
        old && (guarded = "sha256");
        c.createHash(guarded);
        const options = { minVersion: "TLSv1.2" };
        if (old) {
          options.minVersion = "TLSv1";
        }
        tls.connect(options);
        const row = { hash: "md5" };
        if (ready) row.hash = "sha256";
        c.createHash(row.hash);
        let kind = "sha256";
        switch (choice) { case 1: kind = "sha1"; case 2: c.createHash(kind); break; case 3: kind = "md4"; }
        let again = "sha256";
        for (const part of parts) { c.createHash(again); if (part) { again = "sha1"; continue; } go(); }
        let waited = "md5";
        for (; more(); ) { waited = "sha256"; }
        c.createHash(waited);
        """,
        "5 SHA-1 O unknown",
        "7 MD5 O unknown",
        "9 SHA-1 O unknown",
        "12 MD4 O unknown",
        "15 TLS 1.0 O key-exchange-or-encryption",
        "20 MD5 O unknown",
        "22 SHA-1 O unknown",
        "24 SHA-1 O unknown",
        "27 MD5 O unknown",
    ),
    (
        "finally also runs after return, throw and catch",
        """
        import { createHash } from "crypto";
        function left() {
          let name = "sha256";
          try { name = "md5"; return; } finally { createHash(name); }
        }
        function thrown() {
          let name = "sha256";
          try { go(); } catch (error) { name = "sha1"; throw error; } finally { createHash(name); }
        }
        function replaced() {
          let name = "md5";
          try { name = "sha1"; go(); } finally { name = "sha256"; }
          createHash(name);
        }
        """,
        "4 MD5 O unknown",
        "8 SHA-1 O unknown",
    ),
    (
        "one of several possible options objects",
        """
        import { createHash, generateKeyPairSync } from "crypto";
        import jwt from "jsonwebtoken";
        import { Client } from "ssh2";
        const make = (options) => generateKeyPairSync("rsa", options);
        make({ modulusLength: 3072 });
        make({ modulusLength: 1024 });
        jwt.sign(data, secret, ready ? { algorithm: "RS256" } : { algorithm: "ES256" });
        const some = ready ? { hash: "md5" } : { size: 1 };
        createHash({ hash: "sha1", ...some }.hash);
        createHash(Object.assign({ hash: "md4" }, some).hash);
        const one = { hash: "md5" }, other = { hash: "sha1" };
        Object.assign(ready ? one : other, { hash: "sha256" });
        createHash(one.hash);
        new Client().connect({ algorithms: ready
          ? { kex: ["mlkem768x25519-sha256"] } : { kex: ["ecdh-sha2-nistp256"] } });
        """,
        "4 RSA QO unknown",
        "7 ECDSA Q signature",
        "7 RSA Q signature",
        "9 MD5 O unknown",
        "9 SHA-1 O unknown",
        "10 MD4 O unknown",
        "10 MD5 O unknown",
        "13 MD5 O unknown",
        "15 ECDH Q key-exchange-or-encryption",
        "15 mlkem768x25519-sha256 P key-exchange-or-encryption",
    ),
    (
        "a default counts where the object does not have the field",
        """
        import { createHash } from "crypto";
        const missing = ({ hash = "md5" }) => createHash(hash);
        missing({});
        const given = ({ hash = "md4" }) => createHash(hash);
        given({ hash: "sha256" });
        const renamed = ({ inner: { hash: name = "sha1" } = {} }) => createHash(name);
        renamed({ size: 1 });
        const plain = ({ hash }) => createHash(hash);
        plain({ hash: "md5" });
        let later;
        ({ hash: later = "md4" } = {});
        createHash(later);
        const { HASH = "md5" } = process.env;
        createHash(HASH);
        function inner(options) { { var { hash = "md4" } = options; } createHash(hash); }
        inner({});
        const outside = ({ [key]: other = "sha1" }) => createHash(other);
        """,
        "2 MD5 O unknown",
        "6 SHA-1 O unknown",
        "8 MD5 O unknown",
        "12 MD4 O unknown",
        "14 MD5 O unknown",
        "15 MD4 O unknown",
        "17 SHA-1 O unknown",
    ),
    (
        "code between other syntax",
        """
        import { createHash } from "crypto";
        const quotes = /['"`]/g, half = total / 2 / count;
        const text = `a ${`b ${createHash("md5")} ' `} "`;
        if (ready) /createHash\\("sha1"/.test(text);
        const typed = <string>createHash("sha1").digest("hex")!;
        const pick = async <T,>(value: Map<string, T[]>): Promise<T> => createHash("md4");
        label: for (;;) { createHash("md5"); break label; }
        export default { data() { return createHash("md5"); } };
        """,
        "3 MD5 O unknown",
        "5 SHA-1 O unknown",
        "6 MD4 O unknown",
        "7 MD5 O unknown",
        "8 MD5 O unknown",
    ),
)

# Things that only look like cryptography that needs a change.
NOTHING = (
    (
        "comments and text",
        """
        import { createHash } from "crypto";
        // createHash("md5")
        /* createHash("md5"); */
        const text = 'createHash("md5")';
        const other = `createHash("md5")`;
        const pattern = /createHash("md5")/;
        """,
    ),
    (
        "functions of the same name from elsewhere",
        """
        import { createHash, sign } from "./own";
        import crypto from "../crypto";
        createHash("md5");
        crypto.createHash("md5");
        sign("RS256");
        cache.createHash("md5");
        """,
    ),
    (
        "names that are declared again",
        """
        import { createHash } from "crypto";
        import md5 from "md5";
        function local(createHash) { return createHash("md5"); }
        const inner = (md5) => md5("a");
        { const createHash = (name) => name; createHash("sha1"); }
        function last() { return createHash("md5"); function createHash(x) { return x; } }
        """,
    ),
    (
        "declarations and types",
        """
        import type { Hash } from "crypto";
        import { type Sign, createHash } from "crypto";
        declare module "other" { export function createHash(name: "md5"): Hash; }
        declare function createSign(name: "RSA-SHA1"): Sign;
        interface Maker { createHash(name: "md5"): Hash; sign: (name: "RS256") => void }
        type Name = "md5" | "sha1" | "RS256";
        abstract class Base { abstract createHash(name: "md5"): Hash; }
        """,
    ),
    (
        "members with a well known name",
        """
        import { createHash } from "crypto";
        const maker = { createHash(name) { return name; }, async md5() {} };
        maker.createHash("md5");
        class Own { createHash(name: string) { return name; } run() { this.createHash("md5"); } }
        new Own().createHash("sha1");
        """,
    ),
    (
        "names of things",
        """
        const rsaKeyPath = "/keys/rsa.pem", md5 = file.md5, algorithm = "description";
        const Des = require("./des");
        new Des("des");
        sendRequest({ algorithm: "sha1-like", ciphers: 3, minVersion: "1.0" });
        """,
    ),
    (
        "hashes and ciphers that need no change",
        """
        import { createHash, createCipheriv, scryptSync, randomBytes } from "crypto";
        import { sha256 } from "@noble/hashes/sha2.js";
        createHash("sha256"); createHash("SHA3-512"); createHash("blake2b512");
        createCipheriv("aes-256-gcm", key, iv);
        createCipheriv(`aes-${size}-cbc`, key, iv);
        createCipheriv("chacha20-poly1305", key, iv);
        scryptSync(secret, salt, 64); randomBytes(16); sha256(data);
        """,
    ),
    (
        "HMAC with any hash",
        """
        import { createHmac, pbkdf2Sync } from "crypto";
        import CryptoJS from "crypto-js";
        createHmac("sha1", key); createHmac("md5", key); createHmac(name, key);
        pbkdf2Sync(secret, salt, 1000, 32, "sha1");
        CryptoJS.HmacSHA1(message, key);
        """,
    ),
    (
        "tokens with a shared secret",
        """
        import jwt from "jsonwebtoken";
        import { SignJWT } from "jose";
        import { expressjwt } from "express-jwt";
        jwt.sign(claims, key);
        jwt.sign(claims, key, { expiresIn: "1h" });
        jwt.sign(claims, key, (error, token) => {});
        jwt.verify(token, key, { algorithms: ["HS256"] });
        jwt.decode(token);
        new SignJWT(claims).setProtectedHeader({ alg: "HS512" }).sign(key);
        expressjwt({ secret: key, algorithms: ["HS256"] });
        """,
    ),
    (
        "tokens checked with a key that can only be a shared secret",
        """
        import { jwtVerify, jwtDecrypt } from "jose";
        import { createSecretKey } from "crypto";
        import jwt from "jsonwebtoken";
        const secret = new TextEncoder().encode(process.env.SECRET);
        await jwtVerify(token, secret);
        await jwtDecrypt(token, Buffer.from(text, "hex"));
        jwt.verify(token, createSecretKey(secret));
        """,
    ),
    (
        "tweetnacl and libsodium with a shared key",
        """
        import nacl from "tweetnacl";
        import sodium from "libsodium-wrappers";
        nacl.secretbox(message, nonce, key); nacl.randomBytes(24); nacl.hash(message);
        sodium.crypto_secretbox_easy(message, nonce, key);
        sodium.crypto_pwhash(32, secret, salt, 2, 67108864, 1);
        """,
    ),
    (
        "TLS that leaves the choice to the library",
        """
        import https from "https";
        import tls from "tls";
        https.createServer({ key, cert, minVersion: "TLSv1.2" });
        tls.connect({ port: 443, minVersion: "TLSv1.3", ciphers: "HIGH:!aNULL:!MD5:!RC4" });
        https.get("https://service.example/");
        tls.connect({ ciphers: "TLS_AES_256_GCM_SHA384" });
        """,
    ),
    (
        "text in JSX",
        """
        import { createHash } from "crypto";
        export const Page = () => (
          <main title='it"s'>
            Don't call createHash("md5") {/* createHash("sha1") */}
            <Code<string> text="createHash('md5')" />
          </main>
        );
        """,
    ),
    (
        "a program that is not openssl, and a value of another program",
        """
        import { execSync } from "child_process";
        execSync("git log --grep openssl");
        execSync("./openssl-notes.sh");
        """,
    ),
    (
        "a key that is only loaded",
        """
        import { createPublicKey, X509Certificate } from "crypto";
        const key = createPublicKey(readFileSync("rsa.pem"));
        new X509Certificate(readFileSync("certificate.pem"));
        """,
    ),
    (
        "names that nothing uses",
        """
        import { createHash } from "crypto";
        const OLD = "md5";
        const TABLE = { legacy: "sha1", now: "sha256" };
        createHash(TABLE.now);
        """,
    ),
    (
        "a value that is replaced before the call",
        """
        import { createHash } from "crypto";
        let name = "md5";
        name = "sha256";
        createHash(name);
        const options = { hash: "sha1" };
        options.hash = "sha512";
        createHash(options.hash);
        """,
    ),
    (
        "comparing with an old name or version",
        """
        import tls from "tls";
        import { createHash, getHashes } from "crypto";
        import jwt from "jsonwebtoken";
        import md5 from "md5";
        if (socket.getProtocol() === "TLSv1" || tls.DEFAULT_MIN_VERSION === "TLSv1") stop();
        if (options.minVersion === "TLSv1" || ["TLSv1", "TLSv1.1"].includes(version)) stop();
        switch (algorithm) { case "md5": case "RS256": stop(); }
        createHash(name === "md5" ? "sha256" : "sha512");
        if (md5) ready = typeof md5 === "function" && !md5 || chosen === md5;
        md5 && stop();
        if (getHashes().includes("md5") || jwt.decode(token).header.alg !== "RS256") stop();
        """,
    ),
    (
        "settings of the same name with another meaning",
        """
        const game = { minVersion: "1.0", ciphers: ["rot13"], maxVersion: 1 };
        app.minVersion = "1.1"; puzzle.ciphers = "RSA"; plot.ecdhCurve = "smooth";
        const safe = { minVersion: "TLSv1.2" };
        const raised = { minVersion: "TLSv1", maxVersion: "TLSv1.1" };
        raised.minVersion = "TLSv1.2";
        Object.assign(raised, { maxVersion: "TLSv1.3" });
        const last = { minVersion: "TLSv1", ...safe };
        """,
    ),
    (
        "names in a member, a local variable and a caught error",
        """
        import { createHash } from "crypto";
        const algorithm = "md5";
        class Store { algorithm = "sha256"; run() { createHash(this.algorithm); } }
        function local() { const algorithm = "sha512"; createHash(algorithm); }
        const table = { algorithm: "sha384", createHash: 1 };
        createHash(table.algorithm);
        """,
    ),
    (
        "a value that no path can use",
        """
        import * as c from "crypto";
        let name = "sha1";
        if (ready) { name = "sha256"; } else if (old) { name = "sha384"; } else { name = "sha512"; }
        c.createHash(name);
        let weak = "md4";
        while (more()) { weak = "sha256"; c.createHash(weak); break; }
        let plain = "md5"; { plain = "sha256"; } c.createHash(plain);
        let chosen = "md5";
        switch (choice) { case 1: chosen = "sha256"; break; default: chosen = "sha512"; }
        c.createHash(chosen);
        let picked = "md4"; ready ? (picked = "sha256") : (picked = "sha512"); c.createHash(picked);
        function strict(algorithm) {
          let used = "sha1";
          if (algorithm) { used = "sha256"; } else { throw new Error("none"); }
          return c.createHash(used);
        }
        for (const part of parts) {
          let turn = "md5";
          if (part) { turn = "sha256"; } else { continue; }
          c.createHash(turn);
        }
        let first = "md5"; do { first = "sha256"; } while (more()); c.createHash(first);
        """,
    ),
    (
        "words that begin like a rule",
        """
        import { createHash } from "crypto";
        const module = 1, type = 2, of = 3;
        type
        module.md5 = createHash;
        const f = type / 2 / of, g = "/createHash('md5')/";
        """,
    ),
    (
        "no algorithm in a token",
        """
        import jwt from "jsonwebtoken";
        jwt.sign(claims, "", { algorithm: "none" });
        """,
    ),
)

MIGRATED = (
    (
        "node:crypto",
        """
        import * as c from "node:crypto";
        const kem = c.generateKeyPairSync("ml-kem-768");
        const { sharedKey, ciphertext } = c.encapsulate(kem.publicKey);
        c.decapsulate(kem.privateKey, ciphertext);
        const dsa = c.generateKeyPairSync("ml-dsa-65");
        c.sign(null, data, dsa.privateKey);
        c.generateKeyPairSync("slh-dsa-sha2-128s");
        """,
        "2 ML-KEM P key-exchange-or-encryption",
        "5 ML-DSA P signature",
        "7 SLH-DSA P signature",
    ),
    (
        "Web Crypto",
        """
        const keys = await crypto.subtle.generateKey("ML-KEM-768", false, ["encapsulateBits"]);
        await crypto.subtle.encapsulateBits({ name: "ML-KEM-768" }, theirs);
        await crypto.subtle.sign("ML-DSA-65", mine, data);
        """,
        "1 ML-KEM P key-exchange-or-encryption",
        "2 ML-KEM P key-exchange-or-encryption",
        "3 ML-DSA P signature",
    ),
    (
        "TLS with hybrid groups only",
        """
        import tls from "tls";
        tls.createServer({ minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" });
        """,
        "2 X25519MLKEM768 P key-exchange-or-encryption",
    ),
    (
        "noble, libsodium and mlkem",
        """
        import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
        import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
        import { slh_dsa_sha2_128f as slh } from "@noble/post-quantum/slh-dsa.js";
        import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
        import { createMlKem768 } from "mlkem";
        import sodium from "libsodium-wrappers";
        ml_kem768.encapsulate(theirs);
        ml_dsa65.sign(message, key);
        slh.keygen();
        ml_kem768_x25519.keygen();
        await createMlKem768();
        sodium.crypto_kem_mlkem768_keypair();
        """,
        "7 ML-KEM P key-exchange-or-encryption",
        "8 ML-DSA P signature",
        "9 SLH-DSA P signature",
        "10 X-Wing P key-exchange-or-encryption",
        "11 ML-KEM P key-exchange-or-encryption",
        "12 ML-KEM P key-exchange-or-encryption",
    ),
    (
        "jose",
        """
        import { SignJWT, generateKeyPair } from "jose";
        const { privateKey } = await generateKeyPair("ML-DSA-65");
        await new SignJWT(claims).setProtectedHeader({ alg: "ML-DSA-65" }).sign(privateKey);
        """,
        "2 ML-DSA P signature",
    ),
)


class Findings(unittest.TestCase):
    maxDiff = None

    def check(self, cases, path="src/app.ts"):
        for name, code, *expected in cases:
            with self.subTest(name):
                entries, _, problem = scan(code, path)
                self.assertEqual(
                    sorted(shown(e) for e in entries if e["classes"]), sorted(expected)
                )
                self.assertIsNone(problem)

    def test_uses_are_found_with_their_line_class_and_purpose(self):
        self.check(FOUND)

    def test_look_alikes_and_sound_choices_are_not_findings(self):
        self.check(case for case in NOTHING if case[0] != "text in JSX")
        self.check([c for c in NOTHING if c[0] == "text in JSX"], "src/page.tsx")

    def test_migrated_code_is_post_quantum(self):
        self.check(MIGRATED)

    def test_a_hybrid_with_a_fallback_shows_both(self):
        entries, _, _ = scan(
            """
            const tls = require("tls");
            tls.connect({ ecdhCurve: "X25519MLKEM768:X25519" });
            """,
            "src/app.js",
        )
        self.assertEqual(
            [shown(e) for e in entries],
            [
                "2 X25519 Q key-exchange-or-encryption",
                "2 X25519MLKEM768 P key-exchange-or-encryption",
            ],
        )
        self.assertIn("fallback", entries[0]["note"])

    def test_parts_put_together_by_hand_stay_two_items(self):
        entries, _, _ = scan(
            """
            import { x25519 } from "@noble/curves/ed25519.js";
            import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
            const one = x25519.getSharedSecret(mine, theirs);
            const { sharedSecret } = ml_kem768.encapsulate(key);
            hkdf(sha256, concat(one, sharedSecret));
            """
        )
        self.assertEqual(
            [e["classes"][0][0] for e in entries if e["classes"]], ["q", "p"]
        )
        self.assertIn("standard hybrid", entries[0]["note"])


class Details(unittest.TestCase):
    def one(self, code, path="src/app.ts"):
        entries, _, problem = scan(code, path)
        self.assertIsNone(problem)
        self.assertEqual(len(entries), 1, entries)
        return entries[0]

    def test_places_parameters_and_names(self):
        entry = self.one(
            """
            import * as c from "crypto";
            const keys = c.generateKeyPairSync(
              "rsa", { modulusLength: 1 << 10 });
            """
        )
        self.assertEqual((entry["line"], entry["column"]), (2, 14))
        self.assertEqual(entry["parameters"], {"key_bits": 1024})
        self.assertEqual(entry["api"], "crypto.generateKeyPairSync")
        self.assertEqual(entry["language"], "typescript")

    def test_a_setting_is_placed_at_its_name(self):
        entry = self.one(
            """
            const https = require("https");
            const options = {
              /* \U0001f600 */ minVersion: "TLSv1",
            };
            https.createServer(options);
            """,
            "src/app.js",
        )
        self.assertEqual((entry["line"], entry["column"]), (3, 11))
        self.assertEqual(entry["api"], "https.createServer.minVersion")
        self.assertEqual(entry["language"], "javascript")

    def test_a_setting_inside_other_options_is_named_with_its_path(self):
        code = (
            'const pg = require("pg"); new pg.Pool({ ssl: { minVersion: "TLSv1" } });'
        )
        self.assertEqual(self.one(code, "a.js")["api"], "pg.Pool.ssl.minVersion")

    def test_a_key_that_signs_and_encrypts_is_one_item(self):
        code = """
            import * as crypto from "crypto";
            const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
            crypto.sign("sha256", data, pair.privateKey);
            crypto.publicEncrypt(pair.publicKey, data);
            """
        entry = self.one(code)
        self.assertEqual(entry["purpose"], "key-exchange-or-encryption")
        self.assertIn("also signs", entry["note"])

    def test_a_value_from_a_call_comes_before_the_declared_type(self):
        code = """
            import NodeRSA from "node-rsa";
            const seal = (key: NodeRSA, text: string) => key.encrypt(text);
            seal(new NodeRSA({ b: 2048 }), "a");
            """
        entry = self.one(code)
        self.assertEqual((entry["line"], entry["parameters"]), (3, {"key_bits": 2048}))
        self.assertEqual(entry["purpose"], "key-exchange-or-encryption")

    def test_a_call_over_several_lines_is_placed_at_its_start(self):
        for call in (
            'c\n  .createHash(\n    "md5",\n  )\n  .update(data)',
            'c\n  .webcrypto\n  .subtle.digest(\n"SHA-1", data)',
            'new j.SignJWT(\n{})\n  .setProtectedHeader({\n alg: "RS256" })\n  .sign(k)',
        ):
            with self.subTest(call):
                code = (
                    'const c = require("crypto"), j = require("jose");\n\n const x = '
                )
                entry = self.one(code + call, "a.js")
                self.assertEqual((entry["line"], entry["column"]), (3, 12))

    def test_every_line_end_counts_once(self):
        code = 'const c = require("crypto");\r\n\r// two\n  c.createHash("md5")'
        entry = self.one(code.encode(), "a.cjs")
        self.assertEqual((entry["line"], entry["column"]), (4, 3))

    def sizes(self, code):
        entries, _, problem = scan(code, "src/app.ts")
        self.assertIsNone(problem)
        found = [e["parameters"].get("key_bits") for e in entries]
        self.assertTrue(found, code)
        return found

    def test_only_what_can_be_there_after_a_loop_or_finally_counts(self):
        start = 'const c = require("crypto"); let bits = 1024;\n'
        end = '\nc.generateKeyPairSync("rsa", { modulusLength: bits });'
        for code, size in (
            ("for (;;) { bits = 4096; if (ready) break; }", 4096),
            ("for (let i = 0; true; i++) { bits = 4096; if (i) break; }", 4096),
            ("while (true) { bits = 4096; if (ready) break; }", 4096),
            ("while (1) { if (ready) { bits = 4096; break; } bits = 2048; }", 4096),
            ("do { bits = 4096; if (ready) break; } while (true);", 4096),
            ("while (ready) { bits = 4096; if (old) break; }", 1024),
            ("for (; ready; ) { bits = 4096; if (old) break; }", 1024),
            ("a: for (;;) { while (true) { bits = 4096; break a; } }", 4096),
            ("a: b: for (;;) { while (true) { bits = 4096; break a; } }", 4096),
            ("a: for (;;) switch (x) { default: bits = 4096; break a; }", 4096),
            ("a: { bits = 4096; if (ready) break a; bits = 2048; }", 2048),
            ("a: { if (x) break a; while (true) { bits = 4096; break; } }", 1024),
            (
                "do { try { bits = 2048; break; } finally { bits = 4096; } } while (x);",
                4096,
            ),
            (
                "do { try { bits = 2048; continue; } finally { bits = 4096; } } while (x);",
                4096,
            ),
        ):
            with self.subTest(code):
                self.assertEqual(self.sizes(start + code + end), [size])

    def test_what_follows_a_return_leads_nowhere(self):
        code = """
        const c = require("crypto");
        function pick(x, a) {
          let bits = 2048;
          %s
          c.generateKeyPairSync("rsa", { modulusLength: bits });
        }
        """
        for body, size in (
            ("switch (x) { case 1: bits = 512; return; break; default: }", 2048),
            ("switch (x) { case 1: { bits = 512; throw a; } break; }", 2048),
            (
                "switch (x) { case 1: bits = 512; if (a) return; else throw a; case 2: }",
                2048,
            ),
            ("for (;;) { if (a) { bits = 512; return; if (x) break; } break; }", 2048),
            ("switch (x) { case 1: bits = 512; if (a) return; break; }", 512),
            ("switch (x) { case 1: bits = 512; break; return; }", 512),
        ):
            with self.subTest(body):
                self.assertEqual(self.sizes(code % body), [size])
        dead = (
            'const f = () => { return 2048; return 512; }; const c = require("crypto");'
        )
        use = 'c.generateKeyPairSync("rsa", { modulusLength: f() });'
        self.assertEqual(self.sizes(dead + use), [2048])

    def test_a_mask_or_key_derivation_without_a_known_hash(self):
        start = 'const f = require("node-forge"); f.md.md5.create();\n'
        for code in (
            "function kdf(md) { return new f.kem.kdf1(md); }",
            "new f.kem.kdf2(null);",
            "f.mgf.mgf1.create();",
            "f.mgf.mgf1.create(f.md[name].create());",
            "f.mgf.mgf1.create(f.md.sha1.create());",
        ):
            with self.subTest(code):
                entries, _, problem = scan(start + code)
                self.assertIsNone(problem)
                self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_code_does_not_reach_what_a_rule_keeps(self):
        start = 'const c = require("crypto"); c.createHash("md5"); const m = '
        for code in (
            "new Map(); f(m.rows); const { rows } = m;",
            'new Map(); m.rows = 5; m.get("a");',
            'c.createSign("sha256"); f(m.hashes, m.place);',
            'c.createSign("sha256"); m.hashes = m.api = m.place = 5; m.sign(key);',
        ):
            with self.subTest(code):
                entries, _, problem = scan(start + code)
                self.assertIsNone(problem)
                self.assertIn("MD5", [e["algorithm"] for e in entries])

    def test_a_setting_that_a_called_function_replaces_is_kept_with_its_place(self):
        start = """
        const https = require("https");
        function soften(o) { o.kind = 1; }
        function other(o) { soften(o); return o.kind; }
        other({ kind: 2 });
        function make(o) {
          const server = https.createServer(o);
          o.minVersion = "TLSv1.2";
          return server;
        }
        """
        code = textwrap.dedent(start).strip("\n") + "\n"
        for calls, found in (
            (["1.1"], [(10, "TLS 1.1")]),
            (["1.1", "1"], [(10, "TLS 1.1"), (11, "TLS 1.0")]),
            (["1.3", "1.1"], [(11, "TLS 1.1")]),
            (["1.3"], []),
        ):
            lines = [f'make({{ minVersion: "TLSv{version}" }});' for version in calls]
            with self.subTest(calls):
                entries, _, problem = scan(code + "\n".join(lines))
                self.assertIsNone(problem)
                self.assertEqual([(e["line"], e["algorithm"]) for e in entries], found)

    def test_borrowed_functions_and_the_rest_of_a_library(self):
        for code, names in (
            ('const { a, ...rest } = c; rest.createHash("md5");', ["MD5"]),
            ('c.createHash.call(c, "md5").update(b);', ["MD5"]),
            ('c.createHash.apply(c, ["md5"]);', ["MD5"]),
            ("c.createHash.apply(c, list);", ["unknown"]),
            ('const old = c.createHash.bind(c, "sha1"); old();', ["SHA-1"]),
            ('export const old = c.createHash.bind(c, "sha1");', ["SHA-1"]),
            ('const h = c.createHash.bind(c); h("md5"); h("sha1");', ["MD5", "SHA-1"]),
            ('x.call(c, "md5"); c.createHash.call.call(c, c, "md5");', []),
        ):
            with self.subTest(code):
                entries, _, problem = scan('const c = require("crypto");\n' + code)
                self.assertIsNone(problem)
                self.assertEqual([e["algorithm"] for e in entries], names)

    def test_statements_that_the_reader_moves_hide_nothing(self):
        start = 'const c = require("crypto"); function f(x) { '
        use = ' } c.generateKeyPairSync("rsa", { modulusLength: f() });'
        body = "try { return 2048; } finally { return 512; }"
        for depth in (0, 2, 3, 5):
            code = "try { g(); } finally { " * depth + body + " }" * depth
            with self.subTest(depth):
                self.assertEqual(self.sizes(start + code + use), [512])
        deep = "if (x) { " * 58 + "return 2048; a" + ".b()" * 195 + " }" * 58
        lost = "if (x) " * 121 + "{ return 2048; }"
        for code in (deep, lost, "if (x) { return 2048; ) }"):
            entries, _, problem = scan(start + code + " return 512;" + use)
            self.assertIsNotNone(problem)
            self.assertEqual([e["parameters"] for e in entries], [{"key_bits": 512}])

    def test_each_object_of_a_class_has_its_own_fields(self):
        plan = """
        const c = require("crypto");
        class Plan {
          constructor(bits, hash) { this.bits = bits; this.hash = hash; }
          size() { return this.bits; }
        }
        class Large extends Plan { constructor(bits) { super(bits, "sha384"); } }
        const old = new Plan(1024, "sha1"), now = new Plan(3072, "sha384");
        """
        use = 'c.generateKeyPairSync("rsa", { modulusLength: %s });'
        for code, value, size in (
            ("%s", "now.bits", 3072),
            ("%s", "old.bits", 1024),
            ("%s", "now.size()", 3072),
            ("%s", "new Large(3072).bits", 3072),
            ("%s", "new Large(1024).bits", 1024),
            ("const some = ready ? old : now; %s", "some.bits", 1024),
            ("now.bits = 4096; %s", "now.bits", 4096),
            ("if (ready) now.bits = 1024; %s", "now.bits", 1024),
            ("function go(plan) { %s } go(now);", "plan.bits", 3072),
            ("export function go(plan: Plan) { %s }", "plan.bits", 1024),
        ):
            with self.subTest((code, value)):
                self.assertEqual(self.sizes(plan + code % (use % value)), [size])
        copied = "class Copy { constructor(options) { Object.assign(this, options); } }"
        copied += (
            "const weak = new Copy({ bits: 1024 }), good = new Copy({ bits: 3072 });"
        )
        for value, size in (("good.bits", 3072), ("weak.bits", 1024)):
            with self.subTest(value):
                self.assertEqual(self.sizes(plan + copied + use % value), [size])
        for code, told in (
            (f"function go(plan: Plan) {{ {use % 'plan.bits'} }}", True),
            (use % "now.bits", False),
            (use % "ready ? 1024 : 3072", False),
        ):
            with self.subTest(code):
                note = self.one(plan + code)["note"]
                self.assertEqual("which object is used" in str(note), told)
        entries, _, _ = scan(plan + "c.createHash(now.hash);", "src/app.ts")
        self.assertEqual([e["algorithm"] for e in entries], ["SHA-2"])

    def test_the_fields_of_two_possible_objects_do_not_mix(self):
        keys = """ready
          ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 3072, hash: "SHA-256" }
          : { name: "ECDSA", namedCurve: "P-256", hash: "SHA-1" }"""
        by = 'old ? { name: "RSA-OAEP" } : { name: "AES-KW" }'
        for code in (
            f'crypto.subtle.generateKey({keys}, true, ["sign"]);',
            f'crypto.subtle.unwrapKey("raw", data, key, {by}, {keys}, true, ["sign"]);',
        ):
            with self.subTest(code[:24]):
                entries, _, _ = scan(code, "src/app.ts")
                found = {e["algorithm"]: e["parameters"] for e in entries}
                self.assertEqual(found["RSA"].get("key_bits"), 3072)
                self.assertNotEqual(found["RSA"].get("signature_hash"), "SHA-1")

    def test_a_setting_that_came_through_a_call_keeps_its_place(self):
        code = """
        const tls = require("tls");
        function open(options) {
          const all = { port: 1, ...options };
          if (ready) all.minVersion = "TLSv1.1";
          tls.connect(all);
        }
        open({ minVersion: "TLSv1" });
        """
        entries, _, _ = scan(code, "a.js")
        found = [(e["line"], e["algorithm"]) for e in entries]
        self.assertEqual(found, [(4, "TLS 1.1"), (7, "TLS 1.0")])

    def test_a_curve_and_a_weak_signature_hash_are_named(self):
        entry = self.one(
            'crypto.subtle.importKey("raw", d, {name: "ECDSA", namedCurve: "P-384"})'
        )
        self.assertEqual(entry["parameters"], {"curve": "P-384"})
        entry = self.one('require("crypto").createSign("RSA-SHA1")', "a.js")
        self.assertEqual(entry["parameters"], {"signature_hash": "SHA-1"})

    def test_what_is_possible_at_run_time_is_in_the_note(self):
        entry = self.one(
            """
            import { createHash } from "crypto";
            const TABLE = { a: "md5", b: "sha256" };
            createHash(TABLE[choice]);
            """
        )
        self.assertEqual(entry["note"], "Chosen at run time from: MD5, SHA-2.")

        code = 'const N = ["md5", "sha256"]; require("crypto").createHash(N.find(test))'
        self.assertEqual(
            self.one(code, "a.js")["note"], "Chosen at run time from: MD5, SHA-2."
        )

    def test_a_caught_error_hides_a_constant(self):
        code = """
            const { createHash } = require("crypto"), name = "md5";
            try { go(); } catch (name) { createHash(name); }
            """
        self.assertEqual(self.one(code, "a.js")["algorithm"], "unknown")

    def test_a_lowest_version_allows_the_newer_ones_as_well(self):
        code = 'require("tls").connect({ %s: "%s" })'
        for name, text, newer in (
            ("minVersion", "TLSv1", True),
            ("minVersion", "TLSv1.1", False),
            ("maxVersion", "TLSv1", False),
            ("secureProtocol", "TLSv1_method", False),
        ):
            with self.subTest((name, text)):
                note = self.one(code % (name, text), "a.js")["note"]
                self.assertEqual("Newer versions" in str(note), newer)

    def test_the_same_highest_version_allows_no_newer_one(self):
        code = 'require("tls").connect({ minVersion: "TLSv1", maxVersion: %s })'
        for highest, newer in (
            ('"TLSv1"', False),
            ('"TLSv1.1"', True),
            ('old ? "TLSv1" : "TLSv1.2"', True),
            ("other", True),
        ):
            with self.subTest(highest):
                entries, _, _ = scan(code % highest, "a.js")
                lowest = [e for e in entries if e["api"].endswith("minVersion")]
                self.assertEqual(len(lowest), 1)
                self.assertEqual("Newer versions" in str(lowest[0]["note"]), newer)

    def test_a_suite_without_encryption_is_outdated(self):
        code = 'require("tls").connect({ ciphers: "NULL-SHA256" })'
        entries, _, _ = scan(code, "a.js")
        self.assertIn("NULL cipher", [e["algorithm"] for e in entries])

    def test_inventory_and_notes(self):
        entries, _, _ = scan(
            """
            import { createHmac, createCipheriv, createHash } from "crypto";
            createHmac("sha1", key);
            createCipheriv("aes-128-cbc", key, iv);
            createHash("sha512");
            """
        )
        self.assertEqual(
            [(e["algorithm"], e["classes"]) for e in entries],
            [("HMAC", []), ("AES", []), ("SHA-2", [])],
        )
        self.assertIn("SHA-2", entries[0]["note"])

    def test_no_text_of_the_file_is_in_the_result(self):
        entries, hints, _ = scan(
            """
            import { createHash } from "crypto";
            import jwt from "jsonwebtoken";
            createHash("canary-value-one");
            jwt.sign({ canary: "canary-value-two" }, "canary-value-three");
            """
        )
        self.assertEqual(entries[0]["algorithm"], "unknown")
        self.assertNotIn("canary", repr((entries, hints)))


class Hints(unittest.TestCase):
    def kinds(self, code, path="src/app.ts"):
        entries, hints, _ = scan(code, path)
        self.assertEqual([e for e in entries if e["classes"]], [])
        return [(h["line"], h["name"], h["kind"]) for h in hints]

    def test_hints_are_not_items(self):
        cases = (
            ('import * as jose from "jose";', (1, "jose", "import")),
            ('const f = require("node-forge");', (1, "node-forge", "import")),
            (
                'import D from "@signalapp/sqlcipher";',
                (1, "@signalapp/sqlcipher", "import"),
            ),
            (
                'import tls from "tls";\ntls.connect({ minVersion: "TLSv1.2" });',
                (2, "tls", "library-default"),
            ),
            (
                'import https from "https";\nhttps.createServer({ key, cert });',
                (2, "tls", "library-default"),
            ),
            (
                'import { createPrivateKey } from "crypto";\ncreatePrivateKey(pem);',
                (2, "crypto", "loaded-key"),
            ),
            (
                'require("child_process").execSync(`openssl genrsa ${size}`);',
                (1, "openssl", "openssl-program"),
            ),
            (
                'import { createHash } from "crypto";\nconst OLD = "md5";\ncreateHash("sha256");',
                (2, "MD5", "unused-name"),
            ),
        )
        for code, hint in cases:
            with self.subTest(hint):
                self.assertEqual(self.kinds(code), [hint])

    def test_a_use_is_no_hint_as_well(self):
        code = """
            import { createHash, randomBytes } from "crypto";
            const NAME = "sha512";
            class A { name = "sha256"; run() { createHash(this.name); } }
            createHash(NAME);
            """
        self.assertEqual(self.kinds(code), [])
        self.assertEqual(
            self.kinds('import { randomBytes } from "crypto"; randomBytes(8);'), []
        )
        self.assertEqual(self.kinds('import React from "react";'), [])
        self.assertEqual(self.kinds('import type { JWK } from "jose";'), [])
        self.assertEqual(self.kinds('import { type JWK } from "jose";'), [])
        code = 'require("child_process").execSync("git log --grep openssl");'
        self.assertEqual(self.kinds(code), [])

    def test_the_hash_of_a_padding_is_not_unused(self):
        code = """
            import { publicEncrypt } from "crypto";
            publicEncrypt({ key: pem, oaepHash: "sha1" }, data);
            """
        entries, hints, _ = scan(code)
        self.assertEqual([shown(e)[:7] for e in entries], ["2 RSA Q"])
        self.assertEqual(hints, [])

    def test_a_constant_that_is_compared_is_used(self):
        code = 'import { createHash } from "crypto"; const OLD = "md5"; if (a === OLD) b();'
        self.assertEqual(self.kinds(code), [(1, "crypto", "import")])
        code = code.replace("if (a === OLD) b();", "switch (a) { case OLD: b(); }")
        self.assertEqual(self.kinds(code), [(1, "crypto", "import")])

    def test_a_version_of_something_else_is_no_hint(self):
        self.assertEqual(self.kinds('const app = { minVersion: "1.2.0" };'), [])
        self.assertEqual(
            self.kinds('const app = { minVersion: "TLSv1.2" };'),
            [(1, "tls", "library-default")],
        )

    def test_a_row_that_nothing_reads_is_a_hint(self):
        code = """
            import { createHash } from "crypto";
            const TABLE = {
              legacy: "sha1",
              now: "sha256",
            };
            createHash(TABLE.now);
            """
        self.assertEqual(self.kinds(code), [(3, "SHA-1", "unused-name")])
        code = 'import { createHash, Name } from "crypto"; const OLD: Name = "md5";'
        self.assertIn((1, "MD5", "unused-name"), self.kinds(code))


class Damaged(unittest.TestCase):
    USE = 'import { createHash } from "crypto";\n%s\ncreateHash("md5");\n'

    def test_the_rest_of_a_broken_file_is_still_read(self):
        for part in (
            "const a = 'no end",
            "foo(]);",
            "const x = ;;) }",
            "let 5 = {;",
            "class { a( }",
            "\x00\x01 \u2603",
            "a b c d",
            "const t = `no end ${",
            "= = = =>",
        ):
            with self.subTest(part):
                entries, _, problem = scan((self.USE % part).encode())
                self.assertEqual(problem, "broken-syntax")
                self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_what_cannot_be_read_is_said(self):
        for part in ("function (", "foo(", "/* no end", "class A { m() {"):
            with self.subTest(part):
                self.assertEqual(scan((self.USE % part).encode())[2], "broken-syntax")

    def test_other_encodings(self):
        text = self.USE % "// caf\xe9"
        for code in (
            text.encode("utf-8-sig"),
            text.encode("utf-16"),
            text.encode("latin-1"),
        ):
            entries, _, problem = scan(code)
            self.assertIsNone(problem)
            self.assertEqual([e["line"] for e in entries], [3])
        _, _, problem = scan((self.USE % "x = \xe9 + 1").encode("latin-1"))
        self.assertEqual(problem, "broken-syntax")

    def test_nesting_is_bounded_and_said(self):
        cases = {
            "calls": "f(" * 5000 + ")" * 5000,
            "blocks": "{" * 5000 + "}" * 5000,
            "functions": "() => {" * 5000 + "}" * 5000,
            "arrows": "a => " * 5000 + "1",
            "types": "let a: " + "A<" * 5000 + ">" * 5000,
            "chain": "x" + ".a()" * 5000,
            "templates": "`${" * 5000 + "}`" * 5000,
            "patterns": "let " + "{a:" * 5000 + "a" + "}" * 5000 + " = b",
            "conditions": "if (a) " * 5000 + ";",
            "classes": "class A { a = " * 5000 + "1" + "}" * 5000,
        }
        for name, part in cases.items():
            with self.subTest(name):
                entries, _, problem = scan((self.USE % (part + ";")).encode())
                if name != "types":
                    self.assertEqual(problem, "nested-too-deeply")
                self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_long_lists_are_followed_or_the_file_says_so(self):
        for size in (60, 900, 1500):
            names = [*(f"own-{number}" for number in range(size)), "md5"]
            for code in (
                f"{names}.forEach((name) => createHash(name));",
                f"Object.values({dict.fromkeys(names, 'sha256') | {'x': 'md5'}})"
                ".forEach((name) => createHash(name));",
                f"const m = new Map({[[name, name] for name in names]});"
                "createHash(m.get(x));",
            ):
                with self.subTest((size, code[:9])):
                    # What one place can be chosen from has a lower limit.
                    limit = 100 if code.startswith("const") else 1000
                    code = 'import { createHash } from "crypto";\n' + code
                    entries, _, found = scan(code)
                    if size < limit:
                        self.assertIsNone(found)
                        self.assertIn("MD5", repr(entries))
                    else:
                        self.assertEqual(found, "too-complex")

    def test_text_that_grows_without_end_is_unknown(self):
        entries, _, problem = scan(
            """
            const c = require("crypto");
            function add(text) { return text + "-"; }
            let name = "md";
            for (const part of parts) { name = add(name); }
            c.createHash(name);
            c.createHash("md5");
            """,
            "a.js",
        )
        self.assertIsNone(problem)
        self.assertEqual([e["algorithm"] for e in entries], ["unknown", "MD5"])

    def test_values_through_many_functions_are_followed_for_every_library(self):
        steps = "".join(f"function f{i}() {{ return f{i + 1}(); }}\n" for i in range(5))
        for value, use, name in (
            (
                '"TLSv1"',
                'import tls from "tls"; tls.connect({ minVersion: %s });',
                "TLS 1.0",
            ),
            ('"TLSv1"', "options.minVersion = %s;", "TLS 1.0"),
            (
                "tls.connect",
                'import tls from "tls"; %s({ minVersion: "TLSv1" });',
                "TLS 1.0",
            ),
            ("crypto.subtle", '%s.digest("SHA-1", data);', "SHA-1"),
            ("window.crypto", '%s.subtle.digest("SHA-1", data);', "SHA-1"),
            ('"SHA-1"', "crypto.subtle.digest(%s, data);", "SHA-1"),
        ):
            with self.subTest(use):
                code = f"{steps}function f5() {{ return {value}; }}\n{use % 'f0()'}"
                entries, _, problem = scan(code, "a.mjs")
                self.assertIsNone(problem)
                self.assertEqual([e["algorithm"] for e in entries], [name])

    def test_objects_of_earlier_passes_do_not_fill_a_callback(self):
        # Each pass learns the result of one more function.
        steps = "".join(f"function f{i}() {{ return f{i + 1}(); }}" for i in range(9))
        rows = ", ".join(f"{{ hash: 'own-{i}' }}" for i in range(150))
        code = (
            f"const c = require('crypto'); {steps} function f9() {{ return 'md5'; }}"
            f"[{rows}].forEach((row) => go(row)); c.createHash(f0());"
        )
        entries, _, problem = scan(code, "a.js")
        self.assertIsNone(problem)
        self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_deep_callbacks_and_long_chains_are_read(self):
        code = (
            'const c = require("crypto");'
            + "run((x) => {" * 30
            + 'c.createHash("md5");'
            + "});" * 30
            + "yargs"
            + ".option('a', {})" * 90
            + ';c.createHash("sha1");'
        )
        entries, _, problem = scan(code.encode(), "a.js")
        self.assertIsNone(problem)
        self.assertEqual([e["algorithm"] for e in entries], ["MD5", "SHA-1"])

    def test_time_grows_with_the_size_only(self):
        """Four times the text may not take much more than four times as long."""
        parts = (
            *("(", "{", "[", "`${", "<a b={", "<a>", "/[", "'", "a => ", "() => 0,"),
            *("a<", "a = ", "x = x.a;", "s = s + s;", "o = {...o, a: 1};", "@a "),
            *("import a from 'jose';", "createHash(T[x]);", "h('md5');", "/ a"),
        )
        for part in parts:
            with self.subTest(part):
                times = []
                for size in (30_000, 120_000):
                    code = (part * (size // len(part))).encode()
                    began = time.process_time()
                    crypto_scan.examine("a.tsx", code)
                    times.append(time.process_time() - began)
                self.assertLess(times[1], 12 * times[0] + 0.5)

    def test_random_input_never_raises(self):
        marks = (
            "( ) { } [ ] < > / ` ' \" ${ => = . , ; : ? ! @ # \\ \n a 1 if for".split(
                " "
            )
        )
        marks += [
            "class ",
            "function ",
            "import ",
            "const ",
            "return ",
            "async ",
            "new ",
        ]
        marks += [
            "crypto.createHash(",
            "'md5'",
            "enum ",
            "type ",
            "extends ",
            "*/",
            "/*",
        ]
        chooser = random.Random(5)
        for _ in range(400):
            code = "".join(chooser.choice(marks) for _ in range(120)).encode()
            for path in ("a.js", "a.ts", "a.tsx"):
                crypto_scan.examine(path, code)


class Syntax(unittest.TestCase):
    """The reader steps over everything that the languages allow."""

    def problem(self, code, *, typed=False, elements=True):
        tokens = Tokens(textwrap.dedent(code), typed=typed, elements=elements)
        reader = Reader(tokens)
        reader.read()
        return reader.problem()

    def test_javascript(self):
        self.assertIsNone(
            self.problem(
                """
                #!/usr/bin/env node
                'use strict'
                var a = b ? c : d, e = +f, g = h ** -1
                let { x, y: [z, , ...rest] = [], ...others } = value
                async function* numbers(first, { second = 1 } = {}) { yield* first; yield }
                for await (const part of numbers()) continue
                for (var i = 0, n = 5; i < n; i++, n--) { if (i) break; else continue }
                for (const key in object) if (key) ; else delete object[key]
                do { a ||= b; a ??= c } while (a?.b?.[0]?.(1) ?? false)
                outer: while (true) { switch (a) { case 1: case b ? 1 : 2: default: break outer } }
                try { throw new Error } catch { a = 1 } finally { }
                class A extends (B, C) { static #p = 1; static { this.#p++ } get [k]() { return 1 }
                  static async *m() {} 'quoted'() {} 1() {} get; set; static = 2 }
                const o = { get: 1, async: 2, get a() { return 1 }, async *b() {}, [`c`]: 3, if: 4 }
                o.if.class.new.return /2/ 3
                tag`text ${a}`.b`more`
                const r = /[/\\]]+/gi.test('a') || a / b / c, big = 10n, hex = 0xFFn, sep = 1_000.5e-3
                export * as all from 'x'; export { a as default, b as 'c' } from 'y'
                import def, * as space from 'z'; import data from './d.json' with { type: 'json' }
                export default async () => ({}).a
                new (class { })().a; new a.b.C; new.target
                x = async => async; x = async (a) => a; x = (a, b) => ({ a, b })
                a = b
                ++c
                if (a) { } /re/.test(b)
                x = a => { } 
                /re/.test(c)
                """.strip()
            )
        )

    def test_typescript(self):
        self.assertIsNone(
            self.problem(
                """
                import type { A, B } from 'a'; import { type C, type as D } from 'b'
                export type { A }; export = value; export as namespace Name
                type F<T extends object = {}> = T extends (infer U)[] ? U : { [K in keyof T]?: T[K] }
                type G = typeof import('x') | `a${string}` | readonly string[] | (new () => A) | -1
                interface I<T> extends J<T>, K { (a: string): void; new (a: string): I<T>; readonly a?: T }
                enum Color { Red, Green = 'g', Blue = 1 << 2 } const enum E { A }
                declare global { interface Window { a: string } } declare const v: string
                namespace N.M { export const a = 1 } abstract class Q<T> implements I<T>, J {
                  private static readonly a?: Map<string, Array<T>> = new Map<string, Array<T>>()
                  constructor(private a: string, public readonly b = 1, protected c?: T) { super() }
                  abstract m(a: string): void; m(a: string): void; m(a?: any): asserts a is string { }
                  declare b: string; [key: string]: unknown; get x(): T { return this.y! } override z!: T
                  @Input() name: string; @Output({ a: 1 }) event = new EventEmitter<string>()
                }
                function f<T, U = T>(this: Window, a: T, ...rest: U[]): a is T { return a as unknown as T }
                const g = <T,>(a: T): T => a, h = async <T extends A>(a: T): Promise<T> => a
                let a = <any>b, c = d as const, e = { f: 1 } satisfies A, i = j!, k = l![0]!.m!()
                const test = (a: string): a is B => true, fn: (a: string) => void = () => {}
                if (a < b && c > (d)) { } const t = a ? (b) : c => d; f<string>('a'); new Map<A, B>
                let u: [a: string, b?: number], w: A['b'][], y: { a(b: string): void }, z: unique symbol
                for (const [a, b] of new Map<string, number>()) { } using file = open()
                export abstract class Z { } export default interface Y { }
                """,
                typed=True,
                elements=False,
            )
        )

    def test_elements(self):
        code = """
            const a = <div className="x" {...rest} on={() => { f(<b>it's</b>) }}>
              text's { cond && <A.B c:d="1" /> } {/* no */} &amp; <></> {list.map((x) => <li>{x}</li>)}
            </div>
            const b = a < c, d = <T,>(x: T) => x
            const e = cond ? <a>1</a> : <b />
            function F() { return <p>{`t ${<i>{1}</i>}`}</p> }
            """
        self.assertIsNone(self.problem(code, typed=True))
        self.assertIsNone(self.problem(code.replace("<T,>(x: T)", "(x)")))

    def test_words_that_are_special_only_in_some_places(self):
        words = "of as type get set async from satisfies using accessor static"
        words += " declare abstract readonly namespace module is asserts infer global"
        for word in words.split():
            for code in (
                "const a = 1, W = 'md5'; c.createHash(W);",
                "const W = (k) => c.createHash(k); W('md5');",
                "function f(W) { c.createHash(W); } f('md5');",
                "let W; for (W of ['md5']) c.createHash(W);",
                "const o = { W: 'md5' }; c.createHash(o.W);",
                "class A { W = 'md5'; m() { c.createHash(this.W); } } new A().m();",
            ):
                code = 'import * as c from "crypto";\n' + code.replace("W", word)
                with self.subTest(code):
                    entries, _, problem = scan(code)
                    self.assertIsNone(problem)
                    self.assertEqual([e["algorithm"] for e in entries], ["MD5"])

    def test_more_forms_of_types(self):
        for code in (
            "const f = x ? (a): T => b : c, g = x ? (a) : T => b;",
            "const f = x ? async (a): T => { return b } : c, g = x ? y ? (a): T => b : c : d;",
            "const f = (): (() => void) => g, h = (): (string | null) => g;",
            "const f = (): (a: string) => void => g, h = (): (() => void)[] => g;",
            "declare function f<T extends A<{ a: B }>, U = {}>(a: T): U; declare let {a}: { a: B };",
            "declare abstract class A<T = {}> extends B<T, { a: C }> { static readonly [d]: E }",
            "declare const a: <T extends B<{}>>(c: { d: T }) => T; declare module 'e';",
            "interface A<B = { c: D }> extends E<{}> { f: B } declare global { let a: B }",
            "function f<const T extends A>(a: T) { } type A = B<<T>(a: T) => T>;",
            "a?.<B>(c); f(A<() => void>, b); const c = A<B>; x = a < b ? c > d : e;",
            "class A { @b() [c](@d() e: F) { } constructor(private [f]: G, public ...h) { } }",
            "class A extends class { b() { } } { } export = { a: 1 };",
            "a ? (b): c => d<e, f>`g` : h; (): ({ a: B; c: D }) => e;",
            "async () => { await using a = b; for (await using c of d) { } }; with (a) { b }",
            "function f(a: any): a is string; let b = c as abstract new (d: E) => F;",
        ):
            with self.subTest(code):
                self.assertIsNone(self.problem(code, typed=True, elements=False))
        code = """
            class A extends B<{ a: <T>(b: T) => T }, {}> { }
            <A b={() => <c>(d)</c>} />
            """
        self.assertIsNone(self.problem(code, typed=True))

    def test_values_that_look_like_types(self):
        start = 'import c from "node:crypto";\n'
        call = 'c.createHash("md5")'
        for code in (
            f"a < {call}.digest().length >\nb;",
            f"a < {call}.digest().length > (b);",
            f"a < ({call}) >\nb;",
            f"const v = a ? b ? ({call}) : x => x : d;",
            f"a as B[] < ({call}) > (b);",
            f"a < (b ? {call} : d) > (e);",
            f"const v = a ? b ? (d, {call}) : x => x : d;",
            f"const v = a ? b ? ({{ k: {call} }}) : x => x : d;",
            f"const v = a ? (d = {call}): T => d : b;",
            f"f<{{ a(); b(c: D): E }}>({call});",
            "c.createHash<<const T>(a: T) => T, B>('md5');",
            f"f<{{ a: B<C>\n(d: E): F\n[g.h](): H\n<I>(j: I): I }}>({call});",
        ):
            with self.subTest(code):
                entries, _, problem = scan(start + code, "a.ts")
                self.assertEqual([e["algorithm"] for e in entries], ["MD5"])
                self.assertIsNone(problem)
        for between in ("; 2 > 1; 4 > 3;", ", d = 2 > 1, e = 4 > 3;"):
            code = f"const bits = 1 << 10{between}\n"
            code += 'c.generateKeyPairSync("rsa", { modulusLength: bits });'
            entries, _, _ = scan(start + code, "a.ts")
            self.assertEqual(entries[0]["parameters"], {"key_bits": 1024})


class Choice(unittest.TestCase):
    def test_which_files_are_read(self):
        for name in (
            "a.js",
            "a.mjs",
            "a.cjs",
            "a.jsx",
            "a.ts",
            "a.mts",
            "a.cts",
            "A.TSX",
        ):
            self.assertTrue(crypto_javascript.wants(name, b""), name)
        for name in ("a.json", "a.java", "js", "a.js.map", "a.vue"):
            self.assertFalse(crypto_javascript.wants(name, b""), name)

    def test_types_are_not_elements(self):
        code = 'const a = <Buffer>c; require("crypto").createHash("md5"); // </Buffer>'
        self.assertEqual(len(scan(code, "a.ts")[0]), 1)


if __name__ == "__main__":
    unittest.main()
