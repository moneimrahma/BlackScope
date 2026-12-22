"""The code scan on fictional Go files.

A comment at the end of a line says what is expected there. After //= stand items:
algorithm, first letters of the classes, purpose. After //? stand kinds of hints.
Every line without such a comment must stay without an item.
"""

import re
import time
import unittest

from blackscope import crypto_catalog, crypto_scan
from blackscope.crypto_go_reader import MAX_DEPTH, Reader

PURPOSES = {
    "exchange": "key-exchange-or-encryption",
    "sign": "signature",
    "cert": "certificate",
    "?": "unknown",
}
STANDARD = (
    *("crypto", "crypto/dsa", "crypto/ecdh", "crypto/ecdsa", "crypto/ed25519"),
    *("crypto/elliptic", "crypto/hmac", "crypto/hpke", "crypto/md5"),
    *("crypto/mldsa", "crypto/mlkem", "crypto/rand", "crypto/rc4", "crypto/rsa"),
    *("crypto/sha1", "crypto/sha256", "crypto/tls", "crypto/x509", "net/http"),
    *("os/exec", "slices", "github.com/golang-jwt/jwt/v5", "golang.org/x/crypto/ssh"),
)
# On one line, so that line 2 of a file is the first line of the case.
HEAD = "package demo; import (" + "; ".join(f'"{name}"' for name in STANDARD) + ")\n"


def scan(code, path="src/app.go"):
    code = code if isinstance(code, bytes) else code.encode()
    return crypto_scan.examine(path, code)


def expected(code):
    items, hints = [], []
    for number, line in enumerate(code.split("\n"), 1):
        if match := re.search(r"//= (.*)", line):
            for part in match[1].split(" | "):
                algorithm, classes, purpose = part.rsplit(" ", 2)
                items.append((number, algorithm, classes, PURPOSES[purpose]))
        if match := re.search(r"//\? (.*)", line):
            hints += [(number, kind) for kind in match[1].split()]
    return sorted(items), sorted(hints)


class GoCase(unittest.TestCase):
    maxDiff = None

    def check(self, code, head=HEAD):
        """Compare all items and hints with the comments, and return the entries."""
        code = head + code.strip("\n")
        entries, hints, problem = scan(code)
        found = sorted(
            (
                e["line"],
                e["algorithm"],
                "".join(name[0] for name in e["classes"]),
                e["purpose"],
            )
            for e in entries
            if e["classes"]
        )
        told = sorted((h["line"], h["kind"]) for h in hints if h["kind"] != "import")
        self.assertEqual((found, told), expected(code), code[len(head) :])
        self.assertIsNone(problem)
        return entries


class Standard(GoCase):
    def test_rsa(self):
        entries = self.check("""
const small = 1 << 9
func keys() {
	a, _ := rsa.GenerateKey(rand.Reader, 2048) //= RSA q ?
	b, err := rsa.GenerateKey(rand.Reader, 2*small) //= RSA qo sign
	c, _ := rsa.GenerateKey(rand.Reader, bits()) //= RSA q exchange
	rsa.SignPSS(rand.Reader, b, crypto.SHA256, digest, nil)
	c.Decrypt(rand.Reader, text, &rsa.OAEPOptions{Hash: crypto.SHA256})
}
func verify(key *rsa.PublicKey) error {
	return rsa.VerifyPKCS1v15(key, crypto.SHA1, digest, sig) //= RSA qo sign
}
func seal(key *rsa.PublicKey) {
	rsa.EncryptOAEP(sha1.New(), rand.Reader, key, text, nil) //= RSA q exchange
}
""")
        self.assertEqual(
            [e["parameters"] for e in entries],
            [
                {"key_bits": 2048},
                {"key_bits": 1024},
                {},
                {"signature_hash": "SHA-1"},
                {},
            ],
        )

    def test_curves(self):
        entries = self.check("""
func keys() {
	a, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader) //= ECDSA q sign
	a.Sign(rand.Reader, digest, crypto.SHA256)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= ECDH q exchange
	turned, _ := b.ECDH()
	turned.ECDH(peer)
	c, _ := ecdh.P384().GenerateKey(rand.Reader) //= ECDH q exchange
	c.ECDH(peer)
	curve := ecdh.X25519() //= X25519 q exchange
	d, _ := curve.GenerateKey(rand.Reader)
	d.ECDH(peer)
	public, private, _ := ed25519.GenerateKey(nil) //= Ed25519 q sign
	ed25519.Sign(private, text)
	ed25519.Verify(public, text, sig)
}
""")
        self.assertEqual(
            [e["parameters"].get("curve") for e in entries],
            ["P-224", "P-256", "P-384", None, None],
        )

    def test_a_written_type_counts_if_nothing_else_is_known(self):
        self.check("""
func load() (*rsa.PrivateKey, error) { return remote.Load() }
func pick() crypto.Signer { return remote.Pick() }
func own() crypto.Signer {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= ECDSA q sign
	return key
}
func sign(key crypto.Signer) { key.Sign(rand.Reader, digest, crypto.SHA256) }
func f() (n int, err error) {
	key, _ := load()
	key.Sign(rand.Reader, digest, crypto.SHA256) //= RSA q sign
	pick().Sign(rand.Reader, digest, crypto.SHA256) //= unknown u sign
	own().Sign(rand.Reader, digest, crypto.SHA256)
	_, other, _ := ed25519.GenerateKey(nil) //= Ed25519 q sign
	sign(other)
	return
}
func fetch() (*rsa.PrivateKey, error) { return remote.Load() }
func either(old bool) {
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= ECDSA q sign
	if old { signer, _ = fetch() }
	signer.Sign(rand.Reader, digest, crypto.SHA256) //= RSA q sign
}
""")

    def test_methods_of_a_type_from_another_file(self):
        self.check("""
func (s *remote) sign() { s.key.Sign(rand.Reader, digest, crypto.SHA256) }
func (s *remote) start() {
	s.key, _ = rsa.GenerateKey(rand.Reader, 2048) //= RSA q sign
}
""")

    def test_keys_made_by_hand(self):
        entries = self.check("""
func f() {
	public := ecdsa.PublicKey{
		Curve: elliptic.P256(), X: x, Y: y} //= ECDSA q sign
	ecdsa.VerifyASN1(&public, digest, sig)
	rsa.VerifyPSS(&rsa.PublicKey{N: n, E: 65537}, crypto.SHA256, digest, sig, nil) //= RSA q sign
	ed25519.PrivateKey(data).Sign(nil, text, crypto.Hash(0)) //= Ed25519 q sign
	key, _ := rsa.GenerateKey(rand.Reader, 2048) //= RSA q sign
	crypto.Signer(key).Sign(rand.Reader, digest, crypto.SHA256)
}
""")
        self.assertEqual(entries[0]["parameters"], {"curve": "P-256"})

    def test_dsa_and_old_ciphers(self):
        self.check("""
func old() {
	var parameters dsa.Parameters
	dsa.GenerateParameters(&parameters, rand.Reader, dsa.L1024N160) //= DSA qo sign
	rc4.NewCipher(secret) //= RC4 o exchange
	md5.Sum(text) //= MD5 o ?
	h := sha1.New() //= SHA-1 o ?
	h.Write(text)
}
""")

    def test_a_key_in_a_struct_is_one_item(self):
        for made in ("Box{key: key}", "&Box{key}", "new(Box).with(key)"):
            self.check(f"""
func (b *Box) with(key *ecdsa.PrivateKey) *Box {{ b.key = key; return b }}
func (b *Box) Sign(d []byte) ([]byte, error) {{
	return ecdsa.SignASN1(rand.Reader, b.key, d)
}}
type Box struct {{ key *ecdsa.PrivateKey }}
func make() any {{
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) //= ECDSA q sign
	return {made}
}}
""")

    def test_loaded_keys(self):
        entries = self.check("""
func load(der []byte) {
	some, _ := x509.ParsePKCS8PrivateKey(der) //? loaded-key
	some.(crypto.Signer).Sign(rand.Reader, digest, crypto.SHA256) //= unknown u sign
	public, _ := x509.ParsePKIXPublicKey(der) //? loaded-key
	switch key := public.(type) {
	case *rsa.PublicKey:
		rsa.VerifyPSS(key, crypto.SHA256, digest, sig, nil) //= RSA q sign
	case *ecdsa.PublicKey:
		ecdsa.VerifyASN1(key, digest, sig) //= ECDSA q sign
	case ed25519.PublicKey:
		panic("not used")
	}
	other, _ := ssh.ParseRawPrivateKey(der) //? loaded-key
	key := other.(*rsa.PrivateKey) //= RSA q sign
	rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, nil)
	peer := any(der).(*rsa.PrivateKey)
}
""")
        self.assertEqual(entries[0]["api"], "crypto.Signer.Sign")

    def test_certificates(self):
        entries = self.check("""
func issue() {
	key, _ := rsa.GenerateKey(rand.Reader, 4096) //= RSA q cert
	root := &x509.Certificate{IsCA: true}
	x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key) //= RSA q cert
	leaf := &x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}
	x509.CreateCertificate(rand.Reader, leaf, root, other, signer) //= RSA qo cert
	request := &x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}
	x509.CreateCertificateRequest(rand.Reader, request, signer) //= ECDSA q cert
}
""")
        self.assertTrue(entries[1]["parameters"]["long_lived"])

    def test_one_of_two_kinds_of_keys(self):
        self.check("""
func issue(old bool) {
	var key crypto.Signer
	curve := ecdh.P256()
	if old {
		key, _ = rsa.GenerateKey(rand.Reader, 2048) //= RSA q cert
	} else {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= ECDSA q sign
		curve = ecdh.X25519()
	}
	x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), key) //= ECDSA q cert | RSA q cert
	hpke.DHKEM(curve) //= ECDH q exchange | X25519 q exchange
	size := mldsa.MLDSA44()
	if old { size = mldsa.MLDSA65() }
	mldsa.GenerateKey(size) //= ML-DSA p sign
}
""")

    def test_already_migrated(self):
        entries = self.check("""
func modern() {
	key, _ := mlkem.GenerateKey768() //= ML-KEM p exchange
	key.Decapsulate(text)
	signer, _ := mldsa.GenerateKey(mldsa.MLDSA65()) //= ML-DSA p sign
	signer.Sign(rand.Reader, text, nil)
	hpke.MLKEM768X25519() //= MLKEM768-X25519 p exchange
	hpke.MLKEM768P256() //= MLKEM768-P256 p exchange
	hpke.MLKEM1024P384() //= MLKEM1024-P384 p exchange
	hpke.NewKEM(0x647a) //= MLKEM768-X25519 p exchange
	sha256.Sum256(text)
}
""")
        self.assertEqual(entries[0]["parameters"], {"set": "ML-KEM-768"})
        self.assertEqual(entries[-1]["algorithm"], "SHA-2")


class Settings(GoCase):
    def test_tls(self):
        entries = self.check("""
var modern = &tls.Config{
	MinVersion: tls.VersionTLS13,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, //= X25519MLKEM768 p exchange
}
var mixed = tls.Config{
	CurvePreferences: []tls.CurveID{ //= X25519MLKEM768 p exchange | X25519 q exchange
		tls.X25519MLKEM768, tls.X25519},
}
func old(server *http.Server) {
	c := new(tls.Config)
	c.MinVersion = 0x0301 //= TLS 1.0 o exchange
	c.CurvePreferences = []tls.CurveID{tls.CurveP256} //= ECDH q exchange
	server.TLSConfig.MinVersion = tls.VersionTLS11 //= TLS 1.1 o exchange
}
""")
        fallback = next(e for e in entries if e["algorithm"] == "X25519")
        self.assertIn("fallback", fallback["note"])

    def test_suites(self):
        self.check("""
var groups = []tls.CurveID{tls.X25519MLKEM768}
var a = tls.Config{
	CurvePreferences: groups, //= X25519MLKEM768 p exchange
	CipherSuites: []uint16{ //= RC4 o exchange | RSA q exchange
		tls.TLS_RSA_WITH_RC4_128_SHA},
}
var b = tls.Config{
	CurvePreferences: groups, //= X25519MLKEM768 p exchange
	CipherSuites: append(shared, 0xc02f), //= ECDH q exchange | RSA q sign
}
var shared = []uint16{tls.TLS_AES_128_GCM_SHA256}
var c = tls.Config{
	MinVersion: tls.VersionTLS13, CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
	CurvePreferences: groups, //= X25519MLKEM768 p exchange
}
""")

    def test_defaults_are_hints_that_name_the_version(self):
        code = """
var a = &tls.Config{} //? library-default
var b = &tls.Config{MinVersion: tls.VersionTLS12} //? library-default
var c = tls.Config{MaxVersion: tls.VersionTLS12} //? library-default
func f() {
	http.ListenAndServeTLS(":443", "cert", "key", nil) //? library-default
	d := &ssh.ClientConfig{User: "demo"} //? library-default
	e := &tls.Config{}
	e.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} //= X25519MLKEM768 p exchange
}
"""
        self.check(code)
        notes = [h["note"] for h in scan(HEAD + code)[1] if h["note"]]
        self.assertIn("Go 1.24", notes[0])
        self.assertIn("below TLS 1.3", notes[2])
        self.assertIn("0.38.0", notes[4])
        plain = 'package demo\nimport "net/http"\nfunc f(s http.Server) { %s }'
        for body, count in (
            ('s.ListenAndServeTLS("cert", "key")', 1),
            ('s.ListenAndServe("cert")', 0),
        ):
            self.assertEqual(len(scan(plain % body)[1]), count)

    def test_debug_lines(self):
        lines = (
            "//go:debug tls10server=1 //= TLS 1.0 o exchange",
            "//go:debug tls3des=0",
            "// go:debug tls3des=1",
        )
        entries, _, _ = scan("//go:debug tls10server=1\npackage demo\n")
        self.assertEqual(
            [(e["line"], e["algorithm"]) for e in entries], [(1, "TLS 1.0")]
        )
        self.assertIn("Go 1.27 removed", entries[0]["note"])
        entries, _, _ = scan("//go:debug tlsmlkem=0\npackage demo\n")
        self.assertEqual(entries[0]["classes"], ["quantum-vulnerable"])
        for text in (*lines[1:], "package demo\n//go:debug tls10server=1"):
            self.assertEqual(scan(text + "\npackage demo\n")[0], [])

    def test_ssh(self):
        self.check("""
func f() {
	signer, _ := ssh.ParsePrivateKey(pem) //? loaded-key
	c := &ssh.ClientConfig{Auth: keys(signer)}
	c.KeyExchanges = []string{ //= mlkem768x25519-sha256 p exchange | X25519 q exchange
		ssh.KeyExchangeMLKEM768X25519, "curve25519-sha256"}
	c.Ciphers = []string{"aes128-ctr", "arcfour"} //= RC4 o exchange
	c.MACs = []string{"hmac-sha1"}
	c.HostKeyAlgorithms = []string{ssh.KeyAlgoED25519} //= Ed25519 q sign
	ssh.FingerprintLegacyMD5(key) //= MD5 o ?
}
""")


TOKENS = {
    '"github.com/go-jose/go-jose/v4"': """
func f() {
	jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil) //= RSA q sign
	jose.NewEncrypter(jose.A256GCM, jose.Recipient{
		Algorithm: jose.ECDH_ES, Key: key}, nil) //= ECDH q exchange
	jose.ParseSigned(text, []jose.SignatureAlgorithm{"ES256"}) //= ECDSA q sign
	jose.NewSigner(jose.SigningKey{jose.HS256, key}, nil)
}
""",
    '"github.com/open-quantum-safe/liboqs-go/oqs"': """
func f() {
	kem := oqs.KeyEncapsulation{}
	kem.Init("ML-KEM-768", nil) //= ML-KEM p exchange
	defer kem.Clean()
	signer := &oqs.Signature{}
	signer.Init("ML-DSA-65", nil) //= ML-DSA p sign
	var other oqs.Signature
	other.Init(name, nil) //= unknown u sign
}
""",
    '"github.com/lestrrat-go/jwx/v3/jwa"; "github.com/lestrrat-go/jwx/v3/jwt"': """
func f() {
	jwt.Sign(token, jwt.WithKey(jwa.RS256(), key)) //= RSA q sign
	jwt.Sign(token, jwt.WithKey(jwa.HS256(), key))
	jwt.Parse(token, jwt.WithVerify(false))
}
""",
    '"github.com/go-chi/jwtauth/v5"': """
var a = jwtauth.New("HS256", []byte("demo"), nil)
var b = jwtauth.New("RS256", key, nil) //= RSA q sign
""",
    'jwt "github.com/appleboy/gin-jwt/v2"': """
var a = jwt.GinJWTMiddleware{SigningAlgorithm: "RS512"} //= RSA q sign
var b = jwt.GinJWTMiddleware{Realm: "RS512"}
""",
    '"github.com/labstack/echo-jwt/v4"': """
var a = echojwt.Config{SigningMethod: "ES256"} //= ECDSA q sign
var b = echojwt.Config{SigningKey: key}
""",
}


class Tokens(GoCase):
    def test_signing(self):
        self.check("""
func f() {
	jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key) //= RSA q sign
	jwt.New(jwt.GetSigningMethod("ES256")) //= ECDSA q sign
	jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	jwt.New(method()) //= unknown u sign
	jwt.SigningMethodPS256.Sign(text, key) //= RSA q sign
	jwt.SigningMethodHS256.Sign(text, key)
}
""")

    def test_checking(self):
        for body in (
            """
	jwt.Parse(text, find) //= unknown u sign""",
            """
	jwt.Parse(text, find,
		jwt.WithValidMethods([]string{"PS256"})) //= RSA q sign""",
            """
	jwt.Parse(text, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok { //= ECDSA q sign
			return nil, bad
		}
		return public, nil
	})""",
            """
	jwt.Parse(text, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "RS256" { return nil, bad } //= RSA q sign
		return public, nil
	})""",
            """
	jwt.Parse(text, func(t *jwt.Token) (any, error) { return []byte(secret), nil })""",
            """
	key, _ := jwt.ParseRSAPublicKeyFromPEM(pem) //= RSA q sign
	jwt.Parse(text, func(t *jwt.Token) (any, error) { return key, nil })""",
        ):
            self.check("func f() {" + body + "\n}")

    def test_a_check_counts_for_its_own_call_only(self):
        self.check("""
func f(options []jwt.ParserOption) {
	jwt.Parse(a, find, jwt.WithValidMethods([]string{"HS256"}))
	jwt.Parse(b, find) //= unknown u sign
	jwt.NewParser(jwt.WithValidMethods([]string{"HS256"})).Parse(a, find)
	jwt.NewParser().ParseWithClaims(b, claims, find) //= unknown u sign
	jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	parser := jwt.Parser{ValidMethods: []string{"RS256"}} //= RSA q sign
	parser.Parse(a, find)
	jwt.Parse(a, checked)
	jwt.Parse(b, unchecked) //= unknown u sign
}
func checked(t *jwt.Token) (any, error) {
	if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, bad }
	return key, nil
}
func unchecked(t *jwt.Token) (any, error) { return key, nil }
""")

    def test_other_libraries(self):
        for imports, code in TOKENS.items():
            self.check(code, f"package demo; import ({imports})\n")


class Rulings(GoCase):
    """Contract 1.4, where another test does not show it already."""

    def test_1_hmac_is_no_finding(self):
        entries = self.check("""
func f() {
	hmac.New(sha1.New, key)
	hmac.New(func() hash.Hash { return md5.New() }, key)
	hmac.New(sha256.New, key)
}
""")
        self.assertEqual([e["algorithm"] for e in entries], ["HMAC"] * 3)
        self.assertEqual(
            ["SHA-2" in (e["note"] or "") for e in entries], [True, True, False]
        )

    def test_4_parts_combined_by_hand_say_so(self):
        entries = self.check("""
func f() {
	key, _ := ecdh.X25519().GenerateKey(rand.Reader) //= X25519 q exchange
	old, _ := key.ECDH(peer)
	_, fresh := remote.Encapsulate()
	local, _ := mlkem.GenerateKey768() //= ML-KEM p exchange
	secret := append(old, fresh...)
}
""")
        self.assertIn("ML-KEM", entries[0]["note"])

    def test_9_wrappers(self):
        self.check("""
func sign(method jwt.SigningMethod) { jwt.NewWithClaims(method, claims) }
func sum(h crypto.Hash) { x := h.New(); x.Write(text) }
func config(lowest uint16) *tls.Config {
	return &tls.Config{MinVersion: lowest, CurvePreferences: groups()} //= unknown u exchange
}
func key(bits int) { rsa.GenerateKey(rand.Reader, bits) } //= RSA qo ?
func main() {
	sign(jwt.SigningMethodES256) //= ECDSA q sign
	sign(jwt.SigningMethodHS256)
	sum(crypto.MD5) //= MD5 o ?
	sum(crypto.SHA256)
	config(tls.VersionTLS10) //= TLS 1.0 o exchange
	config(tls.VersionTLS13)
	key(1024)
}
""")

    def test_10_tables(self):
        entries = self.check("""
var methods = map[string]jwt.SigningMethod{
	"a": jwt.SigningMethodRS256, "b": jwt.SigningMethodHS256}
func f(name string) {
	jwt.New(methods[name]) //= unknown u sign
	jwt.New(methods["b"])
}
""")
        self.assertIn("RSA, HMAC", entries[0]["note"])
        entries = self.check("""
var hashes = map[string]crypto.Hash{"a": crypto.MD5, "b": crypto.SHA256}
func f(name string) { hashes[name].New() } //= unknown u ?
""")
        self.assertEqual(len(entries), 1)
        self.check("""
var names = []string{"RS256"} //? unused-name
const old = crypto.SHA1 //? unused-name
const used = crypto.MD5
func f() { used.New() } //= MD5 o ?
""")

    def test_11_the_openssl_program_is_a_hint(self):
        self.check("""
func f() {
	exec.Command("openssl", "genrsa", "1024").Run() //? openssl-program
	exec.CommandContext(ctx, "/usr/bin/openssl", "md5") //? openssl-program
	exec.Command("ls", "openssl")
	exec.CommandContext(openssl, "ls")
}
""")

    def test_15_a_clear_setting_counts_on_any_object(self):
        self.check("""
type server struct { conf *tls.Config }
func f(a *tls.Config, b *http.Server, s server) {
	a.MinVersion = 0x0301 //= TLS 1.0 o exchange
	b.TLSConfig.MinVersion = tls.VersionTLS11 //= TLS 1.1 o exchange
	b.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519} //= X25519 q exchange
	s.conf.MinVersion = tls.VersionTLS10 //= TLS 1.0 o exchange
	b.MinVersion = 0x0301
	b.Ciphers = []string{"RC4"} //? unused-name
}
var a = http.Options{MinVersion: tls.VersionTLS10} //= TLS 1.0 o exchange
var b = http.Options{MinVersion: "1.0"}
var c = http.Options{
	CipherSuites: []uint16{ //= RC4 o exchange | RSA q exchange
		tls.TLS_RSA_WITH_RC4_128_SHA}}
""")

    def test_16_a_comparison_is_no_use(self):
        self.check("""
func f(c *tls.Config, name string) {
	if c.MinVersion == tls.VersionTLS10 || name == "RS256" { panic(1) }
	old := c.MaxVersion < tls.VersionTLS11
	if slices.Contains(c.CipherSuites, tls.TLS_RSA_WITH_RC4_128_SHA) { panic(2) }
	if slices.Contains([]uint16{tls.VersionTLS10, tls.VersionTLS11}, c.MinVersion) {
		panic(tls.VersionName(tls.VersionTLS10))
	}
	if leaf.SignatureAlgorithm == x509.SHA1WithRSA { panic(3) }
	switch leaf.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA:
		panic(4)
	}
}
""")

    def test_17_one_key_that_signs_and_encrypts(self):
        entries = self.check("""
type box struct { key *rsa.PrivateKey }
func (b *box) sign() { rsa.SignPSS(rand.Reader, b.key, crypto.SHA256, digest, nil) }
func (b *box) open() { rsa.DecryptOAEP(sha256.New(), rand.Reader, b.key, text, nil) }
func make() box {
	key, _ := rsa.GenerateKey(rand.Reader, 2048) //= RSA q exchange
	return box{key}
}
func f(key *rsa.PrivateKey) {
	key.Decrypt(rand.Reader, text, nil) //= RSA q exchange
	key.Sign(rand.Reader, digest, crypto.SHA256)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) //= ECDH q exchange
	other.Sign(rand.Reader, digest, crypto.SHA256)
	turned, _ := other.ECDH()
	turned.ECDH(peer)
}
""")
        for entry in entries:
            self.assertIn("also signs", entry["note"])

    def test_20_a_value_that_is_set_again(self):
        self.check("""
var size = 1024
func f(x bool, n int) {
	if x {
		h := crypto.SHA1 //? unused-name
		h = crypto.SHA256
		h.New()
	}
	bits := 1024
	for bits = 3072; n < 9; n++ { rsa.GenerateKey(rand.Reader, bits) } //= RSA q ?
	for i := range names { bits = 4096; rsa.GenerateKey(rand.Reader, bits) } //= RSA q ?
	size = 3072
	rsa.GenerateKey(rand.Reader, size) //= RSA q ?
	other := 1024
	switch n {
	case 1:
		other = 4096
		rsa.GenerateKey(rand.Reader, other) //= RSA q ?
	default:
		other = 2048
	}
	rsa.GenerateKey(rand.Reader, other) //= RSA q ?
	third := 1024
	if err := g(); err != nil { return } else if x { third = 3072 } else { third = 4096 }
	rsa.GenerateKey(rand.Reader, third) //= RSA q ?
	five := uint16(tls.VersionTLS10) //? unused-name
	if x { five = tls.VersionTLS12 } else { five = tls.VersionTLS13 }
	server.TLSConfig.MinVersion = five
	six := 1024
	for { six = 4096; if x { break } }
	rsa.GenerateKey(rand.Reader, six) //= RSA q ?
	fourth := 1024
	if !x { fourth = 2048 } else { panic("too short") }
	rsa.GenerateKey(rand.Reader, fourth) //= RSA q ?
}
""")

    def test_20_both_values_that_are_possible(self):
        self.check("""
func f(x bool, n int) {
	lowest := uint16(tls.VersionTLS10)
	if x { lowest = tls.VersionTLS12 }
	server.TLSConfig.MinVersion = lowest //= TLS 1.0 o exchange
	bits := 4096
	switch n {
	case 1:
		bits = 512
		fallthrough
	case 2:
		rsa.GenerateKey(rand.Reader, bits) //= RSA qo ?
	case 3:
		bits = 1024
		break
	}
	rsa.GenerateKey(rand.Reader, bits) //= RSA qo ?
	other := 1024
	for i := range names {
		rsa.GenerateKey(rand.Reader, other) //= RSA qo ?
		other = 4096
	}
	rsa.GenerateKey(rand.Reader, other) //= RSA qo ?
	third := 1024
	switch n { case 1: third = 4096 }
	rsa.GenerateKey(rand.Reader, third) //= RSA qo ?
	fourth := 1024
	for range names { fourth = 4096 }
	rsa.GenerateKey(rand.Reader, fourth) //= RSA qo ?
	fifth := 4096
	for {
		rsa.GenerateKey(rand.Reader, fifth) //= RSA q ?
		fifth = 1024
		if x { break }
		fifth = 3072
	}
	rsa.GenerateKey(rand.Reader, fifth) //= RSA qo ?
	var h func() hash.Hash
	if x { h = md5.New } else if n > 2 { h = sha1.New } else { h = sha256.New }
	h() //= MD5 o ? | SHA-1 o ?
}
""")

    def test_a_loop_without_an_end_goes_on_only_after_break(self):
        self.check("""
func f(x bool, n int) {
	one := 1024
	for { one = 4096; if x { break } }
	rsa.GenerateKey(rand.Reader, one) //= RSA q ?
	two := 1024
	for i := 0; ; i++ { two = 4096; if i > 3 { break } }
	rsa.GenerateKey(rand.Reader, two) //= RSA q ?
	three := 1024
	for true { if x { three = 512; continue }; three = 4096; break }
	rsa.GenerateKey(rand.Reader, three) //= RSA q ?
	four := 4096
	for { if x { four = 1024; break }; four = 3072 }
	rsa.GenerateKey(rand.Reader, four) //= RSA qo ?
	five := 1024
	for n < 9 { five = 4096; if x { break } }
	rsa.GenerateKey(rand.Reader, five) //= RSA qo ?
	six := 1024
	for range names { six = 4096 }
	rsa.GenerateKey(rand.Reader, six) //= RSA qo ?
}
""")

    def test_break_and_continue_with_a_label(self):
        self.check("""
func f(x bool, n int) {
	one := 1024
outer:
	for {
		for { one = 4096; break outer }
	}
	rsa.GenerateKey(rand.Reader, one) //= RSA q ?
	two := 1024
wait:
	for {
		select {
		case <-ready: two = 4096; break wait
		case <-late: break
		}
	}
	rsa.GenerateKey(rand.Reader, two) //= RSA q ?
	three := 4096
again:
	for i := 0; i < n; i++ {
		rsa.GenerateKey(rand.Reader, three) //= RSA qo ?
		for { three = 1024; continue again }
	}
	four := 512
choice:
	switch n {
	case 1: for { four = 1024; break choice }
	default: four = 3072
	}
	rsa.GenerateKey(rand.Reader, four) //= RSA qo ?
next:
	for five := 4096; ; five = 1024 {
		rsa.GenerateKey(rand.Reader, five) //= RSA qo ?
		for i := 0; ; i++ { continue next }
	}
}
""")

    def test_the_last_part_of_a_loop_comes_after_its_body(self):
        entries = self.check("""
func f(x bool) {
	for bits := 1024; bits < 9000; bits *= 2 { rsa.GenerateKey(rand.Reader, bits) } //= RSA qo ?
	for bits := 4096; ; bits = 1024 {
		rsa.GenerateKey(rand.Reader, bits) //= RSA q ?
		break
	}
	for bits := 4096; ; bits = 1024 {
		rsa.GenerateKey(rand.Reader, bits) //= RSA qo ?
		if x { continue }
		break
	}
	for bits := 4096; ; bits = 1024 {
		rsa.GenerateKey(rand.Reader, bits) //= RSA qo ?
		switch n { case 1: continue }
		break
	}
}
""")
        self.assertEqual(entries[0]["parameters"], {"key_bits": 1024})

    def test_deferred_code_runs_after_every_return(self):
        self.check("""
func f(x bool) {
	one := 1024
	defer func() { rsa.GenerateKey(rand.Reader, one) }() //= RSA q ?
	one = 4096
}
func g(x bool) error {
	two := 1024
	defer func() { rsa.GenerateKey(rand.Reader, two) }() //= RSA qo ?
	if x {
		defer func() { close() }()
		return nil
	}
	two = 4096
	return nil
}
func l(x bool) error {
	bits := 1024
	defer func() { rsa.GenerateKey(rand.Reader, bits) }() //= RSA q ?
	bits = 3072
	if x { defer func() { close() }(); return nil }
	return nil
}
func h(x bool) error {
	three, four := 1024, 4096
	defer func() { rsa.GenerateKey(rand.Reader, three) }() //= RSA q ?
	three = 3072
	defer func() { rsa.GenerateKey(rand.Reader, four) }() //= RSA qo ?
	for { if x { four = 1024; return nil }; four = 3072 }
}
func i() {
	five := 1024
	defer rsa.GenerateKey(rand.Reader, five) //= RSA qo ?
	five = 4096
	six := 4096
	defer func() { six = 1024 }()
	rsa.GenerateKey(rand.Reader, six) //= RSA q ?
}
func j() (bits int) {
	defer func() { close() }()
	return 1024
}
func k() { rsa.GenerateKey(rand.Reader, j()) } //= RSA qo ?
""")

    def test_a_panic_runs_deferred_code(self):
        for ending, more in (
            ("panic(text)", "o"),
            ("log.Panicf(text)", "o"),
            ("os.Exit(1)", ""),
        ):
            with self.subTest(ending):
                self.check(f"""
func f(x bool) {{
	bits := 4096
	defer func() {{ rsa.GenerateKey(rand.Reader, bits) }}() //= RSA q{more} ?
	if x {{ bits = 1024; {ending} }}
	bits = 3072
}}
""")

    def test_deferred_code_that_is_not_called(self):
        for word in ("defer", "go"):
            entries, _, problem = scan(
                HEAD + f"func f() {{ md5.New(); {word} func() {{}} }}"
            )
            self.assertEqual([e["algorithm"] for e in entries], ["MD5"])
            self.assertEqual(problem, "broken-syntax")

    def test_two_objects_of_one_type(self):
        self.check("""
type plan struct { bits int; lowest uint16; sum crypto.Hash }
func newPlan(bits int) *plan { return &plan{bits: bits} }
func tryPlan(bits int) (*plan, error) { return &plan{bits: bits}, nil }
func (p *plan) size() int { return p.bits }
func (p *plan) set(bits int) { p.bits = bits }
func (p plan) make() { rsa.GenerateKey(rand.Reader, p.bits) } //= RSA q ?
func from(p *plan) { rsa.GenerateKey(rand.Reader, p.bits) } //= RSA q ?
var before, now = plan{bits: 1024}, plan{bits: 3072}
func f(key *rsa.PrivateKey) {
	old := plan{1024, tls.VersionTLS10, crypto.SHA1} //= TLS 1.0 o exchange | SHA-1 o ?
	fresh := plan{3072, tls.VersionTLS13, crypto.SHA384}
	rsa.GenerateKey(rand.Reader, fresh.bits) //= RSA q ?
	rsa.SignPSS(rand.Reader, key, fresh.sum, digest, nil) //= RSA q sign
	server.TLSConfig.MinVersion = fresh.lowest
	rsa.GenerateKey(rand.Reader, old.bits) //= RSA qo ?
	a, b := newPlan(1024), newPlan(3072)
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
	rsa.GenerateKey(rand.Reader, b.size()) //= RSA q ?
	c, err := tryPlan(1024)
	d, err := tryPlan(3072)
	rsa.GenerateKey(rand.Reader, d.bits) //= RSA q ?
	var g, h plan
	g.set(1024)
	h.set(3072)
	rsa.GenerateKey(rand.Reader, h.bits) //= RSA q ?
	i, j := new(plan), new(plan)
	i.bits, j.bits = 1024, 3072
	rsa.GenerateKey(rand.Reader, j.bits) //= RSA q ?
	rsa.GenerateKey(rand.Reader, now.bits) //= RSA q ?
	fresh.make()
	from(b)
}
""")

    def test_objects_that_can_be_the_same(self):
        self.check("""
type plan struct { bits int }
func (p *plan) weaken() { p.bits = 1024; log(p) }
func f(x bool, any *plan) {
	a := plan{bits: 1024}
	b := a
	b.bits = 3072
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
	c := &plan{bits: 3072}
	d := c
	d.bits = 1024
	rsa.GenerateKey(rand.Reader, c.bits) //= RSA qo ?
	e := plan{bits: 3072}
	if x { e.bits = 1024 }
	rsa.GenerateKey(rand.Reader, e.bits) //= RSA qo ?
	g := &plan{bits: 3072}
	g.weaken()
	rsa.GenerateKey(rand.Reader, g.bits) //= RSA qo ?
	rsa.GenerateKey(rand.Reader, any.bits) //= RSA qo ?
}
""")
        self.check("""
type plan struct { bits int }
var chosen *plan
func init() { chosen = &plan{bits: 3072} }
func (p *plan) weaken() { p.bits = 1024; log(p) }
func f() { other := plan{bits: 3072}; other.weaken() }
func g() { rsa.GenerateKey(rand.Reader, chosen.bits) } //= RSA q ?
""")

    def test_a_copy_leaves_the_first_object_alone(self):
        for change in (
            "a.strengthen()",
            "strong(1, a)",
            "func(p plan) { p.bits = 4096 }(a)",
            "b := a.with(4096); b.bits = 3072",
            "b, n := a, 0; b.bits = 4096",
            "b := box{plan: a}; b.plan.bits = 4096",
            "b := []plan{a}; b[0].bits = 4096",
            'b := map[string]plan{"b": a}; b["b"].bits = 4096',
            "b := append(list, a); b[1].bits = 4096",
            "for _, b := range []plan{a} { b.bits = 4096 }",
        ):
            with self.subTest(change):
                self.check(f"""
type plan struct {{ bits int }}
type box struct {{ plan plan }}
var list = []plan{{{{bits: 3072}}}}
func (p plan) strengthen() {{ p.bits = 4096 }}
func (p plan) with(bits int) plan {{ p.bits = bits; return p }}
func strong(n int, p plan) {{ p.bits = 4096 }}
func f() {{
	a := plan{{1024}}
	{change}
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
}}
""")
        self.check("""
type plan struct { bits int }
type box struct { plan plan }
func (p *plan) strengthen() { p.bits = 4096 }
func strong(p *plan) { p.bits = 4096 }
func f() {
	a, b, c := plan{1024}, &plan{1024}, box{plan: plan{1024}}
	a.strengthen()
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA q ?
	strong(b)
	rsa.GenerateKey(rand.Reader, b.bits) //= RSA q ?
	d := c
	d.plan.bits = 4096
	rsa.GenerateKey(rand.Reader, c.plan.bits) //= RSA qo ?
	e := plan{1024}
	e.bits = 3072
	g := e
	rsa.GenerateKey(rand.Reader, g.bits) //= RSA q ?
}
""")

    def test_a_copy_of_a_struct_is_an_object_of_its_own(self):
        self.check("""
type plan struct { bits int }
type box struct { plan plan }
var standard = plan{bits: 1024}
func (p plan) with(bits int) plan { p.bits = bits; return p }
func (p *plan) same() *plan { return p }
func weak(p plan) { p.bits = 1024 }
func given(p plan) {
	p.bits = 3072
	rsa.GenerateKey(rand.Reader, p.bits) //= RSA q ?
}
func f(x bool) {
	mine := standard
	mine.bits = 3072
	rsa.GenerateKey(rand.Reader, mine.bits) //= RSA q ?
	rsa.GenerateKey(rand.Reader, standard.bits) //= RSA qo ?
	given(standard)
	strong := plan{bits: 3072}
	weak(strong)
	rsa.GenerateKey(rand.Reader, strong.bits) //= RSA q ?
	other := standard.with(4096)
	rsa.GenerateKey(rand.Reader, other.bits) //= RSA q ?
	first := box{plan: standard}
	second := first
	second.plan.bits = 3072
	rsa.GenerateKey(rand.Reader, second.plan.bits) //= RSA q ?
	rsa.GenerateKey(rand.Reader, first.plan.bits) //= RSA qo ?
	pointer := &plan{bits: 1024}
	copied := *pointer
	copied.bits = 3072
	rsa.GenerateKey(rand.Reader, copied.bits) //= RSA q ?
	rsa.GenerateKey(rand.Reader, pointer.bits) //= RSA qo ?
	again := pointer.same()
	again.bits = 4096
	rsa.GenerateKey(rand.Reader, pointer.bits) //= RSA q ?
	either := plan{bits: 1024}
	if x { either = plan{bits: 2048} }
	last := either
	last.bits = 3072
	rsa.GenerateKey(rand.Reader, last.bits) //= RSA q ?
}
""")

    def test_a_method_counts_where_something_can_call_it(self):
        for call, more in (
            ("", ""),
            ("another := newPlan(4096); another.weaken()", ""),
            ("p.weaken()", "o"),
            ("p.inside()", "o"),
            ("once.Do(p.inside)", "o"),
            ("once.Do(p.weaken)", "o"),
            ("change := p.weaken; change()", "o"),
            ("other.weaken()", "o"),
        ):
            with self.subTest(call):
                self.check(f"""
type plan struct {{ bits int }}
func newPlan(bits int) *plan {{ p := &plan{{}}; p.bits = bits; return p }}
func (p *plan) weaken() {{ p.bits = 1024 }}
func (p *plan) inside() {{ func() {{ p.bits = 1024 }}() }}
func f() {{
	p := newPlan(3072)
	{call}
	rsa.GenerateKey(rand.Reader, p.bits) //= RSA q{more} ?
}}
""")

    def test_a_pointer_sees_what_the_struct_gets(self):
        self.check("""
type plan struct { bits int }
func reset(p *plan) { *p = plan{bits: 1024} }
func f() {
	a, b, c := plan{bits: 3072}, plan{bits: 3072}, plan{bits: 3072}
	reset(&a)
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
	to := &b
	b = plan{bits: 1024}
	rsa.GenerateKey(rand.Reader, to.bits) //= RSA qo ?
	for _, p := range []*plan{&c} { p.bits = 1024 }
	rsa.GenerateKey(rand.Reader, c.bits) //= RSA qo ?
	list := []*plan{{bits: 3072}}
	first := list[0]
	first.bits = 1024
	rsa.GenerateKey(rand.Reader, list[0].bits) //= RSA qo ?
	b = plan{bits: 3072}
	rsa.GenerateKey(rand.Reader, to.bits) //= RSA q ?
	(*to).bits = 1024
	rsa.GenerateKey(rand.Reader, b.bits) //= RSA qo ?
}
""")
        for start in (
            "a := made(3072)",
            "a := inside(3072)",
            "a := plan{bits: 3072}; b := a.same()",
            "a := plan{bits: 3072}; b := given(&a)",
        ):
            with self.subTest(start):
                self.check(f"""
type plan struct {{ bits int }}
func made(bits int) *plan {{ return &plan{{bits: bits}} }}
func inside(bits int) *plan {{ p := plan{{bits: bits}}; return &p }}
func given(p *plan) *plan {{ return p }}
func (p *plan) same() *plan {{ return p }}
func f() {{
	{start if "b :=" in start else start + "; b := a"}
	c := b
	c.bits = 1024
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
}}
""")

    def test_a_struct_with_a_pointer_to_it_keeps_both_values(self):
        self.check("""
type plan struct { bits int }
func f() {
	a := plan{bits: 1024}
	load(&a)
	b := a
	b.bits = 3072
	rsa.GenerateKey(rand.Reader, a.bits) //= RSA qo ?
}
""")

    def test_a_written_type_stays_when_the_value_is_unknown(self):
        self.check("""
type server struct { key *ecdh.PrivateKey }
var shared *ecdh.PrivateKey
func newServer(key *ecdh.PrivateKey) *server { return &server{key: key} }
func (s *server) renew() {
	s.key = load()
	s.key.ECDH(peer) //= ECDH q exchange
}
func f(x bool) {
	b := newServer(load())
	if x { b.key = load() }
	b.key.ECDH(peer) //= ECDH q exchange
	var c *ecdh.PrivateKey
	c, err := load()
	c.ECDH(peer) //= ECDH q exchange
	var d *ecdh.PrivateKey
	d, err = load()
	d.ECDH(peer) //= ECDH q exchange
	shared = load()
	shared.ECDH(peer) //= ECDH q exchange
}
""")
        self.check("""
type server struct { key *ecdh.PrivateKey }
func g(x bool, key *ecdh.PrivateKey) { if x { key, err := load(); key.ECDH(peer) } }
func f() { a := &server{key: load()}; a.key.ECDH(peer) } //= ECDH q exchange
""")

    def test_a_list_that_grows_in_branches(self):
        grown = "\n".join(['\tif x { args = append(args, "-s") }'] * 60)
        self.check(f"""
func f(x bool) {{
	list := []uint16{{tls.TLS_AES_128_GCM_SHA256}}
	if x {{ list = append(list, tls.TLS_RSA_WITH_RC4_128_SHA) }}
	list = append(list, tls.TLS_AES_256_GCM_SHA384)
	server.TLSConfig.CipherSuites = list //= RC4 o exchange | RSA q exchange
	args := []string{{"genrsa"}}
{grown}
	exec.Command("openssl", args...) //? openssl-program
}}
""")

    def test_the_places_in_a_list_after_append(self):
        self.check("""
func f(x bool) {
	n := 1024
	sizes := append([]int{n, n}, 4096)
	rsa.GenerateKey(rand.Reader, sizes[1]) //= RSA qo ?
	rsa.GenerateKey(rand.Reader, sizes[2]) //= RSA q ?
	if x { n = 2048 }
	sizes = append([]int{4096}, n, 3072)
	rsa.GenerateKey(rand.Reader, sizes[1]) //= RSA qo ?
	rsa.GenerateKey(rand.Reader, sizes[2]) //= RSA q ?
	if x { sizes = []int{1024, 1024, 1024, 1024} }
	sizes = append(sizes, 4096)
	rsa.GenerateKey(rand.Reader, sizes[3]) //= RSA qo ?
	sizes = []int{3072}
	if x { sizes = []int{1024} }
	sizes = append(sizes, 4096)
	rsa.GenerateKey(rand.Reader, sizes[0]) //= RSA qo ?
	sizes = []int{1024}
	if x { sizes = []int{3072} }
	sizes = append(sizes, 4096)
	rsa.GenerateKey(rand.Reader, sizes[0]) //= RSA qo ?
	suites := []uint16{tls.TLS_AES_128_GCM_SHA256}
	if x { suites = append(suites, other) }
	server.TLSConfig.CipherSuites = append(suites, tls.TLS_AES_256_GCM_SHA384) //= unknown u exchange
}
""")

    def test_a_loop_over_a_list_uses_every_entry(self):
        self.check("""
var sums = map[string]crypto.Hash{"a": crypto.MD5, "b": crypto.SHA256}
var lists = map[string][]crypto.Hash{"a": {crypto.MD5}, "b": {crypto.SHA1}}
func f(name string) {
	for _, h := range []func() hash.Hash{sha1.New, md5.New, sha256.New} {
		h() //= SHA-1 o ? | MD5 o ?
	}
	for _, h := range sums { h.New() } //= MD5 o ?
	for _, h := range lists[name] { h.New() } //= unknown u ?
}
""")

    def test_18_a_lowest_version_of_tls_1_0_says_more(self):
        entries = self.check("""
func f() {
	server.TLSConfig.MinVersion = tls.VersionTLS10 //= TLS 1.0 o exchange
	server.TLSConfig.MinVersion = tls.VersionTLS11 //= TLS 1.1 o exchange
}
""")
        self.assertEqual([e["note"] for e in entries], [crypto_catalog.NEWER_TOO, None])

    def test_choices_at_run_time_name_what_is_possible(self):
        entries = self.check("""
var versions = []uint16{tls.VersionTLS10, tls.VersionTLS12}
var curves = map[string]ecdh.Curve{"a": ecdh.P256(), "b": ecdh.X25519()}
var fields = map[string]elliptic.Curve{"a": elliptic.P256(), "b": elliptic.P384()}
func f(i int, name string) {
	server.TLSConfig.MinVersion = versions[i] //= unknown u exchange
	key, _ := curves[name].GenerateKey(rand.Reader) //= unknown u exchange
	key.ECDH(peer)
	ecdsa.GenerateKey(fields[name], rand.Reader) //= ECDSA q sign
	chosen := plans[name]
	chosen.sum.New() //= unknown u ?
}
type plan struct { sum crypto.Hash }
var plans = map[string]plan{"a": {sum: crypto.MD5}, "b": {sum: crypto.SHA1}} //= MD5 o ? | SHA-1 o ?
""")
        self.assertIn("TLS 1.0, TLS 1.2", entries[0]["note"])
        self.assertIn("ECDH, X25519", entries[1]["note"])
        self.assertEqual(entries[2]["parameters"], {})


class LookAlikes(GoCase):
    def test_text_and_comments(self):
        self.check("""
// rsa.GenerateKey(rand.Reader, 1024)
/* md5.New()
   sha1.New() */
func f() {
	print("rsa.GenerateKey(rand.Reader, 1024) // md5.New()")
	print(`
		md5.New()
		tls.VersionTLS10 `)
	print('"', "\\"", '\\'', '\\\\') ; print("md5.New()")
}
""")

    def test_other_packages_with_the_same_name(self):
        self.check(
            """
func f() {
	rsa.GenerateKey(nil, 1024)
	md5.New()
	jwt.New(jwt.SigningMethodRS256)
	c := tls.Config{MinVersion: tls.VersionTLS10}
	sha1.New() //= SHA-1 o ?
}
""",
            'package demo; import ("demo.example/rsa"; "demo.example/crypto/md5"; '
            '"demo.example/jwt"; "demo.example/tls"; "crypto/sha1")\n',
        )

    def test_own_names_hide_a_package(self):
        self.check("""
type fake struct{ MinVersion uint16 }
func (fake) New() fake { return fake{} }
func (fake) Sign(data []byte) []byte { return data }
func f(md5 fake) {
	md5.New()
	rsa := fake{MinVersion: 0x0301}
	rsa.GenerateKey(nil, 1024)
	rsa.Sign(text)
	{
		sha1 := fake{}
		sha1.New()
	}
	sha1.New() //= SHA-1 o ?
}
""")

    def test_members_and_locals_with_the_same_name(self):
        self.check("""
const size = 4096
type box struct { rsa string; size int; md5 func() }
func (b *box) New() {}
func (b *box) sha1() { b.size = 512; b.md5() }
func f(b box) {
	b.size = 1024
	b.sha1()
	rsa.GenerateKey(rand.Reader, size) //= RSA q ?
	md5.New() //= MD5 o ?
	{
		size := 1024
		rsa.GenerateKey(rand.Reader, size) //= RSA qo ?
	}
	rsa.GenerateKey(rand.Reader, size) //= RSA q ?
}
""")

    def test_looking_at_a_setting_is_no_use(self):
        self.check("""
func f(state tls.ConnectionState, h crypto.Hash) string {
	if state.Version < tls.VersionTLS12 || h == crypto.SHA1 {
		return "RSA-SHA1"
	}
	switch state.Version {
	case tls.VersionTLS10, tls.VersionTLS11:
		return "TLS 1.0"
	}
	size := key.(*rsa.PublicKey).Size()
	return names[tls.X25519]
}
func size(key *rsa.PublicKey) int { return key.N.BitLen() }
type holder struct { key *ecdsa.PrivateKey }
""")

    def test_an_import_alone_is_a_hint(self):
        entries, hints, _ = scan('package demo\nimport _ "crypto/md5"\n')
        self.assertEqual(entries, [])
        self.assertEqual(
            [(h["name"], h["kind"], h["line"]) for h in hints],
            [("crypto/md5", "import", 2)],
        )


class Language(GoCase):
    def test_imports(self):
        for imported, call in (
            ('r "crypto/rsa"', "r.GenerateKey"),
            ('. "crypto/rsa"', "GenerateKey"),
            ("`crypto/rsa`", "rsa.GenerateKey"),
            ('"\\x63rypto/rsa"', "rsa.GenerateKey"),
        ):
            self.check(
                f"func f() {{ {call}(nil, 0x4_00) }} //= RSA qo ?",
                f"package demo; import {imported}\n",
            )

    def test_syntax(self):
        self.check("""
type pair[K comparable, V any] struct { key K; value V }
type number interface { ~int | ~int64 }
func each[T number](items ...T) (n int, err error) {
	defer func() { md5.New() }() //= MD5 o ?
	go sha1.New() //= SHA-1 o ?
outer:
	for i, item := range items {
		select {
		case x, ok := <-channel:
			md5.Sum(x[:]) //= MD5 o ?
		default:
			break outer
		}
	}
	for i := 0; i < 3; i++ { md5.New() } //= MD5 o ?
	if h := md5.New(); h != nil { //= MD5 o ?
	} else if v, ok := any(h).(interface{ Sum([]byte) []byte }); ok {
		sha1.New() //= SHA-1 o ?
	}
	list := [...]pair[string, func() int]{{"a", func() int { sha1.New(); return 1 }}} //= SHA-1 o ?
	return each[int](1, 2)
}
var h = chain().
	first().
	second(md5.New()) //= MD5 o ?
var newHash = sha1.New
func g() { newHash() } //= SHA-1 o ?
""")

    def test_a_function_in_a_field_is_one_item(self):
        self.check("""
type box struct { make func() hash.Hash }
func f() {
	b := box{make: md5.New}
	b.make().Write(text) //= MD5 o ?
}
""")

    def test_a_long_chain_is_read_to_its_end(self):
        self.check(f"var a = b{'.c()' * 3000}.d(md5.New()) //= MD5 o ?")

    def test_a_call_over_several_lines(self):
        self.check("""
func f() {
	key, _ := rsa. //= RSA qo ?
		GenerateKey(
			rand.Reader,
			1024,
		)
	text := jwt. //= RSA q sign
		NewWithClaims(
		jwt.SigningMethodRS256,
		claims,
	).SignedString(secret)
}
""")

    def test_positions(self):
        entries, _, _ = scan(
            'package demo\r\nimport "crypto/md5"\r\nfunc f() {\r\n'
            '\tg("\u00e4\U0001f600", md5.New())\r\n}\r\n'
        )
        self.assertEqual([(e["line"], e["column"]) for e in entries], [(4, 10)])
        entries, _, _ = scan(
            'package demo\nimport "crypto/md5"\nvar a = `\n\n`; var b = md5.New()\n'
        )
        self.assertEqual([(e["line"], e["column"]) for e in entries], [(5, 12)])


class Hostile(unittest.TestCase):
    def test_what_was_not_read_is_said(self):
        start = 'package demo\nimport "crypto/md5"\nvar a = md5.New()\n'
        deep = MAX_DEPTH + 5
        for text, problem in (
            ("", None),
            ("func f() { g( }", "broken-syntax"),
            ("func f() { g(1 2) }", "broken-syntax"),
            ('var b = "open', "broken-syntax"),
            ("var b = `open", "broken-syntax"),
            ("/* open", "broken-syntax"),
            ("}", "broken-syntax"),
            ("x := 1", "broken-syntax"),
            ("var b = '\\\\", "broken-syntax"),
            ("\\0", "broken-syntax"),
            ("var b = " + "(" * deep + "1" + ")" * deep, "nested-too-deeply"),
            ("var b " + "[]" * 20_000 + "int", None),
            ("var b " + "map[int]" * deep + "int", "nested-too-deeply"),
        ):
            entries, _, said = scan(start + text)
            self.assertEqual(said, problem, text[:40])
            self.assertEqual([e["algorithm"] for e in entries], ["MD5"], text[:40])
        self.assertEqual(scan(start.encode() + b"// \xff")[2], "broken-syntax")
        self.assertIsNone(scan(b"\xef\xbb\xbf" + start.encode())[2])

    def test_reading_goes_on_after_an_error(self):
        entries, _, problem = scan(
            'package demo\nimport "crypto/md5"\n'
            "func f() { md5.New(; ) ] }\n"
            'var bad = "open\n'
            "func g() { md5.New() }\n"
        )
        self.assertEqual([e["line"] for e in entries], [3, 5])
        self.assertEqual(problem, "broken-syntax")

    def test_a_case_outside_a_function(self):
        for text in (
            "case",
            "default:",
            "type a struct{}\ndefault",
            "func g(x int) { switch x { case 1: h() } }\n}\ncase 2:\n\th()\n}",
            "<<<<<<< HEAD\n=======\ncase 1:\n>>>>>>> other",
        ):
            with self.subTest(text):
                entries, _, problem = scan(
                    'package demo\nimport "crypto/md5"\nfunc a() { md5.New() }\n'
                    f"{text}\nfunc b() {{ md5.New() }}\n"
                )
                self.assertEqual([e["algorithm"] for e in entries], ["MD5", "MD5"])
                self.assertEqual(problem, "broken-syntax")

    def test_nothing_from_the_file_is_repeated(self):
        words = "only-in-this-file"
        entries, hints, _ = scan(
            HEAD
            + f"""
const a = "{words}"
func f() {{
	jwt.New(jwt.GetSigningMethod("{words}")).SignedString([]byte("{words}"))
	c := ssh.ClientConfig{{User: "{words}"}}
	c.KeyExchanges = []string{{"{words}"}}
	exec.Command("{words}/openssl")
	hpke.NewKEM({words!r})
}}
"""
        )
        self.assertTrue(entries and hints)
        self.assertNotIn(words, repr((entries, hints)))

    def test_work_grows_with_the_file_only(self):
        start = 'package demo\nimport ("crypto/tls"; "github.com/golang-jwt/jwt")\n'
        size = 90_000
        body = "func f() {\n"
        for text in (
            "(" * size,
            "{" * size,
            "([{" * (size // 6) + ")]}" * (size // 6),
            "var a " + "func() " * (size // 7),
            body + "a" + ".b()" * (size // 4),
            body + "a" + "+a*a" * (size // 4),
            body + "if " * (size // 3),
            body + "if x {}" + " else if x {}" * (size // 13),
            body + "a[b[c[" * (size // 6),
            body + "case " * (size // 5),
            body + "a := []int{1,2,3,4,5,6,7,8}\n" + "a = append(a, a...)\n" * 5_000,
            body + "jwt.Parse(a, b)\n" * (size // 16),
            body + "s.ListenAndServeTLS()\n" * (size // 22),
            "type a struct { b int }\n" + "var c = a{1}\n" * (size // 13),
            "func f(v uint16) { a(tls.Config{MinVersion: v}) }\nfunc g() {\n"
            + "f(tls.VersionTLS10)\n" * (size // 20),
            '"' * size,
            "/*" * (size // 2),
            "9" * size,
        ):
            started = time.process_time()
            Reader((start + text).encode(), {}).file()
            scan(start + text)
            self.assertLess(time.process_time() - started, 8, text[:60])


if __name__ == "__main__":
    unittest.main()
