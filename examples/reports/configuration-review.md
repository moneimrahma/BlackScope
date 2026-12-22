# BlackScope · Private review

Private. Share only with people the owner has agreed to. Not approved for publication.

## Executive summary

**What matters:** Exercise with fictional data. 5 of 12 recorded controls need a decision. None is a confirmed security issue. They are possible improvements. Listed first: Strict Transport Security. The severity is the same as for the next one, but every visit depends on the connection. The order is not a ranking by risk to your business. Returning visitors using HTTP links may lack an enforced upgrade to HTTPS.

**First action:** Decide whether this applies to you. It may not apply if: Part of this host must still work over plain HTTP, or a parent domain policy already covers it. If it does apply: Check HTTPS coverage and certificate renewal first. Trial a short HSTS max-age on this host before extending it.

**What was not checked:** Only one response from one address was read. Other pages, sign-in, server code and data access were not looked at. Controls with no recorded value: 16 of 28, listed at the end.

5 of the 12 settings we could read were missing or incomplete in one HTTPS response. None has been confirmed as a security problem.

## About this review

**Authorized scope reviewed:** `https://demo.example/` · 2026-01-05T09:02:00Z

**Assessment:** `2c1ec1ad02fbb3021d3c6e5a25ba308a`

**Evidence SHA-256:** `eaa716f507b543bca9afa7ba12707d84b51a3a81ab3f1e2abe7783df4ea04801`

**Method:** Synthetic lab only. One HTTPS GET over a private socket pair. No public destination, DNS or public trust check.

**Connection:** Negotiated TLSv1.3; certificate expires 2026-01-06T09:00:00Z. Disposable lab certificate trusted only for this exercise. No renewal action.

**Limits:** One response and negotiated TLS connection, not an audit of policy effectiveness or supported versions. Missing markers are not proof of vulnerability. This assessment does not establish the absence of vulnerabilities.

**Verification:** Neither independently verified findings nor verified remediation can be established from these observations.

**Responsible disclosure:** Private at creation; no notification, closure or publication consent inferred.

**After a change:** This is an exercise with fictional data. There is no real change to make. A changed marker shows the marker changed. It does not prove that a risk is gone.

## Observations to decide on

### Strict Transport Security

`2c1ec1ad02fbb3021d3c6e5a25ba308a-hsts` · informational severity · medium confidence · hardening recommendation

Stable ID: `4636f2ff5d38ebb0b5072c68d470c2e669a11afb0f60fea4ad0f2e3e31b1170e` · awaiting human review

**What was recorded:** No nonempty HSTS header on this response. An inherited policy, cached policy or preload entry may still apply. HTTPS availability alone does not upgrade later HTTP visits.

Evidence: `evidence.json#/controls/hsts` (kept by the reviewer). Private at report creation.

**Why it may matter:** Browser safeguards can reduce unintended sharing or display of customer data. Returning visitors using HTTP links may lack an enforced upgrade to HTTPS.

**Confidence:** One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked. Status: configuration observation (unverified).

**Next step (pending):** Check HTTPS coverage and certificate renewal first. Trial a short HSTS max-age on this host before extending it.

**This may not apply if:** Part of this host must still work over plain HTTP, or a parent domain policy already covers it.

**How to check the change:** Confirm responses over HTTPS carry Strict-Transport-Security with the max-age you chose, then confirm a returning browser upgrades an http:// link.

**Unknown:** Applicability, other safeguards and actual customer exposure were not verified.

### Content Security Policy

`2c1ec1ad02fbb3021d3c6e5a25ba308a-csp` · informational severity · medium confidence · hardening recommendation

Stable ID: `6f01f79e7dd4928737053d917dad6a8aff492fc38a9a068de3cd0afe29a5d0c3` · awaiting human review

**What was recorded:** No nonempty enforcing CSP header on this response. HTML policies and report-only coverage were not assessed.

Evidence: `evidence.json#/controls/csp` (kept by the reviewer). Private at report creation.

**Why it may matter:** Browser safeguards can reduce unintended sharing or display of customer data. If untrusted content reaches a page, browser restrictions may not contain it.

**Confidence:** One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked. Status: configuration observation (unverified).

**Next step (pending):** Inventory required page resources. Trial a restrictive policy in report-only mode, review violations, then enforce it.

**This may not apply if:** The response is not a page that browsers render, or an equivalent policy is set inside the page.

**How to check the change:** Confirm pages carry an enforcing Content-Security-Policy header, walk through the main customer journeys and check that nothing needed is blocked.

**Unknown:** Applicability, other safeguards and actual customer exposure were not verified.

### Frame protection

`2c1ec1ad02fbb3021d3c6e5a25ba308a-frame_protection` · informational severity · medium confidence · hardening recommendation

Stable ID: `a7c62c8091a7a06196c106841fa45fab13a5aeaa5f9cdd912176e4e286df0fe6` · awaiting human review

**What was recorded:** No recognized framing header marker on this response. Page sensitivity and actual embedding behavior are unknown.

Evidence: `evidence.json#/controls/frame_protection` (kept by the reviewer). Private at report creation.

**Why it may matter:** Browser safeguards can reduce unintended sharing or display of customer data. If sensitive pages can be embedded, visitors might be misled into unintended actions.

**Confidence:** One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked. Status: configuration observation (unverified).

**Next step (pending):** If embedding is unnecessary, set CSP frame-ancestors 'none'; otherwise list only required embedding origins.

**This may not apply if:** The page is meant to be embedded by others, or shows nothing sensitive and accepts no actions.

**How to check the change:** Try to embed the page in a test page on another address you own and confirm the browser refuses.

**Unknown:** Applicability, other safeguards and actual customer exposure were not verified.

### Referrer policy

`2c1ec1ad02fbb3021d3c6e5a25ba308a-referrer_policy` · informational severity · medium confidence · hardening recommendation

Stable ID: `b76470d9d58720b8c95647ab6aab782228870a45ad87ceccc08a73de5196358b` · awaiting human review

**What was recorded:** No nonempty Referrer-Policy header here. Browser defaults, HTML and link-level policies may limit sharing.

Evidence: `evidence.json#/controls/referrer_policy` (kept by the reviewer). Private at report creation.

**Why it may matter:** Browser safeguards can reduce unintended sharing or display of customer data. If URLs include sensitive details, outgoing links may share them.

**Confidence:** One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked. Status: configuration observation (unverified).

**Next step (pending):** Check page and link overrides. Test Referrer-Policy: strict-origin-when-cross-origin and remove secrets from URLs.

**This may not apply if:** Browser defaults already limit sharing for your audience, and no address contains private details.

**How to check the change:** Follow a link from the page to another site you own and confirm it receives no more of the address than you intend.

**Unknown:** Applicability, other safeguards and actual customer exposure were not verified.

### SameSite cookie policy

`2c1ec1ad02fbb3021d3c6e5a25ba308a-same_site` · informational severity · medium confidence · hardening recommendation

Stable ID: `ce6c6b2b4dda1e7bc7a134e206c1cf2dde6c8308778a4d4327033f77ede7d786` · awaiting human review

**What was recorded:** At least one emitted cookie lacks a recognized explicit SameSite setting. Browser defaults may apply.

Evidence: `evidence.json#/controls/same_site` (kept by the reviewer). Private at report creation.

**Why it may matter:** Session safeguards help keep customer access within its intended context and lifetime. If browsers attach sign-in cookies across sites, sensitive actions need other safeguards.

**Confidence:** One response was read directly, so the marker is reliable for that response. Its effect on customers was not checked. Status: configuration observation (unverified).

**Next step (pending):** Choose SameSite per cookie. Test Lax or Strict against sign-in flows; use None with Secure only where cross-site use is needed.

**This may not apply if:** Current browser defaults already give the behavior you want and you support no older browsers.

**How to check the change:** Inspect the cookies and confirm each has the SameSite value you chose. Test sign-in, payment returns and links from email.

**Unknown:** Applicability, other safeguards and actual customer exposure were not verified.

## Not recorded, so unknown

- Disclosure document freshness
- Script source restrictions
- Disclosure guidelines
- Embedder isolation
- Embedding audience
- One-year HSTS lifetime
- Secure cross-site cookies
- Opener isolation
- Public privacy notice
- Cross-origin URL privacy
- Certificate expiry planning
- Retention terms
- Security contact
- Public security policy
- Session revocation practice
- Software version disclosure

## Recorded as present

An indicator was present. This is not assurance that it works.

- Certificate validity
- Host-prefixed cookie scope
- HttpOnly cookie attribute
- HTTPS availability
- Content type enforcement
- Secure cookie attribute
- Modern TLS configuration
