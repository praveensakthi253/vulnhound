# vulnhound report

**Target:** `http://127.0.0.1:8000`  
**Generated:** 2026-12-10T19:44:08  
**Mode:** heuristic

## Summary

| Severity | Count |
| --- | --- |
| 🔴 Critical | 1 |
| 🟠 High | 3 |
| 🟡 Medium | 1 |
| 🔵 Low | 4 |
| **Total** | **9** |

## Findings

### 1. 🔴 SQL Injection (error-based) CRITICAL

- **URL:** `http://127.0.0.1:8000/product?id=1%27`
- **Parameter:** `id`
- **OWASP:** A03:2021 Injection
- **Detector:** `sqli`

**Description.** Appending a single quote to the 'id' parameter produces a database error, indicating the value is concatenated into a SQL statement. This allows reading or modifying arbitrary data.

**Evidence.** Injecting a quote returned HTTP 500 with a database error signature.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/product?id=1%27'
```

**Remediation.** Use parameterised queries / prepared statements; never build SQL by string concatenation. Return generic errors to clients.

### 2. 🟠 Insecure Direct Object Reference (IDOR) HIGH _(needs manual confirmation)_

- **URL:** `http://127.0.0.1:8000/product?id=1000`
- **Parameter:** `id`
- **OWASP:** A01:2021 Broken Access Control
- **Detector:** `idor`

**Description.** Changing the 'id' identifier returns different records without any authentication or ownership check, suggesting objects can be accessed by enumerating ids.

**Evidence.** Distinct 200 responses for several 'id' values (e.g. 1000, 1001, 1002, 1003).

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/product?id=1000'
```

**Remediation.** Enforce per-object authorization: check the current user owns or may access the requested id on every request.

### 3. 🟠 Insecure Direct Object Reference (IDOR) HIGH _(needs manual confirmation)_

- **URL:** `http://127.0.0.1:8000/invoice?id=1001`
- **Parameter:** `id`
- **OWASP:** A01:2021 Broken Access Control
- **Detector:** `idor`

**Description.** Changing the 'id' identifier returns different records without any authentication or ownership check, suggesting objects can be accessed by enumerating ids.

**Evidence.** Distinct 200 responses for several 'id' values (e.g. 1001, 1002, 1003).

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/invoice?id=1001'
```

**Remediation.** Enforce per-object authorization: check the current user owns or may access the requested id on every request.

### 4. 🟠 Reflected Cross-Site Scripting (XSS) HIGH

- **URL:** `http://127.0.0.1:8000/search?q=vh%3Cxss9k7%3E`
- **Parameter:** `q`
- **OWASP:** A03:2021 Injection
- **Detector:** `reflected_xss`

**Description.** The 'q' parameter is reflected into the HTML response without output encoding, so an attacker-controlled value can inject markup and script into the page.

**Evidence.** Probe 'vh<xss9k7>' appeared unescaped in the response body.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/search?q=vh%3Cxss9k7%3E'
```

**Remediation.** Context-aware output encoding (HTML-escape untrusted values before rendering); add a Content-Security-Policy as defence in depth.

### 5. 🟡 Open Redirect MEDIUM

- **URL:** `http://127.0.0.1:8000/go?next=https%3A%2F%2Fevil.example.com%2Fvh`
- **Parameter:** `next`
- **OWASP:** A01:2021 Broken Access Control
- **Detector:** `open_redirect`

**Description.** The 'next' parameter controls the redirect destination and accepts an absolute off-site URL, enabling phishing and OAuth token theft.

**Evidence.** Response was HTTP 302 with Location: https://evil.example.com/vh

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/go?next=https%3A%2F%2Fevil.example.com%2Fvh'
```

**Remediation.** Redirect only to a server-side allow-list of paths, or validate that the destination is same-origin.

### 6. 🔵 Missing security header: content-security-policy LOW

- **URL:** `http://127.0.0.1:8000/`
- **OWASP:** A05:2021 Security Misconfiguration
- **Detector:** `security_headers`

**Description.** Content-Security-Policy restricts where scripts/resources load from (mitigates XSS).

**Evidence.** Header 'content-security-policy' not present on http://127.0.0.1:8000/.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/'   # inspect response headers
```

**Remediation.** Set the content-security-policy response header.

### 7. 🔵 Missing security header: strict-transport-security LOW

- **URL:** `http://127.0.0.1:8000/`
- **OWASP:** A05:2021 Security Misconfiguration
- **Detector:** `security_headers`

**Description.** Strict-Transport-Security enforces HTTPS.

**Evidence.** Header 'strict-transport-security' not present on http://127.0.0.1:8000/.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/'   # inspect response headers
```

**Remediation.** Set the strict-transport-security response header.

### 8. 🔵 Missing security header: x-content-type-options LOW

- **URL:** `http://127.0.0.1:8000/`
- **OWASP:** A05:2021 Security Misconfiguration
- **Detector:** `security_headers`

**Description.** X-Content-Type-Options: nosniff stops MIME sniffing.

**Evidence.** Header 'x-content-type-options' not present on http://127.0.0.1:8000/.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/'   # inspect response headers
```

**Remediation.** Set the x-content-type-options response header.

### 9. 🔵 Missing security header: x-frame-options LOW

- **URL:** `http://127.0.0.1:8000/`
- **OWASP:** A05:2021 Security Misconfiguration
- **Detector:** `security_headers`

**Description.** X-Frame-Options (or CSP frame-ancestors) prevents clickjacking.

**Evidence.** Header 'x-frame-options' not present on http://127.0.0.1:8000/.

**Proof of concept.**

```bash
curl -i 'http://127.0.0.1:8000/'   # inspect response headers
```

**Remediation.** Set the x-frame-options response header.

---

_Generated by vulnhound. Authorized testing only._