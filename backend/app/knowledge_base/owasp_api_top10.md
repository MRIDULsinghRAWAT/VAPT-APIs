# OWASP API Security Top 10 (2023) — Engineering Reference

## API1:2023 - Broken Object Level Authorization (BOLA)
- **Risk Summary:** Endpoints that accept an object identifier (such as a user ID, order ID, or document UUID) without verifying that the authenticated caller owns or has permission to access that specific record.
- **Detection Pattern:** Swap object IDs in path or query parameters (`/api/users/101` to `/api/users/102`) using a secondary user's bearer token or unauthenticated session.
- **Mapped CWE:** CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-285.
- **Remediation:** Enforce server-side ownership checks on every data access query using the authenticated principal from the session/JWT, never trusting client-supplied user IDs.

```python
# Secure FastAPI Object-Level Authorization
@router.get("/orders/{order_id}")
async def get_order(order_id: int, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    stmt = select(Order).where(Order.id == order_id, Order.owner_id == current_user.id)
    order = (await db.execute(stmt)).scalar_one_or_none()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order
```

## API2:2023 - Broken Authentication
- **Risk Summary:** Weaknesses in token verification, session management, or login flows that allow attackers to impersonate legitimate users or bypass authentication controls.
- **Detection Pattern:** Probe protected endpoints with missing tokens, expired tokens, or forged JWTs using `"alg": "none"` and empty signatures.
- **Mapped CWE:** CWE-287 (Improper Authentication), CWE-384.
- **Remediation:** Enforce strict algorithm allowlists (`algorithms=["HS256"]` or `["RS256"]`), reject unsigned JWTs, validate `exp`/`iss`/`aud` claims, and apply account lockout or MFA on sensitive logins.

## API3:2023 - Broken Object Property Level Authorization (BOPLA)
- **Risk Summary:** Combines Excessive Data Exposure (returning sensitive internal fields like password hashes, SSNs, or internal flags) and Mass Assignment (allowing clients to overwrite restricted fields like `is_admin` or `role`).
- **Detection Pattern:** Inspect JSON responses for unexpected PII/secret fields not defined in public schemas; inject `{"is_admin": true, "role": "admin"}` in `POST`/`PUT`/`PATCH` payloads.
- **Mapped CWE:** CWE-200 (Exposure of Sensitive Information), CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes).
- **Remediation:** Define explicit Pydantic input and output DTO schemas (`response_model=...`) that whitelist only permitted fields. Never pass raw request dictionaries directly into ORM `.update()` or `__init__()`.

## API4:2023 - Unrestricted Resource Consumption
- **Risk Summary:** APIs that fail to enforce rate limits, payload size caps, pagination bounds, or concurrency quotas, enabling brute-force attacks, credential stuffing, and denial of service.
- **Detection Pattern:** Dispatch concurrent HTTP bursts (20+ requests/sec) against authentication, OTP, or search endpoints and check for missing `HTTP 429` responses or `X-RateLimit-*` headers.
- **Mapped CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling), CWE-799.
- **Remediation:** Apply sliding-window or token-bucket rate limiting (e.g., `slowapi` with Redis) per IP and per user account, enforce max page sizes, and cap request body sizes.

## API5:2023 - Broken Function Level Authorization (BFLA)
- **Risk Summary:** Administrative or privileged endpoints (e.g., `/admin/users`, `DELETE /accounts/{id}`) that lack role-based access control (RBAC), allowing standard users to invoke admin actions.
- **Detection Pattern:** Call administrative routes or privileged HTTP methods (`DELETE`, `PUT`) using a low-privilege user token.
- **Mapped CWE:** CWE-285 (Improper Authorization), CWE-862.
- **Remediation:** Centralize RBAC enforcement via FastAPI dependencies (`Depends(require_role("admin"))`) and deny access by default.

## API6:2023 - Unrestricted Access to Sensitive Business Flows
- **Risk Summary:** Business-critical workflows (checkout, coupon redemption, OTP verification, password reset) that can be automated or abused at scale without anti-automation controls.
- **Detection Pattern:** Replay or automate sensitive state-changing requests rapidly without throttling, CAPTCHA, or idempotency keys.
- **Mapped CWE:** CWE-799 (Improper Control of Interaction Frequency), CWE-841.
- **Remediation:** Bind sensitive flows to strict per-user rate limits, short-lived single-use tokens, and anomaly detection.

## API7:2023 - Server-Side Request Forgery (SSRF)
- **Risk Summary:** APIs that fetch remote URLs supplied by users (webhooks, avatar URLs, spec importers) without validating destination hosts, allowing attackers to probe internal metadata services or LAN endpoints.
- **Detection Pattern:** Supply internal/loopback URLs (`http://127.0.0.1:8000`, `http://169.254.169.254/latest/meta-data/`) to URL-accepting parameters.
- **Mapped CWE:** CWE-918 (Server-Side Request Forgery).
- **Remediation:** Enforce an allowlist of permitted domains/schemes, resolve DNS before connecting, and block private/loopback/link-local IP ranges.

## API8:2023 - Security Misconfiguration
- **Risk Summary:** Overly permissive CORS (`Access-Control-Allow-Origin: *` with credentials), verbose stack traces in production, missing security headers, or unencrypted HTTP endpoints.
- **Detection Pattern:** Inspect HTTP response headers for missing `Strict-Transport-Security`, `X-Content-Type-Options`, and wildcard CORS reflection.
- **Mapped CWE:** CWE-16 (Configuration), CWE-209 (Generation of Error Message Containing Sensitive Information).
- **Remediation:** Disable `DEBUG` mode in production, restrict CORS to trusted origins, and attach standard security response headers via middleware.

## API9:2023 - Improper Inventory Management
- **Risk Summary:** Undocumented shadow endpoints, deprecated `/v1/` routes left active alongside `/v2/`, or exposed debug/Swagger endpoints in production.
- **Detection Pattern:** Compare live reachable routes against the documented OpenAPI contract and probe legacy version prefixes.
- **Mapped CWE:** CWE-1059 (Insufficient Technical Documentation).
- **Remediation:** Maintain an authoritative OpenAPI inventory, sunset deprecated versions with automated routing rules, and disable `/docs` in production if internal-only.

## API10:2023 - Unsafe Consumption of Third-Party APIs
- **Risk Summary:** Blindly trusting data, redirects, or schemas returned by external APIs without validation, sanitization, or timeouts.
- **Detection Pattern:** Audit outbound HTTP client calls for missing timeouts, disabled TLS verification, and unvalidated JSON parsing.
- **Mapped CWE:** CWE-20 (Improper Input Validation).
- **Remediation:** Validate all third-party responses with strict Pydantic schemas, enforce TLS verification, and configure explicit request timeouts.
