# CWE Reference for Web API Security

## CWE-639: Authorization Bypass Through User-Controlled Key
- **Category:** Access Control / BOLA
- **Description:** The API uses an identifier supplied by the client (URL path ID, query parameter, JSON body key) to look up a database record without checking if the authenticated user owns it.
- **Impact:** Horizontal privilege escalation, unauthorized read/write/delete of other users' records.
- **Mitigation:** Bind every database query to `owner_id == current_user.id` or verify tenant membership before returning data.

## CWE-287: Improper Authentication
- **Category:** Authentication
- **Description:** The API fails to properly verify the identity claim presented by a caller, such as accepting unsigned JWTs (`alg: none`), weak secrets, or missing signature checks.
- **Impact:** Complete authentication bypass and account takeover.
- **Mitigation:** Use `python-jose` or `PyJWT` with an explicit `algorithms` allowlist and strong cryptographic keys rotated regularly.

## CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- **Category:** Data Exposure
- **Description:** API responses serialize internal ORM models directly, leaking fields such as `password_hash`, `ssn`, `api_secret`, or internal metadata.
- **Impact:** Credential theft, PII disclosure, compliance violations (GDPR/PCI-DSS).
- **Mitigation:** Always map ORM objects to explicit Pydantic response schemas (`response_model=PublicUserOut`) that omit sensitive attributes.

## CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
- **Category:** Mass Assignment
- **Description:** The API binds raw JSON input directly onto internal models, allowing attackers to set `is_admin=True`, `role="superuser"`, or `balance=99999`.
- **Impact:** Vertical privilege escalation and business logic manipulation.
- **Mitigation:** Use strict Pydantic input schemas with `extra="forbid"` and explicitly copy only allowed fields.

## CWE-770: Allocation of Resources Without Limits or Throttling
- **Category:** Rate Limiting / Resource Consumption
- **Description:** Endpoints allow unlimited request rates, unbounded pagination, or large payloads without throttling.
- **Impact:** Brute-force attacks on login/OTP endpoints, credential stuffing, and service degradation.
- **Mitigation:** Enforce per-IP and per-user rate limits returning `HTTP 429 Too Many Requests` with `Retry-After` headers.

## CWE-862: Missing Authorization
- **Category:** Broken Function Level Authorization (BFLA)
- **Description:** Administrative or sensitive endpoints lack an authorization dependency or role check altogether.
- **Impact:** Any authenticated (or unauthenticated) user can execute admin operations.
- **Mitigation:** Apply role-checking dependencies (`Depends(require_admin)`) at the router or endpoint level.

## CWE-918: Server-Side Request Forgery (SSRF)
- **Category:** SSRF
- **Description:** The server fetches a remote URL provided by the user without restricting private IP ranges or schemes.
- **Impact:** Internal network scanning, cloud metadata credential theft.
- **Mitigation:** Validate URL schemes (`https` only), resolve hostnames, and block RFC1918/loopback/link-local IP addresses.
