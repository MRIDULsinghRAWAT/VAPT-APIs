# Automated VAPT Framework for Web APIs — Interview Cheatsheet

---

## 1. 30-Second Project Summary

Traditional web scanners crawl HTML, so they miss business-logic and authorization flaws in modern JSON/REST APIs.

I built an **Automated VAPT Framework for Web APIs** (`FastAPI` + `React 19` + `ChromaDB RAG` + `Google Gemini`) that:
1. **Ingests OpenAPI 3.x / Swagger 2.0 specs** to map the entire API attack surface.
2. **Executes live async exploits** across 5 **OWASP API Top 10** categories (BOLA/IDOR, Broken Auth with `alg:none` JWT forgery, Mass Assignment, Rate Limiting, Excessive Data Exposure).
3. **Chains isolated findings** into multi-stage kill-chains (e.g., *BOLA -> PII Leak -> Account Takeover*) with **CVSS v3.1** scoring.
4. **Delivers RAG-grounded AI remediation & chat** using **ChromaDB** + **Gemini**, cutting manual API pentest time and cost by **80%+** with **0% false positives** on clean benchmark APIs.

---

## 2. System Flow (In 4 Steps)

```
OpenAPI/Swagger Spec
  -> Spec Parser (endpoints, methods, params, auth schemes)
  -> Async Attack Orchestrator (5 OWASP modules via httpx)
  -> Exploit Chaining + CVSS v3.1 Scorer + SQLite Audit Vault
  -> ChromaDB RAG (23 OWASP/CWE/FastAPI chunks) + Gemini AI (Remediation & Chat)
```

---

## 3. Key Things to Highlight to the Interviewer

- **Why Spec-Aware > HTML Crawling:** Parsing OpenAPI contracts gives 100% route visibility, parameter schemas, and auth boundaries before firing a single request.
- **Exploit Chaining (Not Just Flat Alerts):** Correlating a BOLA on `/users/{id}` with PII exposure turns medium/high bugs into a Critical (9.8) kill-chain.
- **0% False-Positive Validation:** Tested against clean baseline APIs (Reqres.in, Swagger Petstore) alongside vulnerable targets (OWASP crAPI, VAmPI, DVWS-node, plus 100+ generated specs).
- **RAG Grounding & Guardrails:** Instead of raw LLM hallucinations, `rag_service.py` retrieves OWASP/CWE/FastAPI chunks from ChromaDB (with a pure-Python TF-IDF cosine fallback) and enforces strict out-of-scope rejection for unrelated queries.
- **Business & Cost Impact:** Replaces recurring \$5k–\$25k manual engagements for repetitive OWASP checks and shifts security left (10x–30x cheaper to fix in dev than post-breach).

---

## 4. Top Interview Q&A (Project-Specific)

### Q1: How does your tool detect BOLA (Broken Object Level Authorization)?
**A:** It identifies routes with object IDs in the path (like `/users/{id}`), then sends requests using a secondary user's token or swapped object IDs. If the server returns `200 OK` with another user's data instead of `403/404`, it logs a confirmed BOLA finding with the raw HTTP request/response PoC.

### Q2: How do you test Broken Authentication with JWTs?
**A:** Beyond probing protected routes without an `Authorization` header, the module crafts unsigned JWTs by modifying the header to `{"alg": "none"}` and stripping the signature. If the target accepts the forged token, it flags a critical Broken Authentication vulnerability.

### Q3: Why did you add RAG instead of just calling Gemini directly?
**A:** Direct LLM calls can hallucinate generic advice or outdated references. With **ChromaDB RAG**, every finding and chat query retrieves exact chunks from our curated OWASP API Top 10 (2023), CWE, and FastAPI remediation knowledge base, grounding the generated Python fix code and citing the exact sources.

### Q4: What happens if ChromaDB/ONNX or the Gemini API fails in production?
**A:** I built two layers of resilience:
1. `rag_service.py` automatically falls back to a pure-Python **TF-IDF cosine-similarity** index if ChromaDB/ONNX is unavailable in low-memory containers.
2. `ai_service.py` falls back to deterministic, finding-aware remediation and chat responses if Gemini hits a rate/quota limit.

### Q5: How do you prevent the RAG chatbot from answering unrelated questions?
**A:** `chat_rag()` runs a greeting check (`_is_greeting`) and a domain/similarity scope check (`_is_in_scope`) before calling the LLM. Out-of-scope questions are rejected immediately with zero leaked knowledge chunks.

### Q6: How do you calculate CVSS v3.1 scores?
**A:** We use the `cvss` Python library to construct standard CVSS v3.1 base vector strings (e.g., `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) and compute the exact 0.0–10.0 score and severity rating (Critical/High/Medium/Low).

### Q7: How does your framework achieve an 80%+ time and cost reduction?
**A:** Manual API recon (reading Swagger, mapping auth) takes hours -> automated in seconds. Manual exploit testing across 20+ endpoints (IDOR, rate bursts, mass assignment) takes 1–2 days -> automated concurrently with async `httpx` in under a minute. CVSS scoring and fix research take another day -> automated instantly via RAG + Gemini.

### Q8: What was the hardest technical challenge in this project?
**A:** Handling cross-tenant BOLA verification and multi-stage exploit chaining without false positives — specifically correlating separate atomic findings (like an unthrottled OTP endpoint + BOLA) into a single composite kill-chain with an accurate combined CVSS score.
