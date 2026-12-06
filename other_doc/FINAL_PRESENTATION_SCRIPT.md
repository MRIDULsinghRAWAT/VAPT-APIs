# APISentry — Final Presentation Script (4 Members, ~2 Min Each)

## Visual Presentation Flow (Problem -> Solution -> Working -> Features -> Impact -> Why Different)

```mermaid
flowchart TD
    P["1. THE PROBLEM<br/>Traditional scanners crawl HTML & miss Web API logic flaws<br/>Manual pentesting costs $5k-$25k & slows DevSecOps"] --> S["2. OUR SOLUTION: APISentry<br/>Spec-Aware Automated VAPT Framework for Web APIs"]

    S --> W1["3. HOW IT WORKS: Spec Ingestion<br/>OpenAPI 3.x / Swagger 2.0 (JSON/YAML)<br/>Maps endpoints, params, schemas & JWT/API Key auth"]
    W1 --> W2["5 OWASP-Aligned Attack Modules (Async httpx)<br/>1. BOLA/IDOR (API1) | 2. Broken Auth / alg:none (API2)<br/>3. Excessive Data Exposure (API3) | 4. Rate Limiting (API4)<br/>5. Mass Assignment (API6)"]
    W2 --> W3["Scoring & Exploit Chaining<br/>CVSS v3.1 Severity + PoC Evidence<br/>Kill-Chain Correlation (e.g. BOLA -> Data Leak -> Takeover)"]
    W3 --> W4["4. KEY FEATURES & OUTPUTS<br/>• React 19 Dashboard (Topology, Heatmap, Scorecard)<br/>• RAG AI Assistant (ChromaDB + Gemini) & 1-Click Fixes<br/>• HTML/PDF Reports (Jinja2/WeasyPrint) & SQLite Vault"]

    W4 --> I["5. BUSINESS & DOMAIN IMPACT<br/>• 80%+ reduction in manual testing effort<br/>• 100% open-source (zero licensing fees)<br/>• Protects Fintech, Healthcare & SaaS from API breaches"]
    W4 --> D["6. HOW IT DIFFERS FROM OTHER VAPT<br/>• Spec-aware recon (not HTML crawling)<br/>• Tests BOLA & JWT alg:none forgery<br/>• Multi-stage Exploit Chaining<br/>• RAG-grounded AI remediation & chat"]
```

---

## Member 1: Mridul Singh Rawat — Problem Statement, Overview & Impact (~2 min)

Good morning/afternoon everyone. Today our team is presenting **APISentry**, an automated **VAPT (Vulnerability Assessment and Penetration Testing) framework** built specifically for **Web APIs**.

**The Problem:**
Today, almost every modern app runs on **Web APIs**. However, traditional web scanners are made for HTML web pages. They just crawl links and miss API-specific security flaws—like **BOLA (Broken Object Level Authorization)**, **JWT forgery**, and **Mass Assignment**. On the other hand, manual API pentesting is very slow, expensive (costing \$5,000–\$25,000 per audit), and cannot keep up with fast DevSecOps releases.

**Our Solution:**
APISentry solves this problem. You simply upload an **OpenAPI 3.x or Swagger 2.0 specification**, and our tool automatically maps all endpoints, runs targeted security tests based on the **OWASP API Security Top 10 (2023)**, connects related bugs into **exploit chains**, and generates **CVSS v3.1** scored reports with AI-powered fixes.

**Impact:**
- **Cost & Time:** It cuts manual API testing effort by over **80%** using 100% open-source tools.
- **Real-World Value:** It protects Fintech apps from unauthorized balance access, Healthcare apps from patient data leaks, and SaaS platforms from cross-tenant data exposure.

Now, **Kartik** will explain the system architecture and attack modules.

---

## Member 2: Kartik Chauhan — Architecture, Spec Ingestion & Attack Modules (~2 min)

Thank you, Mridul. Let's see how APISentry works behind the scenes.

**Architecture:**
We built a clean, decoupled system:
- **Frontend:** A **React 19 + Vite** dashboard (hosted live on **Vercel**), plus an alternative **Streamlit** app.
- **Backend:** **FastAPI** using asynchronous `httpx` for fast HTTP testing, and **SQLite** (with async SQLAlchemy) to save all scan history.

**Step 1 — Spec Ingestion & Mapping:**
When you upload a JSON or YAML **OpenAPI/Swagger** file—or paste a URL—our parser reads it and extracts every endpoint, HTTP method, parameter, schema, and authentication type (**Bearer JWT**, **API Key**, or **Basic Auth**).

**Step 2 — Five OWASP-Aligned Attack Modules:**
Next, our `ScanEngine` runs five automated security checks asynchronously:
1. **BOLA / IDOR (API1):** Tests object ID tampering and dual-account token swapping.
2. **Broken Authentication (API2):** Checks unprotected admin routes and tests `alg:none` unsigned **JWT** forgery.
3. **Excessive Data Exposure (API3):** Compares live API responses against DTO schemas and scans for PII like SSNs, credit cards, and tokens.
4. **Missing Rate Limiting (API4):** Sends fast async bursts (20–30 requests/sec) to auth/OTP endpoints to check if **HTTP 429** blocking is active.
5. **Mass Assignment (API6):** Injects fields like `is_admin: true` or `role: admin` to test for privilege escalation.

Next, **Anant** will explain how we score, chain, and visualize these findings.

---

## Member 3: Anant Pundir — Exploit Chaining, CVSS Scoring & Visualizations (~2 min)

Thanks, Kartik. Finding single bugs is useful, but real attackers combine multiple bugs together.

**CVSS v3.1 Scoring & Evidence:**
Every confirmed vulnerability is automatically scored using **CVSS v3.1**, tagged as Critical, High, Medium, or Low, and saved with full request/response **Proof-of-Concept (PoC)** evidence.

**Multi-Stage Exploit Chaining:**
Our **Exploit Chain Analyzer** connects isolated findings into realistic **kill-chain** attack paths. For example:
- **Chain 1:** *BOLA -> Excessive Data Exposure -> Account Takeover* (Composite CVSS **9.8 Critical**).
- **Chain 2:** *Broken Auth -> Mass Assignment -> Superuser Escalation* (Composite CVSS **9.9 Critical**).
- **Chain 3:** *Missing Rate Limiting -> OTP Brute Force -> 2FA Bypass* (Composite CVSS **8.8 High**).

**Interactive Visualizations:**
All scan results are shown dynamically on the React dashboard:
- **Attack Surface Topology:** An interactive SVG graph grouping endpoints by service and severity.
- **Kill-Chain Flowchart:** Shows step-by-step how chained vulnerabilities lead to a full breach.
- **OWASP Risk Heatmap & Security Posture Scorecard:** Gives teams a clear 0–100 security score (Grade A–F) and CIA threat breakdown.

Now, **Akshat** will cover our RAG AI assistant, reporting, and deployment.

---

## Member 4: Akshat Joshi — RAG AI Assistant, Reporting & Conclusion (~2 min)

Thank you, Anant. To help developers fix bugs quickly, we built a **RAG-Powered AI Security Assistant**.

**RAG Pipeline & "Talk to Your Scan":**
- We indexed **OWASP API Top 10 (2023)**, **CWE references**, and **FastAPI** fix patterns into **23 semantic chunks** inside **ChromaDB** (with a **TF-IDF** fallback).
- **One-Click Remediation:** For any finding, developers get a simple English explanation, cited OWASP/CWE sources, and a copy-paste Python/FastAPI fix.
- **Interactive Security Chat:** Powered by **Google Gemini**, it answers questions using only your live scan results and retrieved RAG chunks, with guardrails that block off-topic questions.

**Reporting & Deployment:**
- **HTML/PDF Reports:** Using **Jinja2** and **WeasyPrint**, APISentry exports clean pentest reports with risk tables and PoC evidence.
- **Deployment:** The frontend is live on **Vercel**, the backend is **Docker-ready**, and we also include a **Streamlit** app (`streamlit_app.py`) and local vulnerable targets for safe testing.

**Conclusion:**
APISentry turns API security from a slow manual task into an automated, smart, and developer-friendly workflow. Thank you—we are now open for questions!
