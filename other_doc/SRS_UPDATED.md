# Software Requirements Specification
## For APISentry - Automated VAPT Framework for Web APIs

**Date:** 7/12/2026

**Prepared by:**
| Specialization | SAP ID | Name |
|---|---|---|
| CSF | 500119881 | Mridul Singh Rawat |
| CSF | 500126151 | Kartik Chauhan |
| CSF | 500122034 | Anant Pundir |
| CSF | 500125233 | Akshat Joshi |

---

## Revision History
| Date | Change | Reason for Changes | Mentor Signature |
|---|---|---|---|
| 15/10/2026 | Initial Mid-Sem SRS Release | Baseline specification for APISentry | |
| 7/12/2026 | Added RAG AI Assistant, Gemini integration, Streamlit app, and Vercel/Docker deployment | Updated SRS to reflect new project features | |

---

## 1. Introduction

### 1.1 Purpose of the Project
APISentry is a spec-aware Vulnerability Assessment and Penetration Testing (VAPT) framework designed to automate security assessment of REST APIs. It ingests OpenAPI 3.x and Swagger 2.0 specifications, maps the exposed attack surface, executes targeted dynamic security checks, stores reproducible evidence, and presents findings with CVSS v3.1 severity scores and AI-powered RAG remediation guidance.

The project addresses API-specific weaknesses that traditional page-oriented scanners miss, including Broken Object Level Authorization (BOLA), Broken Authentication, Excessive Data Exposure, Missing Rate Limiting, and Mass Assignment. It correlates related findings into multi-stage exploit chains, provides an interactive RAG-powered AI security assistant ("Talk to Your Scan"), and generates HTML/PDF penetration-testing reports.

### 1.2 Target Beneficiary
- Security analysts and penetration testers evaluating APIs with explicit permission.
- API developers and QA engineers validating endpoint security before release.
- DevSecOps teams integrating repeatable API security checks.
- Students and researchers learning API vulnerability assessment methods.

### 1.3 Project Scope
The system is intended for authorized REST-style HTTP/HTTPS APIs described by OpenAPI 3.x or Swagger 2.0 specifications in JSON or YAML. Its scope includes specification ingestion, endpoint and authentication mapping, asynchronous dynamic vulnerability testing, CVSS v3.1 scoring, exploit-chain correlation, scan-history persistence, interactive security visualizations, RAG-powered AI remediation & chat, and HTML/PDF reporting.

The implemented deliverables include a React 19 web interface (deployed on Vercel), a Streamlit application (`streamlit_app.py`), a FastAPI backend, OpenAPI/Swagger parser, five OWASP-aligned attack modules, async scan orchestration, SQLite audit storage, ChromaDB + TF-IDF RAG vector knowledge base, Gemini AI assistant integration, Docker deployment configurations, and HTML/PDF report generation.

### 1.4 References
- Project repository: https://github.com/MRIDULsinghRAWAT/VAPT-APIs
- Live Deployment: https://vapt-ap-is.vercel.app/
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OpenAPI Specification: https://spec.openapis.org/oas/latest.html
- NIST SP 800-115: Technical Guide to Information Security Testing and Assessment.

---

## 2. Project Description

APISentry implements a modular, spec-aware VAPT architecture. A React 19/Vite frontend (and an alternative Streamlit interface) communicates with a FastAPI backend. The backend parses OpenAPI/Swagger contracts, creates an endpoint inventory, executes asynchronous attack modules through `httpx`, stores scan history and findings using async SQLAlchemy with SQLite, calculates CVSS v3.1 scores, correlates exploit chains, retrieves OWASP/CWE remediation chunks via ChromaDB/TF-IDF RAG, and generates HTML/PDF reports using Jinja2 and WeasyPrint.

### 2.1 Reference Algorithm
OpenAPI/Swagger ingestion -> specification parsing -> endpoint and authentication mapping -> scan creation -> asynchronous attack orchestration -> live HTTP probing -> vulnerability evaluation -> CVSS v3.1 scoring -> finding persistence -> exploit-chain correlation -> RAG AI remediation & chat -> visualization and HTML/PDF reporting.

### 2.2 Characteristic of Data
Primary input data consists of OpenAPI 3.x or Swagger 2.0 specifications in JSON/YAML, target base URLs, endpoint metadata, authentication schemes, and optional Bearer tokens. Runtime data includes HTTP requests/responses, status codes, response bodies, headers, timing observations, and module-specific evidence. Persistent output includes Scan and Finding records in SQLite, plus 23 indexed OWASP/CWE/FastAPI semantic chunks in the ChromaDB vector store.

### 2.3 SWOT Analysis
| Strengths | Weaknesses |
|---|---|
| Spec-aware OpenAPI/Swagger parsing; five modular OWASP-aligned attack modules; CVSS scoring; exploit chaining; persistent audit history; RAG-powered AI remediation & chat; HTML/PDF reporting. | Active checks depend on target behavior and valid API contracts; some authorization tests require suitable credentials or dual-account context. |

| Opportunities | Threats |
|---|---|
| Additional OWASP modules; CI/CD integration; broader auth support; distributed scanning and enterprise reporting. | Unauthorized misuse, target rate limiting, API changes, false positives/negatives, and sensitive PoC evidence exposure. |

### 2.4 Project Features
- Upload or fetch OpenAPI/Swagger specifications and automatically map endpoints, methods, parameters, schemas, and authentication requirements.
- Run five OWASP-aligned active audit modules: BOLA, Broken Authentication, Excessive Data Exposure, Missing Rate Limiting, and Mass Assignment.
- Perform asynchronous HTTP probing with optional Bearer/JWT authentication and dual-account support.
- Calculate CVSS v3.1 scores and severity levels for findings and retain request/response proof.
- Correlate individual findings into multi-stage exploit chains and kill-chain paths.
- **RAG-Powered AI Security Assistant:** ChromaDB + TF-IDF vector knowledge base (23 semantic chunks) with one-click remediation patches and "Talk to Your Scan" chat.
- Provide React-based attack-surface topology, live scan console, OWASP risk heatmap, security posture scorecard, historical scan vault, Streamlit UI, and HTML/PDF report export.

### 2.5 User Classes and Characteristics
| User class | Role / skill level |
|---|---|
| Security analyst | Configures scans, interprets findings, queries AI assistant; familiar with HTTP and OWASP API risks. |
| API developer | Reviews affected endpoints and implements RAG-suggested remediation patches. |
| Project administrator | Manages local/Docker/Vercel configuration and approved testing scope. |

### 2.6 Design and Implementation Constraints
- Testing is restricted to systems for which the operator has explicit authorization.
- The backend requires Python 3.11+ and uses FastAPI, Pydantic v2, httpx, SQLAlchemy, aiosqlite, python-jose, Jinja2, WeasyPrint, cvss, ChromaDB, and Google Gemini AI.
- The frontend requires Node.js 18+ and is implemented with React 19, Vite 8, React Router, Axios, and Lucide React (hosted on Vercel).
- An alternative Streamlit interface (`streamlit_app.py`) and Docker containerization are supported.

### 2.8 Assumptions and Dependencies
Assumptions: the operator has explicit permission to test the target; the OpenAPI/Swagger contract accurately describes the API; the target is reachable; and valid credentials are supplied when authenticated testing is required. Dependencies include Python 3.11+, FastAPI, httpx, Pydantic, SQLAlchemy/aiosqlite, python-jose, PyYAML, cvss, Jinja2, WeasyPrint, ChromaDB, Google Gemini API, Streamlit, React 19, Vite 8, Axios, and Docker.

---

## 3. System Requirements

### 3.1 User Interface
The implemented React 19 web interface (and Streamlit app) provides pages for specification upload, endpoint/attack-surface mapping, scan execution, dashboard/history, RAG AI security chat, one-click remediation panel, and reports.

### 3.2 Software Interface & Functional Requirements
| ID | Functional requirement |
|---|---|
| FR-01 | Upload or fetch and parse OpenAPI 3.x / Swagger 2.0 JSON/YAML specifications. |
| FR-02 | Extract endpoints, HTTP methods, parameters, schemas, and authentication mechanisms. |
| FR-03 | Create, list, retrieve, and asynchronously run scans against an authorized target URL. |
| FR-04 | Execute BOLA, Broken Authentication, Missing Rate Limiting, Mass Assignment, and Excessive Data Exposure modules. |
| FR-05 | Store confirmed findings with evidence, remediation, severity, CVSS score, and CVSS vector. |
| FR-06 | Persist scan history and findings in SQLite and expose them through the application interface. |
| FR-07 | Correlate compatible findings into multi-stage exploit chains and security visualizations. |
| FR-08 | Generate downloadable HTML/PDF penetration-testing reports. |
| FR-09 | Provide RAG-powered AI remediation and interactive security chat grounded in ChromaDB/TF-IDF chunks and Gemini AI. |
| FR-10 | Support Streamlit-based VAPT workflow and containerized/Vercel deployment. |

### 3.3 Database Interface
APISentry uses SQLite as its persistent audit database through SQLAlchemy 2.x asynchronous sessions and aiosqlite, alongside ChromaDB for semantic vector storage of OWASP/CWE/FastAPI remediation knowledge.

### 3.4 Protocols
Frontend-to-backend communication uses REST/JSON over HTTP/HTTPS. Active assessment uses HTTP/HTTPS requests through async `httpx`. AI/RAG endpoints expose `GET /api/v1/ai/rag/status` and `POST /api/v1/ai/rag/query`.

---

## 4. Non-Functional Requirements

### 4.1 Performance Requirements
- **NFR-P1:** Active HTTP requests shall use bounded timeouts and asynchronous execution.
- **NFR-P2:** The scan engine shall execute modular checks without allowing one module failure to corrupt persisted scan history.
- **NFR-P3:** Long-running scans shall expose status through PENDING, RUNNING, COMPLETED, FAILED, or CANCELLED states.
- **NFR-P4:** SQLite persistence shall retain historical scans and findings.

### 4.2 Security Requirements
- Only explicitly authorized APIs may be scanned.
- Authentication tokens and credentials supplied for testing must be handled carefully.
- RAG AI chat enforces strict out-of-scope guardrails to reject unrelated queries.

---

## 5. Other Requirements
Documentation covers backend/frontend setup, specification ingestion, scan execution, supported attack modules, RAG AI assistant usage, deployment (Vercel/Docker/Streamlit), and ethical/legal restrictions.

---

## Appendix A: Glossary
| Term | Meaning |
|---|---|
| API / VAPT | Application Programming Interface / Vulnerability Assessment and Penetration Testing. |
| OWASP / BOLA | Open Worldwide Application Security Project / Broken Object Level Authorization. |
| CVSS / JWT | Common Vulnerability Scoring System / JSON Web Token. |
| RAG / ChromaDB | Retrieval-Augmented Generation / Vector database for semantic knowledge retrieval. |

## Appendix B: Analysis Model
OpenAPI/Swagger specification -> specification parser -> endpoint/auth map -> scan creation -> asynchronous ScanEngine -> five attack modules -> HTTP responses -> AttackResult evaluation -> Finding records -> CVSS v3.1 scoring -> SQLite persistence -> exploit-chain correlation -> RAG AI remediation & chat -> React/Streamlit visualizations and HTML/PDF report.

## Appendix C: Issues List
| Open issue | Proposed resolution |
|---|---|
| Additional OWASP modules | Extend the common attack-module interface to cover remaining API Security Top 10 categories. |
| Authenticated test coverage | Expand credential workflows and dual-account test configuration. |
| CI/CD integration | Add automated pipeline execution and machine-readable result export. |
