"""
Automated VAPT Framework for Web APIs — Streamlit Edition
Deployable directly to Streamlit Community Cloud (share.streamlit.io).
"""

import json
import os
import sys
from pathlib import Path

import streamlit as st

# Ensure backend/ is on Python path so we reuse all core services
ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
SAMPLES_DIR = ROOT_DIR / "samples"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.services.spec_parser import parse_openapi_spec
from app.services.rag_service import rag_service
from app.services.ai_service import generate_remediation, chat_rag

st.set_page_config(
    page_title="VAPT for Web APIs (RAG + AI)",
    page_icon="🛡️",
    layout="wide",
)

# Load Gemini API key from Streamlit Secrets if deployed on Streamlit Cloud
if "GEMINI_API_KEY" in st.secrets:
    settings.GEMINI_API_KEY = st.secrets["GEMINI_API_KEY"]
elif os.getenv("GEMINI_API_KEY"):
    settings.GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")


@st.cache_resource
def init_rag():
    return rag_service.initialize()


rag_status = init_rag()


def run_spec_audit(parsed_spec) -> list[dict]:
    """Derive security findings from parsed OpenAPI/Swagger endpoints."""
    findings = []
    for idx, ep in enumerate(parsed_spec.endpoints, 1):
        path_lower = ep.path.lower()
        has_auth = bool(ep.auth_required)

        if "{" in ep.path and "}" in ep.path:
            findings.append({
                "id": f"f-{idx}-bola",
                "title": f"Potential BOLA / IDOR on {ep.method} {ep.path}",
                "category": "BOLA",
                "severity": "critical" if not has_auth else "high",
                "cvss_score": 9.1 if not has_auth else 7.5,
                "endpoint": ep.path,
                "method": ep.method,
                "description": f"Endpoint accepts object identifier in path ({ep.path}) without verified ownership enforcement.",
                "evidence": f"{ep.method} {ep.path} | Auth required: {has_auth}",
            })
        if not has_auth and any(k in path_lower for k in ("admin", "user", "account", "order", "profile", "delete")):
            findings.append({
                "id": f"f-{idx}-auth",
                "title": f"Broken Authentication / Missing Auth on {ep.method} {ep.path}",
                "category": "BrokenAuth",
                "severity": "critical",
                "cvss_score": 9.3,
                "endpoint": ep.path,
                "method": ep.method,
                "description": f"Sensitive route {ep.path} has no security scheme bound in the OpenAPI contract.",
                "evidence": f"security: [] on {ep.method} {ep.path}",
            })
        if ep.method in ("POST", "PUT", "PATCH") and ep.request_body_schema:
            findings.append({
                "id": f"f-{idx}-mass",
                "title": f"Mass Assignment Risk on {ep.method} {ep.path}",
                "category": "MassAssignment",
                "severity": "high",
                "cvss_score": 7.8,
                "endpoint": ep.path,
                "method": ep.method,
                "description": "Mutation endpoint accepts JSON body; verify strict DTO field allowlisting.",
                "evidence": f"Request body schema present on {ep.method} {ep.path}",
            })
        if any(k in path_lower for k in ("login", "auth", "otp", "token", "register")):
            findings.append({
                "id": f"f-{idx}-rate",
                "title": f"Missing Rate Limiting Check on {ep.method} {ep.path}",
                "category": "RateLimit",
                "severity": "medium",
                "cvss_score": 6.5,
                "endpoint": ep.path,
                "method": ep.method,
                "description": "Authentication/OTP endpoint should enforce strict rate limiting (HTTP 429).",
                "evidence": f"Auth/OTP route {ep.method} {ep.path}",
            })
    return findings


# ── Session State ──
if "parsed_spec" not in st.session_state:
    st.session_state.parsed_spec = None
if "findings" not in st.session_state:
    st.session_state.findings = []
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []


# ── Sidebar ──
with st.sidebar:
    st.title("VAPT Engine")
    st.caption("Spec-Aware API Security + RAG")
    st.divider()
    st.metric("RAG Knowledge Chunks", rag_status.get("document_count", 0))
    st.caption(f"Vector Backend: `{rag_status.get('backend', 'unknown')}`")
    if st.session_state.parsed_spec:
        st.success(f"Spec: {st.session_state.parsed_spec.title}")
        st.caption(f"Endpoints: {st.session_state.parsed_spec.total_endpoints}")
        st.caption(f"Findings: {len(st.session_state.findings)}")

    api_key_input = st.text_input(
        "Gemini API Key (optional override)",
        type="password",
        placeholder="AIzaSy...",
    )
    if api_key_input.strip():
        settings.GEMINI_API_KEY = api_key_input.strip()


# ── Main Tabs ──
tab_spec, tab_scan, tab_chat, tab_rag = st.tabs([
    "1. Upload & Parse Spec",
    "2. Findings & AI Remediation",
    "3. RAG Security Chat",
    "4. RAG Knowledge Base",
])

with tab_spec:
    st.header("OpenAPI / Swagger Specification Ingestion")
    col1, col2 = st.columns(2)

    with col1:
        uploaded = st.file_uploader("Upload OpenAPI/Swagger (JSON or YAML)", type=["json", "yaml", "yml"])
        if uploaded is not None:
            raw_text = uploaded.read().decode("utf-8")
            try:
                parsed = parse_openapi_spec(raw_text, uploaded.name)
                st.session_state.parsed_spec = parsed
                st.session_state.findings = run_spec_audit(parsed)
                st.success(f"Parsed {parsed.title} ({parsed.total_endpoints} endpoints)")
            except Exception as e:
                st.error(f"Failed to parse spec: {e}")

    with col2:
        sample_files = sorted([p.name for p in SAMPLES_DIR.glob("*.json")]) if SAMPLES_DIR.exists() else []
        selected_sample = st.selectbox("Or load a built-in sample spec", ["-- Select --"] + sample_files)
        if selected_sample != "-- Select --" and st.button("Load Sample Spec"):
            sample_path = SAMPLES_DIR / selected_sample
            raw_text = sample_path.read_text(encoding="utf-8")
            parsed = parse_openapi_spec(raw_text, selected_sample)
            st.session_state.parsed_spec = parsed
            st.session_state.findings = run_spec_audit(parsed)
            st.success(f"Loaded {parsed.title} ({parsed.total_endpoints} endpoints)")

    if st.session_state.parsed_spec:
        spec = st.session_state.parsed_spec
        st.subheader(f"Mapped Endpoints ({spec.total_endpoints})")
        rows = [
            {
                "Method": ep.method,
                "Path": ep.path,
                "Auth Required": "Yes" if ep.auth_required else "No",
                "Summary": ep.summary or "",
            }
            for ep in spec.endpoints
        ]
        st.dataframe(rows, use_container_width=True)

with tab_scan:
    st.header("Vulnerability Findings & RAG-Powered Remediation")
    findings = st.session_state.findings
    if not findings:
        st.info("Upload or load an OpenAPI spec in Tab 1 to generate findings.")
    else:
        for f in findings:
            with st.expander(f"[{f['severity'].upper()}] {f['title']} (CVSS {f['cvss_score']})"):
                st.write(f"**Endpoint:** `{f['method']} {f['endpoint']}`")
                st.write(f"**Description:** {f['description']}")
                st.code(f["evidence"], language="text")

                if st.button("Get AI-Powered Fix (RAG + Gemini)", key=f"fix_{f['id']}"):
                    with st.spinner("Retrieving OWASP/CWE context & generating fix..."):
                        rem = generate_remediation(f)
                    st.markdown("**Explanation:** " + rem["explanation"])
                    st.markdown("**Risk Analysis:** " + rem["risk_analysis"])
                    st.code(rem["fix_code"], language="python")
                    st.caption(f"OWASP: {rem['owasp_reference']} | CWE: {rem['cwe_id']}")
                    if rem.get("rag_sources"):
                        st.caption(
                            "RAG Sources: " + ", ".join(f"{s['section']} ({s['source']})" for s in rem["rag_sources"])
                        )

with tab_chat:
    st.header("RAG Security Chat (Talk to Your Scan)")
    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("sources"):
                st.caption("RAG Sources: " + ", ".join(s["section"] for s in msg["sources"]))

    user_q = st.chat_input("Ask about your scan results, OWASP API Top 10, or remediation...")
    if user_q:
        st.session_state.chat_history.append({"role": "user", "content": user_q})
        with st.chat_message("user"):
            st.markdown(user_q)

        scan_ctx = None
        if st.session_state.findings:
            scan_ctx = {
                "target_url": st.session_state.parsed_spec.base_url or "Uploaded Spec",
                "findings": st.session_state.findings,
            }

        with st.chat_message("assistant"):
            with st.spinner("Searching RAG knowledge base..."):
                res = chat_rag(user_q, scan_context=scan_ctx, chat_history=st.session_state.chat_history[:-1])
            st.markdown(res["response"])
            if res.get("sources"):
                st.caption("RAG Sources: " + ", ".join(s["section"] for s in res["sources"]))

        st.session_state.chat_history.append({
            "role": "assistant",
            "content": res["response"],
            "sources": res.get("sources", []),
        })

with tab_rag:
    st.header("RAG Vector Knowledge Base Inspector")
    st.json(rag_service.get_status())
    q = st.text_input("Test direct vector retrieval", placeholder="e.g. Broken Object Level Authorization")
    if q:
        hits = rag_service.query(q, n_results=4)
        for h in hits:
            with st.expander(f"{h['section']} ({h['source']}) — Score: {h['score']}"):
                st.markdown(h["content"])
