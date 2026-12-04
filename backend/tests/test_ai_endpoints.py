"""
Unit tests for RAG service and AI Assistant service (remediation generation and security chat).
"""

from unittest.mock import MagicMock

from app.services.ai_service import generate_remediation, chat, chat_rag
from app.services.rag_service import rag_service


def test_rag_initialize_and_query():
    """Test RAG service indexes knowledge base and retrieves relevant chunks."""
    status = rag_service.initialize()
    assert status["initialized"] is True
    assert status["document_count"] >= 10
    assert len(status["sources"]) == 3

    results = rag_service.query("Broken Object Level Authorization BOLA IDOR ownership", n_results=3)
    assert len(results) > 0
    assert any("BOLA" in r["section"] or "CWE-639" in r["section"] or "Ownership" in r["section"] for r in results)


def test_generate_remediation_with_rag_mocked():
    """Test generate_remediation returns parsed structured advice + RAG sources."""
    mock_model = MagicMock()
    mock_response = MagicMock()
    mock_response.text = '''{
        "explanation": "Broken Object Level Authorization occurs when user IDs are manipulated without verification.",
        "fix_code": "@app.get('/users/{user_id}')\\ndef get_user(user_id: int): pass",
        "owasp_reference": "API1:2023 - Broken Object Level Authorization",
        "cwe_id": "CWE-639: Authorization Bypass Through User-Controlled Key",
        "risk_analysis": "Critical data exposure risk across multiple tenants."
    }'''
    mock_model.generate_content.return_value = mock_response

    finding = {
        "title": "BOLA / IDOR on GET /users/{id}",
        "category": "BOLA",
        "severity": "critical",
        "cvss_score": 8.5,
        "endpoint": "/users/2",
        "method": "GET",
        "description": "User 1 accessed User 2 data",
        "evidence": "HTTP 200 OK with SSN leak"
    }
    res = generate_remediation(finding, model=mock_model, use_rag=True)
    assert "Broken Object Level Authorization" in res["explanation"]
    assert "API1:2023" in res["owasp_reference"]
    assert "CWE-639" in res["cwe_id"]
    assert "def get_user" in res["fix_code"]
    assert len(res["rag_sources"]) > 0
    # Verify RAG context was injected into the prompt sent to Gemini
    prompt_sent = mock_model.generate_content.call_args[0][0]
    assert "RETRIEVED SECURITY KNOWLEDGE (RAG)" in prompt_sent


def test_chat_rag_mocked():
    """Test chat_rag returns contextual responses and RAG sources."""
    mock_model = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "The highest risk endpoint is GET /users/{id} due to BOLA."
    mock_model.generate_content.return_value = mock_response

    scan_context = {
        "target_url": "http://localhost:8888",
        "findings": [
            {
                "title": "BOLA on /users/{id}",
                "category": "BOLA",
                "severity": "critical",
                "cvss_score": 9.1,
                "endpoint": "/users/1",
                "method": "GET"
            }
        ]
    }
    res = chat_rag("Which endpoint is the most critical?", scan_context=scan_context, model=mock_model)
    assert "highest risk endpoint" in res["response"]
    assert len(res["sources"]) > 0
    prompt_sent = mock_model.generate_content.call_args[0][0]
    assert "RETRIEVED SECURITY KNOWLEDGE (RAG)" in prompt_sent


def test_chat_mocked():
    """Test backward-compatible chat() wrapper."""
    mock_model = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "The highest risk endpoint is GET /users/{id} due to BOLA."
    mock_model.generate_content.return_value = mock_response

    res = chat("How do I prevent mass assignment?", model=mock_model)
    assert "highest risk endpoint" in res


def test_chat_rag_greeting_and_out_of_scope():
    """Test greeting and out-of-scope questions are handled without leaking unrelated RAG chunks."""
    greet_res = chat_rag("hi")
    assert "VAPT Security Assistant" in greet_res["response"]
    assert greet_res["sources"] == []

    oos_res = chat_rag("What is the best recipe for chocolate cake?")
    assert "Not relevant" in oos_res["response"]
    assert oos_res["sources"] == []
