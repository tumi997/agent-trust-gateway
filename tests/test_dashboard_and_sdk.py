"""Landing page (GET /), dashboard page (GET /dashboard) and SDK-snippet checks.

These tests never start the app's lifespan (the TestClient is not used as a context manager), so they
need neither Redis nor a database: `/` and `/dashboard` only read static files and settings.

If tests/test_dashboard_and_sdk.py already exists in your repo, append everything from `_TEXT_TAGS` down
and merge the imports; nothing here depends on other fixtures.
"""

import ast
import html
import os
import re

import pytest

# `app.main` builds the app at import time, and Settings requires an upstream key.
os.environ.setdefault("OPENAI_API_KEY", "sk-test-not-a-real-key")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

client = TestClient(app)

_TEXT_TAGS = re.compile(r"<[^>]+>")
HEADLINE = "The Financial & Security Firewall for Autonomous AI Agents"


def _plain_text(markup: str) -> str:
    """Visible-ish text: tags stripped, entities decoded, whitespace collapsed."""
    return re.sub(r"\s+", " ", html.unescape(_TEXT_TAGS.sub("", markup))).strip()


def _code_block(page: str, block_id: str) -> str:
    match = re.search(rf'<pre[^>]*id="{block_id}"[^>]*>(.*?)</pre>', page, re.DOTALL)
    assert match, f"code block #{block_id} not found on the landing page"
    return html.unescape(_TEXT_TAGS.sub("", match.group(1)))


# --------------------------------------------------------------------------- #
# GET /
# --------------------------------------------------------------------------- #
def test_root_returns_200_html_landing_page():
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert HEADLINE in _plain_text(response.text)


def test_root_supports_head_for_uptime_monitors():
    assert client.head("/").status_code == 200


def test_landing_page_ctas_and_sections_are_wired():
    page = client.get("/").text
    assert 'href="/dashboard"' in page                      # primary CTA
    assert 'href="#quickstart"' in page                      # secondary CTA ...
    assert 'id="quickstart"' in page                         # ... and its scroll target
    for section in ("features", "pricing"):
        assert f'id="{section}"' in page
    text = _plain_text(page)
    assert "Open CISO/CFO Control Plane" in text
    assert "View 60-Second Quickstart" in text
    assert "$499" in text and "$2,500" in text
    assert "Request Pilot Onboarding" in text
    assert 'id="pilot-modal"' in page


def test_landing_page_is_self_contained_and_csp_strict():
    response = client.get("/")
    page, csp = response.text, response.headers["content-security-policy"]

    nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
    assert f'<script nonce="{nonce}">' in page
    assert f'<style nonce="{nonce}">' in page
    assert "__CSP_NONCE__" not in page and "__PILOT_EMAIL__" not in page   # both templates were filled in

    assert "default-src 'none'" in csp
    assert "connect-src 'self'" in csp                       # same-origin only: the sandbox-key call
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"

    # Nothing the strict CSP would block, and nothing external to fetch.
    assert not re.search(r"<[^>]+\sstyle=", page), "inline style attributes are blocked by the CSP"
    assert not re.search(r"<[^>]+\son[a-z]+=", page), "inline event handlers are blocked by the CSP"
    assert not re.search(r"""(?:src|href|action)=["']https?://""", page), "external resource reference"
    assert not re.search(r"<(?:script|link)[^>]+(?:src|href)=", page.replace('rel="icon" href="data:', ""))


def test_landing_page_nonce_changes_on_every_request():
    nonces = {
        re.search(r"script-src 'nonce-([^']+)'", client.get("/").headers["content-security-policy"]).group(1)
        for _ in range(3)
    }
    assert len(nonces) == 3


def test_landing_page_contact_address_is_a_mailto_target():
    page = client.get("/").text
    assert re.search(r'data-pilot-email="[^"\s]+@[^"\s]+"', page)
    assert re.search(r'href="mailto:[^"\s]+@[^"\s]+"', page)


# --------------------------------------------------------------------------- #
# GET /dashboard is unchanged by the landing page
# --------------------------------------------------------------------------- #
def test_dashboard_page_still_served():
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "X-Admin-Key" in response.text
    assert "connect-src 'self'" in response.headers["content-security-policy"]   # it needs to call its APIs


# --------------------------------------------------------------------------- #
# The SDK snippets shown on the landing page must stay true
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("block_id", ["code-min", "code-full"])
def test_landing_sdk_snippets_are_valid_python_using_real_sdk_names(block_id):
    agent_trust = pytest.importorskip("agent_trust")      # skipped where the SDK isn't installed
    tree = ast.parse(_code_block(client.get("/").text, block_id))

    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "agent_trust"
        for alias in node.names
    }
    assert "TrustedAgentClient" in imported
    assert imported <= set(agent_trust.__all__)

    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    constructor = next(c for c in calls if getattr(c.func, "id", "") == "TrustedAgentClient")
    assert len(constructor.args) == 3                       # base_url, agent_id, agent_key
    assert any(getattr(c.func, "attr", "") == "chat_completions" for c in calls)
    assert hasattr(agent_trust.TrustedAgentClient, "chat_completions")


def test_landing_page_offers_the_sandbox_key_flow():
    response = client.get("/")
    page = response.text
    assert 'id="sandbox-btn"' in page
    assert "Generate Free Sandbox Key ($0.50 limit)" in _plain_text(page)
    assert "connect-src 'self'" in response.headers["content-security-policy"]   # lets the button's fetch run
    # Every runnable snippet has slots for the generated credentials to be injected into.
    for block_id in ("code-min", "code-full", "code-curl"):
        block = re.search(rf'<pre[^>]*id="{block_id}"[^>]*>(.*?)</pre>', page, re.DOTALL).group(1)
        assert "data-agent-id" in block and "data-agent-key" in block, block_id