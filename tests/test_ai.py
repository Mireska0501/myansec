"""AI client tests: no key -> template fallback; provider errors -> fallback."""

import urllib.error

import pytest

from myansec import ai

FINDING = {
    "rule_id": "MS-SQLI-001",
    "cwe": "CWE-89",
    "severity": "high",
    "title_en": "SQL Injection (string-built query)",
    "title_my": "SQL Injection — ဒေတာဘေ့စ် မေးခွန်း ထည့်သွင်းတိုက်ခိုက်မှု",
    "file": "app.py",
    "line": 12,
    "snippet": 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
    "risk_my": "အသုံးပြုသူထည့်သွင်းတဲ့စာသားကို SQL မေးခွန်းထဲမှာ တိုက်ရိုက်ထည့်ထားတဲ့အတွက် တိုက်ခိုက်သူဟာ ဒေတာဘေ့စ်က အချက်အလက်တွေကို ခိုးယူနိုင်ပါတယ်။",
    "remediation_my": "Parameterized query သုံးပါ။",
}


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)


def test_no_key_resolves_to_none():
    assert ai.resolve_provider() is None
    assert ai.resolve_provider("gemini") is None


def test_no_key_generate_uses_template():
    result = ai.generate_explanation(FINDING)
    assert result["used_ai"] is False
    assert result["provider"] is None
    assert "အန္တရာယ်" in result["text"]
    assert "Parameterized query" in result["text"]


def test_provider_none_disables_ai(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    assert ai.resolve_provider("none") is None


def test_gemini_preferred_when_both_keys_set(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "g-key")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")
    name, base, model, _key = ai.resolve_provider()
    assert name == "gemini"
    assert base == "https://generativelanguage.googleapis.com/v1beta/openai/"
    assert model == "gemini-3.5-flash-lite"


def test_deepseek_used_when_only_its_key_set(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")
    name, base, model, _key = ai.resolve_provider()
    assert name == "deepseek"
    assert base == "https://api.deepseek.com"
    assert model == "deepseek-flash"


def test_provider_error_falls_back_to_template(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "g-key")
    monkeypatch.setattr(ai, "_call_chat", lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("down")))
    result = ai.generate_explanation(FINDING)
    assert result["used_ai"] is False
    assert result["provider"] == "gemini"
    assert "အန္တရာယ်" in result["text"]


def test_provider_success_returns_ai_text(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")
    monkeypatch.setattr(ai, "_call_chat", lambda *a, **k: "AI ရှင်းလင်းချက် အစမ်း")
    result = ai.generate_explanation(FINDING, provider="deepseek")
    assert result["used_ai"] is True
    assert result["provider"] == "deepseek"
    assert result["text"] == "AI ရှင်းလင်းချက် အစမ်း"


def test_user_prompt_is_grounded_in_finding():
    prompt = ai.build_user_prompt(FINDING)
    assert "MS-SQLI-001" in prompt
    assert "CWE-89" in prompt
    assert "user_id" in prompt
    assert "မဖော်ပြထားပါ" in ai.SYSTEM_PROMPT or "မထွင်ပါနဲ့" in ai.SYSTEM_PROMPT
