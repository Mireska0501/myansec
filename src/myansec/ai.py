"""Optional Burmese AI explanation for a finding.

One small OpenAI-compatible client (stdlib urllib only) talks to either
provider:

- Gemini — base https://generativelanguage.googleapis.com/v1beta/openai/
  default model gemini-3.5-flash-lite, key from GEMINI_API_KEY only.
- DeepSeek — base https://api.deepseek.com
  default model deepseek-flash, key from DEEPSEEK_API_KEY only.

No key is ever read from anywhere else, logged, or stored. Without a
key (or on any provider error) the template Burmese remediation from
the rule is used instead, and the caller is told so.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

PROVIDERS = {
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "model": "gemini-3.5-flash-lite",
        "env_key": "GEMINI_API_KEY",
    },
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-flash",
        "env_key": "DEEPSEEK_API_KEY",
    },
}

SYSTEM_PROMPT = (
    "သင်ဟာ လုံခြုံရေးအကူအညီပေးသူဖြစ်ပါတယ်။ ပေးထားတဲ့ finding အကြောင်းကိုသာ "
    "မြန်မာဘာသာနဲ့ ရှင်းပြပါ။ Finding ထဲမှာ မပါတဲ့ အချက်အလက်ကို မထွင်ပါနဲ့။ "
    "မသိတဲ့နေရာမှာ 'finding ထဲမှာ မဖော်ပြထားပါ' လို့ ရေးပါ။ "
    "အဖြေမှာ — အန္တရာယ်၊ ဘာကြောင့်ဖြစ်တာလဲ၊ ဘယ်လိုပြင်ရမလဲ — ဆိုတဲ့ အပိုင်း ၃ ခု ပါရပါမယ်။"
)


def resolve_provider(requested: str | None = None) -> tuple[str, str, str, str] | None:
    """Return (provider, base_url, model, api_key) or None when no key is set.

    `requested` may be 'gemini', 'deepseek' or 'none'. With no request,
    prefer Gemini when its key is set, else DeepSeek, else None.
    """
    if requested == "none":
        return None
    candidates = [requested] if requested in PROVIDERS else ["gemini", "deepseek"]
    for name in candidates:
        cfg = PROVIDERS[name]
        key = os.environ.get(cfg["env_key"], "")
        if key:
            return (name, cfg["base_url"], cfg["model"], key)
    return None


def key_status() -> dict[str, bool]:
    return {name: bool(os.environ.get(cfg["env_key"])) for name, cfg in PROVIDERS.items()}


def _template_explanation(finding: dict) -> str:
    return (
        f"{finding.get('title_my', '')}\n\n"
        f"အန္တရာယ်: {finding.get('risk_my', '')}\n\n"
        f"ပြင်ဆင်နည်း: {finding.get('remediation_my', '')}\n\n"
        "(AI ရှင်းလင်းချက် မရနိုင်ပါ — API key မရှိလို့ template ရှင်းလင်းချက်ကို သုံးထားပါတယ်။)"
    )


def build_user_prompt(finding: dict) -> str:
    return (
        f"Finding: {finding.get('title_en', '')} ({finding.get('rule_id', '')}, "
        f"{finding.get('cwe', '')}, severity {finding.get('severity', '')})\n"
        f"ဖိုင်: {finding.get('file', '')} လိုင်း {finding.get('line', '')}\n"
        f"ကုဒ်: {finding.get('snippet', '')}\n"
        f"အန္တရာယ်: {finding.get('risk_my', '')}\n"
        f"ပြင်ဆင်နည်း: {finding.get('remediation_my', '')}"
    )


def _call_chat(base_url: str, model: str, api_key: str, user_prompt: str, timeout: float = 30.0) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return payload["choices"][0]["message"]["content"].strip()


def generate_explanation(finding: dict, provider: str | None = None) -> dict:
    """Return {'provider': name|None, 'used_ai': bool, 'text': str}.

    Falls back to the template explanation whenever there is no key or
    the provider call fails. Never raises for provider errors.
    """
    resolved = resolve_provider(provider)
    if resolved is None:
        return {"provider": None, "used_ai": False, "text": _template_explanation(finding)}
    name, base_url, model, key = resolved
    try:
        text = _call_chat(base_url, model, key, build_user_prompt(finding))
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, IndexError, ValueError, TimeoutError):
        return {"provider": name, "used_ai": False, "text": _template_explanation(finding)}
    return {"provider": name, "used_ai": True, "text": text}
