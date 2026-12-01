"""Optional Gemini REST adapter. No credentials or external calls by default."""
import json
import logging
import os
import re
from typing import Any

import httpx

from services.contain.ai_interface import AIAdviceError
from services.contain.prompts import SYSTEM_PROMPT

logger = logging.getLogger(__name__)


class GeminiAdvisor:
    def __init__(self, api_key: str, model: str, timeout: float = 10.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        if not api_key.strip() or not re.fullmatch(r'[A-Za-z0-9._-]+', model):
            raise ValueError('Gemini key and valid model name required')
        self._api_key = api_key
        self.model = model
        self.timeout = timeout
        self._transport = transport

    def advise(self, request: dict[str, Any]) -> dict[str, Any]:
        payload = {
            'systemInstruction': {'parts': [{'text': SYSTEM_PROMPT}]},
            'contents': [{'role': 'user', 'parts': [{'text': json.dumps(request, ensure_ascii=False)}]}],
            'generationConfig': {'responseMimeType': 'application/json'},
        }
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport, follow_redirects=False) as client:
                response = client.post(
                    f'https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent',
                    headers={'x-goog-api-key': self._api_key}, json=payload)
                response.raise_for_status()
                candidate = response.json()['candidates'][0]
                if candidate.get('finishReason') != 'STOP':
                    raise ValueError('Incomplete model output')
                text = ''.join(p['text'] for p in candidate['content']['parts']
                               if not p.get('thought') and 'text' in p)
                advice = json.loads(text)
                if not isinstance(advice, dict) or set(advice) != {'ranking', 'recommended', 'explanations'}:
                    raise ValueError('Invalid advice structure')
                return advice
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            # Do not expose credentials, raw prompts or provider responses in logs.
            raise AIAdviceError('Gemini request failed or returned invalid JSON') from None


def advisor_from_env() -> GeminiAdvisor | None:
    # Explicit opt-in prevents accidental transmission of incident data.
    if os.getenv('NEXUS_AI_ENABLED', '0') != '1':
        return None
    key = os.getenv('GEMINI_API_KEY', '').strip()
    model = os.getenv('NEXUS_AI_MODEL', '').strip()
    try:
        return GeminiAdvisor(key, model)
    except ValueError:
        logger.warning('AI disabled: configure GEMINI_API_KEY and NEXUS_AI_MODEL')
        return None
