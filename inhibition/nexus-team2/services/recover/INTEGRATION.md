
"""Opt-in Gemini recovery advisor; selects only approved explanatory phrases."""

import json
import logging
import os
import re

from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor

import httpx

logger = logging.getLogger(__name__)


FOCUS = {
    'ok': {
        'monitor': 'הדגש הוא מעקב אחר יציבות השירות.'
    },
    'degraded': {
        'verify': 'הדגש הוא אימות מצב השירות ותוצאות השיקום.',
        'dependencies': 'הדגש הוא בדיקת התלויות לפני המשך השיקום.'
    },
    'down': {
        'clearance': 'הדגש הוא אימות הסרת האיום ואישור מפעיל לפני חיבור או הפעלה.',
        'dependencies': 'הדגש הוא בדיקת התלויות, ללא עקיפת תנאי הבטיחות.'
    },
}


class RecoveryAdvisor:

    def __init__(self, key, model, transport=None):

        if not key.strip() or not re.fullmatch(
            r'[A-Za-z0-9._-]+', model
        ):
            raise ValueError('Invalid AI configuration')

        self._key = key
        self.model = model
        self.transport = transport

    def advise(self, rows):

        data = [
            {
                'service': r['service'],
                'status': r['status'],
                'priority': r['priority'],
                'allowed_focus': list(FOCUS[r['status']])
            }
            for r in rows
        ]

        payload = {
            'systemInstruction': {
                'parts': [
                    {
                        'text': (
                            'Select one allowed_focus for each service. '
                            'Return JSON object mapping each service name '
                            'to its selected focus. '
                            'Do not create instructions or additional fields.'
                        )
                    }
                ]
            },
            'contents': [
                {
                    'parts': [
                        {'text': json.dumps(data)}
                    ]
                }
            ],
            'generationConfig': {
                'responseMimeType': 'application/json',
                'maxOutputTokens': 512
            }
        }

        with httpx.Client(
            timeout=8.0,
            transport=self.transport,
            follow_redirects=False
        ) as client:

            response = client.post(
                f'https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent',
                headers={
                    'x-goog-api-key': self._key
                },
                json=payload
            )

            response.raise_for_status()

            candidate = response.json()['candidates'][0]

            if candidate.get('finishReason') != 'STOP':
                raise ValueError('Incomplete advice')

            return json.loads(
                ''.join(
                    p['text']
                    for p in candidate['content']['parts']
                    if not p.get('thought') and 'text' in p
                )
            )


def advisor_from_env():

    if os.getenv('NEXUS_AI_ENABLED', '0') != '1':
        return None

    try:
        return RecoveryAdvisor(
            os.getenv('GEMINI_API_KEY', ''),
            os.getenv('NEXUS_AI_MODEL', '')
        )

    except ValueError:
        logger.warning(
            'Recovery AI disabled: missing configuration'
        )
        return None


def enrich(result, advisor):
    """All-or-nothing validation, no model-authored instructions in output."""

    rows = result['services']

    if advisor is None or not rows:
        return result

    pool = ThreadPoolExecutor(max_workers=1)

    try:

        future = pool.submit(
            advisor.advise,
            deepcopy(rows)
        )

        advice = future.result(timeout=10)

        if (
            not isinstance(advice, dict)
            or set(advice) != {r['service'] for r in rows}
        ):
            raise ValueError('Invalid service mapping')

        additions = [
            FOCUS[r['status']][advice[r['service']]]
            for r in rows
        ]

        updated = deepcopy(result)

        for row, addition in zip(
            updated['services'], additions
        ):
            row['next_step'] += ' · AI: ' + addition

        logger.info('Recovery AI applied')

        return updated

    except Exception:

        logger.warning('Recovery AI fallback to rules')

        return result

    finally:

        pool.shutdown(
            wait=False,
            cancel_futures=True
        )
