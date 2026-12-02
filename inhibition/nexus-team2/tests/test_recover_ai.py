
import json

import httpx
import pytest

from services.recover.ai_advisor import (
    RecoveryAdvisor,
    enrich,
    advisor_from_env
)
from services.recover.main import create_app
from fastapi.testclient import TestClient
from tests.conftest import (
    CONTRACTS_DIR,
    ASSETS_PATH,
    read_example
)


@pytest.mark.parametrize('valid', [True, False])
def test_recovery_ai(monkeypatch, valid):

    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')

    body = read_example('09_recover_request.json')

    base = TestClient(
        create_app(CONTRACTS_DIR, ASSETS_PATH)
    ).post('/recover', json=body).json()

    def handler(req):

        data = json.loads(
            json.loads(req.content)['contents'][0]['parts'][0]['text']
        )

        assert all(
            set(r) == {
                'service',
                'status',
                'priority',
                'allowed_focus'
            }
            for r in data
        )

        advice = (
            {
                r['service']: r['allowed_focus'][0]
                for r in data
            }
            if valid
            else {'invented': 'restart'}
        )

        return httpx.Response(
            200,
            json={
                'candidates': [
                    {
                        'finishReason': 'STOP',
                        'content': {
                            'parts': [
                                {'text': json.dumps(advice)}
                            ]
                        }
                    }
                ]
            }
        )

    monkeypatch.setattr(
        'services.recover.main.advisor_from_env',
        lambda: RecoveryAdvisor(
            'test',
            'test-model',
            httpx.MockTransport(handler)
        )
    )

    actual = TestClient(
        create_app(CONTRACTS_DIR, ASSETS_PATH)
    ).post('/recover', json=body).json()

    if valid:
        for row in actual['services']:

            assert ' · AI: ' in row['next_step']

            row['next_step'] = row['next_step'].split(
                ' · AI: '
            )[0]

    assert actual == base


def test_disabled(monkeypatch):

    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')

    assert advisor_from_env() is None


def test_failure():

    class Broken:

        def advise(self, rows):
            rows.clear()
            raise RuntimeError()

    result = {
        'services': [
            {
                'service': 's',
                'status': 'down',
                'priority': 1,
                'next_step': 'approval'
            }
        ]
    }

    assert enrich(result, Broken()) == {
        'services': [
            {
                'service': 's',
                'status': 'down',
                'priority': 1,
                'next_step': 'approval'
            }
        ]
    }
