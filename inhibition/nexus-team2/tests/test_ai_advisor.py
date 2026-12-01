import json
import httpx
import pytest
from fastapi.testclient import TestClient
from services.contain.ai_advisor import GeminiAdvisor, advisor_from_env
from services.contain.ai_interface import AIAdviceError
from services.contain.main import create_app
from tests.conftest import CONTRACTS_DIR, ASSETS_PATH, read_example


def response(advice):
    return httpx.Response(200, json={'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': json.dumps(advice)}]}}]})


def test_adapter_request():
    def handler(req):
        assert req.headers['x-goog-api-key'] == 'test-key'
        assert req.url.path.endswith('/models/test-model:generateContent')
        body = json.loads(req.content)
        assert body['generationConfig']['responseMimeType'] == 'application/json'
        assert json.loads(body['contents'][0]['parts'][0]['text']) == {'options': []}
        return response({'ranking': [], 'recommended': None, 'explanations': {}})
    assert GeminiAdvisor('test-key', 'test-model', transport=httpx.MockTransport(handler)).advise({'options': []})['ranking'] == []


@pytest.mark.parametrize('bad', [httpx.Response(429), httpx.Response(200, text='bad'), httpx.Response(200, json={}), response({'ranking': []})])
def test_invalid_response(bad):
    advisor = GeminiAdvisor('test-key', 'test-model', transport=httpx.MockTransport(lambda r: bad))
    with pytest.raises(AIAdviceError):
        advisor.advise({})


def test_disabled_without_opt_in(monkeypatch):
    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')
    monkeypatch.setenv('GEMINI_API_KEY', 'test-key')
    assert advisor_from_env() is None


def test_missing_key(monkeypatch):
    monkeypatch.setenv('NEXUS_AI_ENABLED', '1')
    monkeypatch.delenv('GEMINI_API_KEY', raising=False)
    assert advisor_from_env() is None


@pytest.mark.parametrize('valid', [True, False])
def test_api_integration(monkeypatch, valid):
    def handler(req):
        data = json.loads(json.loads(req.content)['contents'][0]['parts'][0]['text'])
        ids = [o['option_id'] for o in data['options']]
        recommended = data['rule_based']['recommended']
        return response({'ranking': ids if valid else ['invented'], 'recommended': recommended,
                         'explanations': {recommended: 'המלצה לפי הסיכון המחושב'}})
    advisor = GeminiAdvisor('test-key', 'test-model', transport=httpx.MockTransport(handler))
    monkeypatch.setattr('services.contain.main.advisor_from_env', lambda: advisor)
    app = create_app(CONTRACTS_DIR, ASSETS_PATH)
    result = TestClient(app).post('/contain', json=read_example('06_investigation.json'))
    assert result.status_code == 200
    status = app.state.service.store.get('inc-001').ai_status
    assert status == 'applied' if valid else status.startswith('fallback')
    assert any('AI:' in o['reason'] for o in result.json()['options']) == valid
    assert app.state.service.gen_client.dry_run
