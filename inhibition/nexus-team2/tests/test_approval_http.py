import pytest
from fastapi.testclient import TestClient
from services.contain.main import create_app
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example

@pytest.fixture
def demo(monkeypatch):
    monkeypatch.setenv('NEXUS_APPROVAL_TOKEN', 'test-only')
    monkeypatch.setenv('GEN_DRY_RUN', '1')
    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')
    client = TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))
    options = client.post('/contain', json=read_example('06_investigation.json')).json()['options']
    body = dict(incident_id='inc-001', option_id=next(o['option_id'] for o in options if o['recommended']), approved_by='operator')
    headers = {'X-Approval-Token': 'test-only'}
    path = f"/contain/inc-001/options/{body['option_id']}/version"
    headers['X-Option-Version'] = client.get(path, headers=headers).json()['option_version']
    return client, body, headers

def test_approval_demo(demo):
    client, body, headers = demo
    response = client.post('/contain/approve', json=body, headers=headers)
    assert response.status_code == 200
    assert response.json()['status'] == 'dry_run'
    assert response.json()['result'] is None
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 409

@pytest.mark.parametrize('token', [None, 'wrong'])
def test_token_required(demo, token):
    client, body, headers = demo
    headers.pop('X-Approval-Token')
    if token: headers['X-Approval-Token'] = token
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 401

def test_stale_version(demo):
    client, body, headers = demo
    headers['X-Option-Version'] = 'stale'
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 409

def test_version_required(demo):
    client, body, headers = demo
    headers.pop('X-Option-Version')
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 422

def test_live_disabled(demo):
    client, body, headers = demo
    client.app.state.service.gen_client.dry_run = False
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 503

def test_disabled_without_token(monkeypatch):
    monkeypatch.delenv('NEXUS_APPROVAL_TOKEN', raising=False)
    client = TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))
    assert client.post('/contain/approve', json=read_example('03_approve.json'), headers={'X-Option-Version':'v'}).status_code == 503
