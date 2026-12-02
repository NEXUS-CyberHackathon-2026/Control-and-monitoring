from fastapi.testclient import TestClient
from services.contain.main import create_app
from tests.conftest import CONTRACTS_DIR, ASSETS_PATH, read_example


def setup(monkeypatch):
    monkeypatch.setenv('NEXUS_APPROVAL_TOKEN', 'test-only')
    monkeypatch.setenv('GEN_DRY_RUN', '1')
    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')
    app = create_app(CONTRACTS_DIR, ASSETS_PATH, single_proposal=True)
    return app, TestClient(app)


def test_only_recommendation_is_published_and_hidden_cannot_be_approved(monkeypatch):
    app, client = setup(monkeypatch)
    response = client.post('/contain', json=read_example('06_investigation.json'))
    assert response.status_code == 200
    options = response.json()['options']
    assert len(options) == 1 and options[0]['recommended'] is True
    state = app.state.service.store.get('inc-001')
    assert len(state.option_records) > 1
    hidden = next(r for r in state.option_records.values() if not r.recommended and r.executable)
    headers = {'X-Approval-Token': 'test-only', 'X-Option-Version': hidden.fingerprint}
    assert client.get(f'/contain/inc-001/options/{hidden.option_id}/version', headers=headers).status_code == 404
    body = dict(incident_id='inc-001', option_id=hidden.option_id, approved_by='operator')
    assert client.post('/contain/approve', json=body, headers=headers).status_code == 409
    assert not state.executions


def test_no_forced_recommendation(monkeypatch):
    app, client = setup(monkeypatch)
    monkeypatch.setattr(app.state.service._rule_ranker, 'pick_recommended', lambda options: None)
    response = client.post('/contain', json=read_example('06_investigation.json'))
    assert response.status_code == 200 and response.json()['options'] == []
    assert app.state.service.store.get('inc-001').option_records


def test_new_finding_requires_republication(monkeypatch):
    app, client = setup(monkeypatch)
    options = client.post('/contain', json=read_example('06_investigation.json')).json()['options']
    oid = options[0]['option_id']
    path = f'/contain/inc-001/options/{oid}/version'
    headers = {'X-Approval-Token': 'test-only'}
    headers['X-Option-Version'] = client.get(path, headers=headers).json()['option_version']
    finding = read_example('06_finding.json')
    assert client.post('/contain/finding', json=finding).status_code == 200
    assert client.get(path, headers=headers).status_code == 404
    assert client.post('/contain/approve', json=dict(incident_id='inc-001', option_id=oid, approved_by='operator'), headers=headers).status_code == 409
    assert len(client.post('/contain', json=read_example('06_investigation.json')).json()['options']) == 1
