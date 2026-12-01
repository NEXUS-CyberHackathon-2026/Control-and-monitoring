import json
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from services.common.schemas import Finding, Investigation
from services.contain.main import create_app
from services.contain.persistence import PersistenceError
from services.contain.service import ExecutionNotAllowed
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example


@pytest.fixture(autouse=True)
def demo_settings(monkeypatch):
    monkeypatch.setenv('NEXUS_APPROVAL_TOKEN', 'test-only')
    monkeypatch.setenv('GEN_DRY_RUN', '1')
    monkeypatch.setenv('NEXUS_AI_ENABLED', '0')


def app_for(path):
    return create_app(CONTRACTS_DIR, ASSETS_PATH, db_path=path)


def prepare(client):
    result = client.post('/contain', json=read_example('06_investigation.json'))
    assert result.status_code == 200
    options = result.json()['options']
    body = dict(incident_id='inc-001', option_id=next(o['option_id'] for o in options if o['recommended']), approved_by='operator')
    headers = {'X-Approval-Token': 'test-only'}
    path = f"/contain/inc-001/options/{body['option_id']}/version"
    version = client.get(path, headers=headers)
    assert version.status_code == 200
    headers['X-Option-Version'] = version.json()['option_version']
    return body, headers, options


def test_restart_preserves_snapshot_and_refuses_duplicate(tmp_path):
    path = tmp_path / 'demo.sqlite3'
    with TestClient(app_for(path)) as first:
        finding = read_example('06_finding.json')
        assert first.post('/contain/finding', json=finding).status_code == 200
        body, headers, options = prepare(first)
        response = first.post('/contain/approve', json=body, headers=headers)
        assert response.status_code == 200
        result = response.json()
        assert result['status'] == 'dry_run'
    with TestClient(app_for(path)) as second:
        svc = second.app.state.service
        state = svc.store.get('inc-001')
        assert state.findings[finding['finding_id']] == Finding.model_validate(finding)
        assert state.investigation == Investigation.model_validate(read_example('06_investigation.json'))
        assert state.options['options'] == options
        assert state.approvals[body['option_id']].approved_by == 'operator'
        saved = svc.get_execution('inc-001', result['action']['action_id'])
        assert saved.status == 'dry_run' and saved.attempts == 1
        assert saved.action.model_dump() == result['action']
        assert second.post('/contain/approve', json=body, headers=headers).status_code == 409
        new_body, new_headers, new_options = prepare(second)
        assert new_body == body and new_headers == headers and new_options == options
        duplicate = second.post('/contain/approve', json=body, headers=headers)
        assert duplicate.status_code == 409
        assert 'already sent' in duplicate.json()['detail']


def test_restart_requires_fresh_evaluation_and_approval(tmp_path):
    path = tmp_path / 'demo.sqlite3'
    first = app_for(path).state.service
    inv = Investigation.model_validate(read_example('06_investigation.json'))
    oid = next(o['option_id'] for o in first.build_options(inv)['options'] if o['recommended'])
    first.receive_approval(dict(incident_id=inv.incident_id, option_id=oid, approved_by='operator'), 'ctrl')
    second = app_for(path).state.service
    with pytest.raises(ExecutionNotAllowed, match='refreshed'):
        second.execute_option(inv.incident_id, oid)
    second.build_options(inv)
    with pytest.raises(ExecutionNotAllowed, match='no approval'):
        second.execute_option(inv.incident_id, oid)
    second.receive_approval(dict(incident_id=inv.incident_id, option_id=oid, approved_by='operator'), 'ctrl')
    assert second.execute_option(inv.incident_id, oid).status == 'dry_run'


def test_pending_commit_survives_interruption(tmp_path, monkeypatch):
    path = tmp_path / 'demo.sqlite3'
    svc = app_for(path).state.service
    inv = Investigation.model_validate(read_example('06_investigation.json'))
    oid = next(o['option_id'] for o in svc.build_options(inv)['options'] if o['recommended'])
    body = dict(incident_id=inv.incident_id, option_id=oid, approved_by='operator')
    svc.receive_approval(body, 'ctrl')
    def interrupt(action):
        with closing(sqlite3.connect(path)) as db:
            data = json.loads(db.execute('SELECT payload FROM incidents WHERE incident_id=?', (inv.incident_id,)).fetchone()[0])
            assert data['executions'][action.action_id]['status'] == 'pending'
        raise KeyboardInterrupt
    monkeypatch.setattr(svc.gen_client, 'send_action', interrupt)
    with pytest.raises(KeyboardInterrupt):
        svc.execute_option(inv.incident_id, oid)
    with TestClient(app_for(path)) as second:
        body, headers, _ = prepare(second)
        stored = next(iter(second.app.state.service.store.get(inv.incident_id).executions.values()))
        assert stored.status == 'unknown' and stored.attempts == 1
        assert second.post('/contain/approve', json=body, headers=headers).status_code == 409


def test_stale_writer_fails_closed(tmp_path):
    path = tmp_path / 'demo.sqlite3'
    with TestClient(app_for(path)) as first:
        body, headers, _ = prepare(first)
        with TestClient(app_for(path)) as stale:
            stale_body, stale_headers, _ = prepare(stale)
            assert stale.post('/contain/approve', json=stale_body, headers=stale_headers).status_code == 200
            assert first.post('/contain/approve', json=body, headers=headers).status_code == 503
            assert first.get('/health').status_code == 503
    with TestClient(app_for(path)) as third:
        body, headers, _ = prepare(third)
        assert third.post('/contain/approve', json=body, headers=headers).status_code == 409


def test_write_failure_before_pending_prevents_execution(tmp_path, monkeypatch):
    path = tmp_path / 'demo.sqlite3'
    svc = app_for(path).state.service
    inv = Investigation.model_validate(read_example('06_investigation.json'))
    oid = next(o['option_id'] for o in svc.build_options(inv)['options'] if o['recommended'])
    svc.receive_approval(dict(incident_id=inv.incident_id, option_id=oid, approved_by='operator'), 'ctrl')
    def fail():
        raise sqlite3.OperationalError('simulated write failure')
    def no_send(action):
        pytest.fail('send_action called despite storage failure')
    monkeypatch.setattr(svc.store, '_connect', fail)
    monkeypatch.setattr(svc.gen_client, 'send_action', no_send)
    with pytest.raises(PersistenceError):
        svc.execute_option(inv.incident_id, oid)
    with pytest.raises(PersistenceError):
        svc.execute_option(inv.incident_id, oid)


def test_bad_database_does_not_reset_history(tmp_path):
    path = tmp_path / 'demo.sqlite3'
    path.write_bytes(b'not a SQLite database')
    with pytest.raises(PersistenceError):
        app_for(path)
    assert path.read_bytes() == b'not a SQLite database'


def test_persistent_demo_rejects_live_mode(tmp_path, monkeypatch):
    monkeypatch.setenv('GEN_DRY_RUN', '0')
    with pytest.raises(ValueError, match='dry_run'):
        app_for(tmp_path / 'demo.sqlite3')
