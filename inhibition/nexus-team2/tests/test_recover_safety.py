from services.common.schemas import RecoverRequest
from services.recover.service import RecoverService
from services.common.loader import load_assets
from tests.conftest import ASSETS_PATH, read_example
from tests.test_recover_logic import request_with, by_service


def service(assets=None):
    return RecoverService(assets or load_assets(ASSETS_PATH), read_example('09_recovery.json'))


def plan(body, assets=None):
    return service(assets).plan_recovery(RecoverRequest.model_validate(body))


def test_down_requires_clearance_and_approval():
    result = plan(request_with({'mgmt-01':'ok','tc-01':'down','vms-01':'ok','prio-01':'ok'}))
    step = by_service(result)['traffic_flow']['next_step']
    assert step.startswith('לוודא שהאיום הוסר ולקבל אישור לפני הפעלה מחדש של tc-01')


def test_missing_transitive_prerequisite_blocks_resolution():
    body = request_with({'mgmt-01':'ok','tc-01':'ok','vms-01':'ok','prio-01':'ok'})
    assets = load_assets(ASSETS_PATH)
    assets['tc-01']['depends_on'].append('pk-01')
    result = plan(body, assets)
    assert result['overall'] == 'recovering' and result['progress_pct'] < 100
    assert by_service(result)['parking']['status'] == 'degraded'


def test_missing_other_provider_blocks_resolution():
    assets = load_assets(ASSETS_PATH)
    assets['cam-01']['services'].append('traffic_flow')
    result = plan(request_with({'mgmt-01':'ok','tc-01':'ok','vms-01':'ok','prio-01':'ok'}), assets)
    assert result['overall'] == 'recovering'
    assert by_service(result)['traffic_flow']['status'] == 'degraded'


def test_dependency_cycle_terminates():
    assets = load_assets(ASSETS_PATH)
    assets['mgmt-01']['depends_on'] = ['prio-01']
    result = plan(request_with({'mgmt-01':'ok','tc-01':'down','vms-01':'ok','prio-01':'degraded'}), assets)
    assert result['overall'] == 'recovering'
    assert 'תלות מעגלית' in by_service(result)['traffic_flow']['next_step']
