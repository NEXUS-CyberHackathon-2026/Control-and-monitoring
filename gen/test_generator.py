"""בדיקות למחולל. הרצה מתוך gen/:  python -m pytest -q test_generator.py"""
import importlib.util
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import gen as generator_app
from ambiguous_scenarios import AMBIGUOUS_SCENARIOS
from attack_scenarios import ATTACK_SCENARIOS, DEMO_ATTACK_SCENARIO
from communication import EventPublisher
from event_models import ATTACK, FAULT, NORMAL
from fault_scenarios import DEMO_FAULT_SCENARIO, FAULT_SCENARIOS
from generator_config import CAMERA, MANAGEMENT_SERVER, ROAD_SIGN, TRAFFIC_LIGHT, Settings
from simulator import Simulator

REPO_ROOT = Path(__file__).resolve().parent.parent
START = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
SEEDS = [1, 2, 3, 4, 5]


# ===== עזרים =====

# מקבלת שינויים להגדרות.
# מחזירה הגדרות בלי תרחישים אקראיים ובלי דמו – כדי לבדוק דבר אחד בכל פעם.
def quiet_settings(**overrides):
    values = dict(seed=1, demo_scenario=False, attack_scenario_probability=0, fault_scenario_probability=0,
                  ambiguous_scenario_probability=0)
    values.update(overrides)
    return Settings(**values)


# מקבלת תרחיש, seed והאם להפעיל פעילות רקע.
# מריצה רק את התרחיש עד שהוא נגמר. מחזירה את כל האירועים שיצאו.
def run_scenario(scenario, seed=1, with_background=False):
    simulator = Simulator(quiet_settings(seed=seed, normal_activity_scale=1.0 if with_background else 0.0))
    simulator.start(START)
    simulator.start_scenario(scenario, START)
    events, tick_time = [], START
    while simulator.active_scenarios and tick_time < START + timedelta(hours=4):
        events += simulator.step(tick_time)
        tick_time += timedelta(seconds=1)
    assert not simulator.active_scenarios, f"{scenario.name} did not finish"
    return events


# מקבלת אירועים, סוג אירוע ותווית (לא חובה).
# מחזירה רק את האירועים מהסוג (והתווית) המבוקשים.
def of_type(events, event_type, label=None):
    return [labeled.event for labeled in events
            if labeled.event.event_type == event_type and (label is None or labeled.label == label)]


# מקבלת נתיב לקובץ python ושם מודול.
# טוענת את הקובץ כמודול (בלי להתנגש בשמות של מודולים אחרים) ומחזירה אותו.
def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# לא מקבלת פרמטרים.
# מחזירה dataset מגוון (הסתברויות תרחישים גבוהות) שמשמש כמה בדיקות. נוצר פעם אחת.
@pytest.fixture(scope="module")
def mixed_dataset():
    settings = Settings(seed=11, attack_scenario_probability=0.01, fault_scenario_probability=0.01,
                        ambiguous_scenario_probability=0.01, attack_start_seconds=60, attack_step_gap_seconds=20)
    return list(Simulator(settings).generate(START, 40_000))


# ===== תוויות לפי סוג תרחיש =====

# מקבלת תרחיש תקיפה ו-seed.
# בודקת שיש בו אירועי attack ואין fault. לא מחזירה ערך.
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", ATTACK_SCENARIOS + [DEMO_ATTACK_SCENARIO], ids=lambda scenario: scenario.name)
def test_attack_scenarios_have_attack_labels_and_no_fault(scenario, seed):
    labels = {labeled.label for labeled in run_scenario(scenario, seed)}
    assert ATTACK in labels
    assert FAULT not in labels


# מקבלת תרחיש תקלה ו-seed.
# בודקת שאין בו attack ואין שינויי הגדרות/תוכן/הרשאות. לא מחזירה ערך.
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", FAULT_SCENARIOS + [DEMO_FAULT_SCENARIO], ids=lambda scenario: scenario.name)
def test_fault_scenarios_are_never_labeled_attack(scenario, seed):
    events = run_scenario(scenario, seed)
    assert FAULT in {labeled.label for labeled in events}
    assert ATTACK not in {labeled.label for labeled in events}
    # תקלה לא משנה הגדרות, תוכן או הרשאות
    changes = [labeled for labeled in events if labeled.event.event_type in
               ("CONFIG_CHANGE", "CONTENT_CHANGE", "PRIVILEGE_CHANGE")]
    assert not changes


# מקבלת תרחיש מטעה ו-seed.
# בודקת שכל האירועים בו normal. לא מחזירה ערך.
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", AMBIGUOUS_SCENARIOS, ids=lambda scenario: scenario.name)
def test_suspicious_looking_legitimate_scenarios_are_normal(scenario, seed):
    events = run_scenario(scenario, seed)
    assert events
    assert {labeled.label for labeled in events} == {NORMAL}


# לא מקבלת פרמטרים.
# בודקת שבקשת האמבולנס בתוך תקיפת הדמו מסומנת normal. לא מחזירה ערך.
def test_demo_keeps_legitimate_ambulance_request_normal():
    events = run_scenario(DEMO_ATTACK_SCENARIO)
    ambulance = [labeled for labeled in events if labeled.event.event_type == "PRIORITY_REQUEST"]
    assert ambulance and all(labeled.label == NORMAL for labeled in ambulance)


# לא מקבלת פרמטרים.
# בודקת שהתרחישים המטעים באמת נראים חשודים (הרבה כישלונות, תעבורה ענקית). לא מחזירה ערך.
def test_ambiguous_scenarios_really_look_suspicious():
    forgotten = run_scenario(AMBIGUOUS_SCENARIOS[0], seed=3)
    assert len(of_type(forgotten, "LOGIN_FAILED")) >= 3
    backup = next(scenario for scenario in AMBIGUOUS_SCENARIOS if scenario.name == "scheduled_backup")
    flows = of_type(run_scenario(backup, seed=3), "NETWORK")
    assert flows and min(event.raw["bytes_sent"] for event in flows) >= 50_000_000


# ===== רצפים קשורים =====

# מקבלת seed.
# בודקת שכל שלבי ניחוש הסיסמה קשורים (אותו IP ומשתמש) ובסדר זמנים נכון. לא מחזירה ערך.
@pytest.mark.parametrize("seed", SEEDS)
def test_brute_force_scenario_is_one_connected_story(seed):
    scenario = next(scenario for scenario in ATTACK_SCENARIOS if scenario.name == "brute_force_privilege_escalation")
    events = run_scenario(scenario, seed)
    failures = of_type(events, "LOGIN_FAILED", ATTACK)
    login = of_type(events, "LOGIN", ATTACK)[0]
    escalation = of_type(events, "PRIVILEGE_CHANGE", ATTACK)[0]
    change = of_type(events, "CONFIG_CHANGE", ATTACK)[0]
    exfiltration = of_type(events, "NETWORK", ATTACK)
    attacker_ip, user = login.raw["src_ip"], login.raw["user"]
    assert len(failures) >= 6 and {event.raw["src_ip"] for event in failures} == {attacker_ip}
    assert escalation.raw["target_user"] == user and change.raw["user"] == user
    assert all(event.raw["dst_ip"] == attacker_ip for event in exfiltration)
    assert failures[-1].timestamp <= login.timestamp < escalation.timestamp < change.timestamp \
        < exfiltration[0].timestamp
    # בסוף מפעיל מתקן – אירוע תקין בתוך תרחיש התקיפה
    assert of_type(events, "CONFIG_CHANGE", NORMAL)[-1].raw["new"] == 30


# לא מקבלת פרמטרים.
# בודקת את הרצף מצלמה → סריקה → שרת ניהול → רמזור. לא מחזירה ערך.
def test_camera_lateral_movement_goes_camera_then_management_then_traffic_light():
    scenario = next(scenario for scenario in ATTACK_SCENARIOS if scenario.name == "camera_lateral_movement")
    events = run_scenario(scenario, seed=2)
    camera_login = next(event for event in of_type(events, "LOGIN", ATTACK) if event.component_id == CAMERA)
    scans = [event for event in of_type(events, "NETWORK", ATTACK) if event.component_id == CAMERA]
    management_login = next(event for event in of_type(events, "LOGIN", ATTACK) if event.component_id == MANAGEMENT_SERVER)
    change = of_type(events, "CONFIG_CHANGE", ATTACK)[0]
    assert len({(event.raw["dst_ip"], event.raw["dst_port"]) for event in scans}) >= 8
    assert {"denied", "reset"} & {event.raw["result"] for event in scans}
    assert management_login.raw["src_ip"] == scans[0].raw["src_ip"]   # מגיע מה-IP של המצלמה
    assert camera_login.timestamp < scans[0].timestamp < management_login.timestamp < change.timestamp
    assert change.component_id == TRAFFIC_LIGHT


# ===== עקביות, מזהים וזמנים =====

# מקבלת dataset מעורב.
# בודקת מזהים ייחודיים, זמנים ממוינים ו-received_at לא לפני timestamp. לא מחזירה ערך.
def test_event_ids_are_unique_and_timestamps_are_consistent(mixed_dataset):
    ids = [labeled.event.event_id for labeled in mixed_dataset]
    assert len(ids) == len(set(ids)) == 40_000
    times = [labeled.event.timestamp for labeled in mixed_dataset]
    assert times == sorted(times)
    assert all(labeled.event.received_at >= labeled.event.timestamp for labeled in mixed_dataset)


# מקבלת dataset מעורב.
# בודקת שיש בו את שלוש התוויות ואת כל סוגי האירועים. לא מחזירה ערך.
def test_dataset_contains_all_labels_and_many_event_types(mixed_dataset):
    assert {labeled.label for labeled in mixed_dataset} == {NORMAL, FAULT, ATTACK}
    event_types = {labeled.event.event_type for labeled in mixed_dataset}
    assert {"LOGIN", "LOGIN_FAILED", "CONFIG_CHANGE", "CONTENT_CHANGE", "PRIVILEGE_CHANGE", "NETWORK", "STATUS",
            "HEALTH", "POLICE_REPORT", "PRIORITY_REQUEST", "TRAFFIC_ALERT"} <= event_types


# מקבלת dataset מעורב.
# בודקת שרכיב שדיווח down לא שולח כלום עד שהוא מדווח up. לא מחזירה ערך.
def test_component_that_went_down_is_silent_until_it_comes_back(mixed_dataset):
    down_since = {}
    for labeled in mixed_dataset:
        event = labeled.event
        if event.source != "city_system":
            continue
        status = event.raw.get("status") if event.event_type == "STATUS" else None
        if event.component_id in down_since and status != "up":
            pytest.fail(f"{event.component_id} reported {event.event_type} while down: {event.to_dict()}")
        if status == "down":
            down_since[event.component_id] = event.timestamp
        elif status == "up":
            down_since.pop(event.component_id, None)


# לא מקבלת פרמטרים.
# בודקת שאותו seed נותן אותו dataset ו-seed אחר נותן dataset אחר. לא מחזירה ערך.
def test_same_seed_gives_same_dataset_and_other_seed_differs():
    # מקבלת seed.
    # מחזירה 3000 אירועים ראשונים כמילונים.
    def dataset(seed):
        return [labeled.event.to_dict() for labeled in Simulator(Settings(seed=seed)).generate(START, 3000)]
    assert dataset(5) == dataset(5)
    assert dataset(5) != dataset(6)


# ===== פורמט מול הבקרה וה-Parser =====

# מקבלת dataset מעורב.
# בודקת שכל רשומה עוברת את מודל הבקרה ואת ה-Parser, בלי תווית. לא מחזירה ערך.
def test_ingest_records_match_control_contract_and_parser(mixed_dataset):
    sys.path.insert(0, str(REPO_ROOT / "control"))
    from app.models.contracts import RawRecord   # המודל האמיתי של הבקרה (extra="forbid")
    sys.path.insert(0, str(REPO_ROOT / "parser"))
    from processing.catalog import Catalog            # מעבד המידע (parser/processing)
    from processing.normalize import normalize
    catalog = Catalog.default()
    for labeled in mixed_dataset:
        record = labeled.event.to_ingest_record()
        assert set(record) == {"source", "received_at", "raw"}
        RawRecord.model_validate(record)
        event = normalize(record, catalog)
        assert event["event_type"] == labeled.event.event_type
        assert event["generator_event_id"] == labeled.event.event_id      # מאפשר להתאים תווית
        assert event["severity"] == labeled.event.severity
        assert "label" not in event["details"] and "label" not in event
        if record["source"] == "city_system":
            assert event["component_id"] == labeled.event.component_id
            assert event["actor"] == labeled.event.raw.get("actor")


# מקבלת תיקייה זמנית.
# מריצה את שורת הפקודה ובודקת שהתוויות רק בקובץ התוויות. לא מחזירה ערך.
def test_labels_are_written_only_to_the_labels_file(tmp_path):
    generator_app.main(["--dataset", str(tmp_path), "--events", "5000", "--seed", "3", "--attack-start-seconds", "30"])
    events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    labels = [json.loads(line) for line in (tmp_path / "labels.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(events) == len(labels) == 5000
    assert [event["event_id"] for event in events] == [label["event_id"] for label in labels]
    assert all("label" not in event and "label" not in event["raw"] for event in events)
    assert {label["label"] for label in labels} == {NORMAL, FAULT, ATTACK}


# ===== תקשורת HTTP =====

# מקבלת תיקייה זמנית.
# שולחת אירועים לשרת HTTP מקומי ובודקת שהגיעו בדיוק, בלי תווית. לא מחזירה ערך.
def test_events_are_posted_to_control_without_labels(tmp_path):
    received = []

    class IngestHandler(BaseHTTPRequestHandler):
        # לא מקבלת פרמטרים. שומרת את גוף הבקשה ומחזירה 200, כמו /ingest של הבקרה.
        def do_POST(self):
            received.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        # מקבלת פורמט והודעה. משתיקה את הלוג של השרת. לא מחזירה ערך.
        def log_message(self, message_format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), IngestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        settings = quiet_settings(send=True, control_url=f"http://127.0.0.1:{server.server_port}/ingest",
                                  labels_file=tmp_path / "labels.jsonl")
        events = list(Simulator(settings).generate(START, 30))
        publisher = EventPublisher(settings)
        for labeled in events:
            publisher.publish(labeled)
        publisher.close()
    finally:
        server.shutdown()
    assert [body for _, body in received] == [labeled.event.to_ingest_record() for labeled in events]
    assert {path for path, _ in received} == {"/ingest"}
    assert len((tmp_path / "labels.jsonl").read_text(encoding="utf-8").splitlines()) == 30


# ===== שרת ופעולות בלימה =====

# לא מקבלת פרמטרים.
# מחזירה לקוח בדיקה לשרת המחולל, עם סימולציה נקייה (בלי להפעיל את הלולאה החיה).
@pytest.fixture
def client():
    generator_app.simulator = Simulator(quiet_settings())
    return TestClient(generator_app.app)


# מקבלת לקוח, פעולה ויעד.
# שולחת POST /gen/action ומחזירה את התשובה כמילון.
def send_action(client, action, target):
    return client.post("/gen/action", json={"action_id": "act-1", "incident_id": "inc-1", "option_id": "opt-1",
                                            "action": action, "target": target, "mode": "approval"}).json()


# מקבלת לקוח בדיקה.
# בודקת את GET /health. לא מחזירה ערך.
def test_health_endpoint(client):
    assert client.get("/health").json() == {"service": "gen", "status": "ok"}


# מקבלת לקוח בדיקה.
# בודקת שבידוד שרת הניהול משתיק אותו ומעביר את הרמזור והשלט ל-fallback. לא מחזירה ערך.
def test_isolating_management_server_silences_it_and_switches_to_fallback(client):
    assert send_action(client, "isolate", MANAGEMENT_SERVER) == {
        "action_id": "act-1", "applied": True, "target": MANAGEMENT_SERVER, "new_status": "isolated"}
    city = generator_app.simulator.city
    assert city.traffic_light["plan"] == "local_fixed_plan" and city.road_sign_message == "BLANK"
    assert city.containment_status[TRAFFIC_LIGHT] == city.containment_status[ROAD_SIGN] == "degraded"
    events = [labeled.event for labeled in generator_app.simulator.generate(START, 2000)]
    assert not [event for event in events if event.source == "city_system" and event.component_id == MANAGEMENT_SERVER]


# מקבלת לקוח בדיקה.
# בודקת restore_config, switch_to_fallback, shutdown ופעולות לא חוקיות. לא מחזירה ערך.
def test_other_mitigation_actions(client):
    city = generator_app.simulator.city
    city.traffic_light["green_sec"] = 2
    assert send_action(client, "restore_config", TRAFFIC_LIGHT)["new_status"] == "ok"
    assert city.traffic_light == {"green_sec": 30, "plan": "normal"}
    assert send_action(client, "switch_to_fallback", ROAD_SIGN)["new_status"] == "degraded"
    assert city.road_sign_message == "BLANK"
    assert send_action(client, "shutdown", TRAFFIC_LIGHT)["new_status"] == "down"
    assert city.containment_status["prio-01"] == "degraded"
    assert send_action(client, "restore_config", CAMERA)["applied"] is False
    assert send_action(client, "unknown_action", CAMERA)["applied"] is False
    assert send_action(client, "isolate", "xx-99") == {"action_id": "act-1", "applied": False, "target": "xx-99",
                                                        "new_status": None}


# מקבלת לקוח בדיקה ופעולה.
# בודקת שחסימת התוקף עוצרת את המשך תקיפת הדמו. לא מחזירה ערך.
@pytest.mark.parametrize("action", ["block_ip", "reset_credentials"])
def test_cutting_off_the_attacker_stops_the_demo_attack(client, action):
    simulator = Simulator(quiet_settings(demo_scenario=True, attack_start_seconds=5, attack_step_gap_seconds=5))
    generator_app.simulator = simulator
    events, tick_time = [], START
    while not simulator.city.compromised:              # עד שהתוקף מתחבר (שינוי הרמזור עוד לא קרה)
        events += simulator.step(tick_time)
        tick_time += timedelta(seconds=1)
    assert send_action(client, action, MANAGEMENT_SERVER)["applied"] is True
    for _ in range(600):
        events += simulator.step(tick_time)
        tick_time += timedelta(seconds=1)
    assert of_type(events, "LOGIN", ATTACK)
    assert not of_type(events, "CONFIG_CHANGE", ATTACK)


# ===== dataset גדול =====

# מקבלת תיקייה זמנית.
# יוצרת dataset של 100,000 אירועים ובודקת שכולם נכתבו עם מזהה ייחודי. לא מחזירה ערך.
def test_large_dataset_streams_to_disk(tmp_path):
    generator_app.settings = Settings(seed=9)
    generator_app.simulator = Simulator(generator_app.settings)
    written = generator_app.generate_dataset(tmp_path, 100_000, START)
    assert written == 100_000
    with open(tmp_path / "events.jsonl", encoding="utf-8") as events_file:
        ids = {json.loads(line)["event_id"] for line in events_file}
    assert len(ids) == 100_000
