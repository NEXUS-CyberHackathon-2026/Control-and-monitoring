"""תרחישי תקלה: התקלה עצמה, ההשפעה שלה על רכיבים אחרים, וההתאוששות.

אין כאן actor ואין שינויי הגדרות – זה מה שמבדיל תקלה מתקיפה.
ההתאוששות (חזרה ל-up) מקבלת fault כי היא חלק מאירוע התקלה.
טכנאי שמתחבר לתקן ובקשת אמבולנס רגילה מקבלים normal.
"""
from functools import partial

from event_generators import (camera_status, health_report, login_success, network_flow, parking_health_report,
                              parking_status, police_report, priority_status, road_sign_status,
                              routine_ambulance_request, traffic_light_status)
from event_models import FAULT, Scenario, fault, normal
from generator_config import (CAMERA, COMPONENT_IPS, EMERGENCY_PRIORITY, MANAGEMENT_SERVER, OPERATOR_WORKSTATION_IPS,
                              PARKING_SENSOR, ROAD_SIGN, TECHNICIAN_USERS, TRAFFIC_LIGHT)

MANAGEMENT_IP = COMPONENT_IPS[MANAGEMENT_SERVER]
LOW_BATTERY_PERCENT = 15


# ===== 1. מצלמה: וידאו נתקע → ניתוק → ניסיונות חיבור כושלים → חזרה =====

# מקבלת הקשר תרחיש.
# generator: ירידה באיכות, נפילה עם קוד שגיאה, timeouts משרת הניהול, ואז חיבור מחדש.
def camera_connection_loss(context):
    factory, city, rng = context.factory, context.city, context.rng
    city.condition[CAMERA] = "degraded"
    for _ in range(rng.randint(2, 5)):
        events = [fault(camera_status(factory, "degraded", "lag", rng.randint(2, 8), rng.randint(800, 3000)))]
        if rng.random() < 0.5:
            events.append(fault(health_report(factory, city, CAMERA, "degraded", rng.randint(70, 95),
                                              rng.randint(60, 85), reason="stream_lag")))
        yield events
        yield rng.uniform(3, 10)

    yield [fault(camera_status(factory, "down", "none", 0, 0, error_code="E_NO_SIGNAL",
                               error_count=rng.randint(3, 9)))]
    city.condition[CAMERA] = "down"
    downtime, waited = rng.uniform(30, 180), 0.0
    while waited < downtime:                      # שרת הניהול מנסה למשוך וידאו ולא מצליח
        delay = rng.uniform(10, 30)
        yield delay
        waited += delay
        if city.can_report(MANAGEMENT_SERVER):
            yield [fault(network_flow(factory, MANAGEMENT_SERVER, MANAGEMENT_IP, COMPONENT_IPS[CAMERA], 554, "tcp",
                                      rng.randint(60, 300), 0, "timeout"))]
    city.condition[CAMERA] = "up"
    city.restart(CAMERA, factory.clock)
    yield [fault(camera_status(factory, "up", "ok", city.camera_fps, rng.randint(40, 150), reason="reconnected"))]


# ===== 2. שרת הניהול בעומס → הרכיבים התלויים בו מקבלים timeout =====

# מקבלת הקשר תרחיש.
# generator: מעבד וזיכרון גבוהים לאורך כמה דקות, timeouts מהרכיבים התלויים, ואז חזרה לעומס רגיל.
def management_server_overload(context):
    factory, city, rng = context.factory, context.city, context.rng
    city.condition[MANAGEMENT_SERVER] = "degraded"
    for _ in range(rng.randint(3, 6)):
        events = [fault(health_report(factory, city, MANAGEMENT_SERVER, "degraded", rng.randint(90, 100),
                                      rng.randint(85, 98), reason="high_load"))]
        for dependent in (TRAFFIC_LIGHT, CAMERA, ROAD_SIGN):
            if city.is_healthy(dependent) and rng.random() < 0.5:
                events.append(fault(network_flow(factory, dependent, COMPONENT_IPS[dependent], MANAGEMENT_IP, 443,
                                                 "tcp", rng.randint(200, 2000), 0, "timeout")))
        yield events
        yield rng.uniform(15, 40)
    city.condition[MANAGEMENT_SERVER] = "up"
    yield [fault(health_report(factory, city, MANAGEMENT_SERVER, "ok", rng.randint(20, 40), rng.randint(50, 60),
                               reason="load_normalized"))]


# ===== 3. רמזור: תקלת נורה/בקר → מערכת התיעדוף לא זמינה → טכנאי מתקן =====

# מקבלת הקשר תרחיש.
# generator: שגיאות חוזרות ברמזור, השפעה על prio-01 (תלוי בו), דיווח משטרה, תיקון והתאוששות.
def traffic_light_hardware_failure(context):
    factory, city, rng = context.factory, context.city, context.rng
    error_code = rng.choice(["E_LAMP_FAIL", "E_CONTROLLER_FAULT", "E_POWER_FLUCTUATION"])
    city.condition[TRAFFIC_LIGHT] = "degraded"
    yield [fault(traffic_light_status(factory, city, "error", error_code=error_code, error_count=1))]

    yield rng.uniform(5, 20)
    city.condition[EMERGENCY_PRIORITY], city.priority_ready = "degraded", False
    yield [fault(priority_status(factory, city, "degraded", reason="traffic_light_error"))]

    for error_count in range(2, rng.randint(3, 6)):
        yield rng.uniform(20, 50)
        events = [fault(traffic_light_status(factory, city, "error", error_code=error_code, error_count=error_count))]
        if rng.random() < 0.4:   # בקשה אמיתית של אמבולנס שנדחית – הבקשה עצמה תקינה
            events.append(normal(routine_ambulance_request(factory, city)))
        yield events
    yield [fault(police_report(factory, "צומת הרצל", "הרמזור בצומת הרצל לא עובד כמו שצריך",
                               "signal_malfunction", TRAFFIC_LIGHT))]

    yield rng.uniform(60, 240)
    yield [normal(login_success(factory, MANAGEMENT_SERVER, rng.choice(TECHNICIAN_USERS),
                                rng.choice(OPERATOR_WORKSTATION_IPS), method="ssh_key"))]
    yield rng.uniform(30, 120)
    city.condition[TRAFFIC_LIGHT] = city.condition[EMERGENCY_PRIORITY] = "up"
    city.priority_ready = True
    city.restart(TRAFFIC_LIGHT, factory.clock)
    yield [fault(traffic_light_status(factory, city, "up", reason="repaired")),
           fault(priority_status(factory, city, "up", reason="traffic_light_restored"))]


# ===== 4. חיישן חניה: הסוללה מתרוקנת → דיווחי סוללה חלשה → החלפה =====

# מקבלת הקשר תרחיש, רמת סוללה התחלתית וזמן עד החלפה (לא חובה – אחרת אקראי).
# generator: הסוללה יורדת באחוז כל כמה שניות; מתחת ל-15% החיישן מדווח degraded עד שמחליפים אותה.
def parking_battery_drain(context, start_level=None, replacement_after_seconds=None):
    factory, city, rng = context.factory, context.city, context.rng
    city.parking_battery = start_level or rng.randint(22, 35)
    lowest_level = rng.randint(3, 6)
    while city.parking_battery > lowest_level:
        yield rng.uniform(3, 8)
        city.parking_battery -= 1
        if city.parking_battery < LOW_BATTERY_PERCENT:
            city.condition[PARKING_SENSOR] = "degraded"
            if rng.random() < 0.4:
                yield [fault(parking_health_report(factory, city, "degraded", reason="low_battery"))]
            elif rng.random() < 0.3:
                yield [fault(parking_status(factory, city, "degraded"))]

    waiting_time, waited = replacement_after_seconds or rng.uniform(120, 600), 0.0
    while waited < waiting_time:                  # עד שהטכנאי מגיע – תזכורות סוללה חלשה
        delay = rng.uniform(15, 40)
        yield delay
        waited += delay
        yield [fault(parking_health_report(factory, city, "degraded", reason="low_battery"))]
    city.parking_battery = 100
    city.condition[PARKING_SENSOR] = "up"
    city.restart(PARKING_SENSOR, factory.clock)
    yield [fault(parking_health_report(factory, city, "ok", reason="battery_replaced"))]


# ===== 5. שלט: קישור רשת לא יציב → ניתוקים חוזרים → חזרה =====

# מקבלת הקשר תרחיש.
# generator: חיבורים לשרת הניהול שנופלים שוב ושוב (reset/timeout), דיווח degraded, ואז הקישור מתייצב.
def road_sign_network_flapping(context):
    factory, city, rng = context.factory, context.city, context.rng
    city.condition[ROAD_SIGN] = "degraded"
    failures = rng.randint(4, 8)
    for failure_number in range(1, failures + 1):
        events = [fault(network_flow(factory, ROAD_SIGN, COMPONENT_IPS[ROAD_SIGN], MANAGEMENT_IP, 443, "tcp",
                                     rng.randint(0, 300), 0, rng.choice(["reset", "timeout"])))]
        if failure_number % 3 == 0:
            events.append(fault(road_sign_status(factory, city, "degraded", error_code="E_LINK_FLAP",
                                                 error_count=failure_number)))
        yield events
        yield rng.uniform(5, 25)
    city.condition[ROAD_SIGN] = "up"
    yield [fault(road_sign_status(factory, city, "up", reason="link_restored"))]


# תרחיש הדמו: הסוללה מתחילה ב-20% ויורדת מתחת ל-15% כבר בדקה הראשונה (10:00 ב-PDF)
DEMO_FAULT_SCENARIO = Scenario("demo_parking_battery_drain", FAULT, [PARKING_SENSOR],
                               partial(parking_battery_drain, start_level=20, replacement_after_seconds=1200))

FAULT_SCENARIOS = [
    Scenario("camera_connection_loss", FAULT, [CAMERA], camera_connection_loss),
    Scenario("management_server_overload", FAULT, [MANAGEMENT_SERVER], management_server_overload),
    Scenario("traffic_light_hardware_failure", FAULT, [TRAFFIC_LIGHT, EMERGENCY_PRIORITY],
             traffic_light_hardware_failure),
    Scenario("parking_battery_drain", FAULT, [PARKING_SENSOR], parking_battery_drain),
    Scenario("road_sign_network_flapping", FAULT, [ROAD_SIGN], road_sign_network_flapping),
]
