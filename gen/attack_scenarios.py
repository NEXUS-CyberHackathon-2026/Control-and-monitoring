"""תרחישי תקיפה: רצף של אירועים קשורים, מהחדירה ועד הנזק.

כל תרחיש הוא generator (ראו Scenario ב-event_models): yield של מספר = המתנה בשניות,
yield של רשימה = אירועים שקורים עכשיו. לפני כל שלב בודקים שהתוקף עדיין בפנים –
אם הבלימה ניתקה אותו, השלבים הבאים לא קורים.
אירועים לגיטימיים שקורים באמצע (למשל בקשת אמבולנס, מפעיל שמתקן) מקבלים normal.
"""
from event_generators import (config_change, content_change, login_failure, login_success, network_flow,
                              police_report, privilege_change, waze_alert, ambulance_priority_request)
from event_models import ATTACK, Scenario, attack, normal
from generator_config import (ADMIN_USER, ATTACKER_IP_PREFIXES, CAMERA, COMPONENT_IPS, DEMO_ATTACKER_IP,
                              EMERGENCY_PRIORITY, MANAGEMENT_SERVER, NORMAL_SIGN_MESSAGES, OPERATOR_USERS,
                              OPERATOR_WORKSTATION_IPS, PARKING_SENSOR, ROAD_SIGN, TRAFFIC_LIGHT,
                              TRAFFIC_LIGHT_PLANS)

MANAGEMENT_IP = COMPONENT_IPS[MANAGEMENT_SERVER]
SCAN_PORTS = [21, 22, 23, 80, 443, 502, 554, 1883, 3389, 5900, 8080, 8443]
DEFACEMENT_MESSAGES = ["ROAD_CLOSED", "DETOUR_LEFT", "EVACUATE_AREA", "SYSTEM_HACKED"]
DEMO_JAM_REPORTING_SECONDS = 1800   # בדמו: עד שהבלימה מתקנת את הרמזור (מוגבל ל-30 דק')


# מקבלת מחולל אקראי.
# מחזירה IP חיצוני אקראי מטווחים של תוקפים.
def random_attacker_ip(rng):
    return rng.choice(ATTACKER_IP_PREFIXES) + str(rng.randint(2, 254))


# מקבלת הקשר תרחיש, כמה זמן לכל היותר לדווח, וטווח המרווחים בין דיווחים (שניות).
# generator: כל עוד הרמזור משובש (ירוק קצר מ-10 שניות), Waze מדווח על עומס כבד – תוצאה של התקיפה.
def traffic_jam_reports(context, longest_seconds, seconds_between_reports=(5, 15)):
    rng, waited = context.rng, 0.0
    while context.city.traffic_light["green_sec"] < 10 and waited < longest_seconds:
        delay = rng.uniform(*seconds_between_reports)
        yield delay
        waited += delay
        if context.city.traffic_light["green_sec"] < 10:
            yield [attack(waze_alert(context.factory, "JAM", "הרצל", rng.randint(3, 5), rng.randint(8, 20)))]


# מקבלת הקשר תרחיש ואת הרכיבים שנפרצו.
# generator: אחרי כמה דקות מפעיל מתחבר, מחזיר הגדרות ושלט למצב רגיל ומנתק את התוקף (הכל normal).
def operator_cleanup(context, compromised_components):
    factory, city, rng = context.factory, context.city, context.rng
    yield rng.uniform(180, 480)
    user = rng.choice(OPERATOR_USERS)
    events = [normal(login_success(factory, MANAGEMENT_SERVER, user, rng.choice(OPERATOR_WORKSTATION_IPS)))]
    traffic_light = city.traffic_light
    if traffic_light["green_sec"] < 20:
        events.append(normal(config_change(factory, TRAFFIC_LIGHT, user, "green_sec", traffic_light["green_sec"], 30)))
        traffic_light["green_sec"] = 30
    if traffic_light["plan"] not in TRAFFIC_LIGHT_PLANS + ["local_fixed_plan"]:
        events.append(normal(config_change(factory, TRAFFIC_LIGHT, user, "plan", traffic_light["plan"], "normal")))
        traffic_light["plan"] = "normal"
    if city.road_sign_message not in NORMAL_SIGN_MESSAGES + ["BLANK"]:
        events.append(normal(content_change(factory, user, city.road_sign_message, "DRIVE_SAFE")))
        city.road_sign_message = "DRIVE_SAFE"
    for component_id in compromised_components:
        city.compromised.pop(component_id, None)
    yield events


# ===== 1. תרחיש הדמו מה-PDF (נשמר בדיוק כמו בגרסה הקודמת) =====

# מקבלת הקשר תרחיש.
# generator: 10:05 – 5 כישלונות והתחברות ל-admin מ-IP חיצוני; 10:07 – שינוי רמזור ושלט;
# 10:08 – דיווחים חיצוניים (בקשת האמבולנס תקינה – normal); אחר כך Waze ממשיך לדווח עומס.
def demo_sign_and_signal_takeover(context):
    factory, city, settings = context.factory, context.city, context.settings
    gap = settings.attack_step_gap_seconds
    yield settings.attack_start_seconds
    events = [attack(login_failure(factory, MANAGEMENT_SERVER, ADMIN_USER, DEMO_ATTACKER_IP)) for _ in range(5)]
    events.append(attack(login_success(factory, MANAGEMENT_SERVER, ADMIN_USER, DEMO_ATTACKER_IP)))
    city.compromise(MANAGEMENT_SERVER, DEMO_ATTACKER_IP)
    yield events

    yield 2 * gap
    if not city.attacker_has_access(MANAGEMENT_SERVER):
        return
    events = [attack(config_change(factory, TRAFFIC_LIGHT, ADMIN_USER, "green_sec", city.traffic_light["green_sec"], 2)),
              attack(content_change(factory, ADMIN_USER, city.road_sign_message, "ROAD_CLOSED"))]
    city.traffic_light["green_sec"] = 2
    city.road_sign_message = "ROAD_CLOSED"
    yield events

    yield gap
    if city.road_sign_message != "ROAD_CLOSED":
        return
    yield [attack(waze_alert(factory, "JAM", "הרצל", 4, 12)),
           attack(police_report(factory, "צומת הרצל", "השלט מראה כביש סגור אבל הכביש פתוח", "other", ROAD_SIGN)),
           normal(ambulance_priority_request(factory, "amb-12", TRAFFIC_LIGHT, "granted"))]
    yield from traffic_jam_reports(context, DEMO_JAM_REPORTING_SECONDS)


# ===== 2. ניחוש סיסמה → הסלמת הרשאות → שינוי רמזור → תעבורה חריגה =====

# מקבלת הקשר תרחיש.
# generator: השלבים של התקיפה עצמה; מפסיק ברגע שהתוקף מאבד גישה.
def brute_force_privilege_escalation_steps(context):
    factory, city, rng = context.factory, context.city, context.rng
    attacker_ip, victim_user = random_attacker_ip(rng), rng.choice(OPERATOR_USERS)
    for _ in range(rng.randint(6, 15)):
        yield [attack(login_failure(factory, MANAGEMENT_SERVER, victim_user, attacker_ip))]
        yield rng.uniform(1, 5)
    yield [attack(login_success(factory, MANAGEMENT_SERVER, victim_user, attacker_ip))]
    city.compromise(MANAGEMENT_SERVER, attacker_ip)

    yield rng.uniform(20, 60)
    if not city.attacker_has_access(MANAGEMENT_SERVER):
        return
    yield [attack(privilege_change(factory, MANAGEMENT_SERVER, victim_user, victim_user, "operator", "admin"))]

    yield rng.uniform(30, 90)
    if not city.attacker_has_access(MANAGEMENT_SERVER):
        return
    old_green, new_green = city.traffic_light["green_sec"], rng.randint(2, 5)
    city.traffic_light["green_sec"] = new_green
    yield [attack(config_change(factory, TRAFFIC_LIGHT, victim_user, "green_sec", old_green, new_green))]

    for _ in range(rng.randint(3, 6)):
        yield rng.uniform(5, 20)
        if not city.attacker_has_access(MANAGEMENT_SERVER):
            return
        yield [attack(network_flow(factory, MANAGEMENT_SERVER, MANAGEMENT_IP, attacker_ip, rng.choice([443, 4444, 8443]),
                                   "tcp", rng.randint(5_000_000, 80_000_000), rng.randint(1_000, 50_000)))]
    yield from traffic_jam_reports(context, rng.uniform(120, 360), seconds_between_reports=(20, 60))


# מקבלת הקשר תרחיש.
# generator: התקיפה, ואחריה מפעיל שמנקה.
def brute_force_privilege_escalation(context):
    yield from brute_force_privilege_escalation_steps(context)
    yield from operator_cleanup(context, [MANAGEMENT_SERVER])


# ===== 3. סיסמה גנובה → התחברות "נקייה" מחו"ל → הוצאת מידע =====

# מקבלת הקשר תרחיש.
# generator: התחברות מוצלחת בלי כישלונות, ואז העברות גדולות של מידע ל-IP חיצוני.
def stolen_credentials_exfiltration(context):
    factory, city, rng = context.factory, context.city, context.rng
    attacker_ip = random_attacker_ip(rng)
    exfiltration_ip = random_attacker_ip(rng)
    yield [attack(login_success(factory, MANAGEMENT_SERVER, rng.choice(OPERATOR_USERS + [ADMIN_USER]), attacker_ip))]
    city.compromise(MANAGEMENT_SERVER, attacker_ip)
    yield rng.uniform(30, 120)
    for _ in range(rng.randint(4, 10)):
        if not city.attacker_has_access(MANAGEMENT_SERVER):
            break
        yield [attack(network_flow(factory, MANAGEMENT_SERVER, MANAGEMENT_IP, exfiltration_ip, rng.choice([443, 22, 21]),
                                   "tcp", rng.randint(20_000_000, 300_000_000), rng.randint(5_000, 100_000)))]
        yield rng.uniform(10, 40)
    city.compromised.pop(MANAGEMENT_SERVER, None)   # התוקף מסיים ויוצא


# ===== 4. מצלמה פרוצה → סריקת רשת → קפיצה לשרת הניהול → שינוי רמזור =====

# מקבלת הקשר תרחיש.
# generator: חדירה למצלמה בסיסמת ברירת מחדל, סריקה, ניסיונות גישה שנחסמים, ואז השתלטות על הניהול.
def camera_lateral_movement_steps(context):
    factory, city, rng = context.factory, context.city, context.rng
    attacker_ip, camera_ip = random_attacker_ip(rng), COMPONENT_IPS[CAMERA]
    for _ in range(rng.randint(1, 3)):
        yield [attack(login_failure(factory, CAMERA, "root", attacker_ip))]
        yield rng.uniform(2, 6)
    yield [attack(login_success(factory, CAMERA, "root", attacker_ip, method="default_password"))]
    city.compromise(CAMERA, attacker_ip)

    yield rng.uniform(30, 120)
    scan_targets = [ip for component_id, ip in COMPONENT_IPS.items() if component_id != CAMERA]
    for _ in range(rng.randint(12, 25)):              # סריקת פורטים
        if not city.attacker_has_access(CAMERA):
            return
        target_ip, port = rng.choice(scan_targets), rng.choice(SCAN_PORTS)
        result = "allowed" if (target_ip == MANAGEMENT_IP and port in (22, 443)) else rng.choice(["denied", "reset"])
        yield [attack(network_flow(factory, CAMERA, camera_ip, target_ip, port, "tcp",
                                   rng.randint(60, 400), rng.randint(0, 200), result))]
        yield rng.uniform(0.5, 3)

    yield rng.uniform(20, 60)
    for forbidden in (PARKING_SENSOR, EMERGENCY_PRIORITY):   # רכיבים שהמצלמה אף פעם לא מדברת איתם
        if city.attacker_has_access(CAMERA):
            yield [attack(network_flow(factory, CAMERA, camera_ip, COMPONENT_IPS[forbidden], 22, "tcp",
                                       rng.randint(60, 200), 0, "denied"))]
    for _ in range(rng.randint(2, 4)):
        yield rng.uniform(2, 8)
        yield [attack(login_failure(factory, MANAGEMENT_SERVER, ADMIN_USER, camera_ip, method="ssh"))]
    if not city.attacker_has_access(CAMERA):
        return
    yield [attack(login_success(factory, MANAGEMENT_SERVER, ADMIN_USER, camera_ip, method="ssh"))]
    city.compromise(MANAGEMENT_SERVER, attacker_ip)

    yield rng.uniform(30, 90)
    if city.attacker_has_access(MANAGEMENT_SERVER):
        old_plan = city.traffic_light["plan"]
        city.traffic_light["plan"] = "flash_yellow"
        yield [attack(config_change(factory, TRAFFIC_LIGHT, ADMIN_USER, "plan", old_plan, "flash_yellow"))]


# מקבלת הקשר תרחיש.
# generator: התקיפה, ואחריה מפעיל שמנקה.
def camera_lateral_movement(context):
    yield from camera_lateral_movement_steps(context)
    yield from operator_cleanup(context, [CAMERA, MANAGEMENT_SERVER])


# ===== 5. השתלטות ישירה על השלט והצגת הודעות מזויפות =====

# מקבלת הקשר תרחיש.
# generator: ניחוש סיסמת התחזוקה של השלט, כמה הודעות מזויפות, ודיווח משטרה בעקבותיהן.
def road_sign_defacement_steps(context):
    factory, city, rng = context.factory, context.city, context.rng
    attacker_ip = random_attacker_ip(rng)
    for _ in range(rng.randint(3, 6)):
        yield [attack(login_failure(factory, ROAD_SIGN, "maintenance", attacker_ip))]
        yield rng.uniform(2, 6)
    yield [attack(login_success(factory, ROAD_SIGN, "maintenance", attacker_ip, method="default_password"))]
    city.compromise(ROAD_SIGN, attacker_ip)

    for fake_message in rng.sample(DEFACEMENT_MESSAGES, k=rng.randint(1, 3)):
        yield rng.uniform(15, 90)
        if not city.attacker_has_access(ROAD_SIGN):
            return
        old_message, city.road_sign_message = city.road_sign_message, fake_message
        yield [attack(content_change(factory, "maintenance", old_message, fake_message,
                                     actor=ROAD_SIGN, src_ip=attacker_ip))]
    yield rng.uniform(30, 120)
    yield [attack(police_report(factory, "צומת הרצל", "השלט האלקטרוני מציג הודעה מוזרה", "other", ROAD_SIGN))]


# מקבלת הקשר תרחיש.
# generator: התקיפה, ואחריה מפעיל שמנקה.
def road_sign_defacement(context):
    yield from road_sign_defacement_steps(context)
    yield from operator_cleanup(context, [ROAD_SIGN])


DEMO_ATTACK_SCENARIO = Scenario("demo_sign_and_signal_takeover", ATTACK,
                                [MANAGEMENT_SERVER, TRAFFIC_LIGHT, ROAD_SIGN], demo_sign_and_signal_takeover)

ATTACK_SCENARIOS = [
    Scenario("brute_force_privilege_escalation", ATTACK, [MANAGEMENT_SERVER, TRAFFIC_LIGHT],
             brute_force_privilege_escalation),
    Scenario("stolen_credentials_exfiltration", ATTACK, [MANAGEMENT_SERVER], stolen_credentials_exfiltration),
    Scenario("camera_lateral_movement", ATTACK, [CAMERA, MANAGEMENT_SERVER, TRAFFIC_LIGHT], camera_lateral_movement),
    Scenario("road_sign_defacement", ATTACK, [ROAD_SIGN], road_sign_defacement),
]
