"""אירועים בודדים: פונקציה לכל סוג אירוע, ופעילות הרקע הרגילה של העיר.

החומרה (severity) נקבעת רק לפי תוכן האירוע – לא לפי התווית – כדי שלא תסגיר אם זו תקיפה.
"""
from event_models import CRITICAL, ERROR, INFORMATIONAL, WARNING
from generator_config import (CAMERA, COMPONENT_IPS, EMERGENCY_PRIORITY, MANAGEMENT_SERVER,
                              NORMAL_SIGN_MESSAGES, OPERATOR_USERS, OPERATOR_WORKSTATION_IPS, PARKING_SENSOR,
                              ROAD_SIGN, STREETS, TRAFFIC_LIGHT, TRAFFIC_LIGHT_PLANS)

# עומס רגיל (מעבד, זיכרון) לפי רכיב: (ממוצע, פיזור)
NORMAL_CPU_LOAD = {MANAGEMENT_SERVER: (30, 8), TRAFFIC_LIGHT: (12, 4), CAMERA: (40, 10),
                   ROAD_SIGN: (10, 3), EMERGENCY_PRIORITY: (8, 3)}
NORMAL_MEMORY_LOAD = {MANAGEMENT_SERVER: (55, 6), TRAFFIC_LIGHT: (30, 4), CAMERA: (45, 8),
                      ROAD_SIGN: (25, 3), EMERGENCY_PRIORITY: (20, 3)}

# תקשורת שגרתית: (שולח, מקבל, פורט, פרוטוקול, טווח בתים שנשלחים)
ROUTINE_FLOWS = [
    (TRAFFIC_LIGHT, MANAGEMENT_SERVER, 443, "tcp", (300, 4_000)),
    (CAMERA, MANAGEMENT_SERVER, 554, "tcp", (200_000, 3_000_000)),    # וידאו
    (MANAGEMENT_SERVER, ROAD_SIGN, 443, "tcp", (200, 2_000)),
    (PARKING_SENSOR, MANAGEMENT_SERVER, 1883, "tcp", (60, 400)),     # MQTT
    (EMERGENCY_PRIORITY, TRAFFIC_LIGHT, 443, "tcp", (100, 900)),
]
ROUTINE_POLICE_REPORTS = ["סיור שגרתי, אין חריגות", "תנועה זורמת", "בדיקת רמזורים שגרתית"]
POLICE_LOCATIONS = ["צומת הרצל", "רחוב יפו", "בן יהודה"]
YELLOW_SECONDS, RED_SECONDS = 3, 30


# ===== עזרים =====

# מקבלת סטטוס של רכיב (up/ok/degraded/down/error).
# מחזירה את החומרה המתאימה לו.
def status_severity(status):
    return {"up": INFORMATIONAL, "ok": INFORMATIONAL, "degraded": WARNING}.get(status, ERROR)


# מקבלת מחולל אקראי, ממוצע, פיזור וגבולות.
# מחזירה מספר שלם אקראי סביב הממוצע, בתוך הגבולות.
def bounded_random(rng, mean, spread, low=0, high=100):
    return int(min(high, max(low, rng.gauss(mean, spread))))


# מקבלת את מצב הרמזור וזמן.
# מחזירה את המופע הנוכחי (green/yellow/red) לפי מחזור של ירוק → צהוב → אדום.
def traffic_light_phase(green_seconds, moment):
    cycle_position = int(moment.timestamp()) % (green_seconds + YELLOW_SECONDS + RED_SECONDS)
    if cycle_position < green_seconds:
        return "green"
    return "yellow" if cycle_position < green_seconds + YELLOW_SECONDS else "red"


# ===== אירועי מערכת העירייה (city_system) =====

# מקבלת יצרן, מצב עיר, רכיב, סטטוס, עומס מעבד וזיכרון, וסיבה (לא חובה).
# מחזירה אירוע HEALTH של רכיב (לא חיישן החניה).
def health_report(factory, city, component_id, status, cpu_pct, memory_pct, reason=None):
    return factory.city_event(component_id, "HEALTH", status_severity(status), status=status,
                              metric="cpu_pct", value=cpu_pct, memory_pct=memory_pct,
                              uptime_sec=city.uptime_seconds(component_id, factory.clock), reason=reason)


# מקבלת יצרן, מצב עיר, סטטוס וסיבה (לא חובה).
# מחזירה אירוע HEALTH של חיישן החניה, עם רמת הסוללה מהמצב.
def parking_health_report(factory, city, status, reason=None):
    severity = CRITICAL if city.parking_battery < 5 else status_severity(status)
    return factory.city_event(PARKING_SENSOR, "HEALTH", severity, status=status, battery=city.parking_battery,
                              signal_dbm=factory.rng.randint(-95, -60), reason=reason)


# מקבלת יצרן, מצב עיר, סטטוס ושדות נוספים (למשל error_code).
# מחזירה STATUS של הרמזור עם המופע, משך הירוק והתוכנית הנוכחיים.
def traffic_light_status(factory, city, status="up", **extra_fields):
    green_seconds = city.traffic_light["green_sec"]
    return factory.city_event(TRAFFIC_LIGHT, "STATUS", status_severity(status), status=status,
                              phase=traffic_light_phase(green_seconds, factory.clock),
                              green_sec=green_seconds, plan=city.traffic_light["plan"], **extra_fields)


# מקבלת יצרן, סטטוס, מצב הווידאו, קצב פריימים, השהיה ושדות נוספים.
# מחזירה STATUS של המצלמה.
def camera_status(factory, status, stream, fps, latency_ms, **extra_fields):
    return factory.city_event(CAMERA, "STATUS", status_severity(status), status=status, stream=stream,
                              fps=fps, latency_ms=latency_ms, **extra_fields)


# מקבלת יצרן, מצב עיר, סטטוס ושדות נוספים.
# מחזירה STATUS של השלט עם ההודעה שמוצגת עליו.
def road_sign_status(factory, city, status="up", **extra_fields):
    return factory.city_event(ROAD_SIGN, "STATUS", status_severity(status), status=status,
                              message=city.road_sign_message, **extra_fields)


# מקבלת יצרן, מצב עיר וסטטוס.
# מחזירה STATUS של חיישן החניה (תפוס/פנוי + סוללה).
def parking_status(factory, city, status="up"):
    return factory.city_event(PARKING_SENSOR, "STATUS", status_severity(status), status=status,
                              occupied=city.parking_occupied, battery=city.parking_battery)


# מקבלת יצרן, מצב עיר, סטטוס ושדות נוספים.
# מחזירה STATUS של מערכת תיעדוף החירום (מוכנה או לא).
def priority_status(factory, city, status="up", **extra_fields):
    return factory.city_event(EMERGENCY_PRIORITY, "STATUS", status_severity(status), status=status,
                              ready=city.priority_ready, **extra_fields)


# מקבלת יצרן, מצב עיר, רכיב, סטטוס ושדות נוספים (למשל reason).
# מחזירה STATUS של כל רכיב, עם השדות שמתאימים לסוג שלו.
def component_status(factory, city, component_id, status, **extra_fields):
    if component_id == TRAFFIC_LIGHT:
        return traffic_light_status(factory, city, status, **extra_fields)
    if component_id == CAMERA:
        working = status != "down"
        return camera_status(factory, status, "ok" if working else "none", city.camera_fps if working else 0,
                             factory.rng.randint(40, 150) if working else 0, **extra_fields)
    if component_id == ROAD_SIGN:
        return road_sign_status(factory, city, status, **extra_fields)
    if component_id == EMERGENCY_PRIORITY:
        return priority_status(factory, city, status, **extra_fields)
    return factory.city_event(component_id, "STATUS", status_severity(status), status=status, **extra_fields)


# מקבלת יצרן, רכיב שולח, IP מקור ויעד, פורט, פרוטוקול, בתים שנשלחו/התקבלו ותוצאה.
# מחזירה אירוע NETWORK שנרשם על הרכיב השולח.
def network_flow(factory, component_id, src_ip, dst_ip, dst_port, protocol, bytes_sent, bytes_received,
                 result="allowed"):
    severity = INFORMATIONAL if result == "allowed" else WARNING
    return factory.city_event(component_id, "NETWORK", severity, src_ip=src_ip, dst_ip=dst_ip,
                              dst_port=dst_port, protocol=protocol, bytes_sent=bytes_sent,
                              bytes_received=bytes_received, duration_ms=factory.rng.randint(5, 3000),
                              result=result)


# מקבלת יצרן, רכיב, משתמש, IP מקור ושיטת הזדהות.
# מחזירה אירוע LOGIN (התחברות מוצלחת).
def login_success(factory, component_id, user, src_ip, method="password"):
    return factory.city_event(component_id, "LOGIN", INFORMATIONAL, user=user, src_ip=src_ip,
                              method=method, result="success")


# מקבלת יצרן, רכיב, משתמש, IP מקור, שיטת הזדהות וסיבת הכישלון.
# מחזירה אירוע LOGIN_FAILED.
def login_failure(factory, component_id, user, src_ip, method="password", reason="bad_password"):
    return factory.city_event(component_id, "LOGIN_FAILED", WARNING, user=user, src_ip=src_ip,
                              method=method, result="failure", reason=reason)


# מקבלת יצרן, רכיב יעד, משתמש, פרמטר, ערך ישן, ערך חדש, והרכיב שביצע (ברירת מחדל: שרת הניהול).
# מחזירה אירוע CONFIG_CHANGE.
def config_change(factory, component_id, user, param, old_value, new_value, actor=MANAGEMENT_SERVER):
    return factory.city_event(component_id, "CONFIG_CHANGE", INFORMATIONAL, actor=actor, user=user,
                              param=param, old=old_value, new=new_value)


# מקבלת יצרן, משתמש, טקסט ישן וחדש, הרכיב שביצע ו-IP מקור (לא חובה).
# מחזירה CONTENT_CHANGE של השלט.
def content_change(factory, user, old_text, new_text, actor=MANAGEMENT_SERVER, src_ip=None):
    return factory.city_event(ROAD_SIGN, "CONTENT_CHANGE", INFORMATIONAL, actor=actor, user=user,
                              src_ip=src_ip, old_text=old_text, new_text=new_text)


# מקבלת יצרן, רכיב, מי ביצע, איזה משתמש השתנה, תפקיד ישן וחדש.
# מחזירה PRIVILEGE_CHANGE (שינוי הרשאות משתמש).
def privilege_change(factory, component_id, user, target_user, old_role, new_role):
    return factory.city_event(component_id, "PRIVILEGE_CHANGE", WARNING, user=user, target_user=target_user,
                              old_role=old_role, new_role=new_role)


# ===== מקורות חיצוניים =====

# מקבלת יצרן, מיקום, טקסט, סוג דיווח ורכיב קשור (אם ידוע).
# מחזירה דיווח משטרה.
def police_report(factory, location, text, report_type, component_id=None):
    return factory.create("police", component_id, "POLICE_REPORT", INFORMATIONAL,
                          location=location, text=text, report_type=report_type)


# מקבלת יצרן, מזהה אמבולנס, צומת ותוצאה (granted/denied).
# מחזירה בקשת תיעדוף של מד"א.
def ambulance_priority_request(factory, ambulance_id, intersection, result):
    severity = INFORMATIONAL if result == "granted" else WARNING
    return factory.create("mda", intersection, "PRIORITY_REQUEST", severity, ambulance_id=ambulance_id,
                          intersection=intersection, request="priority", result=result)


# מקבלת יצרן, סוג התראה, רחוב, רמת חומרה (1-5) ומספר מדווחים.
# מחזירה התראת Waze.
def waze_alert(factory, alert_type, street, level, reports):
    component_id = TRAFFIC_LIGHT if street == "הרצל" else None
    return factory.create("waze", component_id, "TRAFFIC_ALERT", WARNING if level >= 4 else INFORMATIONAL,
                          alert_type=alert_type, street=street, level=level, reports=reports)


# מקבלת יצרן ומצב עיר.
# מחזירה בקשת תיעדוף רגילה: מאושרת רק אם הרמזור ומערכת התיעדוף עובדים.
def routine_ambulance_request(factory, city):
    works = city.can_report(TRAFFIC_LIGHT) and city.can_report(EMERGENCY_PRIORITY) and city.priority_ready
    return ambulance_priority_request(factory, f"amb-{factory.rng.randint(10, 40)}", TRAFFIC_LIGHT,
                                      "granted" if works else "denied")


# ===== פעילות רגילה ברקע =====

# מקבלת יצרן, מצב עיר ורכיב.
# מחזירה דיווח HEALTH רגיל עם עומס אקראי סביב הממוצע של הרכיב.
def routine_health_report(factory, city, component_id):
    if component_id == PARKING_SENSOR:
        return parking_health_report(factory, city, "ok")
    rng = factory.rng
    return health_report(factory, city, component_id, "ok", bounded_random(rng, *NORMAL_CPU_LOAD[component_id]),
                         bounded_random(rng, *NORMAL_MEMORY_LOAD[component_id]))


# מקבלת יצרן ומצב עיר.
# מחזירה אירוע תקשורת שגרתי אחד בין רכיבים תקינים, או None אם אין כרגע תקשורת אפשרית.
def routine_network_flow(factory, city):
    sender, receiver, port, protocol, (low, high) = factory.rng.choice(ROUTINE_FLOWS)
    if not (city.is_healthy(sender) and city.is_healthy(receiver)):
        return None
    bytes_sent = factory.rng.randint(low, high)
    return network_flow(factory, sender, COMPONENT_IPS[sender], COMPONENT_IPS[receiver], port, protocol,
                        bytes_sent, factory.rng.randint(100, max(200, bytes_sent // 20)))


# מקבלת יצרן ומצב עיר.
# מחזירה שינוי הגדרה מורשה ברמזור (מפעיל דרך שרת הניהול) ומעדכנת את המצב.
def authorized_traffic_light_change(factory, city):
    user = factory.rng.choice(OPERATOR_USERS)
    if factory.rng.random() < 0.5:
        old, new = city.traffic_light["green_sec"], factory.rng.randint(25, 45)
        city.traffic_light["green_sec"] = new
        return config_change(factory, TRAFFIC_LIGHT, user, "green_sec", old, new)
    old = city.traffic_light["plan"]
    new = factory.rng.choice([plan for plan in TRAFFIC_LIGHT_PLANS if plan != old])
    city.traffic_light["plan"] = new
    return config_change(factory, TRAFFIC_LIGHT, user, "plan", old, new)


# מקבלת יצרן ומצב עיר.
# מחזירה החלפת הודעה מורשית בשלט ומעדכנת את המצב.
def authorized_road_sign_change(factory, city):
    old = city.road_sign_message
    city.road_sign_message = factory.rng.choice([text for text in NORMAL_SIGN_MESSAGES if text != old])
    return content_change(factory, factory.rng.choice(OPERATOR_USERS), old, city.road_sign_message)


# מקבלת יצרן ומצב עיר.
# מחזירה דיווח שגרתי ממקור חיצוני אקראי (משטרה / Waze).
def routine_external_report(factory, city):
    rng = factory.rng
    if rng.random() < 0.3:
        return police_report(factory, rng.choice(POLICE_LOCATIONS), rng.choice(ROUTINE_POLICE_REPORTS), "patrol")
    if rng.random() < 0.1:   # תאונה או מפגע אמיתיים ברחוב – לא קשורים למערכת
        return waze_alert(factory, rng.choice(["ACCIDENT", "HAZARD"]), rng.choice(STREETS),
                          rng.randint(2, 3), rng.randint(1, 6))
    return waze_alert(factory, "JAM", rng.choice(STREETS), rng.randint(1, 2), rng.randint(1, 4))


# מקבלת יצרן, מצב עיר והגדרות.
# מחזירה את אירועי הרקע הרגילים של צעד אחד בסימולציה (כולם normal).
def normal_background_events(factory, city, settings):
    rng = factory.rng

    # מקבלת הסתברות לשנייה.
    # מחזירה True אם האירוע קורה בצעד הזה (לפי אורך הצעד ומכפיל הפעילות).
    def happens(probability_per_second):
        return rng.random() < min(1.0, probability_per_second * settings.tick_seconds
                                   * settings.normal_activity_scale)

    events = [routine_health_report(factory, city, component_id)
              for component_id in COMPONENT_IPS if city.is_healthy(component_id) and happens(0.1)]
    if city.is_healthy(TRAFFIC_LIGHT) and happens(1.0):
        events.append(traffic_light_status(factory, city))
    if city.is_healthy(CAMERA) and happens(0.3):
        events.append(camera_status(factory, "up", "ok", bounded_random(rng, city.camera_fps, 1, 20, 30),
                                    rng.randint(40, 150)))
    if city.is_healthy(ROAD_SIGN) and happens(0.2):
        events.append(road_sign_status(factory, city))
    if city.is_healthy(PARKING_SENSOR) and happens(0.3):
        if rng.random() < 0.3:
            city.parking_occupied = not city.parking_occupied
        events.append(parking_status(factory, city))
    if city.is_healthy(EMERGENCY_PRIORITY) and happens(0.1):
        events.append(priority_status(factory, city))
    if happens(0.25):
        events.append(routine_network_flow(factory, city))
    if city.can_report(MANAGEMENT_SERVER) and happens(0.01):
        events.append(login_success(factory, MANAGEMENT_SERVER, rng.choice(OPERATOR_USERS),
                                    rng.choice(OPERATOR_WORKSTATION_IPS), rng.choice(["password", "ssh_key"])))
    if city.can_report(MANAGEMENT_SERVER) and happens(0.003):   # טעות הקלדה בודדת
        events.append(login_failure(factory, MANAGEMENT_SERVER, rng.choice(OPERATOR_USERS),
                                    rng.choice(OPERATOR_WORKSTATION_IPS)))
    if city.is_healthy(TRAFFIC_LIGHT) and city.are_free([TRAFFIC_LIGHT]) and happens(0.0015):
        events.append(authorized_traffic_light_change(factory, city))
    if city.is_healthy(ROAD_SIGN) and city.are_free([ROAD_SIGN]) and happens(0.0015):
        events.append(authorized_road_sign_change(factory, city))
    if happens(0.03):
        events.append(routine_ambulance_request(factory, city))
    if happens(0.13):
        events.append(routine_external_report(factory, city))
    return [event for event in events if event is not None]
