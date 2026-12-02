"""תרחישים מטעים: נראים חשודים או תקולים, אבל הם פעילות לגיטימית – כולם מקבלים normal.

המטרה: לבדוק שהאלגוריתם לא מסמן כל דבר חריג כתקיפה.
"""
from event_generators import (bounded_random, component_status, config_change, content_change, health_report,
                              login_failure, login_success, network_flow, police_report, waze_alert)
from event_models import NORMAL, Scenario, normal
from generator_config import (ADMIN_HOME_VPN_IPS, ADMIN_USER, BACKUP_SERVER_IP, CAMERA, CLOUD_BACKUP_IPS, COMPONENT_IPS,
                              MANAGEMENT_SERVER, NORMAL_SIGN_MESSAGES, OPERATOR_USERS, OPERATOR_WORKSTATION_IPS,
                              ROAD_SIGN, TRAFFIC_LIGHT)

MANAGEMENT_IP = COMPONENT_IPS[MANAGEMENT_SERVER]


# ===== 1. מפעיל ששכח סיסמה: הרבה כישלונות מבפנים, ואז הצלחה =====

# מקבלת הקשר תרחיש.
# generator: 3-7 כישלונות מעמדה פנימית, לפעמים נעילת חשבון ושחרור ע"י התמיכה, ואז התחברות.
def forgotten_password(context):
    factory, rng = context.factory, context.rng
    user, workstation_ip = rng.choice(OPERATOR_USERS), rng.choice(OPERATOR_WORKSTATION_IPS)
    for _ in range(rng.randint(3, 7)):
        yield [normal(login_failure(factory, MANAGEMENT_SERVER, user, workstation_ip))]
        yield rng.uniform(5, 20)
    if rng.random() < 0.3:
        yield [normal(login_failure(factory, MANAGEMENT_SERVER, user, workstation_ip, reason="account_locked"))]
        yield rng.uniform(60, 300)            # התמיכה משחררת את החשבון
    yield [normal(login_success(factory, MANAGEMENT_SERVER, user, workstation_ip))]


# ===== 2. גיבוי מתוכנן: תעבורה גדולה מאוד ועומס מעבד =====

# מקבלת הקשר תרחיש.
# generator: עומס על שרת הניהול והעברות של מאות MB לשרת גיבוי (לפעמים בענן, כלומר IP חיצוני).
def scheduled_backup(context):
    factory, city, rng = context.factory, context.city, context.rng
    offsite = rng.random() < 0.4
    destination_ip = rng.choice(CLOUD_BACKUP_IPS) if offsite else BACKUP_SERVER_IP
    port = 443 if offsite else 873
    if city.is_healthy(MANAGEMENT_SERVER):
        yield [normal(health_report(factory, city, MANAGEMENT_SERVER, "ok", rng.randint(70, 90), rng.randint(60, 80),
                                    reason="backup_job"))]
    for _ in range(rng.randint(4, 10)):
        yield rng.uniform(10, 30)
        if city.can_report(MANAGEMENT_SERVER):
            yield [normal(network_flow(factory, MANAGEMENT_SERVER, MANAGEMENT_IP, destination_ip, port, "tcp",
                                       rng.randint(50_000_000, 400_000_000), rng.randint(10_000, 200_000)))]
    if city.is_healthy(MANAGEMENT_SERVER):
        yield [normal(health_report(factory, city, MANAGEMENT_SERVER, "ok", bounded_random(rng, 30, 8),
                                    bounded_random(rng, 55, 6), reason="backup_completed"))]


# ===== 3. מצלמה מתנתקת לרגע ומתחברת (אתחול מתוכנן / תחזוקת רשת) =====

# מקבלת הקשר תרחיש.
# generator: down בלי קוד שגיאה, כמה שניות שקט, ואז up.
def camera_brief_reconnect(context):
    factory, city, rng = context.factory, context.city, context.rng
    reason = rng.choice(["planned_restart", "network_maintenance", "power_saving_cycle"])
    yield [normal(component_status(factory, city, CAMERA, "down", reason=reason))]
    city.condition[CAMERA] = "down"
    yield rng.uniform(5, 25)
    city.condition[CAMERA] = "up"
    city.restart(CAMERA, factory.clock)
    yield [normal(component_status(factory, city, CAMERA, "up", reason="reconnected"))]


# ===== 4. מנהל מתחבר מהבית (IP חיצוני) ומבצע שינוי מורשה =====

# מקבלת הקשר תרחיש.
# generator: התחברות admin דרך VPN עם MFA מ-IP חיצוני, ואחריה שינוי קטן ברמזור או בשלט.
def remote_admin_login(context):
    factory, city, rng = context.factory, context.city, context.rng
    yield [normal(login_success(factory, MANAGEMENT_SERVER, ADMIN_USER, rng.choice(ADMIN_HOME_VPN_IPS),
                                method="vpn_mfa"))]
    yield rng.uniform(30, 120)
    if rng.random() < 0.6:
        old_green = city.traffic_light["green_sec"]
        city.traffic_light["green_sec"] = max(20, min(45, old_green + rng.choice([-5, 5])))
        yield [normal(config_change(factory, TRAFFIC_LIGHT, ADMIN_USER, "green_sec", old_green,
                                    city.traffic_light["green_sec"]))]
    else:
        old_message = city.road_sign_message
        city.road_sign_message = rng.choice([text for text in NORMAL_SIGN_MESSAGES if text != old_message])
        yield [normal(content_change(factory, ADMIN_USER, old_message, city.road_sign_message))]


# ===== 5. אירוע מתוכנן בעיר: שינוי תוכנית רמזור + שלט + עומסים אמיתיים =====

# מקבלת הקשר תרחיש.
# generator: מפעיל עובר לתוכנית אירוע, מעדכן את השלט, Waze ומשטרה מדווחים עומס, ובסוף הכל חוזר.
def planned_city_event(context):
    factory, city, rng = context.factory, context.city, context.rng
    user = rng.choice(OPERATOR_USERS)
    old_plan, old_green, old_message = city.traffic_light["plan"], city.traffic_light["green_sec"], city.road_sign_message
    city.traffic_light.update(plan="event_plan", green_sec=45)
    yield [normal(config_change(factory, TRAFFIC_LIGHT, user, "plan", old_plan, "event_plan")),
           normal(config_change(factory, TRAFFIC_LIGHT, user, "green_sec", old_green, 45))]
    yield rng.uniform(5, 30)
    city.road_sign_message = "EVENT_TRAFFIC"
    yield [normal(content_change(factory, user, old_message, "EVENT_TRAFFIC"))]

    for _ in range(rng.randint(2, 5)):        # עומס כבד אמיתי – לא בגלל תקיפה
        yield rng.uniform(30, 90)
        yield [normal(waze_alert(factory, "JAM", "הרצל", rng.randint(3, 4), rng.randint(5, 15)))]
    yield [normal(police_report(factory, "צומת הרצל", "אירוע מתוכנן באזור, עומס צפוי", "traffic_jam",
                                TRAFFIC_LIGHT))]

    yield rng.uniform(60, 300)
    city.traffic_light.update(plan=old_plan, green_sec=old_green)
    city.road_sign_message = old_message
    yield [normal(config_change(factory, TRAFFIC_LIGHT, user, "plan", "event_plan", old_plan)),
           normal(config_change(factory, TRAFFIC_LIGHT, user, "green_sec", 45, old_green)),
           normal(content_change(factory, user, "EVENT_TRAFFIC", old_message))]


# ===== 6. עדכון תוכנה: מעבד גבוה, אתחול, וחזרה עם גרסה חדשה =====

# מקבלת הקשר תרחיש ומזהה רכיב.
# generator: עומס מעבד זמני, down לצורך אתחול, ואז up עם גרסת קושחה חדשה.
def software_update_restart(context, component_id):
    factory, city, rng = context.factory, context.city, context.rng
    if city.is_healthy(component_id):
        yield [normal(health_report(factory, city, component_id, "ok", rng.randint(85, 99), rng.randint(70, 90),
                                    reason="software_update"))]
    yield rng.uniform(20, 90)
    yield [normal(component_status(factory, city, component_id, "down", reason="reboot_after_update"))]
    city.condition[component_id] = "down"
    yield rng.uniform(10, 40)
    city.condition[component_id] = "up"
    city.restart(component_id, factory.clock)
    version = f"{rng.randint(2, 4)}.{rng.randint(0, 9)}.{rng.randint(0, 20)}"
    yield [normal(component_status(factory, city, component_id, "up", reason="update_completed",
                                   firmware_version=version))]


# מקבלת מזהה רכיב.
# מחזירה תרחיש עדכון תוכנה לרכיב הזה (תרחיש נפרד לכל רכיב, כדי שיתפוס רק אותו).
def software_update_scenario(component_id):
    return Scenario(f"software_update_restart_{component_id}", NORMAL, [component_id],
                    lambda context: software_update_restart(context, component_id))


AMBIGUOUS_SCENARIOS = [
    Scenario("forgotten_password", NORMAL, [], forgotten_password),
    Scenario("scheduled_backup", NORMAL, [], scheduled_backup),
    Scenario("camera_brief_reconnect", NORMAL, [CAMERA], camera_brief_reconnect),
    Scenario("remote_admin_login", NORMAL, [TRAFFIC_LIGHT, ROAD_SIGN], remote_admin_login),
    Scenario("planned_city_event", NORMAL, [TRAFFIC_LIGHT, ROAD_SIGN], planned_city_event),
] + [software_update_scenario(component_id) for component_id in (TRAFFIC_LIGHT, CAMERA, ROAD_SIGN)]
