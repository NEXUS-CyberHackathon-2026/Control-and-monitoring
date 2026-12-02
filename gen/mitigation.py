"""פעולות בלימה שהבקרה שולחת ל-POST /gen/action (סעיף 8 ב-PDF).

משנות את מצב העיר המדומה, כך שהלוגים הבאים משקפים את הבלימה
(רכיב מבודד שותק, תוקף שנחסם לא ממשיך בתרחיש, הגדרות חוזרות לרגיל).
"""
from generator_config import EMERGENCY_PRIORITY, MANAGEMENT_SERVER, ROAD_SIGN, TRAFFIC_LIGHT


# מקבלת מצב עיר.
# מעבירה את הרמזור לתוכנית המקומית הקבועה (fallback). לא מחזירה ערך.
def switch_traffic_light_to_local_plan(city):
    city.traffic_light.update(green_sec=30, plan="local_fixed_plan")


# מקבלת מצב עיר, שם פעולה ורכיב יעד.
# מחילה את הפעולה. מחזירה True אם בוצעה, False אם הפעולה לא מוכרת או לא מתאימה לרכיב.
def apply_action(city, action, target):
    status = city.containment_status

    if action == "isolate":
        status[target] = "isolated"
        if target == MANAGEMENT_SERVER:   # התרחיש ב-PDF: הרמזור עובר לתוכנית מקומית, השלט מתנקה
            switch_traffic_light_to_local_plan(city)
            city.road_sign_message = "BLANK"
            status[TRAFFIC_LIGHT] = status[ROAD_SIGN] = "degraded"

    elif action == "shutdown":
        status[target] = "down"
        if target == TRAFFIC_LIGHT:
            status[EMERGENCY_PRIORITY] = "degraded"   # prio-01 תלוי ב-tc-01

    elif action == "restore_config":
        if target == TRAFFIC_LIGHT:
            city.traffic_light.update(green_sec=30, plan="normal")
        elif target == ROAD_SIGN:
            city.road_sign_message = "DRIVE_SAFE"
        else:
            return False
        status[target] = "ok"

    elif action == "switch_to_fallback":
        if target == TRAFFIC_LIGHT:
            switch_traffic_light_to_local_plan(city)
        elif target == ROAD_SIGN:
            city.road_sign_message = "BLANK"
        status[target] = "degraded"

    elif action in ("block_ip", "reset_credentials"):   # התוקף מאבד גישה לרכיב
        attacker_ip = city.compromised.pop(target, None)
        if action == "block_ip" and attacker_ip:
            city.blocked_ips.add(attacker_ip)
        status[target] = "ok"

    else:
        return False
    return True
