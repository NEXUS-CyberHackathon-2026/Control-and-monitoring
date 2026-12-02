"""מצב העיר המדומה: הגדרות הרכיבים, מצב תפעולי, מצב בלימה ותוקפים.

שני סוגי "מצב" לכל רכיב:
  condition          – מה התקלות עשו לו: up / degraded / down
  containment_status – מה הבלימה עשתה לו: ok / degraded / down / isolated (זה מה שחוזר לבקרה)
"""
from generator_config import COMPONENT_IDS


class CityState:
    # לא מקבלת פרמטרים.
    # יוצרת עיר שבה כל הרכיבים תקינים ובהגדרות הרגילות שלהם.
    def __init__(self):
        self.traffic_light = {"green_sec": 30, "plan": "normal"}
        self.camera_fps = 25
        self.road_sign_message = "DRIVE_SAFE"
        self.parking_battery = 100
        self.parking_occupied = False
        self.priority_ready = True
        self.condition = {component_id: "up" for component_id in COMPONENT_IDS}
        self.containment_status = {component_id: "ok" for component_id in COMPONENT_IDS}
        self.compromised = {}        # רכיב → ה-IP של התוקף ששולט בו
        self.blocked_ips = set()
        self.busy_components = set()
        self.boot_time = {}          # רכיב → מתי עלה לאחרונה (לחישוב uptime)

    # מקבלת רכיב וזמן.
    # מסמנת שהרכיב עלה מחדש עכשיו (uptime מתאפס). לא מחזירה ערך.
    def restart(self, component_id, now):
        self.boot_time[component_id] = now

    # מקבלת רכיב וזמן נוכחי.
    # מחזירה כמה שניות הרכיב פועל מאז העלייה האחרונה.
    def uptime_seconds(self, component_id, now):
        return int((now - self.boot_time.get(component_id, now)).total_seconds())

    # מקבלת מזהה רכיב.
    # מחזירה True אם הבלימה בודדה או כיבתה אותו – אז הוא לא שולח שום לוג.
    def is_contained(self, component_id):
        return self.containment_status.get(component_id) in ("isolated", "down")

    # מקבלת מזהה רכיב.
    # מחזירה True אם הרכיב מסוגל לשלוח לוגים (לא מבודד, לא כבוי ולא נפל מתקלה).
    def can_report(self, component_id):
        return not self.is_contained(component_id) and self.condition[component_id] != "down"

    # מקבלת מזהה רכיב.
    # מחזירה True אם הרכיב תקין לגמרי – רק אז הפעילות הרגילה מדווחת עליו "ok".
    def is_healthy(self, component_id):
        return self.can_report(component_id) and self.condition[component_id] == "up"

    # מקבלת רכיב ו-IP של תוקף.
    # מסמנת שהתוקף השתלט על הרכיב. לא מחזירה ערך.
    def compromise(self, component_id, attacker_ip):
        self.compromised[component_id] = attacker_ip

    # מקבלת מזהה רכיב.
    # מחזירה True אם תוקף עדיין שולט ברכיב והבלימה לא ניתקה אותו.
    def attacker_has_access(self, component_id):
        attacker_ip = self.compromised.get(component_id)
        return attacker_ip is not None and attacker_ip not in self.blocked_ips \
            and not self.is_contained(component_id)

    # מקבלת רשימת רכיבים.
    # מחזירה True אם אף אחד מהם לא תפוס ע"י תרחיש אחר.
    def are_free(self, component_ids):
        return not (set(component_ids) & self.busy_components)
