"""יציאת האירועים: שליחה לבקרה (HTTP POST), הדפסה למסך או כתיבה ל-dataset, ותוויות לקובץ נפרד.

התווית נכתבת רק לקובץ התוויות. לבקרה נשלחת הרשומה הגולמית לפי החוזה – בלי תווית.
"""
import json
import sys


class EventPublisher:
    # מקבלת הגדרות ונתיב לקובץ אירועים (רק ביצירת dataset; אחרת None).
    # פותחת קובץ תוויות נקי (כל הרצה מתחילה מחדש) ומכינה שליחה/הדפסה/כתיבה.
    def __init__(self, settings, events_file=None):
        self.settings = settings
        live = events_file is None
        line_buffering = 1 if live else -1   # בהרצה חיה – כל שורה נכתבת מיד לדיסק
        settings.labels_file.parent.mkdir(parents=True, exist_ok=True)
        self.labels_output = open(settings.labels_file, "w", encoding="utf-8", buffering=line_buffering)
        self.events_output = open(events_file, "w", encoding="utf-8") if events_file else None
        self.http_session = None
        if live and settings.send:
            import requests   # נטען רק כששולחים באמת
            self.http_session = requests.Session()

    # מקבלת אירוע עם תווית.
    # כותבת את התווית לקובץ, ושולחת/מדפיסה/שומרת את האירוע עצמו (בלי התווית). לא מחזירה ערך.
    def publish(self, labeled_event):
        self.labels_output.write(json.dumps(labeled_event.to_label_record(), ensure_ascii=False) + "\n")
        if self.events_output:
            self.events_output.write(json.dumps(labeled_event.event.to_dict(), ensure_ascii=False) + "\n")
        elif self.http_session:
            self.send_to_control(labeled_event.event.to_ingest_record())
        else:   # התווית מוצגת רק במסך, לנוחות
            print(f"[{labeled_event.label}]", json.dumps(labeled_event.event.to_ingest_record(), ensure_ascii=False))

    # מקבלת רשומה גולמית.
    # שולחת אותה ל-POST /ingest של הבקרה; כישלון מודפס ולא עוצר את המחולל. לא מחזירה ערך.
    def send_to_control(self, ingest_record):
        import requests
        try:
            response = self.http_session.post(self.settings.control_url, json=ingest_record, timeout=2)
            if response.status_code >= 400:
                print(f"send failed: HTTP {response.status_code} {response.text[:200]}", file=sys.stderr)
        except requests.RequestException as error:
            print("send failed:", error, file=sys.stderr)

    # לא מקבלת פרמטרים.
    # סוגרת את הקבצים הפתוחים. לא מחזירה ערך.
    def close(self):
        self.labels_output.close()
        if self.events_output:
            self.events_output.close()
