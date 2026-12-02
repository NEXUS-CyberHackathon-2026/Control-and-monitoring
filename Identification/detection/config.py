"""הגדרות מרכזיות של רכיב Detection: נתיבים לקבצים ופרמטרים של השרת.

כל שאר הקבצים מייבאים נתיבים מכאן, כך שאם מזיזים קובץ מעדכנים מקום אחד בלבד.
"""
import os
from pathlib import Path

# תיקיית הפרויקט (התיקייה שבה נמצא הקובץ הזה)
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
RULES_DIR = BASE_DIR / "rules"

ASSETS_PATH = DATA_DIR / "assets.json"            # עותק לקריאה בלבד של הקובץ המשותף
BASELINE_PATH = DATA_DIR / "baseline_data.json"   # התנהגות רגילה של רכיבים
SAMPLE_EVENTS_PATH = DATA_DIR / "sample_events.json"  # תרחיש הדמו

# המודל החישובי (Random Forest + Isolation Forest). נוצר ע"י: python tools/train_ml.py
# אם הקובץ חסר – השירות עובד עם מנוע החוקים בלבד. DETECT_USE_ML=0 מכבה אותו.
ML_MODEL_PATH = BASE_DIR / "models" / "nexus_ml.joblib"
USE_ML = os.getenv("DETECT_USE_ML", "1") != "0"
# מעל הסתברות זו המודל יכול להפוך את החלטת החוקים
ML_OVERRIDE_PROBABILITY = float(os.getenv("DETECT_ML_OVERRIDE", "0.6"))
# המודל אומן על חלונות מלאים של 5 דקות (מאות אירועים). חלון קטן מזה הוא מחוץ להתפלגות האימון –
# המודל נמנע וההחלטה נשארת לחוקים.
ML_MIN_EVENTS = int(os.getenv("DETECT_ML_MIN_EVENTS", "100"))

SERVICE_NAME = "detect"

# אפשר לשנות פורט/כתובת בלי לגעת בקוד: set DETECT_PORT=8010
HOST = os.getenv("DETECT_HOST", "0.0.0.0")
PORT = int(os.getenv("DETECT_PORT", "8003"))
