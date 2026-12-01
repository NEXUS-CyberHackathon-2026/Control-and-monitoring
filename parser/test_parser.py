"""בדיקה: שולח את כל contracts/01_raw_*.json + רשומות שבורות ל-/parse ומדפיס את התוצאות.
הרצה (כשה-parser רץ): python test_parser.py
"""
import json
from pathlib import Path

import requests

URL = "http://127.0.0.1:8002/parse"
contracts = Path(__file__).parent.parent / "contracts"   # תיקיית contracts בשורש הריפו

records = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(contracts.glob("01_raw_*.json"))]
records += [
    {"source": "city_system", "raw": "2026-12-01T10:00:00Z pk-01 STATUS occupied=true battery=12"},
    {"source": "waze", "received_at": "2026-12-01T10:00:00Z",
     "raw": {"alert_type": "JAM", "street": "יפו", "level": 1, "reports": 2}},
    # שבורות — צריכות להחזיר 400
    {"source": "city_system", "raw": "2026-12-01T10:00:00Z xx-99 STATUS a=1"},
    {"source": "unknown", "raw": {}},
    {"source": "police", "raw": "not a dict"},
    {},
]

for r in records:
    res = requests.post(URL, json=r)
    print(res.status_code, json.dumps(res.json(), ensure_ascii=False))

expected = json.loads((contracts / "02_event.json").read_text(encoding="utf-8"))
got = requests.post(URL, json=records[0]).json()   # 01_raw_city_system
got.pop("event_id"), expected.pop("event_id")
print("\ncity_system == 02_event.json (בלי event_id):", got == expected)
print("health:", requests.get(URL.replace("/parse", "/health")).json())
