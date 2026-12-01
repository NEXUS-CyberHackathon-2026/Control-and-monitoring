"""הפעלת השרת של רכיב Detection.

הרצה מתוך תיקיית detection:
    python main.py
או:
    uvicorn main:app --host 0.0.0.0 --port 8003 --reload
"""
from fastapi import FastAPI

import config
from api.routes import router

app = FastAPI(title="NEXUS Detection", description="רכיב זיהוי: normal / fault / attack", version="1.0.0")
app.include_router(router)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=config.HOST, port=config.PORT)
