"""
טעינת קבצי JSON מהדיסק (contracts ו-assets.json).

הטעינה קורית פעם אחת בעליית השירות. אם קובץ חסר או פגום,
השירות לא עולה בכלל ומדפיס הודעה ברורה (Fail Fast):
עדיף לגלות את זה מיד מאשר באמצע הדמו.
"""
import json
from pathlib import Path
from typing import Any


class ContractLoadError(RuntimeError):
    """שגיאה בטעינת קובץ חוזה או assets."""


def load_json(path: Path) -> Any:
    """קורא קובץ JSON ומחזיר את התוכן. זורק ContractLoadError עם הודעה ברורה."""
    if not path.is_file():
        raise ContractLoadError(f"File not found: {path}")
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except json.JSONDecodeError as error:
        raise ContractLoadError(f"Invalid JSON in {path}: {error}") from error


def load_contract(contracts_dir: Path, file_name: str) -> dict[str, Any]:
    """טוען קובץ דוגמה אחד מתיקיית contracts ומוודא שהוא אובייקט JSON."""
    content = load_json(contracts_dir / file_name)
    if not isinstance(content, dict):
        raise ContractLoadError(f"{file_name} must contain a JSON object")
    return content


def load_assets(assets_path: Path) -> dict[str, dict[str, Any]]:
    """
    טוען את assets.json ומחזיר מילון component_id -> רכיב.
    מילון נותן גישה ב-O(1) לפי מזהה, וישמש בהמשך לבניית גרף התלויות.
    """
    content = load_json(assets_path)
    if not isinstance(content, list):
        raise ContractLoadError("assets.json must contain a JSON list")
    try:
        return {asset["component_id"]: asset for asset in content}
    except (KeyError, TypeError) as error:
        raise ContractLoadError("Every asset must have a component_id") from error
