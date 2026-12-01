"""מודלים שרק הבלימה צריכה. לפי 08_action_result.json, בלי שדות נוספים."""
from pydantic import BaseModel, Field

from services.common.schemas import ComponentStatusValue


class ActionResult(BaseModel):
    """תשובת המחולל ל-POST /gen/action (08_action_result.json)."""
    action_id: str
    applied: bool
    target: str
    new_status: ComponentStatusValue


class Approve(BaseModel):
    """אישור פעולה מהפרונט דרך הבקרה (03_approve.json), בדיוק השדות של החוזה."""
    incident_id: str
    option_id: str
    approved_by: str = Field(min_length=1)
