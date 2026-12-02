"""לולאת הסימולציה: שעון, פעילות רקע, הפעלת תרחישים והתקדמות בהם.

אותו Simulator משמש גם להרצה חיה (שעון אמיתי) וגם ליצירת dataset (שעון מדומה, בלי המתנה).
"""
import random
import threading
from dataclasses import dataclass
from datetime import timedelta

from ambiguous_scenarios import AMBIGUOUS_SCENARIOS
from attack_scenarios import ATTACK_SCENARIOS, DEMO_ATTACK_SCENARIO
from city_state import CityState
from event_generators import normal_background_events
from event_models import EventFactory, ScenarioContext, normal
from fault_scenarios import DEMO_FAULT_SCENARIO, FAULT_SCENARIOS

MAX_EMPTY_TICKS = 100_000   # הגנה מלולאה אינסופית כשכל ההסתברויות 0


@dataclass
class ActiveScenario:
    name: str                 # שם התרחיש + מספר רץ, למשל "forgotten_password#4"
    components: list[str]
    steps: object             # ה-generator של התרחיש
    resume_at: object         # מתי להמשיך לצעד הבא (datetime)


class Simulator:
    # מקבלת הגדרות (Settings).
    # יוצרת סימולציה חדשה עם עיר תקינה ומחולל אקראי לפי ה-seed.
    def __init__(self, settings):
        self.settings = settings
        self.rng = random.Random(settings.seed)
        self.city = CityState()
        self.factory = EventFactory(self.rng)
        self.active_scenarios = []
        self.scenarios_started = 0          # רק תרחישים אקראיים (לא הדמו) – למגבלת max_scenarios
        self.scenario_number = 0            # מספר רץ לכל תרחיש שהופעל, לשם ייחודי בקובץ התוויות
        self.start_time = None
        self.lock = threading.Lock()        # הלולאה ו-/gen/action משנים את המצב במקביל

    # מקבלת את הזמן של הצעד.
    # מחזירה את כל האירועים (עם תוויות) שקרו בצעד הזה, ממוינים לפי זמן.
    def step(self, tick_time):
        with self.lock:
            if self.start_time is None:
                self.start(tick_time)
            # קודם התרחישים ואז הרקע: כך הרקע רואה את המצב המעודכן (רכיב שנפל לא ידווח "ok")
            self.maybe_start_random_scenarios(tick_time)
            events = self.advance_scenarios(tick_time)
            events += self.background_events(tick_time)
            events = [labeled for labeled in events if not self.is_muted(labeled.event)]
        events.sort(key=lambda labeled: labeled.event.timestamp)
        return events

    # מקבלת זמן התחלה.
    # מאתחלת את זמני העלייה של הרכיבים ומפעילה את תרחישי הדמו (אם הוגדרו). לא מחזירה ערך.
    def start(self, start_time):
        self.start_time = start_time
        for component_id in self.city.condition:
            self.city.restart(component_id, start_time - timedelta(seconds=self.rng.uniform(3600, 30 * 86400)))
        if self.settings.demo_scenario:
            self.start_scenario(DEMO_FAULT_SCENARIO, start_time)
            self.start_scenario(DEMO_ATTACK_SCENARIO, start_time)

    # מקבלת את הזמן של הצעד.
    # מחזירה את אירועי הרקע הרגילים של הצעד, עם התווית normal.
    def background_events(self, tick_time):
        self.factory.clock = tick_time
        return [normal(event) for event in normal_background_events(self.factory, self.city, self.settings)]

    # לא מקבלת פרמטרים.
    # מחזירה True אם כבר הופעלו כל התרחישים האקראיים שמותר.
    def scenario_limit_reached(self):
        limit = self.settings.max_scenarios
        return limit is not None and self.scenarios_started >= limit

    # מקבלת את הזמן של הצעד.
    # מגרילה לכל קטגוריה (תקיפה/תקלה/מטעה) אם מתחיל תרחיש חדש על רכיבים פנויים. לא מחזירה ערך.
    def maybe_start_random_scenarios(self, tick_time):
        settings = self.settings
        for scenarios, probability in ((ATTACK_SCENARIOS, settings.attack_scenario_probability),
                                       (FAULT_SCENARIOS, settings.fault_scenario_probability),
                                       (AMBIGUOUS_SCENARIOS, settings.ambiguous_scenario_probability)):
            if self.scenario_limit_reached() or self.rng.random() >= probability * settings.tick_seconds:
                continue
            candidates = [scenario for scenario in scenarios if self.city.are_free(scenario.components)]
            if candidates:
                self.start_scenario(self.rng.choice(candidates), tick_time)
                self.scenarios_started += 1

    # מקבלת תרחיש וזמן התחלה.
    # מפעילה אותו: תופסת את הרכיבים שלו ומוסיפה אותו לרשימת התרחישים הפעילים. לא מחזירה ערך.
    def start_scenario(self, scenario, start_time):
        self.scenario_number += 1
        context = ScenarioContext(self.factory, self.city, self.rng, self.settings)
        self.city.busy_components |= set(scenario.components)
        self.active_scenarios.append(ActiveScenario(f"{scenario.name}#{self.scenario_number}", scenario.components,
                                                    scenario.run(context), start_time))

    # מקבלת את הזמן של הצעד.
    # מקדמת כל תרחיש פעיל עד הזמן הזה. מחזירה את האירועים שנוצרו, מסומנים בשם התרחיש.
    def advance_scenarios(self, tick_time):
        events = []
        for active in list(self.active_scenarios):
            while active.resume_at <= tick_time:
                self.factory.clock = active.resume_at   # האירועים מקבלים את הזמן המדויק של הצעד בתרחיש
                try:
                    step = next(active.steps)
                except StopIteration:
                    self.finish_scenario(active)
                    break
                if isinstance(step, (int, float)):
                    active.resume_at += timedelta(seconds=step)
                    continue
                for labeled in step:
                    labeled.scenario = active.name
                    events.append(labeled)
        return events

    # מקבלת תרחיש פעיל שהסתיים.
    # משחררת את הרכיבים שלו ומוציאה אותו מהרשימה. לא מחזירה ערך.
    def finish_scenario(self, active):
        self.active_scenarios.remove(active)
        still_busy = {component_id for other in self.active_scenarios for component_id in other.components}
        self.city.busy_components = still_busy

    # מקבלת אירוע.
    # מחזירה True אם הוא לא יוצא בפועל: רכיב שבודד או כובה ע"י הבלימה לא שולח לוגים.
    def is_muted(self, event):
        return event.source == "city_system" and self.city.is_contained(event.component_id)

    # מקבלת זמן התחלה ומספר אירועים.
    # generator: מריץ בשעון מדומה (בלי המתנה) ומחזיר אירועים עד שמגיעים למספר המבוקש.
    def generate(self, start_time, event_count):
        produced, empty_ticks, tick_time = 0, 0, start_time
        tick = timedelta(seconds=self.settings.tick_seconds)
        while produced < event_count and empty_ticks < MAX_EMPTY_TICKS:
            events = self.step(tick_time)
            empty_ticks = 0 if events else empty_ticks + 1
            for labeled in events[:event_count - produced]:
                yield labeled
            produced += min(len(events), event_count - produced)
            tick_time += tick
