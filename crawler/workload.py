"""Page actions for the fixed browsing workload (config/workload.yaml)."""
from __future__ import annotations

import time

from selenium.common.exceptions import WebDriverException
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

# Map input name/type/autocomplete hints to persona fields (common/canary.py).
FIELD_HINTS = [
    ("password", "password"),
    ("email", "email"),
    ("tel", "phone"),
    ("phone", "phone"),
    ("user", "username"),
    ("name", "fullname"),
    ("address", "address"),
    ("street", "address"),
    ("search", "search"),
    ("q", "search"),
    ("comment", "comment"),
    ("note", "comment"),
]
FILLABLE = "input[type=text], input[type=email], input[type=tel], input[type=search], input[type=password], input:not([type]), textarea"


def _pick_value(el, persona: dict[str, str]) -> str:
    hints = " ".join(
        (el.get_attribute(a) or "").lower() for a in ("type", "name", "id", "autocomplete")
    )
    tokens = set(hints.replace("-", " ").replace("_", " ").split())
    for hint, field in FIELD_HINTS:
        # Short hints ("q", "tel") must match a whole token; longer ones may be substrings.
        if hint in tokens or (len(hint) > 3 and hint in hints):
            return persona[field]
    return persona["comment"]


def scroll(driver, duration: float) -> None:
    steps = max(int(duration), 1)
    for _ in range(steps):
        driver.execute_script("window.scrollBy(0, Math.max(window.innerHeight * 0.6, 300));")
        time.sleep(duration / steps)


def fill_forms(driver, persona: dict[str, str], typing_delay: float = 0.04) -> list[dict]:
    """Type persona values into visible fields one character at a time (real
    key events with a human-ish delay, so debounced keyloggers fire mid-word),
    then Tab so 'change' fires. Returns what was typed, for the canary record."""
    typed = []
    for el in driver.find_elements(By.CSS_SELECTOR, FILLABLE):
        try:
            if not (el.is_displayed() and el.is_enabled()):
                continue
            value = _pick_value(el, persona)
            el.clear()
            for ch in value:
                el.send_keys(ch)
                if typing_delay:
                    time.sleep(typing_delay)
            el.send_keys(Keys.TAB)
            typed.append({"name": el.get_attribute("name"), "value": value})
            time.sleep(0.3)
        except WebDriverException:
            continue
    return typed


def submit_form(driver) -> None:
    driver.execute_script(
        "const f = document.querySelector('form'); if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); }"
    )


def play_video(driver) -> None:
    driver.execute_script(
        "const v = document.querySelector('video'); if (v) { v.muted = true; v.play().catch(() => {}); }"
    )


def select_text(driver) -> None:
    driver.execute_script(
        """
        const p = [...document.querySelectorAll('p')].find(e => e.innerText.length > 80);
        if (p) { const r = document.createRange(); r.selectNodeContents(p);
                 const s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
                 p.dispatchEvent(new MouseEvent('mouseup', {bubbles: true})); }
        """
    )


def run_actions(driver, actions: list[str], persona: dict[str, str], dwell: float,
                typing_delay: float = 0.04) -> dict:
    """Run page actions, then wait out the rest of the dwell time."""
    start = time.time()
    out: dict = {"actions": [], "typed": []}
    for action in actions:
        try:
            if action == "scroll":
                scroll(driver, min(8.0, dwell / 3))
            elif action == "fill_forms":
                out["typed"] += fill_forms(driver, persona, typing_delay)
            elif action == "submit_form":
                submit_form(driver)
            elif action == "play_video":
                play_video(driver)
            elif action == "select_text":
                select_text(driver)
            else:
                raise ValueError(f"unknown action {action}")
            out["actions"].append({"action": action, "ok": True})
        except WebDriverException as e:
            out["actions"].append({"action": action, "ok": False, "error": e.msg})
    remaining = dwell - (time.time() - start)
    if remaining > 0:
        time.sleep(remaining)
    return out
