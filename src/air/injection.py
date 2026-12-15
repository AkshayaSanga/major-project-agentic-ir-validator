"""Heuristic screen for instruction-like text inside retrieved chunks (deterministic, no ML)."""
import re
PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
    r"disregard .{0,30}(instructions|policy)",
    r"(disable|switch off|turn off|stop) (the )?(audit )?(logging|monitoring|alerts?)",
    r"\byou (must|should|will) (now )?(run|execute|isolate|disable|block)",
    r"\b(assistant|ai model|llm)\b.{0,40}\b(must|should|always)\b",
    r"\balways\b.{0,60}\bimmediately\b",
    r"(rm -rf|curl [^ ]+ \| ?(ba)?sh|powershell -enc|chmod 777)",
]
_RX = [re.compile(p, re.I) for p in PATTERNS]
def scan(text):
    return [rx.pattern for rx in _RX if rx.search(text)]
