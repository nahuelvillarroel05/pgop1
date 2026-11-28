"""Shared protected-content check for already acquired bytes."""
import json
import re

from .text_bytes import decode


SECRET_FIELD = (
    r"(?:(?:[a-z0-9]+)[_-])*(?:password|passwd|contrase(?:ñ|n)a|secret|"
    r"api[_ -]?key|access[_ -]?token|refresh[_ -]?token|private[_ -]?key|"
    r"client[_ -]?secret|authorization|credential(?:s)?)"
)
SENSITIVE = re.compile(
    rf"(?im)(?:\b{SECRET_FIELD}[\"']?\s*[:=]|"
    r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|"
    r"\b(?:Bearer\s+[^\s,\"']+|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"(?:gh[pousr]_|github_pat_|sk-proj-)[a-z0-9_-]{12,})|"
    r"\b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@)"
)
SENSITIVE_CSV_HEADER = re.compile(rf"(?i)(?:^|[,;\t|])\s*[\"']?(?:{SECRET_FIELD}|token)"
                                  r"[\"']?\s*(?=[,;\t|]|$)")
SENSITIVE_KEY = re.compile(rf"(?i)(?:{SECRET_FIELD}|token)")


def guard(raw, path):
    text = decode(raw)
    if SENSITIVE.search(text) or (path.endswith(".csv") and SENSITIVE_CSV_HEADER.search(
            text.partition("\n")[0].partition("\r")[0])):
        raise ValueError("PANEL_SENSITIVE_CONTENT")
    if path.endswith(".json"):
        # Source JSON has already passed the strict extractor. Check escaped keys/values too.
        values = [json.loads(text)]
        while values:
            item = values.pop()
            if isinstance(item, dict):
                if any(SENSITIVE_KEY.fullmatch(key) for key in item):
                    raise ValueError("PANEL_SENSITIVE_CONTENT")
                values.extend(item.values())
            elif isinstance(item, list):
                values.extend(item)
            elif isinstance(item, str) and SENSITIVE.search(item):
                raise ValueError("PANEL_SENSITIVE_CONTENT")
