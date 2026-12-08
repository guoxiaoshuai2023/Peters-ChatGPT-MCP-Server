"""Zero-dependency canonical helpers and shared constants."""

import hashlib
import json
import re

ID_PATTERN = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DEFAULT_DIRECTORY = "docs/candidates/chatgpt"


class AccessError(ValueError):
    """A safe message that can be returned to a tool caller."""

    def __init__(self, message, *, code=None):
        self.code = code or "access_denied"
        super().__init__(f"[{code}] {message}" if code else message)


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_json(value)).hexdigest()
