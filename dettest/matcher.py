import re

from .loader import UnsupportedFeature

_ALLOWED_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "any",
    "gt", "lt", "gte", "lte", "re", "i", "m", "s",
}
_BASE_MODIFIERS = {"contains", "startswith", "endswith", "gt", "lt", "gte", "lte", "re"}
_TOKEN_RE = re.compile(r"\s*(?:(?P<paren>[()])|(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<other>\S))")


def _wildcard_regex(pattern):
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _match_string(value, pattern, mode):
    body = _wildcard_regex(pattern)
    if mode == "contains":
        expr = body
    elif mode == "startswith":
        expr = "^" + body
    elif mode == "endswith":
        expr = body + r"\Z"
    else:
        expr = "^" + body + r"\Z"
    return re.search(expr, value, re.IGNORECASE | re.DOTALL) is not None


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _match_value(value, pattern, mode, flags=0):
    if value is None:
        return False
    if mode in ("gt", "lt", "gte", "lte"):
        try:
            number = float(value)
            bound = float(pattern)
        except (TypeError, ValueError):
            return False
        if mode == "gt":
            return number > bound
        if mode == "lt":
            return number < bound
        if mode == "gte":
            return number >= bound
        return number <= bound
    if mode == "re":
        if not isinstance(pattern, str):
            raise UnsupportedFeature(f"unsupported regex value: {pattern!r}")
        return re.search(pattern, str(value), flags) is not None
    if isinstance(pattern, bool):
        return _as_bool(value) == pattern
    if isinstance(pattern, (int, float)):
        if isinstance(value, bool):
            return False
        if isinstance(value, (int, float)):
            return value == pattern
        if isinstance(value, str):
            try:
                return float(value) == float(pattern)
            except ValueError:
                return False
        return False
    if not isinstance(pattern, str):
        raise UnsupportedFeature(f"unsupported pattern value: {pattern!r}")
    if isinstance(value, (int, float, bool)):
        value = str(value)
    if not isinstance(value, str):
        return False
    return _match_string(value, pattern, mode)


def _get_field(event, name):
    if name in event:
        return event[name]
    if "." in name:
        current = event
        for part in name.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current
    return None


def _parse_modifiers(key, path):
    parts = key.split("|")
    field, mods = parts[0], parts[1:]
    for modifier in mods:
        if modifier not in _ALLOWED_MODIFIERS:
            raise UnsupportedFeature(f"{path}: unsupported modifier |{modifier} on {field}")
    bases = [m for m in mods if m in _BASE_MODIFIERS]
    if len(bases) > 1:
        raise UnsupportedFeature(f"{path}: conflicting modifiers on {field}")
    mode = bases[0] if bases else "equals"
    flags = 0
    if "i" in mods:
        flags |= re.IGNORECASE
    if "m" in mods:
        flags |= re.MULTILINE
    if "s" in mods:
        flags |= re.DOTALL
    return field, mode, "all" in mods, flags


def _match_field(event, key, expected, path):
    if isinstance(expected, dict):
        raise UnsupportedFeature(f"{path}: nested mapping value for {key} is not supported")
    field, mode, match_all, flags = _parse_modifiers(key, path)
    value = _get_field(event, field)
    patterns = expected if isinstance(expected, list) else [expected]
    if not patterns:
        return False
    results = [_match_value(value, pattern, mode, flags) for pattern in patterns]
    return all(results) if match_all else any(results)


def _match_selection(event, selection, path):
    if isinstance(selection, dict):
        return all(_match_field(event, key, expected, path) for key, expected in selection.items())
    if isinstance(selection, list):
        if not selection:
            return False
        for item in selection:
            if not isinstance(item, dict):
                raise UnsupportedFeature(f"{path}: keyword selections are not supported")
        return any(_match_selection(event, item, path) for item in selection)
    raise UnsupportedFeature(f"{path}: unsupported selection value: {selection!r}")


class _ConditionParser:
    def __init__(self, condition, names, path):
        self.path = path
        self.condition = condition
        self.tokens = []
        pos = 0
        while pos < len(condition):
            match = _TOKEN_RE.match(condition, pos)
            if not match:
                break
            pos = match.end()
            if match.group("paren"):
                self.tokens.append(("paren", match.group("paren")))
            elif match.group("word"):
                self.tokens.append(("word", match.group("word")))
            else:
                raise UnsupportedFeature(
                    f"{path}: unsupported condition syntax near {match.group('other')!r} in {condition!r}"
                )
        self.index = 0
        self.names = names

    def _peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def _take(self):
        token = self._peek()
        if token is not None:
            self.index += 1
        return token

    def parse(self):
        node = self._parse_or()
        if self.index != len(self.tokens):
            raise UnsupportedFeature(f"{self.path}: unexpected token in condition {self.condition!r}")
        return node

    def _parse_or(self):
        left = self._parse_and()
        while self._peek() == ("word", "or"):
            self._take()
            left = ("or", left, self._parse_and())
        return left

    def _parse_and(self):
        left = self._parse_not()
        while self._peek() == ("word", "and"):
            self._take()
            left = ("and", left, self._parse_not())
        return left

    def _parse_not(self):
        if self._peek() == ("word", "not"):
            self._take()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self):
        token = self._take()
        if token is None:
            raise UnsupportedFeature(f"{self.path}: unexpected end of condition {self.condition!r}")
        if token == ("paren", "("):
            node = self._parse_or()
            if self._take() != ("paren", ")"):
                raise UnsupportedFeature(f"{self.path}: missing closing parenthesis in {self.condition!r}")
            return node
        if token[0] == "word" and token[1] not in ("and", "or", "not"):
            name = token[1]
            if name not in self.names:
                raise UnsupportedFeature(f"{self.path}: unknown selection {name!r} in condition")
            return ("sel", name)
        raise UnsupportedFeature(f"{self.path}: unsupported condition syntax near {token[1]!r} in {self.condition!r}")


def _evaluate(node, results):
    op = node[0]
    if op == "sel":
        return results[node[1]]
    if op == "not":
        return not _evaluate(node[1], results)
    if op == "and":
        return _evaluate(node[1], results) and _evaluate(node[2], results)
    return _evaluate(node[1], results) or _evaluate(node[2], results)


def match_event(rule, event, path="<rule>"):
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise UnsupportedFeature(f"{path}: missing detection block")
    if "timeframe" in detection:
        raise UnsupportedFeature(f"{path}: timeframe is not supported")
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise UnsupportedFeature(f"{path}: detection.condition is missing")
    selections = {name: value for name, value in detection.items() if name != "condition"}
    parser = _ConditionParser(condition, set(selections), path)
    tree = parser.parse()
    results = {
        name: _match_selection(event, selection, path)
        for name, selection in selections.items()
    }
    return _evaluate(tree, results)
