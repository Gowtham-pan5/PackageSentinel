"""npm-style semantic versioning: parsing, precedence, and range checks.

Implements the range grammar npm actually uses (node-semver): exact
versions, comparators (>=, >, <=, <, =), caret/tilde ranges, x-ranges and
wildcards, hyphen ranges, and ``||`` unions, including partial versions
such as ``1``, ``1.2.x`` or ``>=1.2``.

Prerelease rule (node-semver): a version with a prerelease tag only
satisfies a comparator set if at least one comparator in that set has the
same [major, minor, patch] tuple and also carries a prerelease tag.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

_VERSION_RE = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$"
)

# A partial version: components may be missing or wildcards (x/X/*).
_PARTIAL_RE = re.compile(
    r"^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
    r"(?:-([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$"
)


@dataclass(frozen=True, order=False)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: Tuple[object, ...] = ()

    def key(self) -> tuple:
        """Precedence key: a release outranks any of its prereleases."""
        if not self.prerelease:
            pre: tuple = (1,)
        else:
            # Numeric identifiers compare numerically and rank below
            # alphanumeric ones; a shorter list ranks below a longer one
            # when all preceding identifiers are equal (tuple compare).
            pre_items: list[tuple[int, int, str]] = [
                (0, int(str(part)), "") if str(part).isdigit() else (1, 0, str(part))
                for part in self.prerelease
            ]
            pre = (0, *pre_items)
        return (self.major, self.minor, self.patch, pre)

    def __lt__(self, other: "SemVer") -> bool:
        return self.key() < other.key()

    def __le__(self, other: "SemVer") -> bool:
        return self.key() <= other.key()

    def __gt__(self, other: "SemVer") -> bool:
        return self.key() > other.key()

    def __ge__(self, other: "SemVer") -> bool:
        return self.key() >= other.key()

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            base += "-" + ".".join(str(p) for p in self.prerelease)
        return base


def parse_version(value: str) -> Optional[SemVer]:
    match = _VERSION_RE.match(value.strip())
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    pre = tuple(prerelease.split(".")) if prerelease else ()
    return SemVer(int(major), int(minor), int(patch), pre)


def _parse_partial(value: str) -> Optional[Tuple[Optional[int], Optional[int], Optional[int], Tuple[object, ...]]]:
    match = _PARTIAL_RE.match(value.strip())
    if not match:
        return None
    parts: List[Optional[int]] = []
    wildcard_seen = False
    for raw in match.groups()[:3]:
        if raw is None or raw in ("x", "X", "*"):
            wildcard_seen = True
            parts.append(None)
        elif wildcard_seen:
            # e.g. 1.x.3 is not a meaningful partial version.
            return None
        else:
            parts.append(int(raw))
    prerelease_raw = match.group(4)
    if prerelease_raw and any(part is None for part in parts):
        return None
    pre = tuple(prerelease_raw.split(".")) if prerelease_raw else ()
    return parts[0], parts[1], parts[2], pre


# A primitive comparator: (operator, version). Operator "" means "any".
Comparator = Tuple[str, Optional[SemVer]]


def _expand_comparator(token: str) -> Optional[List[Comparator]]:
    """Expand one range token into primitive comparators, or None if invalid."""
    token = token.strip()
    if token in ("", "*", "x", "X"):
        return [("", None)]

    operator = ""
    rest = token
    for prefix in (">=", "<=", ">", "<", "=", "^", "~"):
        if token.startswith(prefix):
            operator = prefix
            rest = token[len(prefix):].strip()
            break

    partial = _parse_partial(rest)
    if partial is None:
        return None
    major, minor, patch, pre = partial

    if major is None:
        # Wildcard major: only meaningful without a bounding operator.
        if operator in ("", "=", "^", "~", ">="):
            return [("", None)]
        return None

    low = SemVer(major, minor or 0, patch or 0, pre)

    if operator == "^":
        if minor is None:
            high = SemVer(major + 1, 0, 0)
        elif major > 0:
            high = SemVer(major + 1, 0, 0)
        elif minor > 0:
            high = SemVer(0, minor + 1, 0)
        elif patch is None:
            high = SemVer(0, 1, 0)
        else:
            high = SemVer(0, 0, patch + 1)
        return [(">=", low), ("<", high)]

    if operator == "~":
        if minor is None:
            high = SemVer(major + 1, 0, 0)
        else:
            high = SemVer(major, minor + 1, 0)
        return [(">=", low), ("<", high)]

    if minor is None:
        # 1 / 1.x family.
        if operator in ("", "="):
            return [(">=", low), ("<", SemVer(major + 1, 0, 0))]
        if operator == ">=":
            return [(">=", low)]
        if operator == ">":
            return [(">=", SemVer(major + 1, 0, 0))]
        if operator == "<":
            return [("<", low)]
        if operator == "<=":
            return [("<", SemVer(major + 1, 0, 0))]
        return None

    if patch is None:
        # 1.2 / 1.2.x family.
        if operator in ("", "="):
            return [(">=", low), ("<", SemVer(major, minor + 1, 0))]
        if operator == ">=":
            return [(">=", low)]
        if operator == ">":
            return [(">=", SemVer(major, minor + 1, 0))]
        if operator == "<":
            return [("<", low)]
        if operator == "<=":
            return [("<", SemVer(major, minor + 1, 0))]
        return None

    # Full version.
    return [(operator or "=", low)]


def _expand_hyphen(left: str, right: str) -> Optional[List[Comparator]]:
    low_partial = _parse_partial(left)
    high_partial = _parse_partial(right)
    if low_partial is None or high_partial is None:
        return None
    l_major, l_minor, l_patch, l_pre = low_partial
    h_major, h_minor, h_patch, h_pre = high_partial
    if l_major is None or h_major is None:
        return None
    comparators: List[Comparator] = [
        (">=", SemVer(l_major, l_minor or 0, l_patch or 0, l_pre))
    ]
    if h_minor is None:
        comparators.append(("<", SemVer(h_major + 1, 0, 0)))
    elif h_patch is None:
        comparators.append(("<", SemVer(h_major, h_minor + 1, 0)))
    else:
        comparators.append(("<=", SemVer(h_major, h_minor, h_patch, h_pre)))
    return comparators


def parse_range(range_spec: str) -> Optional[List[List[Comparator]]]:
    """Parse an npm range into a list of comparator sets (``||`` = union).

    Returns None for ranges we cannot interpret (URLs, git specs, dist-tags
    are handled by the caller before this is consulted).
    """
    spec = (range_spec or "").strip()
    if spec in ("", "*", "latest"):
        return [[("", None)]]
    if "://" in spec or spec.startswith(("git+", "git:", "file:", "link:", "workspace:", "npm:")):
        return None

    sets: List[List[Comparator]] = []
    for alternative in spec.split("||"):
        alternative = alternative.strip()
        if not alternative:
            return None
        hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", alternative)
        if hyphen:
            expanded = _expand_hyphen(hyphen.group(1), hyphen.group(2))
            if expanded is None:
                return None
            sets.append(expanded)
            continue
        comparators: List[Comparator] = []
        # Comparators may be written as ">= 1.2.3 < 3" with spaces after
        # operators (e.g. safer-buffer in express's tree); glue them first.
        alternative = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", alternative)
        tokens = re.findall(r"(?:>=|<=|>|<|=|\^|~)?\s*[^\s]+", alternative)
        for token in tokens:
            expanded = _expand_comparator(token.replace(" ", ""))
            if expanded is None:
                return None
            comparators.extend(expanded)
        if not comparators:
            return None
        sets.append(comparators)
    return sets


def _comparator_matches(version: SemVer, comparator: Comparator) -> bool:
    operator, bound = comparator
    if operator == "" or bound is None:
        return True
    if operator == "=":
        return version.key() == bound.key()
    if operator == ">":
        return version > bound
    if operator == ">=":
        return version >= bound
    if operator == "<":
        return version < bound
    if operator == "<=":
        return version <= bound
    return False


def satisfies(version: str, range_spec: str) -> bool:
    """True if ``version`` satisfies the npm ``range_spec``."""
    parsed = parse_version(version)
    if parsed is None:
        return False
    sets = parse_range(range_spec)
    if sets is None:
        return False
    for comparators in sets:
        if not all(_comparator_matches(parsed, comp) for comp in comparators):
            continue
        if parsed.prerelease:
            # node-semver prerelease rule.
            allowed = any(
                bound is not None
                and bound.prerelease
                and (bound.major, bound.minor, bound.patch)
                == (parsed.major, parsed.minor, parsed.patch)
                for _, bound in comparators
            )
            if not allowed:
                continue
        return True
    return False


def max_satisfying(versions: List[str], range_spec: str) -> Optional[str]:
    candidates = [v for v in versions if satisfies(v, range_spec)]
    if not candidates:
        return None
    return max(candidates, key=lambda v: parse_version(v).key())  # type: ignore[union-attr]
