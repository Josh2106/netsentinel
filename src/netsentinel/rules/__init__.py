"""Suricata/Snort-style signature engine."""

from netsentinel.rules.engine import RuleEngine, RuleMatch
from netsentinel.rules.model import Rule
from netsentinel.rules.parser import (
    DEFAULT_VARIABLES,
    RuleParseError,
    RuleSet,
    load_rules,
    parse_rule,
    parse_rules,
)

__all__ = [
    "DEFAULT_VARIABLES",
    "Rule",
    "RuleEngine",
    "RuleMatch",
    "RuleParseError",
    "RuleSet",
    "load_rules",
    "parse_rule",
    "parse_rules",
]
