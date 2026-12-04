"""Saved rule sets: named lists of outbound allow rules, kept as one file each in `paths.sets_dir`.

A set holds only allow rules, never port forwards, reservations or DNS names. Files are untrusted
when read: every one goes through the same checks as a proposed `replace_all`, and one that fails
is left out and reported, never fatal (rule 4f)."""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .compiler import compile_dnsmasq, compile_nft
from .config import Config
from .policy import (_ID, _TITLE, ENGINE_FIELDS, Policy, PolicyError, Rule, _rule_from_op, atomic_write,
                     validate_policy)

EMPTY_ID = "no-rules"
EMPTY_NAME = "No rules (block everything)"
_KEYS = ("id", "name", "rules", "saved_at", "saved_via", "config_fingerprint")


class SetError(PolicyError):
    pass


@dataclass
class RuleSet:
    id: str
    name: str
    rules: tuple[Rule, ...]
    saved_at: str
    saved_via: str
    config_fingerprint: str


def empty_set() -> RuleSet:
    return RuleSet(id=EMPTY_ID, name=EMPTY_NAME, rules=(), saved_at="", saved_via="built in",
                   config_fingerprint="")


def _check_id(set_id) -> None:
    if not isinstance(set_id, str) or not _ID.fullmatch(set_id):
        raise SetError("a set id uses lowercase letters, digits and dashes (at most 41 characters)")


def _check_name(name) -> None:
    if not isinstance(name, str) or not _TITLE.fullmatch(name):
        raise SetError("the set name must be 1-80 plain characters "
                       "(letters, digits, spaces and . , ( ) / & + ' _ -)")


def _rule_dicts(rules) -> list[dict]:
    return [{k: v for k, v in asdict(r).items() if k not in ENGINE_FIELDS} for r in rules]


def _path(folder: Path, set_id: str) -> Path:
    _check_id(set_id)
    return Path(folder) / f"{set_id}.json"


def _parse(path: Path, config: Config) -> RuleSet:
    """Read one file. Any defect raises SetError naming the file and what is wrong."""
    try:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise SetError(f"could not be read ({e.__class__.__name__})") from e
        if not isinstance(data, dict):
            raise SetError("is not a rule set file")
        extra = sorted(set(data) - set(_KEYS))
        if extra:
            raise SetError(f"has unknown fields: {extra}")
        missing = [k for k in _KEYS if k not in data]
        if missing:
            raise SetError(f"is missing fields: {missing}")
        for key in ("saved_at", "saved_via", "config_fingerprint"):
            if not isinstance(data[key], str):
                raise SetError(f"{key} must be text")
        _check_id(data["id"])
        if data["id"] == EMPTY_ID:
            raise SetError(f"the id {EMPTY_ID!r} is reserved for the built-in set")
        if data["id"] != path.stem:
            raise SetError(f"the id {data['id']!r} does not match the file name")
        _check_name(data["name"])
        if not isinstance(data["rules"], list):
            raise SetError("rules must be a list")
        rules = tuple(_rule_from_op(r) for r in data["rules"])
        validate_policy(Policy(rules=list(rules)), config)
        return RuleSet(data["id"], data["name"], rules, data["saved_at"], data["saved_via"],
                       data["config_fingerprint"])
    except SetError as e:
        raise SetError(f"{path.name}: {e}") from None
    except (PolicyError, ValueError, TypeError, KeyError) as e:
        raise SetError(f"{path.name}: {e}") from None


def load_all(folder: Path, config: Config) -> tuple[list[RuleSet], list[str]]:
    """The built-in set first, then the saved ones by name; plus one plain-English problem per
    file left out. A missing folder is just the built-in set; an unreadable one is one problem."""
    sets: list[RuleSet] = []
    problems: list[str] = []
    try:
        names = sorted(e.name for e in Path(folder).iterdir() if e.name.endswith(".json") and not e.name.startswith("."))
    except FileNotFoundError:
        names = []
    except OSError as e:
        names = []
        problems.append(f"the rule sets folder could not be read ({e.strerror or e.__class__.__name__})")
    for name in names:
        try:
            sets.append(_parse(Path(folder) / name, config))
        except SetError as e:
            problems.append(str(e))
    sets.sort(key=lambda s: (s.name.lower(), s.id))
    return [empty_set(), *sets], problems


def load(folder: Path, set_id: str, config: Config) -> RuleSet:
    if set_id == EMPTY_ID:
        return empty_set()
    path = _path(folder, set_id)
    if not path.exists():
        raise SetError(f"there is no rule set {set_id!r}")
    return _parse(path, config)


def write(folder: Path, s: RuleSet) -> None:
    if s.id == EMPTY_ID:
        raise SetError("the built-in set cannot be saved over")
    path = _path(folder, s.id)
    _check_name(s.name)
    folder = Path(folder)
    if not folder.exists():
        folder.mkdir(mode=0o700, parents=True)
    body = {"id": s.id, "name": s.name, "rules": _rule_dicts(s.rules), "saved_at": s.saved_at,
            "saved_via": s.saved_via, "config_fingerprint": s.config_fingerprint}
    atomic_write(path, json.dumps(body, indent=2))


def remove(folder: Path, set_id: str) -> None:
    if set_id == EMPTY_ID:
        raise SetError("the built-in set cannot be deleted")
    try:
        os.unlink(_path(folder, set_id))
    except FileNotFoundError:
        raise SetError(f"there is no rule set {set_id!r}") from None


def file_hash(folder: Path, set_id: str) -> str | None:
    """sha256 of the file's bytes; None if there is no such file."""
    try:
        return hashlib.sha256(_path(folder, set_id).read_bytes()).hexdigest()
    except (OSError, SetError):
        return None


def comparable(rules) -> list[dict]:
    """Rules as typed dicts without the engine's own fields, sorted by id."""
    return sorted(_rule_dicts(rules), key=lambda d: d["id"])


def in_force(policy: Policy, sets: list[RuleSet]) -> RuleSet | None:
    """The set whose rules equal the live policy's. With identical sets, the first by name."""
    live = comparable(policy.rules)
    for s in sorted(sets, key=lambda s: (s.name.lower(), s.id)):
        if comparable(s.rules) == live:
            return s
    return None


def _contributed(with_rules: str, without: str) -> list[str]:
    """The lines of `with_rules` beyond those of `without`, as a sorted multiset difference."""
    return sorted((Counter(with_rules.splitlines()) - Counter(without.splitlines())).elements())


def config_fingerprint(rules, config: Config) -> str:
    """What the gateway's settings make of these rules, and nothing else: the lines the rules add to
    the compiled nft and dnsmasq output (a policy holding only these rules, compared with an empty
    policy under the same `config`), hashed. It follows allow_quic, the MACs of the devices the
    rules name and the port names in rule lines, but not protected or admin rules, unrelated
    devices or DHCP settings, so a routine settings change leaves saved sets usable. Pure."""
    policy, empty = Policy(rules=sorted(rules, key=lambda r: r.id)), Policy()
    nft = _contributed(compile_nft(policy, config), compile_nft(empty, config))
    dns = _contributed(compile_dnsmasq(policy, config), compile_dnsmasq(empty, config))
    text = json.dumps({"nft": nft, "dnsmasq": dns}, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()
