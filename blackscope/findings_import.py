"""Parse one bounded findings file into sanitized records. Never follow a reference."""

import json
import re
from collections import Counter
from datetime import date
from hashlib import sha256
from urllib.parse import unquote

from .findings_redact import clean, fold, hidden, redact, sanitize
from .policy import Denied, digest, require

MAX_BYTES = 5 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_RUNS = 32
MAX_DEPTH = 32
MAX_NAME = 2000
MAX_TEXT = 20000
MAX_LIST = 50
NATIVE = "blackscope-findings/1"
SEVERITIES = ("critical", "high", "medium", "low", "informational")
LEVELS = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "informational",
}
KINDS = ("pass", "open", "informational", "notApplicable", "review", "fail")
BASELINES = ("new", "unchanged", "updated", "absent")
NO_RULE = "(no rule given)"
RESULT = {
    "ruleId",
    "ruleIndex",
    "rule",
    "level",
    "kind",
    "message",
    "locations",
    "fingerprints",
    "partialFingerprints",
    "suppressions",
    "baselineState",
}
# SARIF defines these as identity or bookkeeping of one run. They may change with
# every scan, so they never tell two results apart. docs/findings.md lists them.
IGNORED = {
    "guid",
    "correlationGuid",
    "occurrenceCount",
    "provenance",
    "hostedViewerUri",
    "workItemUris",
    "rank",
}
# Free names, so "properties" is an ordinary name in these.
MAPS = {
    "headers",
    "parameters",
    "initialState",
    "immutableState",
    "state",
    "finalState",
}
CLAIMS = ("verified", "fixed", "false_positive")
ACTIVE = re.compile(
    r"(?i)[a-z][a-z0-9+.-]+:|[\\/]{2}|[\\/](?:global)?\?\?[\\/]|"
    r"[\\/]dosdevices[\\/]unc[\\/]|[\\/]device[\\/](?:mup|lanmanredirector)[\\/]"
)
LOCAL_FILE = re.compile(r"(?i)file:(?:[\\/]|[\\/]{3})?(?![\\/])")
FILE_LINE = re.compile(r"(?i)[a-z0-9_-]+(?:\.[a-z0-9_-]+)+:[0-9]+(?::[0-9]+)?")
REMOTE_FIELDS = {
    "helpUri",
    "informationUri",
    "downloadUri",
    "hostedViewerUri",
    "repositoryUri",
    "workItemUris",
}
COUNTED = REMOTE_FIELDS | {"contents", "snippet", "externalPropertyFileReferences"}
TOKENS = re.compile(rb'"(?:[^"\\]|\\.)*+(?:"|\Z)|[\[{]|[\]}]', re.S)


class Unread:
    """A number that is never used as one, kept only to tell results apart."""

    def __init__(self, text):
        self.text = text


class Repeated(dict):
    """A JSON object that repeated a field name."""


def _depth(raw):
    depth = 0
    for token in TOKENS.finditer(raw):
        first = token[0][:1]
        if first in b"[{":
            depth += 1
            require(
                depth <= MAX_DEPTH, "Nothing imported. The file is nested too deeply"
            )
        elif first in b"]}":
            depth -= 1


def _repeated_path(document):
    """Name the first position with a repeated field, using known names only."""
    stack = [(document, "file")]
    while stack:
        value, where = stack.pop()
        if isinstance(value, Repeated):
            return where
        if isinstance(value, dict):
            for key, child in value.items():
                named = key in ("runs", "results", "findings", "rules")
                stack.append((child, key if named else where))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                nested = where in ("findings", "results", "runs", "rules")
                stack.append((child, f"{where}[{index}]" if nested else where))
    return "file"


def spoken(where):
    """A position for people, counted from one. Stored positions count from zero."""
    text = re.sub(
        r"(extension|finding|run|result|rule)s\[([0-9]+)\]",
        lambda match: f"{match[1]} {int(match[2]) + 1}",
        where,
    ).replace(".", ", ")
    return text[0].upper() + text[1:]


def parse(raw):
    require(raw.strip(), "Nothing imported. The file is empty")
    _depth(raw)
    ignored = Counter(
        unsupported_properties=0,
        external_property_files=0,
        embedded_contents=0,
        remote_uris=0,
        unresolved_rules=0,
    )
    repeated = False

    def build(pairs):
        nonlocal repeated
        record = dict(pairs)
        for key in COUNTED & record.keys():
            if key == "externalPropertyFileReferences":
                ignored["external_property_files"] += 1
            elif key in REMOTE_FIELDS:
                ignored["remote_uris"] += 1
            else:
                ignored["embedded_contents"] += 1
        if len(record) != len(pairs):
            repeated = True
            return Repeated(record)
        return record

    def reject(_):
        raise Denied(
            "Nothing imported. The file contains a number that is not valid JSON"
        )

    def integer(text):
        return int(text) if len(text) <= 15 else Unread(text)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Denied("Nothing imported. The file is not valid UTF-8") from None
    try:
        document = json.loads(
            text,
            object_pairs_hook=build,
            parse_int=integer,
            parse_float=Unread,
            parse_constant=reject,
        )
    except (ValueError, RecursionError):
        raise Denied("Nothing imported. The file is not valid JSON") from None
    if repeated:
        raise Denied(
            f"Nothing imported. {spoken(_repeated_path(document))}: repeated field name"
        )
    require(isinstance(document, dict), "Nothing imported. Expected a JSON object")
    return document, ignored


class Item:
    """Sanitize one input finding and remember which values redaction changed."""

    def __init__(self, where):
        self.where = where
        self.counts = Counter()

    def check(self, condition, reason):
        if not condition:
            raise Denied(f"Nothing imported. {spoken(self.where)}: {reason}")

    def text(self, value, name, *, required=True, limit=MAX_NAME, multiline=False):
        self.check(isinstance(value, str), f"{name} must be text")
        self.check(len(value) <= limit, f"{name} is longer than {limit} characters")
        result, counts = sanitize(value, multiline=multiline)
        self.check(result or not required, f"{name} must not be blank")
        self.counts.update(counts)
        return result, bool(counts)

    def known(self, record, name, fields=None, required=()):
        self.check(isinstance(record, dict), f"{name} must be an object")
        if fields is not None:
            self.check(record.keys() <= set(fields), f"{name} has an unknown field")
        for field in required:
            self.check(field in record, f"{name} needs {field}")
        return record

    def sequence(self, value, name, limit=MAX_LIST):
        self.check(isinstance(value, list), f"{name} must be a list")
        self.check(len(value) <= limit, f"{name} has more than {limit} entries")
        return value

    def reference(self, value, kind, digest=None):
        self.check(isinstance(value, str), "evidence reference must be text")
        malformed = not clean(value) or hidden(value)
        text, _ = self.text(value, "evidence reference", required=False)
        valid = digest is not None and re.fullmatch("[0-9a-fA-F]{64}", digest)
        return {
            "reference": text,
            "kind": kind,
            "sha256": digest.lower() if valid else None,
            "reference_malformed": malformed,
            "digest_malformed": digest is not None and not valid,
            "held": True,
        }


def _native(document):
    top = Item("file")
    top.known(
        document, "file", ("schema", "source", "findings"), ("source", "findings")
    )
    fields = ("name", "version", "prepared")
    source = top.known(document["source"], "source", fields, fields)
    name, unsure = top.text(source["name"], "source name")
    version, _ = top.text(source["version"], "source version")
    prepared = source["prepared"]
    top.check(
        isinstance(prepared, str)
        and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", prepared),
        "source prepared must be a date, YYYY-MM-DD",
    )
    try:
        date.fromisoformat(prepared)
    except ValueError:
        top.check(False, "source prepared must be a date, YYYY-MM-DD")
    entries = top.sequence(document["findings"], "findings", MAX_FINDINGS)
    required = (
        "source_id",
        "title",
        "category",
        "component",
        "severity",
        "description",
        "evidence",
        "remediation",
    )
    findings = []
    for index, entry in enumerate(entries):
        item = Item(f"findings[{index}]")
        item.known(entry, "finding", (*required, "claims"), required)
        source_id, unsure_id = item.text(entry["source_id"], "source_id")
        title, _ = item.text(entry["title"], "title")
        category, unsure_category = item.text(entry["category"], "category")
        component, unsure_component = item.text(entry["component"], "component")
        item.check(
            isinstance(entry["severity"], str) and entry["severity"] in SEVERITIES,
            "severity must be critical, high, medium, low or informational",
        )
        description, _ = item.text(
            entry["description"],
            "description",
            required=False,
            limit=MAX_TEXT,
            multiline=True,
        )
        remediation, _ = item.text(
            entry["remediation"],
            "remediation",
            required=False,
            limit=MAX_TEXT,
            multiline=True,
        )
        evidence = []
        for proof in item.sequence(entry["evidence"], "evidence"):
            item.known(
                proof,
                "evidence",
                ("reference", "kind", "sha256"),
                ("reference", "kind"),
            )
            kind, _ = item.text(proof["kind"], "evidence kind")
            digest = proof.get("sha256")
            item.check(
                digest is None or isinstance(digest, str) and len(digest) <= MAX_NAME,
                "evidence sha256 must be text",
            )
            evidence.append(item.reference(proof["reference"], kind, digest))
        claims = item.known(entry.get("claims", {}), "claims", CLAIMS)
        item.check(
            all(type(value) is bool for value in claims.values()),
            "claims must be true or false",
        )
        unsure_match = unsure or unsure_id or unsure_category or unsure_component
        findings.append(
            {
                "position": item.where,
                "run": 0,
                "source": name,
                "source_version": version,
                "source_id": source_id,
                "rule": None,
                "title": title,
                "category": category,
                "component": component,
                "location": None,
                "severity": entry["severity"],
                "description": description,
                "remediation": remediation,
                "evidence": evidence,
                "claims": {
                    key.replace("_", "-"): value
                    for key, value in sorted(claims.items())
                },
                "fingerprints": [],
                "partial_fingerprints": [],
                "rule_uncertain": unsure_match,
                "place_uncertain": False,
                "source_kind": None,
                "source_baseline": None,
                "redactions": dict(sorted(item.counts.items())),
            }
        )
    return findings, prepared, top.counts, [name]


def _extra(record, known, ignored):
    ignored["unsupported_properties"] += len(record.keys() - known - COUNTED)


def _message(item, record, name):
    if record is None:
        return ""
    item.known(record, name)
    return item.text(
        record.get("text", ""), name, required=False, limit=MAX_TEXT, multiline=True
    )[0]


def _rules(component, where, ignored):
    order = []
    item = Item(f"{where}.rules")
    listed = component.get("rules")
    for index, rule in enumerate(
        item.sequence([] if listed is None else listed, "rules", MAX_FINDINGS)
    ):
        entry = Item(f"{where}.rules[{index}]")
        entry.known(rule, "rule", required=("id",))
        _extra(
            rule,
            {"id", "name", "shortDescription", "help", "defaultConfiguration"},
            ignored,
        )
        entry.check(isinstance(rule["id"], str), "rule id must be text")
        default = entry.known(rule.get("defaultConfiguration", {}), "rule default")
        level = default.get("level", "warning")
        entry.check(
            isinstance(level, str) and level in LEVELS, "rule level is not supported"
        )
        name = rule.get("name", "")
        title = _message(entry, rule.get("shortDescription"), "rule description")
        order.append(
            {
                "id": rule["id"],
                "level": level,
                "title": clean(title)
                or entry.text(name, "rule name", required=False)[0],
                "help": _message(entry, rule.get("help"), "rule help"),
                "counts": entry.counts,
            }
        )
    return order


class Rules:
    """Look rules up in the tool component that a result points to."""

    def __init__(self, tool, where, ignored):
        self.ignored = ignored
        self.parts = [(tool["driver"], _rules(tool["driver"], where, ignored))]
        header = Item(where)
        listed = tool.get("extensions")
        extensions = header.sequence(
            [] if listed is None else listed, "extensions", MAX_FINDINGS
        )
        for index, extension in enumerate(extensions):
            header.known(extension, "tool extension")
            _extra(extension, {"name", "guid", "rules"}, ignored)
            place = f"{where}.extensions[{index}]"
            self.parts.append((extension, _rules(extension, place, ignored)))

    def _part(self, reference):
        """Return the rules of the referenced component, or None if it is not listed."""
        if reference is None:
            return self.parts[0][1]
        if not isinstance(reference, dict):
            return None
        index = reference.get("index", -1)
        if type(index) is int and 0 <= index < len(self.parts) - 1:
            found = [self.parts[index + 1]]
        elif index != -1:
            return None
        else:
            found = self.parts
        for name in ("guid", "name"):
            if name in reference:
                found = [part for part in found if part[0].get(name) == reference[name]]
        named = index != -1 or "guid" in reference or "name" in reference
        return found[0][1] if named and len(found) == 1 else None

    def find(self, result, pointer):
        """Return the rule ID and its metadata. Never borrow another rule's."""
        rule_id = result.get("ruleId")
        if rule_id is None:
            rule_id = pointer.get("id")
        reference = pointer.get("toolComponent")
        rules = self._part(reference)
        index = pointer.get("index", -1)
        if index == -1 and reference is None:
            index = result.get("ruleIndex", -1)
        found = None
        if rules is not None:
            if type(index) is int and 0 <= index < len(rules):
                found = rules[index]
            if rule_id is None:
                rule_id = found["id"] if found else None
            elif found is None or not self._names(found, rule_id):
                found = self._by_id(rules, rule_id)
        if found is None and (rules is None or rules or index != -1):
            self.ignored["unresolved_rules"] += 1
        return rule_id, found

    @staticmethod
    def _names(rule, rule_id):
        return isinstance(rule_id, str) and (
            rule["id"] == rule_id or rule_id.startswith(rule["id"] + "/")
        )

    @staticmethod
    def _by_id(rules, rule_id):
        """Several rules may share an ID. Use them only if they agree."""
        if not isinstance(rule_id, str):
            return None
        for name in (rule_id, rule_id.rpartition("/")[0]):
            same = [rule for rule in rules if rule["id"] == name]
            if same:
                kinds = {(rule["level"], rule["title"], rule["help"]) for rule in same}
                return same[0] if len(kinds) == 1 else None
        return None


def remote(uri):
    """True unless this can only be a path on the machine that made the report."""
    seen = "".join(fold(clean(uri)).split())
    for _ in range(3):
        if ACTIVE.match(seen) and not (
            LOCAL_FILE.match(seen) or FILE_LINE.fullmatch(seen)
        ):
            return True
        decoded = "".join(fold(clean(unquote(seen))).split())
        if decoded == seen:
            return False
        seen = decoded
    return True


def _location(item, record, ignored):
    """Return the artifact location, its evidence and any logical component."""
    item.known(record, "location")
    _extra(record, {"physicalLocation", "logicalLocations"}, ignored)
    logical = None
    for entry in item.sequence(record.get("logicalLocations", []), "logical locations"):
        item.known(entry, "logical location")
        _extra(entry, {"fullyQualifiedName"}, ignored)
        if logical is None and entry.get("fullyQualifiedName") is not None:
            logical = item.text(entry["fullyQualifiedName"], "logical location")
    physical = record.get("physicalLocation")
    if physical is None:
        return logical, None, None, False
    item.known(physical, "physical location")
    _extra(physical, {"artifactLocation", "region"}, ignored)
    artifact = item.known(physical.get("artifactLocation", {}), "artifact location")
    _extra(artifact, {"uri", "uriBaseId"}, ignored)
    region = item.known(physical.get("region", {}), "region")
    _extra(region, {"startLine", "startColumn"}, ignored)
    numbers = []
    for name in ("startLine", "startColumn"):
        if name in region:
            item.check(
                type(region[name]) is int and region[name] >= 1,
                f"{name} must be a positive whole number",
            )
            numbers.append(region[name])
        else:
            numbers.append(None)
    if "uri" not in artifact:
        return logical, None, None, False
    uri = artifact["uri"]
    item.check(isinstance(uri, str), "artifact uri must be text")
    item.check(
        len(uri) <= MAX_NAME, f"artifact uri is longer than {MAX_NAME} characters"
    )
    if remote(uri):
        ignored["remote_uris"] += 1
        proof = item.reference("", "location") | {
            "reference": "[remote-uri-omitted]",
            "reference_malformed": False,
            "held": False,
        }
        return logical, None, proof, True
    proof = item.reference(uri, "location")
    base, unsure = "", False
    if "uriBaseId" in artifact:
        base, unsure = item.text(artifact["uriBaseId"], "uriBaseId", required=False)
        if remote(base):
            ignored["remote_uris"] += 1
            base, unsure = "", True
    unsure = unsure or bool(redact(clean(uri))[1])
    uri = proof["reference"]
    shown = uri + "".join(f":{number}" for number in numbers if number is not None)
    proof["reference"] = shown if uri else ""
    if not uri:
        return logical, None, proof, unsure
    place = {
        "uri": uri,
        "base": base,
        "line": numbers[0],
        "column": numbers[1],
        "uncertain": unsure,
    }
    return logical, place, proof, unsure


def _fingerprints(item, result, field):
    record = item.known(result.get(field, {}), field)
    item.check(len(record) <= MAX_LIST, f"{field} has more than {MAX_LIST} entries")
    values = []
    for key, value in sorted(record.items()):
        name, first = item.text(key, f"{field} name")
        text, second = item.text(value, f"{field} value")
        values.append([name, text, not (first or second)])
    return values


def _sarif(document, ignored):
    top = Item("file")
    top.check(
        document.get("version") == "2.1.0", "only SARIF version 2.1.0 is supported"
    )
    top.known(document, "file", required=("runs",))
    _extra(document, {"$schema", "version", "runs"}, ignored)
    findings, shared, sources = [], Counter(), set()
    for number, run in enumerate(top.sequence(document["runs"], "runs", MAX_RUNS)):
        where = f"runs[{number}]"
        header = Item(where)
        header.known(run, "run", required=("tool",))
        _extra(run, {"tool", "results"}, ignored)
        tool = header.known(run["tool"], "tool", required=("driver",))
        _extra(tool, {"driver", "extensions"}, ignored)
        driver = header.known(tool["driver"], "tool driver", required=("name",))
        _extra(driver, {"name", "version", "semanticVersion", "rules"}, ignored)
        name, unsure_name = header.text(driver["name"], "tool name")
        version, _ = header.text(
            driver.get("version", driver.get("semanticVersion", "")),
            "tool version",
            required=False,
        )
        rules = Rules(tool, where, ignored)
        results = run.get("results")
        results = header.sequence(
            [] if results is None else results, "results", MAX_FINDINGS
        )
        header.check(
            len(findings) + len(results) <= MAX_FINDINGS,
            f"the file has more than {MAX_FINDINGS} results",
        )
        shared.update(header.counts)
        sources.add(name)
        for _, listed in rules.parts:
            for rule in listed:
                shared.update(rule["counts"])
        for index, result in enumerate(results):
            item = Item(f"{where}.results[{index}]")
            findings.append(
                _result(item, result, rules, ignored)
                | {
                    "position": item.where,
                    "run": number,
                    "source": name,
                    "source_version": version,
                    "redactions": dict(sorted(item.counts.items())),
                }
            )
            findings[-1]["rule_uncertain"] |= unsure_name
    return findings, None, shared, sorted(sources)


def _kept(value, free=False):
    """Copy without property bags and empty parts."""
    if isinstance(value, dict):
        found = {
            name: _kept(part, not free and name in MAPS)
            for name, part in value.items()
            if free or name != "properties"
        }
        return {name: part for name, part in found.items() if part not in ({}, [])}
    if isinstance(value, list):
        found = [_kept(part) for part in value]
        return found if any(part not in ({}, []) for part in found) else []
    return value


def _unnumbered(reference, names):
    """Drop positions in a list of this run if the entry is also named."""
    if not isinstance(reference, dict) or not reference.keys() & names:
        return reference
    return {k: v for k, v in reference.items() if k not in ("index", "parentIndex")}


def _detail(result, rule_id):
    """Sum up everything that may tell results without a location apart.

    Whatever is not known to be bookkeeping of one run counts, so an unexpected
    field makes two results suspected and never merges them. Fields that are
    stored, such as the level, follow their own rules. Only sanitized text is
    summed up. Returns None, or a digest and whether redaction changed anything.
    """
    left = {k: v for k, v in result.items() if k not in RESULT | IGNORED}
    message = result.get("message", {})
    left["message"] = {k: v for k, v in message.items() if k != "text"}
    rule = result.get("rule", {})
    rule = {k: v for k, v in rule.items() if k != "index" and (k, v) != ("id", rule_id)}
    if "toolComponent" in rule:
        rule["toolComponent"] = _unnumbered(rule["toolComponent"], {"name", "guid"})
    left["rule"] = rule
    left["locations"], component = [], None
    for entry in result.get("locations", []):
        entry = {k: v for k, v in entry.items() if k != "id"}
        physical = dict(entry.get("physicalLocation") or {})
        artifact = physical.get("artifactLocation", {})
        if "uri" in artifact and remote(artifact["uri"]):
            artifact = {k: v for k, v in artifact.items() if k != "uri"}
            entry["physicalLocation"] = physical | {"artifactLocation": artifact}
        names = []
        for name in entry.get("logicalLocations", []):
            full = name.get("fullyQualifiedName")
            if full is not None:
                name = _unnumbered(name, {"fullyQualifiedName"})
            if component is None and full is not None:
                component = full
                name = {k: v for k, v in name.items() if k != "fullyQualifiedName"}
            names.append(name)
        left["locations"].append(entry | {"logicalLocations": names})
    left = _kept(left)
    if not left:
        return None, False
    text = json.dumps(left, sort_keys=True, default=lambda value: value.text)
    parts = re.findall(r'"(?:[^"\\]|\\.)*+"|[^"]+', text)
    known = {}
    for part in set(parts):
        if part[0] == '"':
            known[part] = sanitize(json.loads(part), multiline=True)
    seen = [known[part][0] if part in known else part for part in parts]
    changed = any(counts for _, counts in known.values()) or bool(redact(text)[1])
    return digest(seen), changed


def _result(item, result, rules, ignored):
    item.known(result, "result")
    _extra(result, RESULT, ignored)
    pointer = item.known(result.get("rule", {}), "rule reference")
    _extra(pointer, {"id", "index", "toolComponent"}, ignored)
    rule_id, metadata = rules.find(result, pointer)
    unnamed = rule_id is None
    rule, unsure_rule = item.text(NO_RULE if unnamed else rule_id, "rule id")
    kind = result.get("kind")
    item.check(
        kind is None or isinstance(kind, str) and kind in KINDS, "kind is not supported"
    )
    level = result.get("level")
    if level is None:
        if kind not in (None, "fail"):
            level = "none"
        else:
            level = metadata["level"] if metadata else "warning"
    item.check(isinstance(level, str) and level in LEVELS, "level is not supported")
    baseline = result.get("baselineState")
    item.check(
        baseline is None or isinstance(baseline, str) and baseline in BASELINES,
        "baselineState is not supported",
    )
    claims = {}
    if baseline == "absent":
        claims["absent"] = True
    suppressions = result.get("suppressions")
    statuses = []
    for entry in item.sequence(
        [] if suppressions is None else suppressions, "suppressions"
    ):
        item.known(entry, "suppression")
        _extra(entry, {"status", "kind"}, ignored)
        status = entry.get("status", "accepted")
        item.check(
            isinstance(status, str)
            and status in ("accepted", "underReview", "rejected"),
            "suppression status is not supported",
        )
        statuses.append(status)
    if statuses and set(statuses) == {"accepted"}:
        claims["suppressed"] = True
    message = item.known(result.get("message", {}), "message")
    _extra(message, {"text"}, ignored)
    before = item.counts.total()
    description = _message(item, message, "message")
    unsure_message = item.counts.total() > before
    logical, place, evidence = None, None, []
    omitted = unsure = False
    for entry in item.sequence(result.get("locations", []), "locations"):
        found, where, proof, unsure_place = _location(item, entry, ignored)
        logical = logical or found
        place = place or where
        omitted = omitted or unsure_place and where is None
        if proof is not None:
            evidence.append(proof)
    component = logical[0] if logical else place["uri"] if place else None
    if place:
        unsure = unsure or place.pop("uncertain")
    detail, unsure_detail = None, False
    if place is None:
        detail, unsure_detail = _detail(result, rule_id)
    return {
        "source_id": None,
        "rule": rule,
        "title": (metadata["title"] if metadata else "") or rule,
        "category": rule,
        "component": component,
        "location": place,
        "severity": LEVELS[level],
        "description": description,
        "remediation": metadata["help"] if metadata else "",
        "evidence": evidence,
        "claims": claims,
        "fingerprints": _fingerprints(item, result, "fingerprints"),
        "partial_fingerprints": _fingerprints(item, result, "partialFingerprints"),
        "rule_uncertain": unsure_rule or unnamed,
        "place_uncertain": bool(
            unsure
            or (logical and logical[1])
            or (place is None and (omitted or unsure_message or unsure_detail))
        ),
        "detail": detail,
        "source_kind": kind,
        "source_baseline": baseline,
    }


def read(raw, expected="auto"):
    require(len(raw) <= MAX_BYTES, "Nothing imported. The file is larger than 5 MiB")
    document, ignored = parse(raw)
    if document.get("schema") == NATIVE:
        form = "blackscope"
    elif "runs" in document and "version" in document:
        form = "sarif"
    else:
        raise Denied(
            "Nothing imported. Expected SARIF 2.1.0 or the blackscope-findings/1 schema"
        )
    require(
        expected in ("auto", form),
        "Nothing imported. The file is not in the requested format",
    )
    if form == "sarif":
        findings, prepared, shared, sources = _sarif(document, ignored)
    else:
        for name in ignored:
            ignored[name] = 0
        findings, prepared, shared, sources = _native(document)
    counts = Counter(shared)
    for finding in findings:
        finding["format"] = form
        counts.update(finding["redactions"])
    return {
        "format": form,
        "file_sha256": sha256(raw).hexdigest(),
        "prepared": prepared,
        "sources": sources,
        "findings": findings,
        "ignored": dict(ignored),
        "redactions": dict(sorted(counts.items())),
    }
