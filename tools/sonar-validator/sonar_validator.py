"""
SonarQube XML Rule Validator -- Generic Utility

Replicates the exact evaluation logic from SonarQube's XPathCheck.java
so you can test XPath-based XML rules locally before deploying to SonarQube.

Source-verified against:
  - XPathCheck.java (sonar-xml plugin)
  - WildcardPattern.java (sonar-plugin-api)
  - XmlParser.java (sonar-analyzer-commons)
"""

import copy
import json
import logging
import os
import re
from dataclasses import dataclass, field, asdict
from functools import lru_cache
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from lxml import etree
import uvicorn

logger = logging.getLogger("sonar-validator")

KNOWN_FIXES: dict[str, str] = {
    "API_Discovery_hard_coded": "Replace hardcoded apiId value with ${apiId} property reference.",
    "Auto_Discovery_check": "Add an api-gateway:autodiscovery element with a property-referenced apiId.",
    "Azure_Key_Vault_Config_Check": "Add azure-key-vault-properties-provider:config to global.xml.",
    "APIKIT_Check": "Add an APIKit router (apikit:config) to the interface flow.",
    "Configuration_properties": "Use secure property placeholders ${prop} instead of hardcoded values.",
    "HTTPS_check": "Change HTTP Listener protocol from HTTP to HTTPS.",
    "Flow_naming_convention": "Rename flow to follow the naming convention: <project>-<purpose>.",
    "property_placeholder": "Use ${property.name} syntax for configurable values.",
    "error_handling": "Add an error handler with on-error-propagate or on-error-continue.",
    "secure_properties": "Move sensitive values to a secure properties file with encryption.",
}

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class RuleConfig:
    ruleKey: str
    repositoryKey: str = "xml"
    name: str = ""
    severity: str = "MAJOR"
    type: str = "CODE_SMELL"
    engine: str = "xpath"
    templateKey: str = ""
    expression: str = ""
    filePattern: str = ""
    message: str = ""
    quickFix: str = ""
    description: str = ""
    cleanCodeAttribute: str = ""
    impacts: list = field(default_factory=list)
    enabled: bool = True
    originalValues: dict = field(default_factory=dict)


_EDITABLE_FIELDS = ("name", "severity", "type", "expression", "filePattern", "message", "quickFix")

def _snapshot(rc: "RuleConfig") -> dict:
    return {f: getattr(rc, f) for f in _EDITABLE_FIELDS}

RULES: list[RuleConfig] = []
PROFILE_NAME: str = ""

MAX_XML_SIZE = int(os.environ.get("MAX_XML_SIZE", 5 * 1024 * 1024))  # 5 MB default
MAX_RULES_PER_REQUEST = int(os.environ.get("MAX_RULES_PER_REQUEST", 200))

APP_DIR = Path(__file__).parent
_WRITABLE_DIR = Path(os.environ.get("DATA_DIR", "/tmp" if os.environ.get("AWS_LAMBDA_FUNCTION_NAME") else str(APP_DIR)))
RULES_PATH = _WRITABLE_DIR / "rules.json"

# ---------------------------------------------------------------------------
# WildcardPattern -- port of WildcardPattern.java from sonar-plugin-api
# ---------------------------------------------------------------------------

_SPECIAL_CHARS = set("()[]^$.{}+|")
_pattern_cache: dict[str, re.Pattern] = {}


def _ant_to_regex(ant_pattern: str, sep: str = "/") -> re.Pattern:
    """Convert an Ant-style glob to a compiled regex.

    Exact port of WildcardPattern.toRegexp() from sonar-plugin-api:
      ? -> single non-separator char
      * -> zero or more non-separator chars (non-greedy)
      **/ -> zero or more directories (or empty)
      ** at end -> anything
    """
    key = ant_pattern + sep
    if key in _pattern_cache:
        return _pattern_cache[key]

    escaped_sep = re.escape(sep)
    sb = ["^"]
    i = 1 if (ant_pattern and ant_pattern[0] in ("/", "\\")) else 0

    while i < len(ant_pattern):
        ch = ant_pattern[i]
        if ch in _SPECIAL_CHARS:
            sb.append("\\")
            sb.append(ch)
        elif ch == "*":
            if i + 1 < len(ant_pattern) and ant_pattern[i + 1] == "*":
                if i + 2 < len(ant_pattern) and ant_pattern[i + 2] in ("/", "\\"):
                    sb.append(f"(?:.*{escaped_sep}|)")
                    i += 2
                else:
                    sb.append(".*")
                    i += 1
            else:
                sb.append(f"[^{escaped_sep}]*?")
        elif ch == "?":
            sb.append(f"[^{escaped_sep}]")
        elif ch in ("/", "\\"):
            sb.append(escaped_sep)
        else:
            sb.append(ch)
        i += 1

    sb.append("$")
    compiled = re.compile("".join(sb))
    _pattern_cache[key] = compiled
    return compiled


def wildcard_match(pattern: str, value: str) -> bool:
    """Match a value against an Ant-style pattern.

    Replicates WildcardPattern.match(): strips leading/trailing slashes.
    """
    value = value.strip("/")
    return bool(_ant_to_regex(pattern).match(value))


# ---------------------------------------------------------------------------
# Namespace detection -- port of XPathCheck.requiresNamespace()
# ---------------------------------------------------------------------------

def requires_namespace(expression: str) -> bool:
    """Determine if the XPath expression needs namespace-aware parsing.

    Exact port of XPathCheck.java requiresNamespace():
    split on '::' (axis separator), check each segment for ':' or 'namespace-uri'.
    """
    for sub_expr in expression.split("::"):
        if ":" in sub_expr or "namespace-uri" in sub_expr:
            return True
    return False


# ---------------------------------------------------------------------------
# Namespace resolver -- port of PrefixResolver inner class
# ---------------------------------------------------------------------------

def resolve_namespaces(root: etree._Element) -> dict[str, str]:
    """Build prefix->URI map from the XML document's root element.

    Mirrors PrefixResolver from XPathCheck.java which walks xmlns: attributes.
    lxml's root.nsmap provides equivalent data.
    Default namespace (None key) is excluded -- XPath 1.0 cannot address it by prefix.
    """
    ns_map: dict[str, str] = {}
    for prefix, uri in root.nsmap.items():
        if prefix is not None:
            ns_map[prefix] = uri
    ns_map["xml"] = "http://www.w3.org/XML/1998/namespace"
    return ns_map


# ---------------------------------------------------------------------------
# Namespace stripping -- simulate Java's setNamespaceAware(false)
# ---------------------------------------------------------------------------

def strip_namespaces(root: etree._Element) -> etree._Element:
    """Remove all namespace information from an element tree.

    lxml is always namespace-aware; this simulates Java DOM's
    DocumentBuilderFactory.setNamespaceAware(false) where element names
    are literal text without namespace URIs.
    """
    tree_copy = copy.deepcopy(root)
    for elem in tree_copy.iter():
        if isinstance(elem.tag, str):
            elem.tag = etree.QName(elem.tag).localname
        new_attrib = {}
        for attr_key, attr_val in elem.attrib.items():
            local = etree.QName(attr_key).localname
            new_attrib[local] = attr_val
        elem.attrib.clear()
        elem.attrib.update(new_attrib)
    etree.cleanup_namespaces(tree_copy)
    return tree_copy


# ---------------------------------------------------------------------------
# XPath evaluation engine
# ---------------------------------------------------------------------------

_FILE_LEVEL_SNIPPET = "(file-level)"


@dataclass
class Issue:
    line: Optional[int]
    snippet: str
    file_level: bool = False


@dataclass
class EvalResult:
    rule_key: str
    status: str          # "pass" | "fail" | "skipped" | "error" | "builtin"
    issues: list[Issue] = field(default_factory=list)
    log: list[str] = field(default_factory=list)


def _elem_snippet(elem: etree._Element, max_len: int = 120) -> str:
    """Get a short text representation of an element for display."""
    try:
        raw = etree.tostring(elem, encoding="unicode")
        first_line = raw.split("\n")[0].strip()
        if len(first_line) > max_len:
            return first_line[:max_len] + "..."
        return first_line
    except Exception:
        return str(elem.tag)


def evaluate_rule(
    xml_bytes: bytes,
    filepath: str,
    rule: RuleConfig,
) -> EvalResult:
    """Evaluate a single XPath rule against XML content.

    Replicates the exact flow of XPathCheck.scanFile():
    1. File pattern matching
    2. Namespace mode detection
    3. Document parsing (namespace-aware or stripped)
    4. Two-pass XPath evaluation (nodeset then boolean)
    """
    result = EvalResult(rule_key=rule.ruleKey, status="pass")

    # -- Built-in rules cannot be evaluated locally
    if rule.engine == "builtin":
        result.status = "builtin"
        result.log.append(f"Rule {rule.ruleKey} is a built-in SonarQube rule (no XPath expression). Cannot evaluate locally.")
        return result

    if not rule.expression:
        result.status = "skipped"
        result.log.append(f"Rule {rule.ruleKey} has no expression. Skipped.")
        return result

    # -- Step 1: file pattern matching
    if rule.filePattern:
        pattern = rule.filePattern.strip()
        if not wildcard_match(pattern, filepath):
            result.status = "skipped"
            result.log.append(f"File pattern '{pattern}' does not match '{filepath}'. Skipped.")
            return result
        result.log.append(f"File pattern '{pattern}' matches '{filepath}'.")
    else:
        result.log.append("No file pattern defined -- rule applies to all XML files.")

    # -- Step 2: parse XML (hardened against entity expansion & XXE)
    try:
        parser = etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            huge_tree=False,
            dtd_validation=False,
        )
        root = etree.fromstring(xml_bytes, parser=parser)
    except etree.XMLSyntaxError as e:
        result.status = "error"
        result.log.append(f"XML parse error: {e}")
        return result

    # -- Step 3: namespace mode detection
    ns_mode = requires_namespace(rule.expression)
    result.log.append(
        f"Expression {'requires' if ns_mode else 'does not require'} namespace-aware parsing."
    )

    # -- Step 4: prepare document and namespace map
    ns_map: dict[str, str] = {}
    if ns_mode:
        ns_map = resolve_namespaces(root)
        if ns_map:
            ns_detail = ", ".join(f"'{k}' -> {v}" for k, v in ns_map.items() if k != "xml")
            result.log.append(f"Resolved namespaces: {ns_detail}")
        eval_root = root
    else:
        eval_root = strip_namespaces(root)
        result.log.append("Stripped namespaces from document for namespace-unaware evaluation.")

    # -- Step 5: evaluate XPath
    expr = rule.expression.strip()
    try:
        xpath_result = eval_root.xpath(expr, namespaces=ns_map if ns_mode else {})
    except etree.XPathError as e:
        result.status = "error"
        result.log.append(f"XPath evaluation error: {e}")
        return result

    # -- Step 6: interpret result (nodeset vs boolean)
    if isinstance(xpath_result, list):
        if len(xpath_result) == 0:
            result.log.append("XPath returned empty nodeset. No issues.")
        else:
            result.status = "fail"
            result.log.append(f"XPath returned {len(xpath_result)} node(s).")
            for i, node in enumerate(xpath_result):
                if isinstance(node, etree._Element):
                    line = node.sourceline
                    snippet = _elem_snippet(node)
                    result.issues.append(Issue(line=line, snippet=snippet))
                    result.log.append(f"  Node {i+1}: Line {line} -- {snippet}")
                elif isinstance(node, etree._Attrib) or isinstance(node, str):
                    result.issues.append(Issue(line=None, snippet=str(node)))
                    result.log.append(f"  Node {i+1}: {node}")
                else:
                    result.issues.append(Issue(line=None, snippet=str(node)))
    elif isinstance(xpath_result, bool):
        if xpath_result:
            result.status = "fail"
            result.issues.append(Issue(line=None, snippet=_FILE_LEVEL_SNIPPET, file_level=True))
            result.log.append("XPath evaluated as BOOLEAN = True. File-level issue raised.")
        else:
            result.log.append("XPath evaluated as BOOLEAN = False. No issue.")
    elif isinstance(xpath_result, (int, float)):
        as_bool = bool(xpath_result)
        if as_bool:
            result.status = "fail"
            result.issues.append(Issue(line=None, snippet=_FILE_LEVEL_SNIPPET, file_level=True))
            result.log.append(f"XPath returned number {xpath_result} (truthy). File-level issue raised.")
        else:
            result.log.append(f"XPath returned number {xpath_result} (falsy). No issue.")
    elif isinstance(xpath_result, str):
        as_bool = bool(xpath_result)
        if as_bool:
            result.status = "fail"
            result.issues.append(Issue(line=None, snippet=_FILE_LEVEL_SNIPPET, file_level=True))
            result.log.append(f"XPath returned string '{xpath_result[:60]}' (truthy). File-level issue raised.")
        else:
            result.log.append("XPath returned empty string (falsy). No issue.")

    if result.status == "fail":
        result.log.append(f"ISSUE RAISED: {len(result.issues)} issue(s) -- {rule.message}")

    return result


# ---------------------------------------------------------------------------
# Quality Profile XML parser
# ---------------------------------------------------------------------------

def parse_quality_profile(xml_string: str) -> list[RuleConfig]:
    """Parse a SonarQube quality profile XML export into RuleConfig objects.

    Handles the <profile><rules><rule>... format with
    <parameters><parameter><key>/<value> for expression, message, filePattern.
    """
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, dtd_validation=False,
    )
    root = etree.fromstring(xml_string.encode("utf-8"), parser=parser)
    rules: list[RuleConfig] = []

    for rule_elem in root.findall(".//rule"):
        repo_key = _text(rule_elem, "repositoryKey", "xml")
        key = _text(rule_elem, "key", "")
        template_key = _text(rule_elem, "templateKey", "")

        params: dict[str, str] = {}
        for param_elem in rule_elem.findall(".//parameters/parameter"):
            p_key = _text(param_elem, "key", "")
            p_val = _text(param_elem, "value", "")
            if p_key:
                params[p_key] = p_val

        impacts = []
        for impact_elem in rule_elem.findall(".//impacts/impact"):
            sq = _text(impact_elem, "softwareQuality", "")
            sev = _text(impact_elem, "severity", "")
            if sq:
                impacts.append({"softwareQuality": sq, "severity": sev})

        engine = "xpath" if template_key == "XPathCheck" else "builtin"

        quick_fix = ""
        for fix_key, fix_text in KNOWN_FIXES.items():
            if fix_key.lower() in key.lower():
                quick_fix = fix_text
                break

        rc = RuleConfig(
            ruleKey=f"{repo_key}:{key}",
            repositoryKey=repo_key,
            name=_text(rule_elem, "name", key),
            severity=_text(rule_elem, "priority", "MAJOR"),
            type=_text(rule_elem, "type", "CODE_SMELL"),
            engine=engine,
            templateKey=template_key,
            expression=params.get("expression", ""),
            filePattern=params.get("filePattern", ""),
            message=params.get("message", ""),
            quickFix=quick_fix,
            description=_text(rule_elem, "description", ""),
            cleanCodeAttribute=_text(rule_elem, "cleanCodeAttribute", ""),
            impacts=impacts,
            enabled=True,
        )
        rc.originalValues = _snapshot(rc)
        rules.append(rc)

    return rules


def _text(parent: etree._Element, tag: str, default: str = "") -> str:
    el = parent.find(tag)
    if el is not None and el.text:
        return el.text.strip()
    return default


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

def save_rules() -> None:
    RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(RULES_PATH, "w", encoding="utf-8") as f:
        json.dump({"profileName": PROFILE_NAME, "rules": [asdict(r) for r in RULES]}, f, indent=2, ensure_ascii=False)
    logger.info("Saved %d rules to %s", len(RULES), RULES_PATH)


def load_rules() -> None:
    global RULES, PROFILE_NAME
    for candidate in (RULES_PATH, APP_DIR / "rules.json"):
        if candidate.exists():
            with open(candidate, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                RULES = [RuleConfig(**d) for d in data]
            elif isinstance(data, dict):
                PROFILE_NAME = data.get("profileName", "")
                RULES = [RuleConfig(**d) for d in data.get("rules", [])]
            logger.info("Loaded %d rules from %s", len(RULES), candidate)
            return


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(application: FastAPI):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    load_rules()
    logger.info("Data dir: %s (writable=%s)", _WRITABLE_DIR, os.access(_WRITABLE_DIR, os.W_OK))
    yield


app = FastAPI(title="SonarQube XML Rule Validator", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@lru_cache(maxsize=1)
def _read_index_html() -> str:
    return (APP_DIR / "index.html").read_text(encoding="utf-8")


@app.get("/health")
async def health():
    return {"status": "healthy", "rules_loaded": len(RULES)}


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    return _read_index_html()


@app.get("/api/rules")
async def get_rules():
    return {"profileName": PROFILE_NAME, "rules": [asdict(r) for r in RULES]}


@app.post("/api/rules")
async def add_rule(request: Request):
    body = await request.json()
    rc = RuleConfig(**body)
    RULES.append(rc)
    save_rules()
    return {"status": "added", "ruleKey": rc.ruleKey}


@app.put("/api/rules")
async def update_rule(request: Request):
    body = await request.json()
    key = body.get("ruleKey", "")
    for r in RULES:
        if r.ruleKey == key:
            for field_name in (
                "expression", "filePattern", "message", "quickFix", "name",
                "severity", "type", "enabled", "description",
            ):
                if field_name in body:
                    setattr(r, field_name, body[field_name])
            save_rules()
            return {"status": "updated", "ruleKey": key}
    return JSONResponse({"error": f"Rule {key} not found"}, status_code=404)


@app.delete("/api/rules/{key:path}")
async def delete_rule(key: str):
    global RULES
    before = len(RULES)
    RULES = [r for r in RULES if r.ruleKey != key]
    if len(RULES) < before:
        save_rules()
        return {"status": "deleted", "ruleKey": key}
    return JSONResponse({"error": f"Rule {key} not found"}, status_code=404)


@app.delete("/api/profile")
async def clear_profile():
    global RULES, PROFILE_NAME
    RULES = []
    PROFILE_NAME = ""
    save_rules()
    return {"status": "cleared"}


@app.post("/api/restore-rules")
async def restore_rules(request: Request):
    """Restore rules from JSON payload or reload the bundled rules.json."""
    global RULES, PROFILE_NAME
    body = await request.json() if (await request.body()) else {}

    if body and "rules" in body:
        PROFILE_NAME = body.get("profileName", PROFILE_NAME)
        RULES = [RuleConfig(**r) for r in body["rules"]]
    else:
        bundled = APP_DIR / "rules.json"
        if not bundled.exists():
            return JSONResponse({"error": "No bundled rules.json found"}, status_code=404)
        with open(bundled, "r", encoding="utf-8") as f:
            data = json.load(f)
        PROFILE_NAME = data.get("profileName", "")
        RULES = [RuleConfig(**r) for r in data.get("rules", [])]

    save_rules()
    return {
        "status": "restored",
        "total": len(RULES),
        "profileName": PROFILE_NAME,
    }


@app.post("/api/import-profile")
async def import_profile(request: Request):
    global PROFILE_NAME
    body = await request.json()
    xml_string = body.get("xml", "")
    profile_name = body.get("profileName", "")
    if not xml_string:
        return JSONResponse({"error": "No XML provided"}, status_code=400)

    try:
        new_rules = parse_quality_profile(xml_string)
    except Exception as e:
        return JSONResponse({"error": f"Failed to parse profile: {e}"}, status_code=400)

    if profile_name:
        PROFILE_NAME = profile_name

    existing_keys = {r.ruleKey for r in RULES}
    added = 0
    updated = 0
    for nr in new_rules:
        if nr.ruleKey in existing_keys:
            for r in RULES:
                if r.ruleKey == nr.ruleKey:
                    r.expression = nr.expression or r.expression
                    r.filePattern = nr.filePattern or r.filePattern
                    r.message = nr.message or r.message
                    r.name = nr.name or r.name
                    r.severity = nr.severity
                    r.type = nr.type
                    r.engine = nr.engine
                    r.templateKey = nr.templateKey
                    r.description = nr.description or r.description
                    r.cleanCodeAttribute = nr.cleanCodeAttribute or r.cleanCodeAttribute
                    r.impacts = nr.impacts or r.impacts
                    r.originalValues = nr.originalValues
                    break
            updated += 1
        else:
            RULES.append(nr)
            existing_keys.add(nr.ruleKey)
            added += 1

    save_rules()
    return {
        "status": "imported",
        "added": added,
        "updated": updated,
        "total": len(RULES),
        "profileName": PROFILE_NAME,
        "rules": [asdict(r) for r in RULES],
    }


_MULESOFT_CORE_NS = "http://www.mulesoft.org/schema/mule/core"
_VALID_ROOT_ELEMENTS = {"mule", "project"}


def _validate_xml(xml_bytes: bytes) -> dict:
    """Parse XML and perform structural validation.

    Returns a dict with keys: valid (bool), error (str|None), warnings (list[str]).
    """
    warnings: list[str] = []
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        huge_tree=False,
        dtd_validation=False,
    )
    try:
        root = etree.fromstring(xml_bytes, parser=parser)
    except etree.XMLSyntaxError as e:
        return {"valid": False, "error": f"Malformed XML: {e}", "warnings": []}

    local_name = etree.QName(root.tag).localname
    namespace = etree.QName(root.tag).namespace

    if local_name not in _VALID_ROOT_ELEMENTS:
        warnings.append(
            f"XML does not appear to be a MuleSoft configuration file "
            f"(root element: <{local_name}>). Rule results may not be meaningful."
        )
    elif local_name == "mule":
        if namespace and namespace != _MULESOFT_CORE_NS:
            warnings.append(
                f"Root <mule> element uses unexpected namespace '{namespace}'. "
                f"Expected '{_MULESOFT_CORE_NS}'."
            )
        elif not namespace:
            all_ns = set(root.nsmap.values()) if root.nsmap else set()
            if _MULESOFT_CORE_NS not in all_ns:
                warnings.append(
                    f"MuleSoft core namespace '{_MULESOFT_CORE_NS}' not found in document. "
                    f"This may not be a valid MuleSoft configuration."
                )

    return {"valid": True, "error": None, "warnings": warnings}


@app.post("/api/analyze")
async def analyze(request: Request):
    body = await request.json()
    xml_content = body.get("xml", "")
    filepath = body.get("filepath", "file.xml")
    rule_keys = body.get("ruleKeys", None)

    if not xml_content:
        return JSONResponse({"error": "No XML content provided"}, status_code=400)

    xml_bytes = xml_content.encode("utf-8")

    if len(xml_bytes) > MAX_XML_SIZE:
        return JSONResponse(
            {"error": f"XML content exceeds maximum allowed size ({MAX_XML_SIZE} bytes)"},
            status_code=413,
        )

    validation = _validate_xml(xml_bytes)
    if not validation["valid"]:
        return JSONResponse(
            {"error": validation["error"], "validation": validation},
            status_code=400,
        )

    results = []
    summary = {"total": 0, "applicable": 0, "passed": 0, "failed": 0, "skipped": 0, "errors": 0, "builtin": 0}
    evaluated_count = 0

    for rule in RULES:
        if not rule.enabled:
            continue
        if rule_keys and rule.ruleKey not in rule_keys:
            continue

        if evaluated_count >= MAX_RULES_PER_REQUEST:
            summary["skipped"] += 1
            continue

        evaluated_count += 1
        summary["total"] += 1
        er = evaluate_rule(xml_bytes, filepath, rule)

        if er.status == "fail":
            summary["failed"] += 1
            summary["applicable"] += 1
        elif er.status == "pass":
            summary["passed"] += 1
            summary["applicable"] += 1
        elif er.status == "skipped":
            summary["skipped"] += 1
        elif er.status == "error":
            summary["errors"] += 1
            summary["applicable"] += 1
        elif er.status == "builtin":
            summary["builtin"] += 1

        results.append({
            "ruleKey": er.rule_key,
            "status": er.status,
            "issues": [{"line": iss.line, "snippet": iss.snippet, "fileLevel": iss.file_level} for iss in er.issues],
            "log": er.log,
            "severity": rule.severity,
            "type": rule.type,
            "message": rule.message,
            "quickFix": rule.quickFix,
            "filePattern": rule.filePattern,
            "name": rule.name,
        })

    return {"results": results, "summary": summary, "validation": validation}


@app.post("/api/test-expression")
async def test_expression(request: Request):
    body = await request.json()
    xml_content = body.get("xml", "")
    expression = body.get("expression", "")

    if not xml_content or not expression:
        return JSONResponse({"error": "xml and expression are required"}, status_code=400)

    xml_bytes = xml_content.encode("utf-8")

    validation = _validate_xml(xml_bytes)
    if not validation["valid"]:
        return JSONResponse(
            {"error": validation["error"], "validation": validation},
            status_code=400,
        )

    temp_rule = RuleConfig(
        ruleKey="__test__",
        expression=expression,
        message="Test expression",
    )
    er = evaluate_rule(xml_bytes, "test.xml", temp_rule)
    return {
        "status": er.status,
        "issues": [{"line": iss.line, "snippet": iss.snippet, "fileLevel": iss.file_level} for iss in er.issues],
        "log": er.log,
        "validation": validation,
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _is_cloud():
    cloud_vars = (
        "AWS_LAMBDA_FUNCTION_NAME", "AWS_EXECUTION_ENV",
        "ECS_CONTAINER_METADATA_URI", "RAILWAY_ENVIRONMENT",
    )
    return any(os.environ.get(v) for v in cloud_vars)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"Starting SonarQube XML Rule Validator on http://localhost:{port}")
    if not _is_cloud():
        import webbrowser
        webbrowser.open(f"http://localhost:{port}")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
