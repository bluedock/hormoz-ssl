#!/usr/bin/env python3
"""Validate the OpenAPI document embedded in internal/api/openapi.go."""

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("PyYAML is required: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

spec_path = Path("internal/api/openapi.go")
if not spec_path.is_file():
    print(f"ERROR: {spec_path} not found", file=sys.stderr)
    sys.exit(1)

content = spec_path.read_text(encoding="utf-8")
match = re.search(r"openAPIYAML\s*=\s*`([^`]+)`", content, re.DOTALL)
if not match:
    print("ERROR: could not find openAPIYAML in openapi.go", file=sys.stderr)
    sys.exit(1)

try:
    data = yaml.safe_load(match.group(1))
except yaml.YAMLError as exc:
    print(f"ERROR: invalid OpenAPI YAML: {exc}", file=sys.stderr)
    sys.exit(1)

errors = []
if not isinstance(data, dict):
    print("ERROR: the document is not a mapping", file=sys.stderr)
    sys.exit(1)

version = data.get("openapi")
if not isinstance(version, str) or not re.match(r"^3\.\d+\.\d+$", version):
    errors.append("openapi must be a 3.x version string")
info = data.get("info")
if not isinstance(info, dict) or not info.get("title") or not info.get("version"):
    errors.append("info must contain title and version")
paths = data.get("paths")
if not isinstance(paths, dict) or not paths:
    errors.append("paths must be a non-empty mapping")
components = data.get("components")
if not isinstance(components, dict):
    errors.append("components must be a mapping")
else:
    schemes = components.get("securitySchemes")
    if not isinstance(schemes, dict) or not schemes:
        errors.append("components.securitySchemes must be a non-empty mapping")

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
if isinstance(paths, dict):
    for path, item in paths.items():
        if not path.startswith("/"):
            errors.append(f"path {path!r} does not start with /")
        if not isinstance(item, dict):
            errors.append(f"path {path!r} is not a mapping")
            continue
        methods = HTTP_METHODS.intersection(item)
        if not methods:
            errors.append(f"path {path!r} has no HTTP operation")
        for method in methods:
            op = item[method]
            if not isinstance(op, dict):
                errors.append(f"{method} {path} is not a mapping")
                continue
            if not op.get("responses"):
                errors.append(f"{method} {path} has no responses")
            for param in op.get("parameters", []):
                if not isinstance(param, dict) or "name" not in param or "in" not in param:
                    errors.append(f"{method} {path} has an invalid parameter")
            for code in op.get("responses", {}):
                if code != "default" and not re.match(r"^[1-5]\d\d$", str(code)):
                    errors.append(f"{method} {path} has an invalid response code {code!r}")
            refs = re.findall(r'"\$ref":\s*"([^"]+)"', str(op))
            for ref in refs:
                if not ref.startswith("#/components/"):
                    errors.append(f"{method} {path} has an unknown reference {ref!r}")

if isinstance(components, dict):
    schemas = components.get("schemas", {})
    if not isinstance(schemas, dict):
        errors.append("components.schemas must be a mapping")
    else:
        for name, schema in schemas.items():
            if not isinstance(schema, dict):
                errors.append(f"schema {name!r} is not a mapping")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)

print("OpenAPI specification is valid")
print(f"Version: {version}")
print(f"Title: {info['title']}")
print(f"Paths: {len(paths)}")
