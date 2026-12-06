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
if "openapi" not in data:
    errors.append("missing openapi version field")
if "info" not in data:
    errors.append("missing info section")
if "paths" not in data:
    errors.append("missing paths section")
if "components" not in data:
    errors.append("missing components section")
else:
    if "securitySchemes" not in data["components"]:
        errors.append("missing securitySchemes in components")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)

print("OpenAPI spec is valid YAML")
print(f"Title: {data['info'].get('title')}")
print(f"Version: {data['info'].get('version')}")
print(f"Paths: {len(data['paths'])}")
print("All required OpenAPI sections present")
