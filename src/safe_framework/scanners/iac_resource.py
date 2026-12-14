"""Resource identity of infrastructure-as-code findings (SAFE 1.2.0 improvement cycle, R7 v1 finding T7).

IaC rules report a resource, container, service or build stage, but a finding's line moves whenever anything above it
changes. Keying IaC findings by line made remediation verification unable to tell "the same weakness moved" from
"another resource still has the same rule" (R7 v1: inconclusive results for fixed resources). This module derives a
deterministic, line-independent resource key from the file text:

* Terraform: ``<block type>.<label>.<label>`` of the top-level block containing the line (``resource``, ``data``,
  ``module``, ``provider``, ...);
* Kubernetes manifests: ``<kind>/<metadata.name>`` of the YAML document containing the line, plus
  ``/container:<name>`` when the line lies inside a container entry;
* Docker Compose: ``service:<name>`` when the line lies inside a service;
* Dockerfile: ``stage:<alias>`` or ``stage:<index>`` of the build stage containing the line.

The key is a best-effort textual derivation, never a parser of untrusted input beyond line scanning; when no key can be
derived the caller falls back to line identity. A resource key never makes a weakness disappear: remediation
verification still treats the same rule in a missing or renamed resource as unresolved.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_TF_BLOCK = re.compile(r'^([a-z_]+)((?:\s+"[^"]*")*)\s*\{')
_TF_LABEL = re.compile(r'"([^"]*)"')
_YAML_KEY = re.compile(r"^(\s*)(-\s+)?([A-Za-z0-9_.-]+)\s*:\s*(.*?)\s*$")
_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*\S+(?:\s+AS\s+(\S+))?", re.IGNORECASE)
MAX_RESOURCES = 2000


def iac_kind(path: str) -> str | None:
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if low.endswith(".tf"):
        return "terraform"
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name.endswith((".yml", ".yaml")):
        return "compose" if "compose" in name else "yaml"
    return None


def resource_key(path: str, text: str, line: int | None) -> str | None:
    """The key of the resource containing 1-based ``line`` of ``path``, or None."""
    if not line or line < 1:
        return None
    lines = text.splitlines()
    if line > len(lines):
        return None
    kind = iac_kind(path)
    if kind == "terraform":
        return _terraform(lines, line)
    if kind == "dockerfile":
        return _dockerfile(lines, line)
    if kind == "compose":
        return _compose(lines, line)
    if kind == "yaml":
        return _kubernetes(lines, line)
    return None


def resource_inventory(path: str, text: str) -> list[str]:
    """Every resource key of a file (for verifying that a resource still exists in a later version)."""
    kind = iac_kind(path)
    if kind is None:
        return []
    lines = text.splitlines()
    keys: set[str] = set()
    for n in range(1, len(lines) + 1):
        k = resource_key(path, text, n) if kind != "terraform" else None
        if kind == "terraform":
            m = _TF_BLOCK.match(lines[n - 1])
            if m:
                k = ".".join([m.group(1), *_TF_LABEL.findall(m.group(2))])
        if k:
            keys.add(k)
        if len(keys) >= MAX_RESOURCES:
            break
    return sorted(keys)


def _terraform(lines: list[str], line: int) -> str | None:
    depth = 0
    current: str | None = None
    for n, raw in enumerate(lines, 1):
        stripped = _strip_hcl_comment(raw)
        if depth == 0:
            m = _TF_BLOCK.match(stripped)
            current = ".".join([m.group(1), *_TF_LABEL.findall(m.group(2))]) if m else None
        depth += stripped.count("{") - stripped.count("}")
        if n == line:
            return current
        if depth <= 0:
            depth = 0
            current = None
    return None


def _strip_hcl_comment(s: str) -> str:
    out, quote = [], False
    for i, ch in enumerate(s):
        if ch == '"' and (i == 0 or s[i - 1] != "\\"):
            quote = not quote
        if not quote and (ch == "#" or s[i : i + 2] == "//"):
            break
        out.append(ch)
    return "".join(out)


def _dockerfile(lines: list[str], line: int) -> str | None:
    index, alias = -1, None
    for n, raw in enumerate(lines[:line], 1):
        m = _FROM.match(raw)
        if m:
            index += 1
            alias = m.group(1)
        if n == line:
            break
    if index < 0:
        return None
    return f"stage:{alias.lower()}" if alias else f"stage:{index}"


def _documents(lines: list[str]) -> Iterable[tuple[int, int]]:
    start = 0
    for n, raw in enumerate(lines):
        if raw.startswith("---"):
            yield start, n
            start = n + 1
    yield start, len(lines)


def _compose(lines: list[str], line: int) -> str | None:
    services_indent: int | None = None
    child_indent: int | None = None
    current: str | None = None
    for raw in lines[:line]:
        m = _YAML_KEY.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        indent = len(m.group(1))
        if m.group(3) == "services" and indent == 0:
            services_indent, child_indent, current = 0, None, None
            continue
        if services_indent is None:
            continue
        if indent <= services_indent:
            services_indent, current = None, None
            continue
        if child_indent is None:
            child_indent = indent
        if indent == child_indent and not m.group(2):
            current = m.group(3)
    return f"service:{current}" if current else None


def _kubernetes(lines: list[str], line: int) -> str | None:
    for start, end in _documents(lines):
        if not (start < line <= end):
            continue
        doc = lines[start:end]
        kind = name = None
        meta_indent: int | None = None
        for raw in doc:
            m = _YAML_KEY.match(raw)
            if not m:
                continue
            indent = len(m.group(1))
            if indent == 0 and m.group(3) == "kind":
                kind = m.group(4).strip("'\"")
            elif indent == 0 and m.group(3) == "metadata":
                meta_indent = 0
            elif indent == 0:
                meta_indent = None
            elif meta_indent == 0 and m.group(3) == "name" and name is None and not m.group(2):
                name = m.group(4).strip("'\"")
        if kind is None:
            return None
        key = f"{kind}/{name or '?'}"
        container = _container(doc, line - start)
        return f"{key}/container:{container}" if container else key
    return None


def _container(doc: list[str], rel_line: int) -> str | None:
    """Name of the container entry (under containers/initContainers/ephemeralContainers) containing the line."""
    list_key_indent: int | None = None
    item_start: int | None = None
    item_indent: int | None = None
    for i, raw in enumerate(doc[:rel_line]):
        m = _YAML_KEY.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        indent = len(m.group(1))
        if m.group(3) in ("containers", "initContainers", "ephemeralContainers") and not m.group(2):
            list_key_indent, item_start, item_indent = indent, None, None
            continue
        if list_key_indent is None:
            continue
        if indent < list_key_indent or (indent == list_key_indent and not m.group(2)):
            list_key_indent, item_start, item_indent = None, None, None
            continue
        if m.group(2) and (item_indent is None or indent == item_indent):  # "- key: value" starts a list item
            item_start, item_indent = i, indent
    if item_start is None or item_indent is None:
        return None
    for j, raw in enumerate(doc[item_start:]):
        m = _YAML_KEY.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        indent = len(m.group(1))
        if j > 0 and (indent < item_indent or (indent == item_indent and m.group(2))):
            break  # the next item, or the end of the list
        if m.group(3) == "name" and (indent == item_indent + 2 or (j == 0 and m.group(2))):
            return m.group(4).strip("'\"")
    return None
