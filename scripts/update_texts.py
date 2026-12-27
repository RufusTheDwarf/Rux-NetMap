"""List the texts of the program that need a translation, and keep the catalogues in step with the code.

    python scripts/update_texts.py            report the missing and the obsolete entries
    python scripts/update_texts.py --write    remove the obsolete entries, add the missing ones with an empty value

The English text is the key. Only literals are collected, so a text built at run time is reported as an error.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "ruxnetmap"
# Functions whose arguments at these positions are texts for the operator.
CALLS = {"_": (0,), "N_": (0,), "say": (0,), "Message": (0,), "plural": (1, 2), "note": (1,), "gettext": (0,)}
# Exceptions that carry a message meant for the operator.
ERRORS = {"RuxError", "ScopeError", "ConsentError", "TargetDenied", "StopScan", "ToolError", "ImportRejected",
          "StorageError", "QueryError", "PolicyError"}
FIELDS = re.compile(r"\{(\w+)[^{}]*\}")


def literal(node: ast.AST) -> list[str]:
    """The texts of an expression: a literal, or a choice between literals."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return literal(node.body) + literal(node.orelse)
    if isinstance(node, ast.BoolOp):
        return [text for value in node.values for text in literal(value)]
    if isinstance(node, ast.Call) and _name(node.func) in ("N_", "_"):
        return literal(node.args[0]) if node.args else []
    return []


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        if node.attr == "of" and isinstance(node.value, ast.Name) and node.value.id == "Message":
            return "Message"
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def collect(path: Path) -> Iterator[tuple[int, str]]:
    tree = ast.parse(path.read_text("utf-8"))
    errors = ERRORS | {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                       and any(_name(b) in ERRORS for b in n.bases)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _name(node.func)
            positions = CALLS.get(name, (0,) if name in errors else ())
            # `note` is also the name of ordinary methods: only a text with a key before it counts.
            for position in positions:
                if position < len(node.args):
                    for text in literal(node.args[position]):
                        if text.strip():
                            yield node.lineno, text
        elif isinstance(node, ast.FunctionDef) and node.name == "label":
            # Labels of closed lists are returned as plain texts and translated when they are displayed.
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Constant)
                    and isinstance(inner.value, str)
                    and re.search(r"[A-Z]", inner.value)
                ):
                    yield inner.lineno, inner.value


def texts() -> dict[str, list[str]]:
    """Every text with the places that use it."""
    found: dict[str, list[str]] = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        for line, text in collect(path):
            found.setdefault(text, []).append(f"{path.relative_to(PACKAGE)}:{line}")
    for name in ("intel/rules.toml",):
        import tomllib
        for rule in tomllib.loads((PACKAGE / name).read_text("utf-8")).get("rule", ()):
            found.setdefault(rule["why"], []).append(name)
    return found


def problems(texts: dict[str, list[str]], catalogue: dict[str, str]) -> list[str]:
    """Translations that would display a wrong or an incomplete sentence."""
    out = []
    for text, translation in catalogue.items():
        if not translation:
            out.append(f"empty: {text!r}")
        elif set(FIELDS.findall(text)) != set(FIELDS.findall(translation)):
            out.append(f"different values: {text!r}")
        elif text.endswith(".") != translation.endswith("."):
            out.append(f"different full stop: {text!r}")
        elif re.search("[\u2013\u2014]", translation):
            out.append(f"dash: {text!r}")
    out += [
        f"missing: {text!r} ({', '.join(places[:2])})" for text, places in texts.items() if text not in catalogue
    ]
    out += [f"obsolete: {text!r}" for text in catalogue if text not in texts]
    return out


def main() -> int:
    reader = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    reader.add_argument("--write", action="store_true")
    options = reader.parse_args()
    known = texts()
    print(f"{len(known)} texts, {sum(len(t.split()) for t in known)} words")
    failed = False
    for path in sorted((PACKAGE / "locale").glob("*.json")) or [PACKAGE / "locale" / "fr.json"]:
        catalogue = json.loads(path.read_text("utf-8")) if path.exists() else {}
        found = problems(known, catalogue)
        failed = failed or bool(found)
        print(f"{path.name}: {len(catalogue)} translations, {len(found)} problems")
        for problem in found[:40]:
            print(f"  {problem}")
        if options.write:
            merged = {text: catalogue.get(text, "") for text in sorted(known)}
            path.write_text(json.dumps(merged, ensure_ascii=False, indent=1) + "\n", "utf-8")
    return int(failed and not options.write)


if __name__ == "__main__":
    sys.exit(main())
