"""List every data path of the audited sections of Cisco-IOS-XE-native, using pyang.

The auditor checks its rule and baseline paths against this list, so a typo in a rule
fails the tests instead of silently passing. Regenerate it when the model changes:

    pip install pyang
    python tools/yang_paths.py --yang-dir <folder with the 17.18.1 .yang files>

Get the .yang files from
https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17181 (the native module,
its submodules, the augmenting modules and their imports, plus ietf-inet-types).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from netconf_client import AUDIT_SECTIONS  # noqa: E402

OUT = ROOT / "yang" / "cisco-xe-17181-native-paths.txt"
SOURCE = "https://github.com/YangModels/yang/tree/main/vendor/cisco/xe/17181"
DATA_NODES = ("container", "list", "leaf", "leaf-list")


def walk(node, prefix: str, out: list[str]) -> None:
    """Collect slash paths. Choice and case nodes are not in the XML, so we skip them."""
    for child in getattr(node, "i_children", None) or []:
        if child.keyword in DATA_NODES:
            path = f"{prefix}/{child.arg}" if prefix else child.arg
            out.append(path)
            walk(child, path, out)
        elif child.keyword in ("choice", "case"):
            walk(child, prefix, out)


def native_paths(yang_dir: Path) -> list[str]:
    from pyang import context, repository

    ctx = context.Context(repository.FileRepository(str(yang_dir)))
    modules = []
    for file in sorted(yang_dir.glob("*.yang")):
        modules.append(ctx.add_module(str(file), file.read_text(encoding="utf-8")))
    ctx.validate()
    fatal = [e for e in ctx.errors if e[1] in ("MODULE_NOT_FOUND", "SYNTAX_ERROR")]
    if fatal:
        raise SystemExit(f"pyang could not load the modules: {fatal[:3]}")
    native = next(
        c
        for m in modules
        if m and m.arg == "Cisco-IOS-XE-native"
        for c in m.i_children
        if c.arg == "native"
    )
    paths: list[str] = []
    walk(native, "", paths)
    keep = tuple(AUDIT_SECTIONS)
    return sorted({p for p in paths if p.split("/")[0] in keep})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--yang-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    paths = native_paths(args.yang_dir)
    header = [
        "# Data paths under <native> for the audited sections, from Cisco-IOS-XE-native",
        f"# revision 2025-07-01 (IOS XE 17.18.1). Source: {SOURCE}",
        f"# Sections: {', '.join(AUDIT_SECTIONS)}",
        "# Regenerate: python tools/yang_paths.py --yang-dir <folder with the .yang files>",
    ]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(header + paths) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(paths)} paths to {args.out}")


if __name__ == "__main__":
    main()
