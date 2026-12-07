import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILES = (
    ROOT / "emulator.py",
    ROOT / "Library" / "architecture.py",
    ROOT / "Library" / "memory.py",
    ROOT / "Library" / "utils.py",
    ROOT / "Library" / "arm.py",
    ROOT / "Library" / "aarch64.py",
    ROOT / "Library" / "mips.py",
    ROOT / "Library" / "x86.py",
    ROOT / "Library" / "elf.py",
    ROOT / "Library" / "mmio.py",
    ROOT / "Library" / "registers.py",
    ROOT / "Library" / "sysregs.py",
)


def iter_documented_nodes(tree):
    """Yield module functions and class members that should carry docstrings."""

    def visit_class(node, prefix):
        qualified_name = f"{prefix}.{node.name}" if prefix else node.name
        yield qualified_name, node
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield f"{qualified_name}.{child.name}", child
            elif isinstance(child, ast.ClassDef):
                yield from visit_class(child, qualified_name)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, node
        elif isinstance(node, ast.ClassDef):
            yield from visit_class(node, "")


class TestCoreDocstrings(unittest.TestCase):
    def test_core_files_have_docstrings_with_usage_sections(self):
        missing = []
        missing_usage = []

        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for qualified_name, node in iter_documented_nodes(tree):
                docstring = ast.get_docstring(node)
                if docstring is None:
                    missing.append(
                        f"{path.relative_to(ROOT)}:{node.lineno} {qualified_name}"
                    )
                elif (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and "Usage:" not in docstring
                ):
                    missing_usage.append(
                        f"{path.relative_to(ROOT)}:{node.lineno} {qualified_name}"
                    )

        self.assertEqual([], missing, "Missing docstrings:\n" + "\n".join(missing))
        self.assertEqual(
            [], missing_usage, "Missing Usage sections:\n" + "\n".join(missing_usage)
        )
