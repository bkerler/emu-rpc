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


class TestStaticQuality(unittest.TestCase):
    def test_core_files_do_not_use_mutable_literal_defaults(self):
        violations = []
        mutable_nodes = (ast.List, ast.Dict, ast.Set)

        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defaults = list(node.args.defaults) + list(node.args.kw_defaults)
                    for default in defaults:
                        if isinstance(default, mutable_nodes):
                            violations.append(
                                f"{path.relative_to(ROOT)}:{node.lineno} {node.name}"
                            )

        self.assertEqual(
            [], violations, "Mutable defaults found:\n" + "\n".join(violations)
        )

    def test_core_files_do_not_use_bare_except(self):
        violations = []

        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")

        self.assertEqual(
            [], violations, "Bare except handlers found:\n" + "\n".join(violations)
        )

    def test_core_files_do_not_use_assert_false(self):
        violations = []

        for path in SOURCE_FILES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Assert)
                    and isinstance(node.test, ast.Constant)
                    and node.test.value is False
                ):
                    violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")

        self.assertEqual(
            [], violations, "assert False found:\n" + "\n".join(violations)
        )
