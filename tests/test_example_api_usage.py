import ast
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = sorted((ROOT / "examples").rglob("*.py"))


class TestExampleApiUsage(unittest.TestCase):
    @unittest.skipUnless(
        importlib.util.find_spec("Cryptodome"), "requires pycryptodomex"
    )
    def test_goya_runs_with_its_bundled_preloader(self):
        script = ROOT / "examples" / "preloader_goya.py"
        with TemporaryDirectory() as workdir:
            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=15,
            )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("emulation completed successfully", result.stdout)

    def test_ai_rpc_workflow_example_runs_cleanly(self):
        script = ROOT / "examples" / "ai_rpc_workflow.py"
        with TemporaryDirectory() as workdir:
            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=15,
            )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("Python demo OK", result.stdout)
        self.assertIn("RPC multi-context demo OK", result.stdout)

    def test_all_examples_parse_without_syntax_errors_or_wildcard_emulator_imports(self):
        violations = []
        for path in EXAMPLES:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.module == "emulator"
                    and any(alias.name == "*" for alias in node.names)
                ):
                    violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual([], violations)

    def test_examples_do_not_hardcode_repo_bootstrap_paths(self):
        violations = []
        for path in EXAMPLES:
            text = path.read_text()
            if 'sys.path.append("/home/bjk/Projects/idaemu/")' in text:
                violations.append(f"{path.relative_to(ROOT)}")
        self.assertEqual([], violations)

    def test_examples_bootstrap_repo_root_before_local_imports(self):
        violations = []
        for path in EXAMPLES:
            text = path.read_text()
            if (
                "from emulator import" in text
                or "from Library" in text
                or "from emu_rpc import" in text
            ):
                if (
                    "Path(__file__).resolve()" not in text
                    and "IDA_EMU_PATH" not in text
                ):
                    violations.append(f"{path.relative_to(ROOT)}")
        self.assertEqual([], violations)

    def test_examples_do_not_use_legacy_emu_constructor_form(self):
        violations = []
        for path in EXAMPLES:
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "Emu"
                    and node.args
                ):
                    first_arg = node.args[0]
                    if not (
                        isinstance(first_arg, ast.Constant)
                        and isinstance(first_arg.value, str)
                    ):
                        violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual([], violations)

    def test_examples_do_not_use_stale_break_n_read_keyword(self):
        violations = []
        for path in EXAMPLES:
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "break_n_read"
                ):
                    for keyword in node.keywords:
                        if keyword.arg == "from_address":
                            violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual([], violations)

    def test_examples_use_trace_options_constants(self):
        violations = []
        for path in EXAMPLES:
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    if (
                        isinstance(func, ast.Attribute)
                        and func.attr == "setTrace"
                        and node.args
                    ):
                        first_arg = node.args[0]
                        if isinstance(first_arg, ast.Name) and first_arg.id.startswith(
                            "TRACE_"
                        ):
                            violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual([], violations)
