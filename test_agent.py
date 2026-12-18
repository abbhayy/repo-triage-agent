import json
import tempfile
import unittest
from pathlib import Path
from agent import RepoTools, OfflinePlanner, run_agent, MAX_READ_BYTES

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "README.md").write_text("# Demo")
        (self.root / "main.py").write_text("print('hello')")
        (self.root / ".env").write_text("SECRET=value")
        (self.root / "tests").mkdir()
        (self.root / "tests/test_main.py").write_text("def test_main(): pass")
        self.tools = RepoTools(self.root)
    def tearDown(self):
        self.temp.cleanup()
    def test_list_and_secret_exclusion(self):
        self.assertIn("README.md", self.tools.list_files())
        self.assertNotIn(".env", self.tools.list_files())
    def test_path_traversal(self):
        with self.assertRaises(ValueError):
            self.tools.read_file("../other.py")
    def test_absolute_path(self):
        with self.assertRaises(ValueError):
            self.tools.read_file(str(self.root / "main.py"))
    def test_secret_file(self):
        with self.assertRaises(ValueError):
            self.tools.read_file(".env")
    def test_symlink(self):
        (self.root / "link.py").symlink_to(self.root / "main.py")
        with self.assertRaises(ValueError):
            self.tools.read_file("link.py")
    def test_redaction(self):
        (self.root / "unsafe.py").write_text("api_key = 'very-sensitive-test-value'")
        self.assertNotIn("very-sensitive-test-value", self.tools.read_file("unsafe.py"))
        self.assertIn("[REDACTED]", self.tools.read_file("unsafe.py"))
    def test_limit(self):
        (self.root / "long.txt").write_text("a" * (MAX_READ_BYTES + 20))
        self.assertTrue(self.tools.read_file("long.txt").endswith("[truncated]"))
    def test_tool_allowlist(self):
        with self.assertRaises(ValueError):
            self.tools.dispatch("shell", {"cmd": "ls"})
    def test_offline_agent_loop(self):
        result = run_agent(self.tools, OfflinePlanner(), "Review")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["steps"], 3)
        self.assertEqual(len(result["trace"]), 2)
        self.assertIn("tests/test_main.py", result["report"])
    def test_step_limit(self):
        def planner(_):
            return {"tool_calls": [{"id": "x", "type": "function",
                    "function": {"name": "list_files", "arguments": "{}"}}]}
        self.assertEqual(run_agent(self.tools, planner, "Review", 1)["status"], "step_limit")
    def test_invalid_tool_rejected(self):
        replies = iter([{"tool_calls": [{"id": "x", "type": "function",
                    "function": {"name": "shell", "arguments": json.dumps({"cmd": "ls"})}}]},
                        {"content": "Finished"}])
        result = run_agent(self.tools, lambda _: next(replies), "Review")
        self.assertEqual(result["trace"][0]["status"], "rejected")
    def test_no_write_capability(self):
        with self.assertRaises(ValueError):
            self.tools.dispatch("write_file", {"path": "README.md", "content": "modified"})
        self.assertEqual((self.root / "README.md").read_text(), "# Demo")

if __name__ == "__main__":
    unittest.main()
