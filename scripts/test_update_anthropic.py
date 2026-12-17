import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import update_anthropic as rules


BASE = "\n".join(sorted(rules.CORE) + [f"service{i}.example" for i in range(14)]) + "\n"


class AnthropicTests(unittest.TestCase):
    def test_scope_and_stability(self):
        data = BASE + """
        # CDN
        full:cdn.example.net # exact
        domain:CLAUDE.AI
        full:api.example.net @telemetry
        full:storage.googleapis.com
        """
        result = rules.render(data)
        self.assertIn("DOMAIN,cdn.example.net\n", result)
        self.assertEqual(result.count("DOMAIN-SUFFIX,claude.ai\n"), 1)
        self.assertNotIn("api.example.net", result)
        self.assertNotIn("googleapis.com", result)
        self.assertEqual(result, rules.render("\n".join(reversed(data.splitlines()))))

    def test_reject_unexpected_input(self):
        for data in ("", BASE.replace("claude.ai", "invalid.example"),
                     BASE + "regexp:.*", BASE + "bad..example",
                     BASE + "example.com,DIRECT", BASE + "1.2.3.4"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                rules.render(data)

    @patch.object(rules, "fetch")
    def test_preserve_last_good_file(self, fetch):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "surge" / "anthropic.list"
            fetch.return_value = BASE
            rules.update(path)
            original = path.read_bytes()
            with patch.object(rules.os, "replace") as replace:
                rules.update(path)
                replace.assert_not_called()
            fetch.return_value = BASE.replace("service", "different")
            with self.assertRaises(ValueError):
                rules.update(path)
            fetch.side_effect = subprocess.CalledProcessError(22, "curl")
            with self.assertRaises(subprocess.CalledProcessError):
                rules.update(path)
            self.assertEqual(path.read_bytes(), original)
