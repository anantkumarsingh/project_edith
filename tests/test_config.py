import json
import tempfile
import unittest
from pathlib import Path

from edith.config import ConfigError, EdithConfig, ToolLimits


class ConfigTests(unittest.TestCase):
    def test_loads_and_normalizes_strict_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "edith.json"
            config_path.write_text(
                json.dumps(
                    {
                        "workspace_roots": [str(root / "workspace")],
                        "state_dir": str(root / "state"),
                        "offline": True,
                        "limits": {"max_file_bytes": 99},
                    }
                ),
                encoding="utf-8",
            )
            config = EdithConfig.load(config_path)
            self.assertTrue(config.offline)
            self.assertEqual(config.workspace_roots[0], (root / "workspace").resolve())
            self.assertEqual(config.limits.max_file_bytes, 99)

    def test_rejects_unknown_fields_and_nonpositive_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text(
                json.dumps({"workspace_roots": [directory], "state_dir": directory, "cloud": True}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                EdithConfig.load(path)
            with self.assertRaises(ConfigError):
                ToolLimits(max_file_bytes=0)


if __name__ == "__main__":
    unittest.main()
