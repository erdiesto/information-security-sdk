import tempfile
import unittest
from pathlib import Path
from information_security_sdk.agents import assess
from information_security_sdk.game_checks import scan_games


class GameChecksTests(unittest.TestCase):
    def test_engine_indicators_are_candidates(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "game.gd").write_text('var ok = ProjectSettings.load_resource_pack(pack)\n@rpc("any_peer")\n')
            (p / "game.cs").write_text('PlayerPrefs.SetInt("coins", 4);\n'
                'UnityWebRequestAssetBundle.GetAssetBundle(url);\n'
                '[ServerRpc(RequireOwnership = false)]\n')
            (p / "game.h").write_text('UFUNCTION(Server, Reliable)\n')
            findings, warnings, checked = scan_games(p)
            self.assertEqual({f["rule"] for f in findings}, {f"GME00{i}" for i in range(1, 7)})
            self.assertFalse(warnings)
            self.assertTrue(all(f["status"] == "candidate" for f in findings))
            result = assess(p, None, {"block_rules": ["GME003"]})
            self.assertEqual(result["decision"], "BLOCKED")

    def test_game_only_scope_is_not_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "game.gd").write_text("extends Node\n")
            result = assess(p, None, {"block_rules": [], "block_incomplete": True})
            self.assertNotIn("No supported source files were scanned", result["warnings"])
