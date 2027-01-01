import plistlib
import tempfile
import unittest
from pathlib import Path

from information_security_sdk.agents import assess
from information_security_sdk.mobile_policy import (
    GameEvent, VerifiedIntegrity, evaluate_game_event, evaluate_integrity,
)
from information_security_sdk.platform_checks import scan_platforms


class PlatformTests(unittest.TestCase):
    def test_mobile_findings_and_grouped_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                '<application android:debuggable="true" android:usesCleartextTraffic="true">'
                '<activity android:name=".Public" android:exported="true"/>'
                '<service android:name=".Private" android:exported="true" android:permission="app.PRIVATE"/>'
                '</application></manifest>'
            )
            (root / "Info.plist").write_bytes(plistlib.dumps(
                {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}, fmt=plistlib.FMT_BINARY))
            (root / "release.entitlements").write_bytes(plistlib.dumps({"get-task-allow": True}))
            (root / "Save.cs").write_text('PlayerPrefs.SetInt("score", 10);')
            result = assess(root, None, {"block_rules": ["MOB001"], "block_incomplete": True})
            self.assertEqual(result["decision"], "BLOCKED")
            self.assertFalse(result["warnings"])
            self.assertEqual({f["rule"] for f in result["findings"]},
                             {"MOB001", "MOB002", "MOB003", "MOB004", "MOB005", "GAME001", "GME003"})
            groups = {g["id"]: g for g in result["report"]["groups"]}
            controls = {c["id"]: c for g in groups.values() for c in g["controls"]}
            self.assertEqual(controls["ROOT"]["status"], "NOT_ASSESSED")
            self.assertEqual(controls["MOB001"]["status"], "FINDINGS")
            self.assertEqual(controls["BG001"]["status"], "NOT_ASSESSED")

    def test_clean_manifest_is_limited_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AndroidManifest.xml").write_text("<manifest><application/></manifest>")
            result = assess(root, None, {"block_rules": [], "block_incomplete": True})
            controls = {c["id"]: c for g in result["report"]["groups"] for c in g["controls"]}
            self.assertEqual(controls["MOB001"]["status"], "CHECKED_NO_FINDINGS")
            self.assertEqual(controls["MOB004"]["status"], "NOT_ASSESSED")
            self.assertEqual(controls["ATTEST"]["status"], "NOT_ASSESSED")

    def test_malformed_and_dtd_are_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AndroidManifest.xml").write_text(
                '<!DOCTYPE manifest [<!ENTITY x "x">]><manifest><application/></manifest>')
            (root / "Info.plist").write_bytes(b"<plist><dict>")
            findings, warnings, checked = scan_platforms(root)
            self.assertFalse(findings)
            self.assertEqual(len(warnings), 2)
            self.assertFalse(checked)
            result = assess(root, None, {"block_rules": [], "block_incomplete": True})
            self.assertEqual(result["decision"], "BLOCKED")

    def test_release_minification_is_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.gradle.kts").write_text(
                'android { buildTypes { debug { isMinifyEnabled = false } '
                'release { /* ignored } */ isMinifyEnabled = false } } }'
            )
            findings, warnings, checked = scan_platforms(root)
            self.assertFalse(warnings)
            self.assertIn("RES001", checked)
            self.assertEqual([f["rule"] for f in findings], ["RES001"])

    def test_skill_copies_match(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("protect-me", "reverse-engineering-resilience", "fintech-security", "information-security-skill"):
            canonical = (root / "skills" / name / "SKILL.md").read_bytes()
            for provider in (".agents", ".claude"):
                self.assertEqual(canonical, (root / provider / "skills" / name / "SKILL.md").read_bytes())


class RuntimeTests(unittest.TestCase):
    def test_attestation_decisions(self):
        evidence = VerifiedIntegrity("android", "play_integrity", True, "abc", 100)
        self.assertEqual(evaluate_integrity(evidence, expected_hash="abc", now=120)["decision"], "ALLOW")
        self.assertEqual(evaluate_integrity(evidence, expected_hash="other", now=120)["decision"], "DENY")
        self.assertEqual(evaluate_integrity(evidence, expected_hash="abc", now=99)["decision"], "DENY")
        self.assertEqual(evaluate_integrity(evidence, expected_hash="abc", now=401)["decision"], "DENY")
        self.assertEqual(evaluate_integrity(evidence, expected_hash="abc", now=120,
                                            local_risk_hint=True)["decision"], "STEP_UP")
        self.assertEqual(evaluate_integrity(None, expected_hash="abc", now=120,
                                            high_risk=False)["decision"], "STEP_UP")
        wrong = VerifiedIntegrity("ios", "play_integrity", True, "abc", 100)
        self.assertEqual(evaluate_integrity(wrong, expected_hash="abc", now=120)["decision"], "DENY")

    def test_game_events(self):
        authorized = GameEvent("e1", "p1", "m1", 10, "coin")
        self.assertEqual(evaluate_game_event(authorized, authorized, already_processed=False)["decision"], "ALLOW")
        self.assertEqual(evaluate_game_event(authorized, authorized, already_processed=True)["decision"], "DENY")
        altered = GameEvent("e1", "p1", "m1", 999, "coin")
        self.assertEqual(evaluate_game_event(altered, authorized, already_processed=False)["decision"], "DENY")
