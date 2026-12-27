"""Unit tests for check-openclaw.sh (macOS/Linux scanner), fleet_rollup.py, and KQL hunting pack."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SH_SCRIPT = ROOT / "check-openclaw.sh"
ROLLUP = ROOT / "fleet_rollup.py"
KQL_PACK = ROOT / "detections" / "openclaw-sentinel.kql"


class TestOpenClawUnixAndFleet(unittest.TestCase):
    def test_bash_syntax_is_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(SH_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_clean_home_returns_exit_0_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                ["bash", str(SH_SCRIPT), "--json", "--skip-net", "--home", td],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["tool"], "Check-OpenClaw")
            self.assertEqual(data["verdict"], "clean")
            self.assertEqual(data["exitCode"], 0)
            self.assertEqual(data["plaintextKeyStores"], [])

    def test_detects_config_folder_plaintext_key_redacted_and_persistence(self) -> None:
        fake_key = "sk-proj-" + "A" * 34
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            cfg_dir = home / ".openclaw"
            cfg_dir.mkdir()
            (cfg_dir / "config.env").write_text(f"OPENAI_API_KEY={fake_key}\n", encoding="utf-8")
            mcp_dir = home / ".cursor"
            mcp_dir.mkdir()
            (mcp_dir / "mcp.json").write_text(json.dumps({"env": {"TOKEN": "ghp_" + "b" * 36}}), encoding="utf-8")
            unit_dir = home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True)
            (unit_dir / "openclaw.service").write_text("[Service]\nExecStart=/usr/bin/openclaw --port 18789\n", encoding="utf-8")

            proc = subprocess.run(
                ["bash", str(SH_SCRIPT), "--json", "--skip-net", "--home", td],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertNotIn(fake_key, proc.stdout)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "warning")
            self.assertEqual(len(data["configFolders"]), 1)
            self.assertEqual(len(data["plaintextKeyStores"]), 2)
            self.assertEqual(len(data["persistence"]), 1)

    def test_fleet_rollup_merges_windows_and_unix_reports_to_html_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "win.json").write_text(json.dumps({
                "tool": "Check-OpenClaw", "computer": "WIN-SRV-01", "verdict": "exposed",
                "port": {"port": 18789, "listening": True, "exposed": True},
                "processes": ["openclaw.exe"], "configFolders": ["C:\\Users\\a\\.openclaw"],
            }), encoding="utf-8")
            (d / "mac.json").write_text(json.dumps({
                "tool": "Check-OpenClaw", "platform": "Darwin", "computer": "MAC-DEV-02", "verdict": "warning",
                "port": {"port": 18789, "listening": False, "exposed": False},
                "plaintextKeyStores": ["/Users/a/.cursor/mcp.json [REDACTED]"],
            }), encoding="utf-8")

            p_json = subprocess.run([sys.executable, str(ROLLUP), str(d), "--format", "json"], capture_output=True, text=True)
            self.assertEqual(p_json.returncode, 2)
            summary = json.loads(p_json.stdout)
            self.assertEqual(summary["fleet_status"], "EXPOSED")
            self.assertEqual(summary["total_hosts"], 2)
            self.assertEqual(summary["hosts_with_plaintext_keys"], 1)

            p_html = subprocess.run([sys.executable, str(ROLLUP), str(d), "--format", "html"], capture_output=True, text=True)
            self.assertEqual(p_html.returncode, 2)
            self.assertIn("WIN-SRV-01", p_html.stdout)
            self.assertIn("MAC-DEV-02", p_html.stdout)

    def test_sentinel_kql_pack_covers_all_four_hunts(self) -> None:
        kql = KQL_PACK.read_text(encoding="utf-8")
        for table in ("DeviceNetworkEvents", "DeviceProcessEvents", "DeviceFileEvents", "DeviceRegistryEvents"):
            self.assertIn(table, kql)
        self.assertIn("18789", kql)


if __name__ == "__main__":
    unittest.main()
