#!/usr/bin/env python3
"""
NmapWhisperer - Test Suite
"""

import sys
import unittest
from pathlib import Path
import tempfile
import os

sys.path.insert(0, str(Path(__file__).parent))

import nmap_whisperer

class TestTargetValidation(unittest.TestCase):
    """Test target validation"""

    def test_valid_ipv4(self):
        self.assertTrue(nmap_whisperer.validate_target("192.168.1.1"))
        self.assertTrue(nmap_whisperer.validate_target("10.0.0.1"))
        self.assertTrue(nmap_whisperer.validate_target("172.16.0.1"))

    def test_valid_cidr(self):
        self.assertTrue(nmap_whisperer.validate_target("192.168.1.0/24"))
        self.assertTrue(nmap_whisperer.validate_target("10.0.0.0/16"))

    def test_valid_hostname(self):
        self.assertTrue(nmap_whisperer.validate_target("example.com"))
        self.assertTrue(nmap_whisperer.validate_target("localhost"))
        self.assertTrue(nmap_whisperer.validate_target("my-server.local"))

    def test_invalid_characters(self):
        self.assertFalse(nmap_whisperer.validate_target("192.168.1.1;ls"))
        self.assertFalse(nmap_whisperer.validate_target("192.168.1.1|cat"))
        self.assertFalse(nmap_whisperer.validate_target("$(whoami)"))
        self.assertFalse(nmap_whisperer.validate_target(""))
        self.assertFalse(nmap_whisperer.validate_target("<target>"))

    def test_invalid_format(self):
        self.assertFalse(nmap_whisperer.validate_target("999.999.999.999"))


class TestCommandSanitization(unittest.TestCase):
    """Test command sanitization"""

    def test_valid_nmap_command(self):
        result = nmap_whisperer.sanitize_command("nmap -sV -p 80 192.168.1.1")
        self.assertEqual(result, "nmap -sV -p 80 192.168.1.1")

    def test_sanitizes_pipe(self):
        result = nmap_whisperer.sanitize_command("nmap 192.168.1.1 | cat /etc/passwd")
        self.assertIsNone(result)

    def test_sanitizes_semicolon(self):
        result = nmap_whisperer.sanitize_command("nmap 192.168.1.1; ls")
        self.assertIsNone(result)

    def test_sanitizes_redirect(self):
        result = nmap_whisperer.sanitize_command("nmap 192.168.1.1 > file.txt")
        self.assertIsNone(result)

    def test_rejects_non_nmap(self):
        result = nmap_whisperer.sanitize_command("ls -la")
        self.assertIsNone(result)


class TestBuildScanCommand(unittest.TestCase):
    """Test scan command building"""

    def test_quick_scan(self):
        scan_type = nmap_whisperer.SCAN_TYPES["1"]
        cmd = nmap_whisperer.build_scan_command("192.168.1.1", scan_type)
        self.assertEqual(cmd, "nmap -T4 -F 192.168.1.1")

    def test_full_port_scan(self):
        scan_type = nmap_whisperer.SCAN_TYPES["2"]
        cmd = nmap_whisperer.build_scan_command("10.0.0.1", scan_type)
        self.assertEqual(cmd, "nmap -p- --open 10.0.0.1")

    def test_custom_flags(self):
        cmd = nmap_whisperer.build_scan_command("192.168.1.1", {}, "-sV -p 80,443")
        self.assertEqual(cmd, "nmap -sV -p 80,443 192.168.1.1")

    def test_stealth_scan(self):
        scan_type = nmap_whisperer.SCAN_TYPES["6"]
        cmd = nmap_whisperer.build_scan_command("10.0.0.5", scan_type)
        self.assertEqual(cmd, "nmap -sS -T2 10.0.0.5")


class TestScanTypes(unittest.TestCase):
    """Test scan types configuration"""

    def test_all_scan_types_have_required_fields(self):
        for key, scan in nmap_whisperer.SCAN_TYPES.items():
            with self.subTest(scan=key):
                self.assertIn("name", scan)
                self.assertIn("desc", scan)
                self.assertIn("cmd", scan)

    def test_offline_flags_have_meanings(self):
        for flag, meaning in nmap_whisperer.OFFLINE_FLAGS.items():
            with self.subTest(flag=flag):
                self.assertIsInstance(flag, str)
                self.assertIsInstance(meaning, str)
                self.assertTrue(len(meaning) > 0)


class TestConfigLoading(unittest.TestCase):
    """Test configuration loading"""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.temp_config = Path(self.temp_dir) / "config.json"

    def tearDown(self):
        if self.temp_config.exists():
            self.temp_config.unlink()
        os.rmdir(self.temp_dir)

    def test_load_missing_config_returns_defaults(self):
        original = nmap_whisperer.CONFIG_FILE
        try:
            nmap_whisperer.CONFIG_FILE = self.temp_config
            config = nmap_whisperer.load_config()
            self.assertEqual(config["llm"]["provider"], "")
            self.assertEqual(config["llm"]["api_key"], "")
            self.assertIn("targets", config["app"])
        finally:
            nmap_whisperer.CONFIG_FILE = original

    def test_save_and_load_config(self):
        original = nmap_whisperer.CONFIG_FILE
        try:
            nmap_whisperer.CONFIG_FILE = self.temp_config
            config = {"llm": {"provider": "test"}, "app": {"targets": ["1.1.1.1"]}}
            nmap_whisperer.save_config(config)
            loaded = nmap_whisperer.load_config()
            self.assertEqual(loaded["llm"]["provider"], "test")
            self.assertEqual(loaded["app"]["targets"], ["1.1.1.1"])
        finally:
            nmap_whisperer.CONFIG_FILE = original


if __name__ == "__main__":
    unittest.main()
