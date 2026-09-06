import unittest
from unittest.mock import patch, mock_open, MagicMock
import os
import sys

# Ensure framework modules can be imported
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from modules.subdomains import (
    clean_subdomains,
    subfinder,
    assetfinder,
    run_crtsh,
    run_knockpy,
    amass_active,
    run_dnsx,
    brute_force_subdomains,
    filter_wildcards
)

class TestSubdomainModules(unittest.TestCase):

    def test_clean_subdomains(self):
        """Verify that FQDN parsing and wildcard/garbage removal works correctly."""
        dirty_subs = [
            "*.example.com",
            "api.example.com",
            "test.example.com",
            "admin@example.com",
            "invalid_char$.example.com",
            "sub.domain.example.com",
            "anotherdomain.com" # Should be excluded because example.com isn't in it (or rather, the target domain must match)
        ]
        
        cleaned = clean_subdomains(dirty_subs, "example.com")
        
        self.assertIn("api.example.com", cleaned)
        self.assertIn("test.example.com", cleaned)
        self.assertIn("sub.domain.example.com", cleaned)
        self.assertNotIn("*.example.com", cleaned)
        self.assertNotIn("admin@example.com", cleaned)
        self.assertNotIn("invalid_char$.example.com", cleaned)
        self.assertNotIn("anotherdomain.com", cleaned)

    def test_strict_domain_matching_mh_com(self):
        """Verify that target mh.com rejects unrelated domains ending in mh.com."""
        input_subs = [
            "akdawtk.mh.com",
            "app.linde-mh.com",
            "bakamh.com",
            "en.baoli-mh.com",
            "fifa.sauravmh.com",
            "godamh.com",
            "hongkong.mh.com",
            "jonathanmh.com",
            "kkbau-mh.com",
            "kylemh.com",
            "m.36mh.com",
            "m.happymh.com",
            "mail.csn-mh.com",
            "mail.l-mh.com",
            "masoud-mh.com",
            "mh.com",
            "smtp.law-mh.com",
            "sniper.dongwha-mh.com",
            "summit.mh.com",
            "wgyagunppboahj.aws.mh.com",
            "wivw.mh.com",
            "www.55dmh.com",
            "www.90mh.com"
        ]
        
        cleaned = clean_subdomains(input_subs, "mh.com")
        
        # Valid subdomains/domain:
        expected_valid = {
            "akdawtk.mh.com",
            "hongkong.mh.com",
            "mh.com",
            "summit.mh.com",
            "wgyagunppboahj.aws.mh.com",
            "wivw.mh.com"
        }
        
        self.assertEqual(set(cleaned), expected_valid)

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.save_txt")
    def test_subfinder_wrapper(self, mock_save_txt, mock_run_command):
        """Verify subfinder wrapper passes correct args and logs outputs."""
        mock_run_command.return_value = ["api.example.com", "dev.example.com"]
        paths = {"subdomains": "/tmp"}
        
        res = subfinder("example.com", paths)
        
        mock_run_command.assert_called_once()
        self.assertEqual(res, ["api.example.com", "dev.example.com"])
        mock_save_txt.assert_called_with("/tmp/subfinder_raw.txt", res)

    @patch("modules.subdomains.requests.get")
    @patch("modules.subdomains.save_txt")
    def test_crtsh_json_parsing(self, mock_save_txt, mock_requests_get):
        """Verify crt.sh wrapper correctly parses JSON responses."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = '[{"name_value": "api.example.com\\n*.example.com"}]'
        mock_response.json.return_value = [{"name_value": "api.example.com\n*.example.com"}]
        mock_requests_get.return_value = mock_response
        
        paths = {"subdomains": "/tmp"}
        res = run_crtsh("example.com", paths)
        
        self.assertIn("api.example.com", res)
        # The wildcards should be stripped inside run_crtsh
        self.assertIn("example.com", res)

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.os.path.exists")
    @patch("modules.subdomains.os.path.getsize")
    def test_knockpy_parsing(self, mock_getsize, mock_exists, mock_run_command):
        """Verify knockpy output extraction and JSON processing."""
        mock_run_command.return_value = ["knockpy run finished"]
        mock_exists.return_value = True
        mock_getsize.return_value = 100
        
        # Simulating JSON file written by knockpy
        knockpy_json_data = '[{"domain": "api.example.com"}, {"domain": "dev.example.com"}]'
        
        paths = {"subdomains": "/tmp"}
        
        with patch("builtins.open", mock_open(read_data=knockpy_json_data)):
            res = run_knockpy("example.com", paths)
            
        self.assertIn("api.example.com", res)
        self.assertIn("dev.example.com", res)

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.os.path.exists")
    @patch("modules.subdomains.save_txt")
    def test_amass_active(self, mock_save_txt, mock_exists, mock_run_command):
        """Verify amass active brute forcing constructed command list."""
        mock_exists.return_value = True
        mock_run_command.side_effect = [
            [], # amass enum run
            ["api.example.com", "dev.example.com"] # amass subs run
        ]
        paths = {"subdomains": "/tmp"}
        
        res = amass_active("example.com", paths)
        
        self.assertEqual(mock_run_command.call_count, 2)
        # Check command structure of enum call
        enum_args = mock_run_command.call_args_list[0][0][0]
        self.assertIn("-active", enum_args)
        self.assertIn("-brute", enum_args)
        self.assertEqual(res, ["api.example.com", "dev.example.com"])

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.os.path.exists")
    @patch("modules.subdomains.save_txt")
    def test_run_dnsx(self, mock_save_txt, mock_exists, mock_run_command):
        """Verify dnsx active wrapper calls command and returns results."""
        mock_exists.return_value = True # Wordlist exists and resolvers exist
        mock_run_command.return_value = ["api.example.com", "dev.example.com"]
        paths = {"subdomains": "/tmp"}
        
        res = run_dnsx("example.com", paths)
        
        mock_run_command.assert_called_once()
        dnsx_args = mock_run_command.call_args[0][0]
        self.assertIn("-w", dnsx_args)
        self.assertEqual(res, ["api.example.com", "dev.example.com"])

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.os.path.exists")
    @patch("modules.subdomains.save_txt")
    def test_brute_force_subdomains(self, mock_save_txt, mock_exists, mock_run_command):
        """Verify puredns permutation brute forcing wrapper runs and generates output."""
        mock_exists.return_value = True
        paths = {"subdomains": "/tmp"}
        
        # We need to mock the output file generated by puredns
        puredns_output = "api.example.com\nprod.example.com\n"
        
        with patch("builtins.open", mock_open(read_data=puredns_output)):
            res = brute_force_subdomains(["api.example.com"], "example.com", paths)
            
        self.assertIn("api.example.com", res)
        self.assertIn("prod.example.com", res)

    @patch("modules.subdomains.run_command")
    @patch("modules.subdomains.os.path.exists")
    @patch("modules.subdomains.save_txt")
    def test_filter_wildcards(self, mock_save_txt, mock_exists, mock_run_command):
        """Verify puredns wildcard resolver filtering works."""
        mock_exists.return_value = True
        paths = {"subdomains": "/tmp"}
        
        puredns_output = "api.example.com\n"
        
        with patch("builtins.open", mock_open(read_data=puredns_output)):
            res = filter_wildcards(["api.example.com", "wildcard.example.com"], "example.com", paths)
            
        self.assertEqual(res, ["api.example.com"])

if __name__ == "__main__":
    unittest.main()
