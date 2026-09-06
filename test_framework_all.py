import unittest
import os
import shutil
import tempfile
from unittest.mock import patch, MagicMock

from core.utils import (
    is_valid_subdomain, validate_tools, get_dynamic_timeout,
    get_tool_timeout, get_amass_timeout, get_api_timeout
)
from core.filter import filter_urls
from core.output import (
    save_txt, save_json, unique_list, clean_data, filter_scope,
    create_output_structure, generate_summary, debug_log
)
from core.scoring import (
    base_score, tech_score, keyword_score, endpoint_score,
    param_score, content_score, penalty_score, extension_score,
    score_target, rank_targets, score_http_target, score_js, score_params
)
from core.state import load_state, save_state, is_step_completed, run_or_resume
from core.notifications import send_notification, notify_scan_start, notify_vuln_found, notify_scan_complete
from modules.waf_detector import detect_waf, get_safety_profile, run_nomore403
from modules.port_scan import run_port_scan
from modules.cloud_recon import check_bucket, run_cloud_recon
from modules.screenshots import run_screenshots
from modules.nuclei_scan import run_nuclei
from modules.httpx import run_httpx
from modules.github_recon import run_cmd, github_subdomains, github_endpoints, github_secrets
from modules.js_filter import filter_js_files, reconstruct_corrupted_url, filter_endpoints
from modules.param_discovery import guess_params, generate_fuzzable_endpoints


class TestCoreUtils(unittest.TestCase):
    def test_is_valid_subdomain(self):
        target = "mh.com"
        # Valid subdomains
        self.assertTrue(is_valid_subdomain("mh.com", target))
        self.assertTrue(is_valid_subdomain("sub.mh.com", target))
        self.assertTrue(is_valid_subdomain("deep.sub.mh.com", target))
        self.assertTrue(is_valid_subdomain("https://sub.mh.com/path", target))
        self.assertTrue(is_valid_subdomain("http://admin:pass@sub.mh.com:8443/api", target))
        self.assertTrue(is_valid_subdomain("*.sub.mh.com", target))

        # False positives (out of scope)
        self.assertFalse(is_valid_subdomain("linde-mh.com", target))
        self.assertFalse(is_valid_subdomain("bakamh.com", target))
        self.assertFalse(is_valid_subdomain("sub.otherdomain.com", target))
        self.assertFalse(is_valid_subdomain("", target))
        self.assertFalse(is_valid_subdomain("sub.mh.com", ""))

    def test_get_tool_timeout(self):
        self.assertGreaterEqual(get_tool_timeout(5, "fast"), 30)
        self.assertGreaterEqual(get_tool_timeout(5, "heavy"), 60)
        self.assertGreater(get_tool_timeout(5, "heavy", item_count=10), get_tool_timeout(5, "heavy", item_count=1))

    def test_validate_tools(self):
        missing = validate_tools()
        self.assertIsInstance(missing, list)


class TestCoreFilter(unittest.TestCase):
    def test_filter_urls(self):
        urls = [
            "https://sub.target.com/index.html",
            "https://fonts.googleapis.com/css",
            "https://out-of-scope.com/page",
            "http://target.com/api/v1/users"
        ]
        filtered = filter_urls(urls, "target.com")
        self.assertIn("https://sub.target.com/index.html", filtered)
        self.assertIn("http://target.com/api/v1/users", filtered)
        self.assertNotIn("https://fonts.googleapis.com/css", filtered)
        self.assertNotIn("https://out-of-scope.com/page", filtered)


class TestCoreOutput(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_save_txt_and_json(self):
        txt_path = os.path.join(self.test_dir, "test.txt")
        save_txt(txt_path, ["line1", "line2"])
        self.assertTrue(os.path.exists(txt_path))

        json_path = os.path.join(self.test_dir, "test.json")
        save_json(json_path, {"key": "value"})
        self.assertTrue(os.path.exists(json_path))

    def test_unique_and_clean_data(self):
        raw = ["  b ", "a", "b", "", None]
        self.assertEqual(unique_list(["b", "a", "b"]), ["a", "b"])
        self.assertEqual(clean_data(raw), ["a", "b"])

    def test_create_output_structure(self):
        paths = create_output_structure("example.com", base_path=self.test_dir)
        self.assertTrue(os.path.exists(paths["base"]))
        self.assertTrue(os.path.exists(paths["subdomains"]))
        self.assertTrue(os.path.exists(paths["endpoints"]))

    def test_generate_summary(self):
        paths = create_output_structure("example.com", base_path=self.test_dir)
        stats = {"subdomains": 10, "alive": 5, "nuclei": 1}
        generate_summary("example.com", paths, stats)
        self.assertTrue(os.path.exists(os.path.join(paths["base"], "summary.txt")))


class TestCoreScoring(unittest.TestCase):
    def test_base_score(self):
        self.assertEqual(base_score(200, 10000), 4) # 3 + 1
        self.assertEqual(base_score(403, 100), 3)

    def test_keyword_score(self):
        self.assertGreater(keyword_score("https://target.com/admin/login"), 0)

    def test_penalty_score(self):
        self.assertGreater(penalty_score("https://fonts.googleapis.com/css.css"), 0)

    def test_score_target(self):
        target = {
            "url": "https://sub.target.com/api/v1/users?id=1",
            "status_code": 200,
            "title": "Admin Dashboard",
            "tech": ["PHP:7.0", "WordPress"],
            "length": 25000,
            "params": ["id"]
        }
        score = score_target(target)
        self.assertGreater(score, 15)

    def test_rank_targets(self):
        targets = [
            {"url": "https://target.com/static", "status_code": 200, "length": 100},
            {"url": "https://target.com/api/admin?id=1", "status_code": 200, "length": 30000, "title": "Admin", "params": ["id"]}
        ]
        ranked = rank_targets(targets)
        self.assertEqual(ranked[0]["url"], "https://target.com/api/admin?id=1")


class TestCoreState(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.paths = {"base": self.test_dir}

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_state_lifecycle(self):
        state = load_state(self.paths)
        self.assertEqual(state, {})
        
        save_state(self.paths, "subdomains")
        self.assertTrue(is_step_completed(self.paths, "subdomains"))
        self.assertFalse(is_step_completed(self.paths, "httpx"))
        
        loaded = load_state(self.paths)
        self.assertTrue(loaded.get("subdomains"))

    def test_run_or_resume(self):
        mock_func = MagicMock(return_value=["item1"])
        res1 = run_or_resume(True, self.paths, "step1", "dummy.txt", "list", mock_func)
        self.assertEqual(res1, ["item1"])
        self.assertTrue(is_step_completed(self.paths, "step1"))


class TestWAFDetector(unittest.TestCase):
    @patch("core.runner.run_command")
    def test_detect_waf(self, mock_run):
        mock_run.return_value = ["The site https://target.com is behind Cloudflare WAF."]
        waf = detect_waf("https://target.com")
        self.assertEqual(waf, "Cloudflare WAF.")

    @patch("modules.waf_detector.detect_waf")
    def test_get_safety_profile(self, mock_detect):
        mock_detect.side_effect = ["Cloudflare", None, "Cloudflare"]
        profile = get_safety_profile(["http://t1.com", "http://t2.com", "http://t3.com"])
        self.assertIn("recommendation", profile)
        self.assertIn(profile["recommendation"], ["safe", "balanced", "aggressive"])


class TestPortScan(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.paths = create_output_structure("example.com", base_path=self.test_dir)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    @patch("core.runner.run_command")
    def test_run_port_scan(self, mock_run):
        output_file = os.path.join(self.paths['ports'], "naabu_results.txt")
        save_txt(output_file, ['{"host":"sub.example.com","port":8080}'])
        
        res = run_port_scan(["sub.example.com"], self.paths)
        self.assertEqual(res, ["sub.example.com:8080"])


class TestParamDiscovery(unittest.TestCase):
    def test_guess_params(self):
        endpoints = [
            "https://target.com/api/users?user_id=123",
            "https://target.com/products/item"
        ]
        params = guess_params(endpoints)
        self.assertIn("user_id", params)

    @patch("core.runner.run_command_shell")
    def test_generate_fuzzable_endpoints(self, mock_shell):
        mock_shell.return_value = ["https://target.com/api?id=FUZZ"]
        paths = {"params": tempfile.mkdtemp()}
        try:
            res = generate_fuzzable_endpoints(["https://target.com/api?id=123"], paths)
            self.assertEqual(res, ["https://target.com/api?id=FUZZ"])
        finally:
            shutil.rmtree(paths["params"], ignore_errors=True)


class TestJSFilter(unittest.TestCase):
    def test_filter_js_files(self):
        js_list = ["https://target.com/app.js", "https://google-analytics.com/ga.js"]
        clean, high = filter_js_files(js_list)
        self.assertIn("https://target.com/app.js", clean)
        self.assertNotIn("https://google-analytics.com/ga.js", clean)

    def test_reconstruct_corrupted_url(self):
        corrupted = "https://target.com/path/xn_params.txt/api/v1"
        reconstructed = reconstruct_corrupted_url(corrupted, "target.com")
        self.assertEqual(reconstructed, "https://target.com/api/v1")

    def test_strip_junk_query_params(self):
        from modules.js_filter import strip_junk_query_params
        dirty = "https://target.com/page?utm_source=Pinterest&__cf_chl_tk=12345"
        clean = strip_junk_query_params(dirty)
        self.assertEqual(clean, "https://target.com/page")

    def test_filter_endpoints(self):
        eps = [
            "https://target.com/api/v1/users",
            "/home/akram/recon/test.js",
            "https://target.com/undefined",
            "https://target.com/wp-content/themes/theme/script.js",
            "/api/v2/items",
            "https://target.com/script.js?__cf_chl_tk=abc12345"
        ]
        clean = filter_endpoints(eps, "target.com")
        self.assertIn("https://target.com/api/v1/users", clean)
        self.assertIn("/api/v2/items", clean)
        self.assertNotIn("https://target.com/script.js", clean)
        self.assertNotIn("/home/akram/recon/test.js", clean)
        self.assertNotIn("https://target.com/undefined", clean)
        self.assertNotIn("https://target.com/wp-content/themes/theme/script.js", clean)


class TestJSEnum(unittest.TestCase):
    @patch("core.runner.run_command_with_input")
    def test_run_jsleak_parsing(self, mock_runner):
        mock_runner.return_value = [
            "[+] Found link: [/api/v1/auth] in [https://target.com/app.js]",
            "[+] Found Secret: [AIzaSyD-TestKey12345] in [https://target.com/app.js]"
        ]
        paths = {"js": tempfile.mkdtemp()}
        try:
            from modules.js_enum import run_jsleak
            links, secrets = run_jsleak(["https://target.com/app.js"], paths)
            self.assertIn("/api/v1/auth", links)
            self.assertTrue(any("AIzaSyD-TestKey12345" in s for s in secrets))
        finally:
            shutil.rmtree(paths["js"], ignore_errors=True)

    @patch("modules.js_enum.run_command")
    def test_run_subdomainizer(self, mock_run):
        paths = {"js": tempfile.mkdtemp()}
        try:
            out_sub = os.path.join(paths["js"], "subdomainizer_subs.txt")
            out_sec = os.path.join(paths["js"], "subdomainizer_sec.txt")
            out_cloud = os.path.join(paths["js"], "subdomainizer_cloud.txt")
            
            def fake_subdomainizer(cmd, **kwargs):
                save_txt(out_sub, ["sub.target.com"])
                save_txt(out_sec, ["SecretKey:12345"])
                save_txt(out_cloud, ["testbucket.s3.amazonaws.com"])
                return []

            mock_run.side_effect = fake_subdomainizer

            from modules.js_enum import run_subdomainizer
            subs, secs, cloud = run_subdomainizer("target.com", ["https://target.com/app.js"], paths)
            self.assertEqual(subs, ["sub.target.com"])
            self.assertEqual(secs, ["SecretKey:12345"])
            self.assertEqual(cloud, ["testbucket.s3.amazonaws.com"])
        finally:
            shutil.rmtree(paths["js"], ignore_errors=True)


class TestCloudRecon(unittest.TestCase):
    @patch("requests.get")
    def test_check_bucket(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "<ListBucketResult>...</ListBucketResult>"
        mock_get.return_value = mock_resp

        status = check_bucket("https://testbucket.s3.amazonaws.com")
        self.assertEqual(status, "public")


if __name__ == "__main__":
    unittest.main()

