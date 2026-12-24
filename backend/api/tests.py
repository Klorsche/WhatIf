import json
import math
import re
from collections import Counter
from pathlib import Path

from cvss import CVSS3
from django.test import SimpleTestCase
from rest_framework.test import APIClient

from api.engine import (
    BASE_DIR,
    DATA_DIR,
    METRIC_MITIGATION_RANK,
    MODIFIED_TO_BASE,
    calculate_real_risk,
    canonicalize_lookup_key,
    clean_vulnerability_record,
    get_servicenow_roundtrip_keys,
    is_valid_cvss3_vector,
    load_countermeasures_map,
    normalize_cwe_id,
    repair_mojibake,
    resolve_vulnerability_record,
    score_to_severity,
)

EXPECTED_JSON_FILES = (
    "sn_vul_app_vul_entry_cleaned.json",
    "countermeasures.json",
    "cvss_submetrics.json",
    "context_questions.json",
    "technical_triage_questions.json",
)

HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]{2,8});")
HTML_TAG_CHECK_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9]*(?:\s[^>]*)?/?>")
CWE_CODE_CHECK_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
SINGLE_TOKEN_KW_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$", re.IGNORECASE)
PAREN_EXAMPLE_RE = re.compile(
    r"\(\s*(?:e\.g\.|es\.|for example|ad es\.)[^)]*\)", re.IGNORECASE
)
STORAGE_OR_UPLOAD_TITLE_RE = re.compile(
    r"\b(secrets?|storage|plain\s*text|plaintext|encryption|upload(?:ed)?|file\s+types?)\b",
    re.IGNORECASE,
)
PASS2_AMBIGUOUS_KEYWORDS = {"password", "credential", "credentials"}


def _matches_keyword(haystack, keyword):
    """Mirror frontend App.vue matchesKeyword() word-boundary/phrase semantics."""
    kw = (keyword or "").strip().lower()
    if not kw:
        return False
    if not re.search(r"\s", kw) and SINGLE_TOKEN_KW_RE.match(kw):
        return bool(
            re.search(
                rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])",
                haystack,
                re.IGNORECASE,
            )
        )
    return kw in haystack


def _is_valid_cwe(cwe):
    return isinstance(cwe, str) and bool(CWE_CODE_CHECK_RE.match(cwe.strip()))


def _detect_triage_family(vuln, families):
    """Mirror frontend App.vue detectedFamily computed property (two-pass matching)."""
    vuln_cwe = vuln.get("cwe_id", "").strip().lower() if _is_valid_cwe(vuln.get("cwe_id")) else ""
    vuln_title = (vuln.get("id") or "").lower()
    pass1_text = " ".join(part for part in (vuln_cwe, vuln_title) if part)

    for fam_key, fam in families.items():
        if fam_key == "generic":
            continue
        if any(_matches_keyword(pass1_text, kw) for kw in fam.get("match_keywords", [])):
            return fam_key

    cleaned_threat = PAREN_EXAMPLE_RE.sub(" ", vuln.get("threat") or "").lower()
    if not cleaned_threat.strip():
        return "generic"

    is_storage_or_upload = bool(STORAGE_OR_UPLOAD_TITLE_RE.search(vuln_title))

    for fam_key, fam in families.items():
        if fam_key == "generic":
            continue
        if fam_key == "auth_session" and is_storage_or_upload:
            continue
        kws = [
            kw
            for kw in fam.get("match_keywords", [])
            if (kw or "").strip().lower() not in PASS2_AMBIGUOUS_KEYWORDS
        ]
        if any(_matches_keyword(cleaned_threat, kw) for kw in kws):
            return fam_key

    return "generic"


def _match_countermeasures(vuln, countermeasures):
    """Mirror frontend App.vue matchedCountermeasures computed property."""
    vuln_cwe = vuln.get("cwe_id", "").strip().upper() if _is_valid_cwe(vuln.get("cwe_id")) else ""
    text = f"{vuln.get('id') or ''} {vuln.get('threat') or ''}".lower()

    matched_ids = set()
    for cm in countermeasures:
        excludes = cm.get("exclude_keywords")
        if isinstance(excludes, list) and any(_matches_keyword(text, kw) for kw in excludes):
            continue
        affs = cm.get("cwe_affinity") or []
        if any((a or "").strip().lower() == "all" for a in affs):
            matched_ids.add(cm["id"])
            continue
        if vuln_cwe and any(
            _is_valid_cwe(a) and a.strip().upper() == vuln_cwe for a in affs
        ):
            matched_ids.add(cm["id"])
            continue
        if any(_matches_keyword(text, kw) for kw in cm.get("match_keywords") or []):
            matched_ids.add(cm["id"])
    return matched_ids


class DataIntegrityTests(SimpleTestCase):
    def test_single_source_of_truth_no_duplicate_jsons(self):
        """TC-DATA-01: All 5 JSON files live exclusively in backend/data/ with zero duplicates."""
        for filename in EXPECTED_JSON_FILES:
            canonical = DATA_DIR / filename
            self.assertTrue(canonical.exists(), f"Missing canonical JSON: {canonical}")
            # Must not be duplicated in backend/ root (BASE_DIR)
            self.assertFalse(
                (BASE_DIR / filename).exists(),
                f"Duplicate JSON found in backend root: {BASE_DIR / filename}",
            )

        # When executed on host (repo root contains frontend/), verify root & frontend/src/assets
        repo_root = BASE_DIR.parent
        if (repo_root / "frontend").exists():
            assets_dir = repo_root / "frontend" / "src" / "assets"
            for filename in EXPECTED_JSON_FILES:
                self.assertFalse(
                    (repo_root / filename).exists(),
                    f"Duplicate JSON found in repo root: {repo_root / filename}",
                )
                self.assertFalse(
                    (assets_dir / filename).exists(),
                    f"Duplicate JSON found in frontend/src/assets: {assets_dir / filename}",
                )

    def test_all_five_json_schemas_and_conservative_countermeasures(self):
        """TC-DATA-02: Validate JSON syntax, schema contracts, and conservative CM rules."""
        parsed = {}
        for filename in EXPECTED_JSON_FILES:
            path = DATA_DIR / filename
            with path.open("r", encoding="utf-8") as f:
                parsed[filename] = json.load(f)

        # countermeasures.json schema & conservative checks
        cms = parsed["countermeasures.json"].get("countermeasures", [])
        self.assertEqual(len(cms), 16)
        cm_ids = set()
        for cm in cms:
            cm_id = cm.get("id")
            self.assertTrue(cm_id and cm_id.startswith("CTRL-"), f"Invalid CM id: {cm_id}")
            self.assertNotIn(cm_id, cm_ids, f"Duplicate CM id: {cm_id}")
            cm_ids.add(cm_id)

            cm_type = cm.get("type")
            self.assertIn(cm_type, ("Preventive", "Detective"), f"Invalid type on {cm_id}")
            self.assertTrue(cm.get("name"))
            self.assertTrue(cm.get("description"))
            self.assertIsInstance(cm.get("match_keywords"), list)
            self.assertGreater(len(cm["match_keywords"]), 0, f"Empty match_keywords on {cm_id}")
            if "exclude_keywords" in cm:
                excludes = cm["exclude_keywords"]
                self.assertIsInstance(excludes, list, f"exclude_keywords must be a list on {cm_id}")
                for kw in excludes:
                    self.assertIsInstance(kw, str, f"exclude_keywords item must be str on {cm_id}")
                    self.assertTrue(kw.strip(), f"Empty exclude_keywords item on {cm_id}")

            mods = (cm.get("cvss_impact") or {}).get("modified_metrics")
            self.assertIsInstance(mods, dict)
            if cm_type == "Detective":
                self.assertEqual(mods, {}, f"Detective {cm_id} must not modify CVSS metrics")
            else:
                self.assertGreater(len(mods), 0, f"Preventive {cm_id} has empty modified_metrics")
                for mod_key, target_val in mods.items():
                    self.assertIn(mod_key, MODIFIED_TO_BASE, f"Invalid mod key {mod_key} on {cm_id}")
                    base_key = MODIFIED_TO_BASE[mod_key]
                    self.assertIn(
                        target_val,
                        METRIC_MITIGATION_RANK[base_key],
                        f"Invalid value {mod_key}:{target_val} on {cm_id}",
                    )
                    if mod_key in ("MC", "MI", "MA"):
                        self.assertNotEqual(
                            target_val,
                            "N",
                            f"Conservative model violation: {cm_id} sets {mod_key}:N",
                        )

        # technical_triage_questions.json schema checks
        families = parsed["technical_triage_questions.json"].get("families", {})
        self.assertIn("generic", families)
        self.assertGreaterEqual(len(families), 6)
        question_ids = set()
        for fam_key, fam in families.items():
            self.assertTrue(fam.get("name"), f"Family {fam_key} missing name")
            self.assertIsInstance(fam.get("match_keywords"), list)
            questions = fam.get("questions", [])
            self.assertGreater(len(questions), 0, f"Family {fam_key} has no questions")
            for q in questions:
                qid = q.get("id")
                self.assertTrue(qid, f"Question missing id in {fam_key}")
                self.assertNotIn(qid, question_ids, f"Duplicate question id: {qid}")
                question_ids.add(qid)
                self.assertTrue(q.get("title"))
                self.assertTrue(q.get("question_to_ask"))
                self.assertTrue(q.get("analyst_guidance"))
                options = q.get("options", [])
                self.assertGreaterEqual(len(options), 2)
                for opt in options:
                    self.assertTrue(opt.get("label"))
                    self.assertIn(
                        opt.get("posture"),
                        ("Mitigante", "Aggravante", "Neutro"),
                        f"Invalid posture in {qid}",
                    )
                    self.assertTrue(opt.get("details"))

        # cvss_submetrics.json & context_questions.json basic structure
        submetrics = parsed["cvss_submetrics.json"].get("metrics", {})
        for base_k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
            self.assertIn(base_k, submetrics)
        self.assertIn("questions", parsed["context_questions.json"])

    def test_cvss_vector_validation(self):
        """TC-DATA-03: Strict validation accepts valid CVSS 3.0/3.1 and rejects malformed vectors."""
        self.assertTrue(is_valid_cvss3_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"))
        self.assertTrue(is_valid_cvss3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertFalse(is_valid_cvss3_vector("CVSS:3.0////////"))
        self.assertFalse(is_valid_cvss3_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/"))
        self.assertFalse(is_valid_cvss3_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertFalse(is_valid_cvss3_vector("Generally not directly scorable"))
        self.assertFalse(is_valid_cvss3_vector(""))
        self.assertFalse(is_valid_cvss3_vector(None))

    def test_cwe_normalization_and_html_unescape(self):
        """TC-DATA-04: Normalize CWE codes and strip 32-char hex ServiceNow sys_ids."""
        self.assertEqual(normalize_cwe_id("cwe-79"), ("CWE-79", None))
        self.assertEqual(normalize_cwe_id("CWE-89"), ("CWE-89", None))
        self.assertEqual(
            normalize_cwe_id("ac78c8b9db19a340f23780e23996193d"),
            ("", "ac78c8b9db19a340f23780e23996193d"),
        )
        self.assertEqual(normalize_cwe_id(""), ("", None))

        cleaned = clean_vulnerability_record({
            "id": "Test",
            "cwe_id": "ac78c8b9db19a340f23780e23996193d",
            "threat": "If the server doesn&#39;t handle &quot;headers&quot; &amp; cookies",
        })
        self.assertEqual(cleaned["cwe_id"], "")
        self.assertEqual(cleaned["cwe_sys_id"], "ac78c8b9db19a340f23780e23996193d")
        self.assertEqual(cleaned["threat"], 'If the server doesn\'t handle "headers" & cookies')

    def test_clean_vulnerability_record_strips_html_tags(self):
        """TC-DATA-05: Strip HTML markup while preserving non-HTML tokens like <|im_start|>."""
        cleaned = clean_vulnerability_record({
            "id": "NoSQL Injection",
            "cwe_id": "",
            "threat": '<p>&nbsp;First line.<br />Second&#39;s line.</p><ul style="list-style-position: inside;"><li>Item &quot;A&quot;</li><li>Item B</li></ul>',
            "mitigation_description": "<div>Use &lt;|im_start|&gt; safely.<br/>Done.</div>",
        })
        self.assertNotIn("<p>", cleaned["threat"])
        self.assertNotIn("</p>", cleaned["threat"])
        self.assertNotIn("<br", cleaned["threat"])
        self.assertNotIn("<ul", cleaned["threat"])
        self.assertNotIn("<li>", cleaned["threat"])
        self.assertIn("First line.", cleaned["threat"])
        self.assertIn("Second's line.", cleaned["threat"])
        self.assertIn('- Item "A"', cleaned["threat"])
        self.assertNotIn("<div>", cleaned["mitigation_description"])
        self.assertIn("<|im_start|>", cleaned["mitigation_description"])

    def test_catalog_sanitization_zero_residual_html_or_entities(self):
        """TC-DATA-05: Cleaned real catalog has zero residual HTML tags or HTML entities."""
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            raw_records = json.load(f).get("records", [])

        valid_cleaned = [
            clean_vulnerability_record(r)
            for r in raw_records
            if is_valid_cvss3_vector(r.get("cvss_vector"))
        ]
        self.assertEqual(len(valid_cleaned), 275)
        for rec in valid_cleaned:
            self.assertNotEqual(len(rec.get("cwe_id", "")), 32)
            for field in ("id", "threat", "mitigation_description"):
                val = rec.get(field) or ""
                self.assertIsNone(
                    HTML_ENTITY_RE.search(val),
                    f"Residual HTML entity in {rec['id']}.{field}: {val[:120]}",
                )
                self.assertIsNone(
                    HTML_TAG_CHECK_RE.search(val),
                    f"Residual HTML tag in {rec['id']}.{field}: {val[:120]}",
                )

    def test_catalog_recovery_counts_cloud_baselines_and_zero_mojibake(self):
        """TC-DATA-06: Verify catalog recovery source counts, Cloud/Cat. D baselines, zero mojibake, and Tab 1 placeholders."""
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            raw_records = json.load(f).get("records", [])

        self.assertEqual(len(raw_records), 284)

        source_counts = Counter(r.get("cvss_vector_source") for r in raw_records)
        self.assertEqual(source_counts["servicenow_native"], 185)
        self.assertEqual(source_counts["servicenow_normalized"], 82)
        self.assertEqual(source_counts["servicenow_truncated_reconstructed"], 2)
        self.assertEqual(source_counts["po_approved_baseline"], 6)
        self.assertEqual(source_counts["servicenow_unscorable"], 9)

        valid_raw = [r for r in raw_records if is_valid_cvss3_vector(r.get("cvss_vector"))]
        self.assertEqual(len(valid_raw), 275)

        cloud_records = [r for r in raw_records if r.get("cvss_vector_source") == "po_approved_baseline"]
        self.assertEqual(len(cloud_records), 6)
        for rec in cloud_records:
            self.assertTrue((rec.get("threat") or "").strip(), f"Cloud record missing threat: {rec.get('id')}")
            self.assertEqual(rec.get("cvss_vector_raw"), "")
            self.assertTrue(is_valid_cvss3_vector(rec.get("cvss_vector")))
            self.assertEqual(float(CVSS3(rec["cvss_vector"]).base_score), float(rec["cvss_base_score"]))

        cat_d_records = [
            r for r in raw_records if r.get("cvss_vector_source") == "servicenow_truncated_reconstructed"
        ]
        self.assertEqual(len(cat_d_records), 2)
        for rec in cat_d_records:
            self.assertTrue(is_valid_cvss3_vector(rec.get("cvss_vector")))
            self.assertEqual(float(CVSS3(rec["cvss_vector"]).base_score), float(rec["cvss_base_score"]))
        self.assertEqual({float(r["cvss_base_score"]) for r in cat_d_records}, {7.5, 9.1})

        mojibake_re = re.compile(r"(?:â€|Ã|\u00c2|\uFFFD)")
        cleaned_records = [clean_vulnerability_record(r) for r in valid_raw]
        self.assertEqual(len(cleaned_records), 275)
        for rec in cleaned_records:
            for field in (
                "id",
                "threat",
                "mitigation_description",
                "short_description",
                "summary",
                "cvss_vector_note",
            ):
                val = rec.get(field) or ""
                self.assertIsNone(
                    mojibake_re.search(val),
                    f"Residual mojibake in {rec.get('id')}.{field}: {val[:120]}",
                )

        for placeholder in ("Reflected Cross-Site Scripting", "SQL Injection", "S3 Bucket"):
            needle = placeholder.lower()
            matches = [rec for rec in cleaned_records if needle in (rec.get("id") or "").lower()]
            self.assertGreaterEqual(
                len(matches),
                1,
                f"Tab 1 placeholder '{placeholder}' has zero matches in cleaned catalog",
            )

    def test_servicenow_roundtrip_resolution_and_export_keys(self):
        """TC-DATA-07: Verify ServiceNow roundtrip lookup resolution, mojibake repair, export keys, and threat fallback."""
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            raw_records = json.load(f).get("records", [])

        cleaned_catalog = [
            clean_vulnerability_record(r)
            for r in raw_records
            if is_valid_cvss3_vector(r.get("cvss_vector"))
        ]

        self.assertEqual(
            repair_mojibake("Host Header Injection \u00e2\u20ac\u201c Browser Cache Poisoning"),
            "Host Header Injection \u2013 Browser Cache Poisoning",
        )
        self.assertEqual(
            repair_mojibake("Users\u00e2\u20ac\u2122 Password Hashes Displayed to Administrator"),
            "Users\u2019 Password Hashes Displayed to Administrator",
        )
        self.assertEqual(
            canonicalize_lookup_key("Users&#39; Password Hashes Displayed to Administrator"),
            canonicalize_lookup_key("Users\u2019 Password Hashes Displayed to Administrator"),
        )

        by_sys_id = resolve_vulnerability_record("5a64fb76c3ee2a10592fd32f05013173", cleaned_catalog)
        self.assertIsNotNone(by_sys_id)
        self.assertEqual(by_sys_id["id"], "Host Header Injection - Browser Cache Poisoning")

        by_raw_dash = resolve_vulnerability_record(
            "Host Header Injection \u00e2\u20ac\u201c Browser Cache Poisoning", cleaned_catalog
        )
        self.assertIsNotNone(by_raw_dash)
        self.assertEqual(by_raw_dash["id"], "Host Header Injection - Browser Cache Poisoning")

        by_raw_apos = resolve_vulnerability_record(
            "Users\u00e2\u20ac\u2122 Password Hashes Displayed to Administrator", cleaned_catalog
        )
        self.assertIsNotNone(by_raw_apos)
        self.assertEqual(by_raw_apos["id"], "Users' Password Hashes Displayed to Administrator")

        by_html_apos = resolve_vulnerability_record(
            "Users&#39; Password Hashes Displayed to Administrator", cleaned_catalog
        )
        by_typo_apos = resolve_vulnerability_record(
            "Users\u2019 Password Hashes Displayed to Administrator", cleaned_catalog
        )
        self.assertIsNotNone(by_html_apos)
        self.assertIsNotNone(by_typo_apos)
        self.assertEqual(by_html_apos["id"], "Users' Password Hashes Displayed to Administrator")
        self.assertEqual(by_typo_apos["id"], "Users' Password Hashes Displayed to Administrator")

        for empty_query in ("", "   ", None):
            self.assertIsNone(resolve_vulnerability_record(empty_query, cleaned_catalog))

        keys_dash = get_servicenow_roundtrip_keys(by_raw_dash)
        self.assertEqual(keys_dash["sys_id"], "5a64fb76c3ee2a10592fd32f05013173")
        self.assertEqual(
            keys_dash["source_id_raw"],
            "Host Header Injection \u00e2\u20ac\u201c Browser Cache Poisoning",
        )

        keys_apos = get_servicenow_roundtrip_keys(by_raw_apos)
        self.assertEqual(keys_apos["sys_id"], "b7647f76c3ee2a10592fd32f050131af")
        self.assertEqual(
            keys_apos["source_id_raw"],
            "Users\u00e2\u20ac\u2122 Password Hashes Displayed to Administrator",
        )

        s3_rec = resolve_vulnerability_record("Publicly Accessible S3 Bucket", cleaned_catalog)
        self.assertIsNotNone(s3_rec)
        keys_s3 = get_servicenow_roundtrip_keys(s3_rec)
        self.assertEqual(keys_s3["cvss_vector_raw"], "")
        self.assertEqual(keys_s3["sys_id"], "")
        self.assertEqual(keys_s3["source_id_raw"], "Publicly Accessible S3 Bucket")

        fallback_rec = clean_vulnerability_record({
            "id": "Fallback Test",
            "threat": "",
            "short_description": "Test desc",
        })
        self.assertEqual(fallback_rec["threat"], "Test desc")


class EngineUnitTests(SimpleTestCase):
    def test_load_countermeasures_map_from_data_dir_and_no_hardcoded_ids(self):
        """TC-ENG-01: Dynamic loading from countermeasures.json and zero hardcoded CTRL-* in engine.py."""
        cm_map = load_countermeasures_map()
        self.assertEqual(len(cm_map), 16)
        self.assertIn("CTRL-WAF", cm_map)
        self.assertIn("CTRL-CSP", cm_map)
        self.assertIn("CTRL-PREP-STMT", cm_map)
        self.assertEqual(cm_map["CTRL-CSP"]["cvss_impact"]["modified_metrics"], {"MAC": "H"})
        self.assertEqual(
            cm_map["CTRL-PREP-STMT"]["cvss_impact"]["modified_metrics"],
            {"MAC": "H", "MI": "L"},
        )

        engine_source = (Path(__file__).resolve().parent / "engine.py").read_text(encoding="utf-8")
        hardcoded_ids = re.findall(r"CTRL-[A-Z0-9-]+", engine_source)
        self.assertEqual(hardcoded_ids, [], f"Hardcoded countermeasure IDs in engine.py: {hardcoded_ids}")

    def test_conservative_json_rules_applied(self):
        """TC-ENG-02: Conservative model lowers risk without zeroing impact metrics to N."""
        res = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-PREP-STMT"],
        )
        self.assertNotIn("error", res)
        self.assertEqual(res["original_score"], 9.8)
        self.assertIn("/MAC:H/MI:L", res["modified_vector"])
        self.assertNotIn("MC:N", res["modified_vector"])
        self.assertNotIn("MI:N", res["modified_vector"])
        self.assertLess(res["real_risk_score"], res["original_score"])
        self.assertGreater(res["real_risk_score"], 0.0)

    def test_never_worsens_metric_when_base_already_stronger(self):
        """TC-ENG-03: Anti-worsening guard prevents worsening A:N via MA:L or AV:L via MAV:A."""
        res = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            ["CTRL-DDOS"],
        )
        self.assertNotIn("MA:L", res["modified_vector"])
        self.assertEqual(res["real_risk_score"], res["original_score"])
        self.assertEqual(res["severity_rating"], score_to_severity(res["real_risk_score"]))

    def test_order_independent_strongest_mitigation_wins(self):
        """TC-ENG-04: Commutative order-independent merge; deduplicates IDs and ignores unknown IDs."""
        custom_map = {
            "CM-STRONG": {
                "id": "CM-STRONG",
                "name": "Strong Control",
                "type": "Preventive",
                "cvss_impact": {"modified_metrics": {"MC": "N"}, "justification": "Strong"},
            },
            "CM-WEAK": {
                "id": "CM-WEAK",
                "name": "Weak Control",
                "type": "Preventive",
                "cvss_impact": {"modified_metrics": {"MC": "L"}, "justification": "Weak"},
            },
        }
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        res_a = calculate_real_risk(
            vec, ["CM-STRONG", "CM-WEAK", "CM-STRONG", "CM-UNKNOWN"], countermeasures_map=custom_map
        )
        res_b = calculate_real_risk(vec, ["CM-WEAK", "CM-STRONG"], countermeasures_map=custom_map)

        self.assertEqual(res_a["modified_vector"], res_b["modified_vector"])
        self.assertEqual(res_a["real_risk_score"], res_b["real_risk_score"])
        self.assertEqual(len(res_a["applied_mitigations"]), 2)
        self.assertIn("MC:N", res_a["modified_vector"])
        self.assertEqual(res_a["real_risk_score"], 0.0)
        self.assertEqual(res_a["severity_rating"], "None")

    def test_net_seg_first_cvss31_semantics(self):
        """TC-ENG-05: CTRL-NET-SEG uses MAV:A and MAC:H (never MUI:R) and never worsens AV:L."""
        cm_map = load_countermeasures_map()
        self.assertEqual(
            cm_map["CTRL-NET-SEG"]["cvss_impact"]["modified_metrics"],
            {"MAV": "A", "MAC": "H"},
        )

        res_net = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-NET-SEG"],
        )
        self.assertIn("/MAV:A/MAC:H", res_net["modified_vector"])
        self.assertNotIn("MUI:", res_net["modified_vector"])
        self.assertLess(res_net["real_risk_score"], res_net["original_score"])

        res_local = calculate_real_risk(
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-NET-SEG"],
        )
        self.assertNotIn("MAV:", res_local["modified_vector"])
        self.assertIn("/MAC:H", res_local["modified_vector"])
        self.assertLess(res_local["real_risk_score"], res_local["original_score"])

    def test_rate_limit_ato_vector_first_cvss31_semantics(self):
        """TC-ENG-06: CTRL-RATE-LIMIT applies MAC:H on ATO (A:N) without worsening A:N, and both on DoS (A:H)."""
        cm_map = load_countermeasures_map()
        self.assertEqual(
            cm_map["CTRL-RATE-LIMIT"]["cvss_impact"]["modified_metrics"],
            {"MAC": "H", "MA": "L"},
        )

        res_ato = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            ["CTRL-RATE-LIMIT"],
        )
        self.assertIn("/MAC:H", res_ato["modified_vector"])
        self.assertNotIn("MA:L", res_ato["modified_vector"])
        self.assertLess(res_ato["real_risk_score"], res_ato["original_score"])

        res_dos = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            ["CTRL-RATE-LIMIT"],
        )
        self.assertIn("/MAC:H/MA:L", res_dos["modified_vector"])
        self.assertLess(res_dos["real_risk_score"], res_dos["original_score"])

    def test_detective_controls_do_not_change_score(self):
        """TC-ENG-07: Detective controls produce 0.0 CVSS variation and leave vector unchanged."""
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        res = calculate_real_risk(vec, ["CTRL-EDR", "CTRL-SIEM"])
        self.assertEqual(res["real_risk_score"], res["original_score"])
        self.assertEqual(res["modified_vector"], vec)
        self.assertEqual(len(res["applied_mitigations"]), 2)
        for m in res["applied_mitigations"]:
            self.assertEqual(m["type"], "Detective")
            self.assertIn("0.0", m["effect"])

    def test_severity_rating_coherence_across_all_bands(self):
        """TC-ENG-08: severity_rating always matches real_risk_score across all CVSS bands."""
        vectors = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "None"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "Low"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "High"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Critical"),
        ]
        for vec, expected_rating in vectors:
            res = calculate_real_risk(vec, [])
            self.assertEqual(res["severity_rating"], expected_rating)
            self.assertEqual(res["severity_rating"], score_to_severity(res["real_risk_score"]))

    def test_action_guidance_and_priority_without_preventive_mitigations(self):
        """TC-ENG-09: Honest action_priority and action_guidance with base 0.0 and without preventive mitigations."""
        cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "P4 - Informational / None"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "P4 - Low Priority"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "P3 - Medium Priority"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "P2 - High Priority"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "P1 - Critical Priority"),
        ]
        for vector, expected_score, expected_priority in cases:
            res = calculate_real_risk(vector, [])
            self.assertEqual(res["original_score"], expected_score)
            self.assertEqual(res["real_risk_score"], expected_score)
            self.assertEqual(res["action_priority"], expected_priority)
            guidance_lower = res["action_guidance"].lower()
            self.assertNotIn("contromisure attive", guidance_lower)
            self.assertNotIn("compensative", guidance_lower)
            self.assertNotIn("difese attive", guidance_lower)

    def test_action_guidance_with_detective_only_and_with_preventive_reductions(self):
        """TC-ENG-09: Detective-only controls do not claim preventive mitigation; Preventive reductions do."""
        # Detective-only on Low 3.7 must stay P4 - Low Priority (not P4 - Low / Mitigated)
        res_det = calculate_real_risk("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", ["CTRL-SIEM"])
        self.assertEqual(res_det["action_priority"], "P4 - Low Priority")
        self.assertNotIn("compensative", res_det["action_guidance"].lower())

        # Preventive reduction on Medium 5.3 -> Low 3.7 becomes P4 - Low / Mitigated
        res_prev = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", ["CTRL-CSP"])
        self.assertLess(res_prev["real_risk_score"], res_prev["original_score"])
        self.assertEqual(res_prev["action_priority"], "P4 - Low / Mitigated")

    def test_catalog_score_profile_diff_and_signed_deltas(self):
        """TC-ENG-10: clean_vulnerability_record catalog scores, Tab 1 profile diff, and signed deltas."""
        valid_rec = clean_vulnerability_record({
            "id": "Sample Finding",
            "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "cvss_base_score": "9.9",
        })
        self.assertEqual(valid_rec["catalog_base_score"], 5.3)
        self.assertEqual(valid_rec["catalog_severity_rating"], "Medium")
        self.assertEqual(valid_rec["cvss_base_score"], "9.9")

        invalid_rec = clean_vulnerability_record({
            "id": "Malformed Finding",
            "cvss_vector": "CVSS:3.0////////",
        })
        self.assertIsNone(invalid_rec["catalog_base_score"])
        self.assertEqual(invalid_rec["catalog_severity_rating"], "")

        # Caso 1: Attenuazione Tab 1 + Tab 3 (Azure Storage)
        cat_1 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        prof_1 = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        res_1 = calculate_real_risk(prof_1, ["CTRL-ENC-REST"], catalog_vector_str=cat_1)
        self.assertEqual(res_1["catalog_score"], 7.5)
        self.assertEqual(res_1["catalog_severity_rating"], "High")
        self.assertEqual(res_1["original_score"], 6.5)
        self.assertEqual(res_1["original_severity_rating"], "Medium")
        self.assertIs(res_1["is_profile_modified"], True)
        self.assertEqual(res_1["base_metric_changes"], [{"metric": "AV", "from": "N", "to": "A"}])
        self.assertEqual(res_1["profile_delta"], -1.0)
        self.assertLess(res_1["countermeasure_delta"], 0.0)
        self.assertEqual(res_1["total_delta"], round(res_1["real_risk_score"] - 7.5, 1))

        # Caso 2: CVSS:3.0/ vs CVSS:3.1/ invariato (nessun -0.0 nei delta)
        cat_2 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        prof_2 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        res_2 = calculate_real_risk(prof_2, [], catalog_vector_str=cat_2)
        self.assertIs(res_2["is_profile_modified"], False)
        self.assertEqual(res_2["base_metric_changes"], [])
        self.assertEqual(res_2["profile_delta"], 0.0)
        self.assertEqual(res_2["countermeasure_delta"], 0.0)
        self.assertEqual(res_2["total_delta"], 0.0)
        self.assertEqual(math.copysign(1.0, res_2["profile_delta"]), 1.0)
        self.assertEqual(math.copysign(1.0, res_2["countermeasure_delta"]), 1.0)
        self.assertEqual(math.copysign(1.0, res_2["total_delta"]), 1.0)

        # Caso 3: Aggravamento Tab 1 + Parziale Mitigazione Tab 3
        cat_3 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        prof_3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        res_3 = calculate_real_risk(prof_3, ["CTRL-RATE-LIMIT"], catalog_vector_str=cat_3)
        self.assertEqual(res_3["catalog_score"], 5.3)
        self.assertEqual(res_3["original_score"], 7.5)
        self.assertEqual(res_3["real_risk_score"], 5.9)
        self.assertEqual(res_3["profile_delta"], 2.2)
        self.assertEqual(res_3["countermeasure_delta"], -1.6)
        self.assertEqual(res_3["total_delta"], 0.6)
        self.assertEqual(res_3["base_metric_changes"], [{"metric": "C", "from": "L", "to": "H"}])

        # Caso 4: catalog_vector_str invalido
        res_4 = calculate_real_risk(prof_1, [], catalog_vector_str="INVALID")
        self.assertIn("error", res_4)


class ApiEndpointTests(SimpleTestCase):
    def setUp(self):
        self.client = APIClient()

    def test_get_data_filters_malformed_vectors_and_hex_cwes(self):
        """TC-API-01: GET /api/data/ returns 275 valid cleaned vulnerabilities and 16 countermeasures."""
        resp = self.client.get("/api/data/")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()

        vulns = body["vulnerabilities"]
        self.assertEqual(len(vulns), 275)
        for v in vulns:
            self.assertTrue(is_valid_cvss3_vector(v["cvss_vector"]))
            self.assertFalse(len(v["cwe_id"]) == 32)
            self.assertNotIn("&#39;", v.get("threat", ""))
            self.assertNotIn("<p>", v.get("threat", ""))
            self.assertNotIn("<br", v.get("threat", ""))

        self.assertEqual(len(body["countermeasures"]), 16)
        self.assertIn("cvss_submetrics", body)
        self.assertIn("context_questions", body)
        self.assertIn("technical_triage_questions", body)

    def test_calculate_endpoint_accepts_technical_answers_and_rejects_bad_vector(self):
        """TC-API-02, TC-API-04: POST /api/calculate/ validates vectors and echoes technical_answers."""
        bad_resp = self.client.post(
            "/api/calculate/",
            {"cvss_vector": "CVSS:3.0////////", "active_countermeasures": ["CTRL-WAF"]},
            format="json",
        )
        self.assertEqual(bad_resp.status_code, 400)

        ok_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "active_countermeasures": ["CTRL-WAF", "CTRL-SIEM"],
                "technical_answers": {"q1": {"label": "Yes", "posture": "Mitigante"}},
            },
            format="json",
        )
        self.assertEqual(ok_resp.status_code, 200)
        data = ok_resp.json()
        self.assertEqual(data["technical_answers"], {"q1": {"label": "Yes", "posture": "Mitigante"}})
        self.assertIn("/MAC:H/MA:L", data["modified_vector"])
        self.assertLess(data["real_risk_score"], data["original_score"])

    def test_calculate_endpoint_context_answers_fallback_and_precedence(self):
        """TC-API-03: POST /api/calculate/ falls back to context_answers and prefers technical_answers."""
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        fallback_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec,
                "active_countermeasures": [],
                "context_answers": {"legacy_q": "value"},
            },
            format="json",
        )
        self.assertEqual(fallback_resp.status_code, 200)
        self.assertEqual(fallback_resp.json()["technical_answers"], {"legacy_q": "value"})

        both_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec,
                "active_countermeasures": [],
                "technical_answers": {"new_q": "preferred"},
                "context_answers": {"legacy_q": "ignored"},
            },
            format="json",
        )
        self.assertEqual(both_resp.status_code, 200)
        self.assertEqual(both_resp.json()["technical_answers"], {"new_q": "preferred"})

    def test_calculate_endpoint_missing_vector_returns_400(self):
        """TC-API-04: POST /api/calculate/ returns HTTP 400 when cvss_vector is missing or empty."""
        for payload in ({}, {"cvss_vector": ""}, {"cvss_vector": None}):
            resp = self.client.post("/api/calculate/", payload, format="json")
            self.assertEqual(resp.status_code, 400)
            self.assertIn("error", resp.json())

    def test_calculate_endpoint_rejects_invalid_active_countermeasures_type(self):
        """TC-SEC-03: POST /api/calculate/ returns HTTP 400 when active_countermeasures is not a list of strings."""
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        invalid_values = [
            "CTRL-WAF",
            [123],
            ["CTRL-WAF", 456],
            {"id": "CTRL-WAF"},
            None,
        ]
        for bad_cms in invalid_values:
            resp = self.client.post(
                "/api/calculate/",
                {"cvss_vector": vec, "active_countermeasures": bad_cms},
                format="json",
            )
            self.assertEqual(
                resp.status_code,
                400,
                f"Expected HTTP 400 for active_countermeasures={bad_cms!r}, got {resp.status_code}",
            )
            self.assertIn("error", resp.json())

        # Omitting active_countermeasures remains valid (defaults to [])
        ok_resp = self.client.post("/api/calculate/", {"cvss_vector": vec}, format="json")
        self.assertEqual(ok_resp.status_code, 200)

    def test_aux_endpoints_submetrics_and_context_questions(self):
        """TC-API-05: GET /api/submetrics/ and GET /api/context-questions/ return valid JSON."""
        sm_resp = self.client.get("/api/submetrics/")
        self.assertEqual(sm_resp.status_code, 200)
        self.assertIn("metrics", sm_resp.json())

        cq_resp = self.client.get("/api/context-questions/")
        self.assertEqual(cq_resp.status_code, 200)
        self.assertIn("questions", cq_resp.json())

    def test_catalog_score_in_get_data_and_catalog_vector_in_calculate(self):
        """TC-API-06: GET /api/data/ exposes catalog_base_score/rating and POST /api/calculate/ validates catalog_vector."""
        data_resp = self.client.get("/api/data/")
        self.assertEqual(data_resp.status_code, 200)
        vulns = data_resp.json()["vulnerabilities"]
        self.assertEqual(len(vulns), 275)
        for v in vulns:
            self.assertIsInstance(v.get("catalog_base_score"), float)
            self.assertEqual(
                v["catalog_base_score"],
                float(CVSS3(v["cvss_vector"]).base_score),
            )
            self.assertTrue(v.get("catalog_severity_rating"))
            self.assertEqual(
                v["catalog_severity_rating"],
                score_to_severity(v["catalog_base_score"]),
            )

        prof_vec = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        for payload in (
            {"cvss_vector": prof_vec, "active_countermeasures": []},
            {"cvss_vector": prof_vec, "active_countermeasures": [], "catalog_vector": None},
        ):
            resp = self.client.post("/api/calculate/", payload, format="json")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertIs(body["is_profile_modified"], False)
            self.assertEqual(body["base_metric_changes"], [])
            self.assertEqual(body["profile_delta"], 0.0)
            self.assertEqual(body["catalog_vector"], prof_vec)

        for bad_cat in ("", 123, "INVALID", "CVSS:3.0////////"):
            resp = self.client.post(
                "/api/calculate/",
                {
                    "cvss_vector": prof_vec,
                    "active_countermeasures": [],
                    "catalog_vector": bad_cat,
                },
                format="json",
            )
            self.assertEqual(
                resp.status_code,
                400,
                f"Expected HTTP 400 for catalog_vector={bad_cat!r}, got {resp.status_code}",
            )
            self.assertIn("error", resp.json())

        cat_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        diff_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": prof_vec,
                "catalog_vector": cat_vec,
                "active_countermeasures": ["CTRL-ENC-REST"],
            },
            format="json",
        )
        self.assertEqual(diff_resp.status_code, 200)
        res = diff_resp.json()
        expected_new_fields = (
            "original_severity_rating",
            "catalog_vector",
            "catalog_score",
            "catalog_severity_rating",
            "base_metric_changes",
            "is_profile_modified",
            "profile_delta",
            "countermeasure_delta",
            "total_delta",
        )
        for field in expected_new_fields:
            self.assertIn(field, res)
        self.assertEqual(res["original_severity_rating"], "Medium")
        self.assertEqual(res["catalog_vector"], cat_vec)
        self.assertEqual(res["catalog_score"], 7.5)
        self.assertEqual(res["catalog_severity_rating"], "High")
        self.assertEqual(res["base_metric_changes"], [{"metric": "AV", "from": "N", "to": "A"}])
        self.assertIs(res["is_profile_modified"], True)
        self.assertEqual(res["profile_delta"], -1.0)
        self.assertLess(res["countermeasure_delta"], 0.0)
        self.assertEqual(res["total_delta"], round(res["real_risk_score"] - 7.5, 1))


class MatchingContractTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            raw_vulns = json.load(f).get("records", [])
        cls.vulns_by_id = {
            cleaned["id"]: cleaned
            for r in raw_vulns
            if is_valid_cvss3_vector(r.get("cvss_vector"))
            for cleaned in (clean_vulnerability_record(r),)
        }
        with (DATA_DIR / "technical_triage_questions.json").open("r", encoding="utf-8") as f:
            cls.families = json.load(f).get("families", {})
        with (DATA_DIR / "countermeasures.json").open("r", encoding="utf-8") as f:
            cls.countermeasures = json.load(f).get("countermeasures", [])

    def test_triage_family_matching_true_positives(self):
        """TC-MATCH-01: Tab 2 triage family matching accurately detects core families and avoids storage/upload drift."""
        expected = {
            "Reflected Cross-Site Scripting (XSS)": "xss",
            "Stored Cross-Site Scripting (XSS)": "xss",
            "DOM Based Cross-Site Scripting": "xss",
            "Stored HTML Injection": "xss",
            "SQL Injection": "sqli",
            "NoSQL Injection": "sqli",
            "Server-Side Request Forgery": "ssrf",
            "Insecure AWS IMDS Configuration": "ssrf",
            "Authentication Bypass": "auth_session",
            "Account Takeover (ATO) Protections / Account Lockout After Failed Logins": "auth_session",
            "JWT Missing Signature Verification": "auth_session",
            "SAML Misconfiguration": "auth_session",
            "OpenID/OAuth Misconfiguration": "auth_session",
        }
        for vuln_id, expected_fam in expected.items():
            self.assertIn(vuln_id, self.vulns_by_id)
            actual = _detect_triage_family(self.vulns_by_id[vuln_id], self.families)
            self.assertEqual(actual, expected_fam, f"{vuln_id} expected {expected_fam}, got {actual}")

        for non_auth in (
            "Insecure Secrets Storage",
            "Secrets in Plain Text",
            "Uploaded File Types Not Restricted",
        ):
            self.assertIn(non_auth, self.vulns_by_id)
            actual = _detect_triage_family(self.vulns_by_id[non_auth], self.families)
            self.assertNotEqual(actual, "auth_session", f"{non_auth} should not match auth_session")

    def test_triage_family_matching_no_crypto_or_csrf_false_positives(self):
        """TC-MATCH-02: Tab 2 must not misclassify crypto/TLS/CSRF vulnerabilities into auth_session (MFA/Lockout)."""
        for vuln_id in (
            "Deprecated Public Key Length",
            "Lack of Perfect Forward Secrecy (PFS)",
            "CSRF Token Misconfiguration",
        ):
            self.assertIn(vuln_id, self.vulns_by_id)
            actual = _detect_triage_family(self.vulns_by_id[vuln_id], self.families)
            self.assertNotEqual(
                actual,
                "auth_session",
                f"FA-01 false positive: '{vuln_id}' misclassified into auth_session",
            )

    def test_countermeasures_matching_true_positives(self):
        """TC-MATCH-03: Tab 3 countermeasure matching includes expected pertinent controls for core findings."""
        expected_subset = {
            "SQL Injection": {"CTRL-WAF", "CTRL-RASP", "CTRL-PREP-STMT", "CTRL-SIEM"},
            "NoSQL Injection": {"CTRL-WAF", "CTRL-RASP", "CTRL-PREP-STMT", "CTRL-SIEM"},
            "Reflected Cross-Site Scripting (XSS)": {"CTRL-WAF", "CTRL-CSP", "CTRL-SIEM"},
            "Server-Side Request Forgery": {"CTRL-NET-SEG", "CTRL-SIEM"},
            "Denial of Service Attack": {"CTRL-DDOS", "CTRL-RATE-LIMIT", "CTRL-SIEM"},
            "Website Vulnerable to Clickjacking Attacks": {"CTRL-CSP", "CTRL-SIEM"},
            "Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)": {
                "CTRL-ENC-TRANSIT",
                "CTRL-SIEM",
            },
            "Insecure Password Storage": {"CTRL-ENC-REST", "CTRL-SIEM"},
        }
        for vuln_id, required_cms in expected_subset.items():
            self.assertIn(vuln_id, self.vulns_by_id)
            actual = _match_countermeasures(self.vulns_by_id[vuln_id], self.countermeasures)
            self.assertTrue(
                required_cms.issubset(actual),
                f"{vuln_id} missing expected CMs {required_cms - actual} (matched: {actual})",
            )

    def test_countermeasures_matching_no_false_positives(self):
        """TC-MATCH-04: Tab 3 must not attach irrelevant countermeasures due to overly broad keywords (FA-02)."""
        forbidden_pairs = [
            ("NoSQL Injection", "CTRL-MFA"),
            ("Insecure Password Storage", "CTRL-RATE-LIMIT"),
            ("Source Map Files Present", "CTRL-API-GW"),
            ("Hardcoded Secrets", "CTRL-API-GW"),
            ("Reused Secrets", "CTRL-API-GW"),
            ("Secret Information Displayed To Users", "CTRL-API-GW"),
            ("Deprecated Public Key Length", "CTRL-MFA"),
            ("Cookie Without HttpOnly Attribute", "CTRL-MFA"),
            ("Cookie Without HttpOnly Attribute", "CTRL-RATE-LIMIT"),
            ("Login Form Allows Unmasked Password", "CTRL-ENC-REST"),
            ("Login Form Allows Unmasked Password", "CTRL-RATE-LIMIT"),
            ("HTTP Basic Authentication in Use", "CTRL-ENC-REST"),
            ("Insecure Secrets Storage", "CTRL-ENC-TRANSIT"),
        ]
        failures = []
        for vuln_id, forbidden_cm in forbidden_pairs:
            self.assertIn(vuln_id, self.vulns_by_id)
            matched = _match_countermeasures(self.vulns_by_id[vuln_id], self.countermeasures)
            if forbidden_cm in matched:
                failures.append(f"{vuln_id} -> {forbidden_cm}")

        self.assertEqual(
            failures,
            [],
            f"FA-02 false positive countermeasure matches detected: {failures}",
        )

    def test_recovered_and_cloud_countermeasure_matching_with_excludes(self):
        """TC-MATCH-05: Verify matching of recovered/Cloud records, exclude_keywords for CTRL-MFA, and Tab 2 routing."""
        self.assertEqual(len(self.vulns_by_id), 275)

        mfa_brute = _match_countermeasures(
            self.vulns_by_id["Multi-Factor Authentication Brute-Forcing"], self.countermeasures
        )
        self.assertTrue({"CTRL-RATE-LIMIT", "CTRL-SIEM"}.issubset(mfa_brute))
        self.assertNotIn("CTRL-MFA", mfa_brute)

        reusable_mfa = _match_countermeasures(
            self.vulns_by_id["Reusable Multi-Factor Authentication Code"], self.countermeasures
        )
        self.assertNotIn("CTRL-MFA", reusable_mfa)

        jwt_none = _match_countermeasures(
            self.vulns_by_id['JSON Web Token Allows "None" Algorithm'], self.countermeasures
        )
        self.assertTrue({"CTRL-DIG-SIGN", "CTRL-SIEM"}.issubset(jwt_none))

        for storage_id in (
            "Publicly Accessible S3 Bucket",
            "Azure Storage Account Public Access",
            "OCI Object Storage Public Visibility",
        ):
            matched = _match_countermeasures(self.vulns_by_id[storage_id], self.countermeasures)
            self.assertTrue(
                {"CTRL-ENC-REST", "CTRL-NET-SEG", "CTRL-SIEM"}.issubset(matched),
                f"{storage_id} missing expected CMs (matched: {matched})",
            )

        iam_role = _match_countermeasures(
            self.vulns_by_id["Overly Permissive IAM Role"], self.countermeasures
        )
        self.assertTrue({"CTRL-PAM", "CTRL-SIEM"}.issubset(iam_role))
        self.assertNotIn("CTRL-NET-SEG", iam_role)

        outbound_sg = _match_countermeasures(
            self.vulns_by_id["Unrestricted Outbound Security Group"], self.countermeasures
        )
        self.assertTrue({"CTRL-NET-SEG", "CTRL-SIEM"}.issubset(outbound_sg))

        priv_cloud_mfa = _match_countermeasures(
            self.vulns_by_id["Missing MFA for Privileged Cloud Accounts"], self.countermeasures
        )
        self.assertTrue({"CTRL-PAM", "CTRL-SIEM"}.issubset(priv_cloud_mfa))
        self.assertNotIn("CTRL-NET-SEG", priv_cloud_mfa)

        for cloud_id in (
            "Publicly Accessible S3 Bucket",
            "Overly Permissive IAM Role",
            "Unrestricted Outbound Security Group",
            "Azure Storage Account Public Access",
            "OCI Object Storage Public Visibility",
        ):
            self.assertEqual(
                _detect_triage_family(self.vulns_by_id[cloud_id], self.families),
                "cloud_misconfig",
                f"{cloud_id} should route to cloud_misconfig in Tab 2",
            )

        self.assertEqual(
            _detect_triage_family(
                self.vulns_by_id["Missing MFA for Privileged Cloud Accounts"], self.families
            ),
            "auth_session",
        )


class FrontendContractTests(SimpleTestCase):
    def test_frontend_app_vue_data_driven_excludes_and_alias_search(self):
        """TC-UI-07: Static check on frontend/src/App.vue for data-driven excludes, alias search, and XSS hygiene."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        self.assertNotIn("CTRL-MFA", source)
        self.assertNotIn("v-html", source)
        self.assertIn("exclude_keywords", source)
        self.assertIn("normalizeSearchText", source)
        self.assertIn("source_id_raw", source)
        self.assertIn("source_aliases", source)

    def test_frontend_app_vue_verbale_traceability_and_signed_deltas(self):
        """TC-UI-08: Static check on frontend/src/App.vue for verbale traceability, signed deltas, and hygiene."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        for token in (
            "catalog_vector",
            "formatSignedDelta",
            "deltaColorClass",
            "resolveSubmetricLabel",
            "#### Profilazione Operativa CVSS (Tab 1):",
            "Vettore Base di Catalogo",
            "Vettore Base Profilato (Tab 1)",
            "Confermato invariato in Tab 1",
        ):
            self.assertIn(token, source)

        self.assertNotIn("v-html", source)
        self.assertNotIn("CTRL-", source)
        self.assertNotIn("Riduzione", source)
