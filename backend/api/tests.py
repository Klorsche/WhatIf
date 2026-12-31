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
    ENV_TO_RANK_KEY,
    METRIC_MITIGATION_RANK,
    MODIFIED_TO_BASE,
    PERTINENCE_EXCLUDED,
    PERTINENCE_OUT_OF_SCOPE,
    PERTINENCE_PERTINENT,
    REQUIRED_BASE_METRICS,
    SUBMETRICS_FILE,
    calculate_real_risk,
    canonicalize_lookup_key,
    clean_vulnerability_record,
    evaluate_all_countermeasures_pertinence,
    evaluate_all_triage_questions_pertinence,
    get_default_fastweb_submetric,
    get_servicenow_roundtrip_keys,
    is_valid_cvss3_vector,
    load_countermeasures_map,
    load_cvss_submetrics,
    load_triage_questions_map,
    load_vulnerability_catalog_index,
    normalize_cwe_id,
    normalize_fastweb_submetric_key,
    parse_vector_to_dict,
    repair_mojibake,
    resolve_fastweb_cvss_profile,
    resolve_fastweb_submetric,
    resolve_triage_family,
    resolve_vulnerability_by_id,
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
    """Delegate to authoritative backend resolve_triage_family() (IDEA-20 G10)."""
    return resolve_triage_family(vuln, {"families": families})


def _match_countermeasures(vuln, countermeasures):
    """Delegate to authoritative backend evaluate_all_countermeasures_pertinence() (IDEA-20 G7)."""
    cm_map = {cm["id"]: cm for cm in countermeasures if isinstance(cm, dict) and cm.get("id")}
    vec = vuln.get("cvss_vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    metrics = parse_vector_to_dict(vec)
    pert = evaluate_all_countermeasures_pertinence(cm_map, vuln, metrics, metrics)
    return {cid for cid, info in pert.items() if info.get("is_pertinent")}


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
        self.assertEqual(len(cms), 17)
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
        # 275 baseline valid records + 9 newly added ServiceNow 2026 export records = 284
        self.assertEqual(len(valid_cleaned), 284)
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
        """TC-DATA-06: Verify catalog recovery/2026 source counts, official ServiceNow CWE merge, Cloud/Cat. D baselines, zero mojibake, and Tab 1 placeholders."""
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            payload = json.load(f)
            raw_records = payload.get("records", [])

        # 284 historical records + 9 net-new 2026 ServiceNow export records = 293
        self.assertEqual(len(raw_records), 293)

        source_counts = Counter(r.get("cvss_vector_source") for r in raw_records)
        self.assertEqual(source_counts["servicenow_native"], 185)
        self.assertEqual(source_counts["servicenow_normalized"], 82)
        self.assertEqual(source_counts["servicenow_truncated_reconstructed"], 2)
        self.assertEqual(source_counts["po_approved_baseline"], 6)
        self.assertEqual(source_counts["servicenow_export_2026"], 9)
        self.assertEqual(source_counts["servicenow_unscorable"], 9)

        official_cwe_records = [r for r in raw_records if r.get("cwe_source") == "servicenow_official"]
        analyst_cwe_records = [r for r in raw_records if r.get("cwe_source") == "analyst_proposed"]
        self.assertEqual(len(official_cwe_records), 173)
        self.assertEqual(len(analyst_cwe_records), 120)
        for rec in official_cwe_records + analyst_cwe_records:
            self.assertTrue(_is_valid_cwe(rec.get("cwe_id")), f"Invalid CWE on {rec.get('id')}: {rec.get('cwe_id')}")

        meta = payload.get("metadata", {})
        self.assertEqual(meta.get("official_cwe_records_total"), 173)
        self.assertEqual(meta.get("analyst_proposed_cwe_records"), 120)
        self.assertEqual(meta.get("missing_cwe_records_scorable"), 0)

        valid_raw = [r for r in raw_records if is_valid_cvss3_vector(r.get("cvss_vector"))]
        self.assertEqual(len(valid_raw), 284)
        for rec in valid_raw:
            self.assertTrue(_is_valid_cwe(rec.get("cwe_id")), f"Missing/invalid CWE on scorable record {rec.get('id')}")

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
        self.assertEqual(len(cleaned_records), 284)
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
        self.assertEqual(by_raw_dash["cwe_id"], "CWE-444")
        self.assertEqual(by_raw_dash["cwe_source"], "servicenow_official")
        self.assertEqual(len(keys_dash["cwe_sys_id"]), 32)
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

    def test_triage_questions_idea15_schema_and_no_double_counting(self):
        """TC-DATA-08: Validate IDEA-15 technical_triage_questions.json schema, metrics, and anti-double-counting."""
        with (DATA_DIR / "technical_triage_questions.json").open("r", encoding="utf-8") as f:
            tq_data = json.load(f)
        with (DATA_DIR / "countermeasures.json").open("r", encoding="utf-8") as f:
            cm_list = json.load(f).get("countermeasures", [])

        cm_by_id = {cm["id"]: cm for cm in cm_list}
        families = tq_data.get("families", {})
        self.assertEqual(len(families), 11)

        total_questions = 0
        total_options = 0

        for fam_key, fam in families.items():
            questions = fam.get("questions", [])
            total_questions += len(questions)
            for q in questions:
                qid = q.get("id")
                for opt in q.get("options", []):
                    total_options += 1
                    posture = opt.get("posture")
                    linked = opt.get("linked_countermeasures")
                    self.assertIsInstance(linked, list, f"{qid}/{opt.get('label')}: linked_countermeasures must be list")
                    for cm_id in linked:
                        self.assertIsInstance(cm_id, str)
                        self.assertIn(cm_id, cm_by_id, f"Unknown linked CM {cm_id} in {qid}")
                    if linked:
                        self.assertEqual(
                            posture,
                            "Mitigante",
                            f"{qid}/{opt.get('label')}: non-empty linked_countermeasures requires posture=Mitigante",
                        )

                    tci = opt.get("triage_cvss_impact")
                    self.assertIsInstance(tci, dict, f"{qid}/{opt.get('label')}: triage_cvss_impact must be dict")
                    mods = tci.get("modified_metrics")
                    justification = tci.get("justification")
                    self.assertIsInstance(mods, dict, f"{qid}/{opt.get('label')}: modified_metrics must be dict")
                    self.assertIsInstance(justification, str)
                    self.assertTrue(justification.strip(), f"{qid}/{opt.get('label')}: empty justification")

                    has_preventive_cm = any(
                        cm_by_id[cid].get("type") == "Preventive" for cid in linked
                    )
                    if has_preventive_cm:
                        self.assertEqual(
                            mods,
                            {},
                            f"Double-counting violation in {qid}/{opt.get('label')}: Preventive CM linked with non-empty modified_metrics",
                        )

                    for mod_key, target_val in mods.items():
                        self.assertIn(
                            mod_key,
                            ENV_TO_RANK_KEY,
                            f"Invalid modified metric key {mod_key} in {qid}/{opt.get('label')}",
                        )
                        rank_key = ENV_TO_RANK_KEY[mod_key]
                        self.assertIn(
                            target_val,
                            METRIC_MITIGATION_RANK[rank_key],
                            f"Invalid modified metric value {mod_key}:{target_val} in {qid}/{opt.get('label')}",
                        )
                        if mod_key in ("MC", "MI", "MA"):
                            self.assertNotEqual(
                                target_val,
                                "N",
                                f"Conservative model violation in {qid}/{opt.get('label')}: {mod_key}:N",
                            )

                    if posture == "Neutro":
                        self.assertEqual(linked, [], f"Neutro option {qid}/{opt.get('label')} must have empty linked_countermeasures")
                        self.assertEqual(mods, {}, f"Neutro option {qid}/{opt.get('label')} must have empty modified_metrics")

        self.assertEqual(total_questions, 27)
        self.assertEqual(total_options, 73)

    def test_fastweb_cvss_submetrics_idea16_schema_isolation_and_hygiene(self):
        """TC-DATA-09: Validate IDEA-16 cvss_submetrics.json counts, isolation, exact ServiceNow labels, referential integrity, and lexical hygiene."""
        raw_text = SUBMETRICS_FILE.read_text(encoding="utf-8")
        sm_data = json.loads(raw_text)

        with (DATA_DIR / "technical_triage_questions.json").open("r", encoding="utf-8") as f:
            tq_data = json.load(f)
        with (DATA_DIR / "countermeasures.json").open("r", encoding="utf-8") as f:
            cm_list = json.load(f).get("countermeasures", [])

        cm_by_id = {cm["id"]: cm for cm in cm_list}
        cm_ids = set(cm_by_id.keys())
        questions_options_map = {}
        for fam in tq_data.get("families", {}).values():
            for q in fam.get("questions", []):
                questions_options_map[q["id"]] = {opt["label"]: opt for opt in q.get("options", [])}

        metadata = sm_data.get("metadata", {})
        self.assertEqual(metadata.get("total_fastweb_submetrics"), 42)
        self.assertEqual(metadata.get("total_reference_examples"), 39)
        self.assertEqual(
            metadata.get("overlap_warning_label"),
            "Mitigazione o aggravante già considerata in 1. Profilazione & CVSS",
        )
        self.assertTrue(metadata.get("verify_hint_label"))

        flat_subs = sm_data.get("flat_submetrics", [])
        subs_by_id = sm_data.get("submetrics_by_id", {})
        flat_refs = sm_data.get("flat_reference_examples", [])
        refs_by_id = sm_data.get("reference_examples_by_id", {})

        self.assertEqual(len(flat_subs), 42)
        self.assertEqual(len(subs_by_id), 42)
        self.assertEqual(len(flat_refs), 39)
        self.assertEqual(len(refs_by_id), 39)

        # Isolation between primary Fastweb submetrics and reference_examples
        self.assertTrue(
            set(subs_by_id.keys()).isdisjoint(set(refs_by_id.keys())),
            "Fastweb submetrics and reference_examples must share zero IDs",
        )

        expected_per_metric = {
            "AV": 8,
            "AC": 5,
            "PR": 5,
            "UI": 3,
            "S": 4,
            "C": 6,
            "I": 6,
            "A": 5,
        }
        metrics_dict = sm_data.get("metrics", {})
        self.assertEqual(set(metrics_dict.keys()), set(REQUIRED_BASE_METRICS))

        nested_subs = []
        nested_refs = []
        total_base_value_pairs = 0

        for metric_key in REQUIRED_BASE_METRICS:
            m_obj = metrics_dict[metric_key]
            self.assertEqual(m_obj.get("metric"), metric_key)
            values_map = m_obj.get("values", {})
            self.assertEqual(
                set(values_map.keys()),
                set(METRIC_MITIGATION_RANK[metric_key].keys()),
                f"Mismatch of CVSS v3.1 values for {metric_key}",
            )
            metric_sub_count = 0
            for cvss_val, val_obj in values_map.items():
                total_base_value_pairs += 1
                self.assertEqual(val_obj.get("cvss_value"), cvss_val)
                subs = val_obj.get("submetrics", [])
                refs = val_obj.get("reference_examples", [])
                self.assertGreater(len(subs), 0, f"Empty submetrics on {metric_key}:{cvss_val}")
                self.assertGreater(len(refs), 0, f"Empty reference_examples on {metric_key}:{cvss_val}")

                defaults = [s for s in subs if s.get("is_default_for_cvss_value") is True]
                self.assertEqual(
                    len(defaults),
                    1,
                    f"Expected exactly 1 default submetric for {metric_key}:{cvss_val}, got {len(defaults)}",
                )

                for s in subs:
                    self.assertEqual(s.get("metric"), metric_key)
                    self.assertEqual(s.get("cvss_value"), cvss_val)
                    nested_subs.append(s)
                for r in refs:
                    self.assertEqual(r.get("metric"), metric_key)
                    self.assertEqual(r.get("cvss_value"), cvss_val)
                    nested_refs.append(r)
                metric_sub_count += len(subs)

            self.assertEqual(
                metric_sub_count,
                expected_per_metric[metric_key],
                f"Unexpected Fastweb submetric count on {metric_key}",
            )

        self.assertEqual(total_base_value_pairs, 22)
        self.assertEqual(nested_subs, flat_subs)
        self.assertEqual(nested_refs, flat_refs)
        for s in flat_subs:
            self.assertEqual(subs_by_id.get(s["id"]), s)
        for r in flat_refs:
            self.assertEqual(refs_by_id.get(r["id"]), r)

        # Critical exact ServiceNow strings & aliases
        critical_sn_labels = (
            "Minimal \u2013Guest",
            "Confidential/ Personal/Standard PII",
            "Significant/Dirupted",
            "Internet - Fastweb",
        )
        for exact_sn in critical_sn_labels:
            matches = [
                s
                for s in flat_subs
                if s.get("servicenow_label") == exact_sn and s.get("label") == exact_sn
            ]
            self.assertEqual(
                len(matches),
                1,
                f"Expected exact ServiceNow label {exact_sn!r} in servicenow_label and label",
            )
            aliases = matches[0].get("servicenow_aliases")
            self.assertIsInstance(aliases, list)
            self.assertGreater(
                len(aliases),
                0,
                f"Expected non-empty servicenow_aliases on {matches[0]['id']}",
            )

        # BLK-02 & OBS-04: domain_note required on sensitive Fastweb submetrics
        for required_dn_id in (
            "FW_AV_A_DATACENTER",
            "FW_AV_A_VPN",
            "FW_PR_L_MINIMAL_GUEST",
            "FW_S_U_CREDENTIAL_OF_OTHER_SYSTEM",
        ):
            dn = subs_by_id[required_dn_id].get("domain_note")
            self.assertTrue(
                isinstance(dn, str) and dn.strip(),
                f"Expected non-empty domain_note on {required_dn_id}",
            )

        req_to_base = {"CR": "C", "IR": "I", "AR": "A"}

        # Referential integrity & anti-BLK-01 multi-metric coverage of triage_guidance
        for s in flat_subs:
            sm_id = s["id"]
            sm_metric = s["metric"]
            sm_val = s["cvss_value"]
            sm_rank = METRIC_MITIGATION_RANK[sm_metric][sm_val]
            tg = s.get("triage_guidance")
            self.assertIsInstance(tg, dict, f"Missing triage_guidance on {sm_id}")
            q_links = tg.get("questions")
            cm_links = tg.get("countermeasures")
            self.assertIsInstance(q_links, list, f"questions must be list on {sm_id}")
            self.assertIsInstance(cm_links, list, f"countermeasures must be list on {sm_id}")

            for q_link in q_links:
                qid = q_link.get("question_id")
                rel = q_link.get("relation")
                opt_labels = q_link.get("option_labels")
                reason = q_link.get("reason")
                self.assertIn(qid, questions_options_map, f"Unknown question_id {qid!r} on {sm_id}")
                self.assertIn(rel, ("verify", "already_considered"), f"Invalid relation {rel!r} on {sm_id}")
                self.assertIsInstance(opt_labels, list, f"option_labels must be list on {sm_id}")
                for ol in opt_labels:
                    self.assertIn(
                        ol,
                        questions_options_map[qid],
                        f"Unknown option_label {ol!r} for {qid} on {sm_id}",
                    )
                self.assertTrue(isinstance(reason, str) and reason.strip(), f"Empty reason on {sm_id}")

                if rel == "already_considered":
                    self.assertGreater(
                        len(opt_labels),
                        0,
                        f"already_considered question link on {sm_id}/{qid} must declare explicit option_labels",
                    )
                    for ol in opt_labels:
                        opt_obj = questions_options_map[qid][ol]
                        posture = opt_obj.get("posture")
                        mods = (opt_obj.get("triage_cvss_impact") or {}).get("modified_metrics") or {}
                        for mod_key, target_val in mods.items():
                            if mod_key in MODIFIED_TO_BASE:
                                base_k = MODIFIED_TO_BASE[mod_key]
                                self.assertEqual(
                                    base_k,
                                    sm_metric,
                                    f"BLK-01 violation on {sm_id}/{qid}[{ol}]: {mod_key}:{target_val} is not covered by {sm_metric}:{sm_val}",
                                )
                                target_rank = METRIC_MITIGATION_RANK[base_k][target_val]
                                if posture == "Aggravante":
                                    self.assertLessEqual(
                                        sm_rank,
                                        target_rank,
                                        f"BLK-01 violation on {sm_id}/{qid}[{ol}]: {sm_metric}:{sm_val} does not cover aggravant {mod_key}:{target_val}",
                                    )
                                elif posture == "Mitigante":
                                    self.assertGreaterEqual(
                                        sm_rank,
                                        target_rank,
                                        f"BLK-01 violation on {sm_id}/{qid}[{ol}]: {sm_metric}:{sm_val} does not cover mitigant {mod_key}:{target_val}",
                                    )
                            else:
                                # CR/IR/AR: baseline is M; only covered a priori when the corresponding impact metric is N (0.0 * Req == 0.0)
                                self.assertIn(mod_key, req_to_base)
                                self.assertEqual(
                                    (sm_metric, sm_val, posture),
                                    (req_to_base[mod_key], "N", "Mitigante"),
                                    f"BLK-01 violation on {sm_id}/{qid}[{ol}]: requirement {mod_key}:{target_val} is not covered by {sm_metric}:{sm_val}",
                                )

                        # Mathematical zero-effect check via calculate_real_risk
                        probe_metrics = (
                            {"AV": "A", "AC": "H", "PR": "L", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "L"}
                            if posture == "Aggravante"
                            else {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"}
                        )
                        probe_metrics[sm_metric] = sm_val
                        probe_vec = "CVSS:3.1/" + "/".join(
                            f"{m}:{probe_metrics[m]}" for m in REQUIRED_BASE_METRICS
                        )
                        probe_res = calculate_real_risk(
                            probe_vec,
                            [],
                            technical_answers={qid: {"label": ol}},
                        )
                        self.assertEqual(
                            probe_res["aggravated_score"],
                            probe_res["original_score"],
                            f"BLK-01 non-zero aggravation delta on {sm_id}/{qid}[{ol}]",
                        )
                        self.assertEqual(
                            probe_res["real_risk_score"],
                            probe_res["original_score"],
                            f"BLK-01 non-zero mitigation delta on {sm_id}/{qid}[{ol}]",
                        )

            for cm_link in cm_links:
                cid = cm_link.get("countermeasure_id")
                rel = cm_link.get("relation")
                reason = cm_link.get("reason")
                self.assertIn(cid, cm_ids, f"Unknown countermeasure_id {cid!r} on {sm_id}")
                self.assertIn(rel, ("verify", "already_considered"), f"Invalid relation {rel!r} on {sm_id}")
                self.assertTrue(isinstance(reason, str) and reason.strip(), f"Empty reason on {sm_id}")
                if rel == "already_considered":
                    cm_mods = (cm_by_id[cid].get("cvss_impact") or {}).get("modified_metrics") or {}
                    if cid == "CTRL-NET-SEG" and sm_metric == "AV" and sm_val in ("A", "L", "P"):
                        self.assertIn(
                            "Attack Complexity",
                            reason,
                            f"CTRL-NET-SEG already_considered on {sm_id} must explicitly clarify Attack Complexity in reason",
                        )
                    else:
                        for mod_key, target_val in cm_mods.items():
                            base_k = MODIFIED_TO_BASE.get(mod_key)
                            self.assertEqual(
                                base_k,
                                sm_metric,
                                f"BLK-01 CM violation on {sm_id}/{cid}: {mod_key}:{target_val} not covered by {sm_metric}:{sm_val}",
                            )
                            self.assertGreaterEqual(
                                sm_rank,
                                METRIC_MITIGATION_RANK[base_k][target_val],
                                f"BLK-01 CM violation on {sm_id}/{cid}: {sm_metric}:{sm_val} weaker than {mod_key}:{target_val}",
                            )

        # Lexical hygiene
        raw_lower = raw_text.lower()
        for forbidden in (
            "tab 1",
            "tab 2",
            "tab 3",
            "tab 4",
            "doppio sconto",
            "doppi sconti",
        ):
            self.assertNotIn(
                forbidden,
                raw_lower,
                f"Forbidden lexical term {forbidden!r} found in cvss_submetrics.json",
            )

    def test_idea18_reference_mappings_vpn_policy_and_linguistic_hygiene(self):
        """TC-DATA-10: Validate IDEA-18 1:1 reference_examples mapping, VPN AV:A policy, domain_note_severity coherence, and recursive linguistic hygiene across all 3 JSONs."""
        with SUBMETRICS_FILE.open("r", encoding="utf-8") as f:
            sm_data = json.load(f)
        with (DATA_DIR / "technical_triage_questions.json").open("r", encoding="utf-8") as f:
            tq_data = json.load(f)
        with (DATA_DIR / "countermeasures.json").open("r", encoding="utf-8") as f:
            cm_data = json.load(f)

        flat_subs = sm_data.get("flat_submetrics", [])
        subs_by_id = sm_data.get("submetrics_by_id", {})
        flat_refs = sm_data.get("flat_reference_examples", [])
        refs_by_id = sm_data.get("reference_examples_by_id", {})

        self.assertEqual(len(flat_subs), 42)
        self.assertEqual(len(subs_by_id), 42)
        self.assertEqual(len(flat_refs), 39)
        self.assertEqual(len(refs_by_id), 39)

        # Exact synchronization across metrics <-> flat_* <-> *_by_id
        metrics_dict = sm_data.get("metrics", {})
        nested_subs = []
        nested_refs = []
        for metric_key in REQUIRED_BASE_METRICS:
            values_map = metrics_dict[metric_key]["values"]
            for val_obj in values_map.values():
                nested_subs.extend(val_obj.get("submetrics", []))
                nested_refs.extend(val_obj.get("reference_examples", []))

        self.assertEqual(nested_subs, flat_subs)
        self.assertEqual(nested_refs, flat_refs)
        self.assertEqual(set(subs_by_id.keys()), {s["id"] for s in flat_subs})
        self.assertEqual(set(refs_by_id.keys()), {r["id"] for r in flat_refs})
        for s in flat_subs:
            self.assertEqual(subs_by_id[s["id"]], s)
        for r in flat_refs:
            self.assertEqual(refs_by_id[r["id"]], r)

        # 1:1 association of all 39 reference_examples -> Fastweb submetrics + strict isolation
        for ref in flat_refs:
            ref_id = ref["id"]
            ref_metric = ref["metric"]
            ref_val = ref["cvss_value"]

            fw_id = ref.get("fastweb_submetric_id")
            self.assertTrue(
                isinstance(fw_id, str) and fw_id in subs_by_id,
                f"Reference example {ref_id} has invalid fastweb_submetric_id: {fw_id!r}",
            )
            target_sm = subs_by_id[fw_id]
            self.assertEqual(
                (target_sm["metric"], target_sm["cvss_value"]),
                (ref_metric, ref_val),
                f"Metric/value mismatch on {ref_id} -> {fw_id}",
            )

            also_ids = ref.get("also_applies_to_submetric_ids")
            self.assertIsInstance(
                also_ids,
                list,
                f"Reference example {ref_id} must define also_applies_to_submetric_ids list",
            )
            self.assertEqual(
                len(also_ids),
                len(set(also_ids)),
                f"Duplicate IDs in also_applies_to_submetric_ids on {ref_id}: {also_ids}",
            )
            self.assertNotIn(
                fw_id,
                also_ids,
                f"also_applies_to_submetric_ids on {ref_id} must be disjoint from fastweb_submetric_id {fw_id}",
            )
            for aid in also_ids:
                self.assertTrue(
                    isinstance(aid, str) and aid in subs_by_id,
                    f"Reference example {ref_id} has unknown also_applies_to_submetric_ids entry: {aid!r}",
                )
                also_sm = subs_by_id[aid]
                self.assertEqual(
                    (also_sm["metric"], also_sm["cvss_value"]),
                    (ref_metric, ref_val),
                    f"Metric/value mismatch on {ref_id} also_applies_to {aid}",
                )

            self.assertIsNone(
                resolve_fastweb_submetric(ref_metric, ref["label"]),
                f"resolve_fastweb_submetric must return None for reference_example label {ref['label']!r}",
            )
            self.assertIsNone(
                resolve_fastweb_submetric(ref_metric, ref_id),
                f"resolve_fastweb_submetric must return None for reference_example id {ref_id!r}",
            )

        # Policy VPN Corporate AV:A + domain_note_severity coherence on all 42 submetrics
        vpn_sm = subs_by_id["FW_AV_A_VPN"]
        self.assertEqual(vpn_sm.get("domain_note_severity"), "info")
        vpn_note = vpn_sm.get("domain_note") or ""
        self.assertIn("MFA", vpn_note)
        self.assertIn("strumenti aziendali", vpn_note.lower())
        self.assertNotIn("AV:N", vpn_note)

        # OBS-02: FW_AV_A_VPN.triage_guidance distinguishes app/SSO MFA from VPN concentrator MFA
        vpn_tg = vpn_sm.get("triage_guidance") or {}
        vpn_q_reasons = {
            q.get("question_id"): q.get("reason", "")
            for q in vpn_tg.get("questions", [])
        }
        vpn_cm_reasons = {
            c.get("countermeasure_id"): c.get("reason", "")
            for c in vpn_tg.get("countermeasures", [])
        }
        self.assertIn("auth_mfa_enforced", vpn_q_reasons)
        self.assertIn("CTRL-MFA", vpn_cm_reasons)
        for label, reason_text in (
            ("FW_AV_A_VPN.triage_guidance.questions[auth_mfa_enforced]", vpn_q_reasons["auth_mfa_enforced"]),
            ("FW_AV_A_VPN.triage_guidance.countermeasures[CTRL-MFA]", vpn_cm_reasons["CTRL-MFA"]),
        ):
            self.assertIn("applicativo", reason_text.lower(), f"Missing app MFA reference in {label}")
            self.assertIn("SSO", reason_text, f"Missing SSO reference in {label}")
            self.assertIn(
                "distinto dalla MFA del concentratore VPN",
                reason_text,
                f"Missing VPN concentrator distinction in {label}",
            )
            self.assertNotIn(
                "o sul concentratore VPN",
                reason_text,
                f"Legacy phrasing 'o sul concentratore VPN' found in {label}",
            )

        for sm in flat_subs:
            dn = sm.get("domain_note")
            sev = sm.get("domain_note_severity")
            if dn is not None:
                self.assertTrue(
                    isinstance(dn, str) and dn.strip(),
                    f"Non-null domain_note must be non-empty string on {sm['id']}",
                )
                self.assertIn(
                    sev,
                    ("info", "warning"),
                    f"Invalid domain_note_severity {sev!r} on {sm['id']}",
                )
            else:
                self.assertIsNone(
                    sev,
                    f"domain_note_severity must be None when domain_note is None on {sm['id']}",
                )

        # Recursive linguistic hygiene across cvss_submetrics, technical_triage_questions, countermeasures
        env_sig_re = re.compile(r"\b(?:MAV|MAC|MPR|MUI|MS|MC|MI|MA|CR|IR|AR)\b")
        forbidden_ci_re = re.compile(
            r"(?:double[\s-]?counting|doppi[aeo]\s+(?:riduzion[ei]|scont[io])|CVSS Environmental|Vettore Ambientale|\bTab\s+[1-4]\b)",
            re.IGNORECASE,
        )

        def _walk_strings(node, path, filename):
            if isinstance(node, str):
                self.assertIsNone(
                    env_sig_re.search(node),
                    f"Environmental acronym found in {filename} at {path}: {node!r}",
                )
                self.assertIsNone(
                    forbidden_ci_re.search(node),
                    f"Forbidden jargon found in {filename} at {path}: {node!r}",
                )
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk_strings(item, f"{path}[{idx}]", filename)
            elif isinstance(node, dict):
                for k, v in node.items():
                    if k == "modified_metrics":
                        continue
                    _walk_strings(v, f"{path}.{k}", filename)

        _walk_strings(sm_data, "root", "cvss_submetrics.json")
        _walk_strings(tq_data, "root", "technical_triage_questions.json")
        _walk_strings(cm_data, "root", "countermeasures.json")


class EngineUnitTests(SimpleTestCase):
    def test_load_countermeasures_map_from_data_dir_and_no_hardcoded_ids(self):
        """TC-ENG-01: Dynamic loading from countermeasures.json and zero hardcoded CTRL-* in engine.py."""
        cm_map = load_countermeasures_map()
        self.assertEqual(len(cm_map), 17)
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
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "P6 - Low"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "P5 - Medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "P5 - Medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "P1 - Emergency"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "P1 - Emergency"),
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
        # Detective-only on Low 3.7 must stay P5 - Medium (impact Low on C)
        res_det = calculate_real_risk("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", ["CTRL-SIEM"])
        self.assertEqual(res_det["action_priority"], "P5 - Medium")
        self.assertNotIn("compensative", res_det["action_guidance"].lower())

        # Preventive reduction on Medium 5.3 -> Low 3.7 becomes P4 - Low / Mitigated
        res_prev = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", ["CTRL-CSP"])
        self.assertLess(res_prev["real_risk_score"], res_prev["original_score"])
        self.assertIn(res_prev["action_priority"], ("P5 - Medium", "P6 - Low"))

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

    def test_two_phase_triage_aggravants_mitigants_and_delta_identity(self):
        """TC-ENG-11: Two-phase triage calculation (Phase 1 aggravants -> Phase 2 mitigants/CMs) and 3-delta algebraic identity."""
        # Caso 1: No Method to Change Password (5.3) & BLK-03 Opzione A
        vec_pwd = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        res_1a = calculate_real_risk(
            vec_pwd,
            ["CTRL-MFA"],
            technical_answers={"auth_mfa_enforced": {"label": "MFA Obbligatorio su Tutti gli Utenti"}},
        )
        self.assertEqual(res_1a["aggravated_score"], 5.3)
        self.assertEqual(res_1a["real_risk_score"], 3.7)
        self.assertEqual(res_1a["triage_aggravation_delta"], 0.0)
        self.assertEqual(res_1a["countermeasure_delta"], -1.6)
        self.assertEqual(res_1a["total_delta"], -1.6)

        res_1b = calculate_real_risk(
            vec_pwd,
            [],
            technical_answers={"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
        )
        self.assertEqual(res_1b["aggravated_score"], 6.1)
        self.assertEqual(res_1b["real_risk_score"], 6.1)
        self.assertEqual(res_1b["severity_rating"], "Medium")
        self.assertEqual(res_1b["triage_aggravation_delta"], 0.8)
        self.assertEqual(res_1b["total_delta"], 0.8)
        self.assertIs(res_1b["is_triage_aggravated"], True)
        self.assertNotIn("contromisure attive", res_1b["action_guidance"].lower())
        self.assertNotIn("compensative", res_1b["action_guidance"].lower())

        res_1c = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            [],
            technical_answers={"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
        )
        self.assertEqual(res_1c["original_score"], 0.0)
        self.assertEqual(res_1c["aggravated_score"], 0.0)
        self.assertEqual(res_1c["real_risk_score"], 0.0)
        self.assertEqual(res_1c["severity_rating"], "None")
        self.assertEqual(res_1c["triage_aggravation_delta"], 0.0)
        self.assertEqual(res_1c["total_delta"], 0.0)

        # Caso 2: Reflected XSS (6.1 -> 8.2, and with CTRL-CSP -> 6.9; C:H 8.2 -> 6.1 with HttpOnly)
        vec_xss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        xss_agg_ans = {
            "xss_cookie_flags": {"label": "Sessione memorizzata in LocalStorage / Cookie senza HttpOnly"}
        }
        res_2a = calculate_real_risk(vec_xss, [], technical_answers=xss_agg_ans)
        self.assertEqual(res_2a["aggravated_score"], 8.2)
        self.assertEqual(res_2a["real_risk_score"], 8.2)
        self.assertEqual(res_2a["severity_rating"], "High")
        self.assertEqual(res_2a["triage_aggravation_delta"], 2.1)

        res_2b = calculate_real_risk(vec_xss, ["CTRL-CSP"], technical_answers=xss_agg_ans)
        self.assertEqual(res_2b["aggravated_score"], 8.2)
        self.assertEqual(res_2b["real_risk_score"], 6.9)
        self.assertEqual(res_2b["triage_aggravation_delta"], 2.1)
        self.assertEqual(res_2b["countermeasure_delta"], -1.3)
        self.assertEqual(res_2b["total_delta"], 0.8)

        vec_xss_ch = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
        res_2c = calculate_real_risk(
            vec_xss_ch,
            [],
            technical_answers={"xss_cookie_flags": {"label": "HttpOnly Attivo (Sessione protetta da lettura JS)"}},
        )
        self.assertEqual(res_2c["real_risk_score"], 6.1)
        self.assertEqual(res_2c["countermeasure_delta"], -2.1)

        # Caso 3: SQLi
        res_3a = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            [],
            technical_answers={"sqli_privileges": {"label": "DBA / Root / sa (Superuser)"}},
        )
        self.assertEqual(res_3a["aggravated_score"], 10.0)
        self.assertEqual(res_3a["triage_aggravation_delta"], 0.2)

        res_3b = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            [],
            technical_answers={"sqli_privileges": {"label": "DBA / Root / sa (Superuser)"}},
        )
        self.assertEqual(res_3b["aggravated_score"], 10.0)
        self.assertEqual(res_3b["triage_aggravation_delta"], 1.2)

        # Caso 3c (BLK-04):
        # (a) SQLi 9.8 + DBA/Root (10.0) + CTRL-WAF + CTRL-RASP non deve declassare a Medium
        res_3c_a = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-WAF", "CTRL-RASP"],
            technical_answers={"sqli_privileges": {"label": "DBA / Root / sa (Superuser)"}},
        )
        self.assertEqual(res_3c_a["aggravated_score"], 10.0)
        self.assertEqual(res_3c_a["real_risk_score"], 8.9)
        self.assertEqual(res_3c_a["severity_rating"], "High")
        self.assertEqual(res_3c_a["action_priority"], "P3 - Critical")  # D-01 Opzione A: WAF/RASP compensativo -> floor P3 Critical

        # (b) Composizione Fase 1 -> Fase 2 (CR:H preservato, MI:L omesso perche' tornato a base I:L)
        res_3c_b = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            ["CTRL-PREP-STMT"],
            technical_answers={
                "sqli_data_exposure": {"label": "Credenziali, Password Hash o PII Regolamentate"}
            },
        )
        self.assertEqual(res_3c_b["aggravated_score"], 9.6)
        self.assertLess(res_3c_b["real_risk_score"], 9.6)
        self.assertEqual(res_3c_b["triage_aggravation_delta"], 3.1)
        self.assertLess(res_3c_b["countermeasure_delta"], 0.0)
        self.assertIn("CR:H", res_3c_b["modified_vector"])
        self.assertNotIn("MI:L", res_3c_b["modified_vector"])

        # Caso 4 (BLK-01 & BLK-02): SSRF
        vec_ssrf = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        res_4a = calculate_real_risk(
            vec_ssrf,
            [],
            technical_answers={
                "ssrf_imds_access": {"label": "IMDSv1 Abilitato (Richieste GET senza Header)"}
            },
        )
        self.assertEqual(res_4a["aggravated_score"], 8.6)
        self.assertEqual(res_4a["triage_aggravation_delta"], 1.1)

        # BLK-02: Egress Firewall Rigido e' modificatore diretto MAC:H (senza CTRL-NET-SEG / MAV:A)
        res_4b = calculate_real_risk(
            vec_ssrf,
            [],
            technical_answers={
                "ssrf_imds_access": {"label": "IMDSv1 Abilitato (Richieste GET senza Header)"},
                "ssrf_network_egress": {
                    "label": "Egress Firewall Rigido (Blocco IP Privati e Loopback)"
                },
            },
        )
        self.assertEqual(res_4b["aggravated_score"], 8.6)
        self.assertEqual(res_4b["real_risk_score"], 6.8)
        self.assertEqual(res_4b["countermeasure_delta"], -1.8)
        self.assertEqual(res_4b["total_delta"], -0.7)
        self.assertNotIn("MAV:A", res_4b["modified_vector"])
        self.assertIn("MAC:H", res_4b["modified_vector"])
        self.assertIn("MS:C", res_4b["modified_vector"])

        # BLK-01 anti-collisione: Nessun Filtro di Uscita (MS:C) preservato con IMDSv2 (MAC:H) e On-Premise (Neutro)
        res_4c = calculate_real_risk(
            vec_ssrf,
            [],
            technical_answers={
                "ssrf_network_egress": {"label": "Nessun Filtro di Uscita verso la LAN/VPC"},
                "ssrf_imds_access": {
                    "label": "IMDSv2 Obbligatorio (Token Required) o IMDS Disabilitato"
                },
            },
        )
        self.assertEqual(res_4c["aggravated_score"], 8.6)
        self.assertEqual(res_4c["real_risk_score"], 6.8)
        self.assertIn("MS:C", res_4c["modified_vector"])
        self.assertIn("MAC:H", res_4c["modified_vector"])

        res_4d = calculate_real_risk(
            vec_ssrf,
            [],
            technical_answers={
                "ssrf_network_egress": {"label": "Nessun Filtro di Uscita verso la LAN/VPC"},
                "ssrf_imds_access": {"label": "Ambiente On-Premise / Nessun Metadata Service"},
            },
        )
        self.assertEqual(res_4d["aggravated_score"], 8.6)
        self.assertEqual(res_4d["real_risk_score"], 8.6)
        self.assertIn("MS:C", res_4d["modified_vector"])

        # Caso 5: Guardia original_score == 0.0 con cloud_encryption -> CR:H non forza MC:H (resta 0.0 / P6 - Low + COH-R01D)
        res_5 = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            [],
            technical_answers={"cloud_encryption": {"label": "Nessuna Cifratura"}},
            triage_family="cloud_misconfig",
        )
        self.assertEqual(res_5["aggravated_score"], 0.0)
        self.assertEqual(res_5["real_risk_score"], 0.0)
        self.assertEqual(res_5["action_priority"], "P6 - Low")
        self.assertIn("COH-R01D", [w["id"] for w in res_5["coherence_warnings"]])

        # Caso 6: gen_logging_alerting Detective/MTTD 0.0
        res_6 = calculate_real_risk(
            vec_pwd,
            [],
            technical_answers={"gen_logging_alerting": {"label": "Nessun Log dei Tentativi Falliti"}},
        )
        self.assertEqual(res_6["triage_aggravation_delta"], 0.0)
        self.assertIs(res_6["is_triage_aggravated"], False)
        self.assertEqual(len(res_6["applied_triage_factors"]), 1)
        self.assertIn("0.0", res_6["applied_triage_factors"][0]["effect"])

        # Caso 7: Identita' algebrica dei 3 delta (Tab 1 + Tab 2 + Tab 3)
        res_7 = calculate_real_risk(
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            ["CTRL-PREP-STMT"],
            technical_answers={
                "sqli_data_exposure": {"label": "Credenziali, Password Hash o PII Regolamentate"}
            },
            catalog_vector_str="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        )
        self.assertEqual(
            round(
                res_7["profile_delta"]
                + res_7["triage_aggravation_delta"]
                + res_7["countermeasure_delta"],
                1,
            ),
            res_7["total_delta"],
        )

    def test_fastweb_submetric_helpers_and_profile_resolution(self):
        """TC-ENG-12: Unit tests for Fastweb submetric normalization, default lookup, 4-pass resolution, isolation from reference_examples, and profile resolution."""
        # Zero hardcoded FW_* or question IDs in engine.py
        engine_source = (Path(__file__).resolve().parent / "engine.py").read_text(encoding="utf-8")
        self.assertEqual(
            re.findall(r"FW_[A-Z0-9_]+", engine_source),
            [],
            "Hardcoded FW_* submetric IDs found in engine.py",
        )

        sm_data = load_cvss_submetrics()
        self.assertEqual(len(sm_data.get("flat_submetrics", [])), 42)
        self.assertEqual(load_cvss_submetrics(DATA_DIR / "non_existent_submetrics.json"), {})

        # normalize_fastweb_submetric_key (+ OBS-02 length cap > 256)
        self.assertEqual(normalize_fastweb_submetric_key(None), "")
        self.assertEqual(normalize_fastweb_submetric_key("   "), "")
        self.assertEqual(normalize_fastweb_submetric_key("A" * 300), "")
        self.assertEqual(
            normalize_fastweb_submetric_key("Minimal \u2013Guest"),
            "minimal-guest",
        )
        self.assertEqual(
            normalize_fastweb_submetric_key("Minimal \u00e2\u20ac\u201cGuest"),
            "minimal-guest",
        )
        self.assertEqual(
            normalize_fastweb_submetric_key("  Minimal   -   Guest  "),
            "minimal-guest",
        )
        self.assertEqual(
            normalize_fastweb_submetric_key("Confidential / Personal / Standard   PII"),
            normalize_fastweb_submetric_key("Confidential/ Personal/Standard PII"),
        )
        self.assertEqual(
            normalize_fastweb_submetric_key("  Internet \u2013 Fastweb "),
            "internet-fastweb",
        )

        # get_default_fastweb_submetric across all 22 (M, V) pairs + shallow copy guard
        for metric_key in REQUIRED_BASE_METRICS:
            for cvss_val in METRIC_MITIGATION_RANK[metric_key]:
                default_sm = get_default_fastweb_submetric(metric_key, cvss_val)
                self.assertIsNotNone(default_sm, f"Missing default for {metric_key}:{cvss_val}")
                self.assertEqual(default_sm["metric"], metric_key)
                self.assertEqual(default_sm["cvss_value"], cvss_val)
                self.assertIs(default_sm["is_default_for_cvss_value"], True)

        av_a_def = get_default_fastweb_submetric("av", "a")
        self.assertEqual(av_a_def["id"], "FW_AV_A_SUBNET")
        av_a_def["label"] = "MUTATED"
        av_a_def["servicenow_aliases"].append("POISONED_ALIAS")
        av_a_def["triage_guidance"]["questions"].append({"question_id": "POISONED"})
        av_a_def_fresh = get_default_fastweb_submetric("AV", "A")
        self.assertEqual(av_a_def_fresh["label"], "Subnet")
        self.assertNotIn("POISONED_ALIAS", av_a_def_fresh["servicenow_aliases"])
        self.assertNotIn({"question_id": "POISONED"}, av_a_def_fresh["triage_guidance"]["questions"])
        self.assertEqual(get_default_fastweb_submetric("PR", "L")["id"], "FW_PR_L_STANDARD_USER")
        self.assertEqual(get_default_fastweb_submetric("A", "H")["id"], "FW_A_H_SIGNIFICANT_DIRUPTED")
        self.assertIsNone(get_default_fastweb_submetric("AV", "X"))
        self.assertIsNone(get_default_fastweb_submetric("XX", "N"))
        self.assertIsNone(get_default_fastweb_submetric(None, "N"))

        # resolve_fastweb_submetric: exact, ID, alias, mojibake, typo, spacing, deep-copy cache isolation & length cap
        res_exact = resolve_fastweb_submetric("PR", "Minimal \u2013Guest")
        self.assertIsNotNone(res_exact)
        self.assertEqual(res_exact["id"], "FW_PR_L_MINIMAL_GUEST")
        self.assertEqual(res_exact["cvss_value"], "L")
        orig_aliases_len = len(res_exact["servicenow_aliases"])
        res_exact["label"] = "MUTATED"
        res_exact["servicenow_aliases"].append("POISONED_GUEST_ALIAS")
        res_exact["triage_guidance"]["countermeasures"].append({"countermeasure_id": "POISONED"})
        res_exact_fresh = resolve_fastweb_submetric("PR", "Minimal \u2013Guest")
        self.assertEqual(res_exact_fresh["label"], "Minimal \u2013Guest")
        self.assertEqual(len(res_exact_fresh["servicenow_aliases"]), orig_aliases_len)
        self.assertNotIn("POISONED_GUEST_ALIAS", res_exact_fresh["servicenow_aliases"])
        self.assertNotIn(
            {"countermeasure_id": "POISONED"},
            res_exact_fresh["triage_guidance"]["countermeasures"],
        )
        self.assertIsNone(resolve_fastweb_submetric("AV", "A" * 300))

        res_by_id = resolve_fastweb_submetric("PR", "FW_PR_L_MINIMAL_GUEST")
        self.assertEqual(res_by_id["id"], "FW_PR_L_MINIMAL_GUEST")

        res_mojibake = resolve_fastweb_submetric("PR", "Minimal \u00e2\u20ac\u201cGuest")
        self.assertIsNotNone(res_mojibake)
        self.assertEqual(res_mojibake["id"], "FW_PR_L_MINIMAL_GUEST")

        res_alias_typo = resolve_fastweb_submetric("A", "Significant/Disrupted")
        self.assertIsNotNone(res_alias_typo)
        self.assertEqual(res_alias_typo["id"], "FW_A_H_SIGNIFICANT_DIRUPTED")
        self.assertEqual(res_alias_typo["servicenow_label"], "Significant/Dirupted")

        res_spaced_typo = resolve_fastweb_submetric("a", "  significant / dirupted  ")
        self.assertIsNotNone(res_spaced_typo)
        self.assertEqual(res_spaced_typo["id"], "FW_A_H_SIGNIFICANT_DIRUPTED")

        res_pii_spaced = resolve_fastweb_submetric("C", "  Confidential / Personal / Standard   PII ")
        self.assertIsNotNone(res_pii_spaced)
        self.assertEqual(res_pii_spaced["id"], "FW_C_H_CONFIDENTIAL_STANDARD_PII")

        res_fw_net = resolve_fastweb_submetric("AV", "  Internet \u2013 Fastweb ")
        self.assertIsNotNone(res_fw_net)
        self.assertEqual(res_fw_net["id"], "FW_AV_N_INTERNET_FASTWEB")
        self.assertEqual(res_fw_net["cvss_value"], "N")

        # Explicit rejection of reference_examples labels & IDs, cross-metric labels, and blanks
        for metric_k, forbidden_ref in (
            ("AV", "Public Internet-Facing"),
            ("AV", "AV_N_PUBLIC_INTERNET"),
            ("AV", "Corporate VPN / Tunnel Gateway"),
            ("AC", "Script Kiddie / Commodity Tooling"),
            ("PR", "Anonymous / Public User"),
            ("S", "Cross-User Session (Stored XSS)"),
            ("C", "No Data Disclosure"),
            ("I", "Arbitrary Code Execution (RCE)"),
            ("A", "Full System Crash / Outage"),
            ("AV", "Standard User"),
            ("AV", ""),
            ("AV", "   "),
            ("AV", None),
        ):
            self.assertIsNone(
                resolve_fastweb_submetric(metric_k, forbidden_ref),
                f"Expected None for ({metric_k!r}, {forbidden_ref!r})",
            )

        # resolve_fastweb_cvss_profile (1): full 8-metric profile
        full_profile = resolve_fastweb_cvss_profile({
            "AV": "Internet - Fastweb",
            "AC": "Very Low",
            "PR": "Minimal \u00e2\u20ac\u201cGuest",
            "UI": "Social Engineering",
            "S": "Application to Infrastructure",
            "C": "Confidential / Personal / Standard PII",
            "I": "Operational/Configuration",
            "A": "Significant/Disrupted",
        })
        self.assertIs(full_profile["is_complete"], True)
        self.assertIs(full_profile["has_unresolved"], False)
        self.assertEqual(full_profile["unresolved_metrics"], [])
        self.assertEqual(
            full_profile["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H",
        )
        self.assertEqual(
            full_profile["selected_submetric_ids"],
            {
                "AV": "FW_AV_N_INTERNET_FASTWEB",
                "AC": "FW_AC_L_VERY_LOW",
                "PR": "FW_PR_L_MINIMAL_GUEST",
                "UI": "FW_UI_R_SOCIAL_ENGINEERING",
                "S": "FW_S_C_APPLICATION_TO_INFRASTRUCTURE",
                "C": "FW_C_H_CONFIDENTIAL_STANDARD_PII",
                "I": "FW_I_H_OPERATIONAL_CONFIGURATION",
                "A": "FW_A_H_SIGNIFICANT_DIRUPTED",
            },
        )
        self.assertEqual(full_profile["servicenow_labels"]["PR"], "Minimal \u2013Guest")
        self.assertEqual(full_profile["servicenow_labels"]["A"], "Significant/Dirupted")
        self.assertTrue(all(src == "label" for src in full_profile["resolution_sources"].values()))

        # resolve_fastweb_cvss_profile (2): partial profile + valid fallback_vector_str
        partial_profile = resolve_fastweb_cvss_profile(
            {
                "AV": "VPN",
                "PR": "Minimal \u2013Guest",
                "AC": "",
            },
            fallback_vector_str="CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        )
        self.assertIs(partial_profile["is_complete"], True)
        self.assertIs(partial_profile["has_unresolved"], False)
        self.assertEqual(partial_profile["unresolved_metrics"], [])
        self.assertEqual(
            partial_profile["cvss_vector"],
            "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        )
        self.assertEqual(partial_profile["selected_submetric_ids"]["AV"], "FW_AV_A_VPN")
        self.assertEqual(partial_profile["selected_submetric_ids"]["PR"], "FW_PR_L_MINIMAL_GUEST")
        self.assertEqual(partial_profile["selected_submetric_ids"]["AC"], "FW_AC_H_HIGH")
        self.assertEqual(partial_profile["resolution_sources"]["AV"], "label")
        self.assertEqual(partial_profile["resolution_sources"]["PR"], "label")
        self.assertEqual(partial_profile["resolution_sources"]["AC"], "fallback_vector")

        # resolve_fastweb_cvss_profile (3a): unknown / reference_example label WITHOUT fallback
        unknown_no_fb = resolve_fastweb_cvss_profile({
            "AV": "Public Internet-Facing",
            "AC": "Low",
            "PR": "None",
            "UI": "None",
            "S": "Unchanged",
            "C": "Internal",
            "I": "None",
            "A": "None",
        })
        self.assertIs(unknown_no_fb["is_complete"], False)
        self.assertIs(unknown_no_fb["has_unresolved"], True)
        self.assertEqual(unknown_no_fb["unresolved_metrics"], ["AV"])
        self.assertIsNone(unknown_no_fb["cvss_vector"])
        self.assertEqual(unknown_no_fb["resolution_sources"]["AV"], "unresolved")

        # resolve_fastweb_cvss_profile (3b): unknown label WITH valid fallback_vector_str
        unknown_with_fb = resolve_fastweb_cvss_profile(
            {"AV": "Unknown Custom Label"},
            fallback_vector_str="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        self.assertIs(unknown_with_fb["is_complete"], True)
        self.assertIs(unknown_with_fb["has_unresolved"], True)
        self.assertEqual(unknown_with_fb["unresolved_metrics"], ["AV"])
        self.assertEqual(
            unknown_with_fb["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        self.assertEqual(unknown_with_fb["resolution_sources"]["AV"], "fallback_vector")

    def test_plain_language_context_descriptors_api_and_invariance(self):
        """TC-ENG-13: Validate plain_effect, context_direction, effect_status, affected_base_metrics on GET /api/data/ and POST /api/calculate/, cache immutability, and CVSS score invariance."""
        import copy

        client = APIClient()
        env_sig_re = re.compile(r"\b(?:MAV|MAC|MPR|MUI|MS|MC|MI|MA|CR|IR|AR)\b")

        # Snapshot in-memory caches before API requests to verify zero mutation
        cm_cache_before = copy.deepcopy(load_countermeasures_map())
        tq_cache_before = copy.deepcopy(load_triage_questions_map())

        data_resp_1 = client.get("/api/data/")
        data_resp_2 = client.get("/api/data/")
        self.assertEqual(data_resp_1.status_code, 200)
        self.assertEqual(data_resp_2.status_code, 200)

        body_1 = data_resp_1.json()
        body_2 = data_resp_2.json()
        self.assertEqual(body_1["countermeasures"], body_2["countermeasures"])
        self.assertEqual(
            body_1["technical_triage_questions"],
            body_2["technical_triage_questions"],
        )

        def _assert_plain_fields(entry, label):
            for key in ("plain_effect", "context_direction", "effect_status", "affected_base_metrics"):
                self.assertIn(key, entry, f"Missing {key} on {label}")
            self.assertIsInstance(entry["plain_effect"], str)
            self.assertTrue(entry["plain_effect"].strip(), f"Empty plain_effect on {label}")
            self.assertIsNone(
                env_sig_re.search(entry["plain_effect"]),
                f"Environmental acronym in plain_effect of {label}: {entry['plain_effect']!r}",
            )
            self.assertIsInstance(entry["context_direction"], str)
            self.assertIsInstance(entry["effect_status"], str)
            self.assertIsInstance(entry["affected_base_metrics"], list)

        cms_by_id = {}
        for cm in body_1["countermeasures"]:
            _assert_plain_fields(cm, f"CM {cm.get('id')}")
            cms_by_id[cm["id"]] = cm

        self.assertEqual(cms_by_id["CTRL-WAF"]["context_direction"], "mitigating")
        self.assertEqual(cms_by_id["CTRL-WAF"]["affected_base_metrics"], ["AC", "A"])
        self.assertIn("Attack Complexity (AC)", cms_by_id["CTRL-WAF"]["plain_effect"])
        self.assertIn("Availability (A)", cms_by_id["CTRL-WAF"]["plain_effect"])
        self.assertEqual(cms_by_id["CTRL-SIEM"]["context_direction"], "detective")
        self.assertEqual(cms_by_id["CTRL-SIEM"]["affected_base_metrics"], [])

        for fam_key, fam in body_1["technical_triage_questions"]["families"].items():
            for q in fam.get("questions", []):
                for opt in q.get("options", []):
                    _assert_plain_fields(opt, f"{fam_key}/{q['id']}/{opt.get('label')}")

        # 1. Preventive multi-metrica (CTRL-WAF on XSS with AC:L and A:H -> AC and A)
        res_waf = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:H",
                "active_countermeasures": ["CTRL-WAF"],
            },
            format="json",
        )
        self.assertEqual(res_waf.status_code, 200)
        waf_data = res_waf.json()
        waf_mit = waf_data["applied_mitigations"][0]
        _assert_plain_fields(waf_mit, "POST CTRL-WAF")
        self.assertIn("Mitiga il contesto", waf_mit["plain_effect"])
        self.assertIn("Attack Complexity (AC)", waf_mit["plain_effect"])
        self.assertIn("Availability (A)", waf_mit["plain_effect"])
        self.assertEqual(waf_mit["context_direction"], "mitigating")
        self.assertEqual(waf_mit["effect_status"], "effective")
        self.assertEqual(waf_mit["affected_base_metrics"], ["AC", "A"])
        self.assertIn("/MAC:H/MA:L", waf_data["modified_vector"])
        self.assertLess(waf_data["real_risk_score"], waf_data["original_score"])

        # 2. Detective (CTRL-SIEM + CTRL-EDR)
        res_det = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "active_countermeasures": ["CTRL-SIEM", "CTRL-EDR"],
            },
            format="json",
        )
        self.assertEqual(res_det.status_code, 200)
        det_data = res_det.json()
        self.assertEqual(det_data["real_risk_score"], det_data["original_score"])
        self.assertEqual(det_data["real_risk_score"], 9.8)
        for m in det_data["applied_mitigations"]:
            _assert_plain_fields(m, f"POST {m['countermeasure']}")
            self.assertEqual(m["context_direction"], "detective")
            self.assertEqual(m["effect_status"], "operational_only")
            self.assertEqual(m["affected_base_metrics"], [])

        # 3. Aggravante multi-metrica (ssrf_imds_access -> IMDSv1 Abilitato: S and C)
        res_ssrf = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "ssrf_imds_access": {"label": "IMDSv1 Abilitato (Richieste GET senza Header)"}
                },
            },
            format="json",
        )
        self.assertEqual(res_ssrf.status_code, 200)
        ssrf_data = res_ssrf.json()
        ssrf_factor = ssrf_data["applied_triage_factors"][0]
        _assert_plain_fields(ssrf_factor, "POST ssrf_imds_access")
        self.assertEqual(ssrf_factor["context_direction"], "aggravating")
        self.assertEqual(ssrf_factor["effect_status"], "effective")
        self.assertIn("S", ssrf_factor["affected_base_metrics"])
        self.assertIn("C", ssrf_factor["affected_base_metrics"])
        self.assertGreater(ssrf_data["aggravated_score"], ssrf_data["original_score"])

        # 4. Aggravante con CR (sqli_data_exposure -> Credenziali/PII: MC+CR deduplicated)
        res_sqli = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "sqli_data_exposure": {"label": "Credenziali, Password Hash o PII Regolamentate"}
                },
            },
            format="json",
        )
        self.assertEqual(res_sqli.status_code, 200)
        sqli_data = res_sqli.json()
        sqli_factor = sqli_data["applied_triage_factors"][0]
        _assert_plain_fields(sqli_factor, "POST sqli_data_exposure")
        self.assertEqual(sqli_factor["context_direction"], "aggravating")
        self.assertEqual(sqli_factor["affected_base_metrics"], ["C"])
        self.assertIn("Confidentiality (C) e criticità dei dati", sqli_factor["plain_effect"])
        self.assertEqual(sqli_factor["plain_effect"].count("Confidentiality"), 1)
        self.assertEqual(sqli_data["aggravated_score"], 9.6)

        # 5. Aggravante operativo MTTD (gen_logging_alerting -> Nessun Log dei Tentativi Falliti)
        res_mttd = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "gen_logging_alerting": {"label": "Nessun Log dei Tentativi Falliti"}
                },
            },
            format="json",
        )
        self.assertEqual(res_mttd.status_code, 200)
        mttd_data = res_mttd.json()
        mttd_factor = mttd_data["applied_triage_factors"][0]
        _assert_plain_fields(mttd_factor, "POST gen_logging_alerting")
        self.assertEqual(mttd_factor["context_direction"], "aggravating_operational")
        self.assertEqual(mttd_factor["effect_status"], "operational_only")
        self.assertEqual(mttd_factor["affected_base_metrics"], [])
        self.assertEqual(mttd_data["triage_aggravation_delta"], 0.0)

        # 6. Mitigante con linked_countermeasures attivo vs disattivato
        mfa_payload_base = {
            "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "technical_answers": {
                "auth_mfa_enforced": {"label": "MFA Obbligatorio su Tutti gli Utenti"}
            },
        }
        res_mfa_on = client.post(
            "/api/calculate/",
            {**mfa_payload_base, "active_countermeasures": ["CTRL-MFA"]},
            format="json",
        )
        res_mfa_off = client.post(
            "/api/calculate/",
            {**mfa_payload_base, "active_countermeasures": []},
            format="json",
        )
        self.assertEqual(res_mfa_on.status_code, 200)
        self.assertEqual(res_mfa_off.status_code, 200)

        mfa_on_data = res_mfa_on.json()
        mfa_off_data = res_mfa_off.json()
        mfa_on_factor = mfa_on_data["applied_triage_factors"][0]
        mfa_off_factor = mfa_off_data["applied_triage_factors"][0]
        _assert_plain_fields(mfa_on_factor, "POST auth_mfa_enforced ON")
        _assert_plain_fields(mfa_off_factor, "POST auth_mfa_enforced OFF")
        self.assertEqual(mfa_on_factor["effect_status"], "effective")
        self.assertEqual(mfa_on_factor["context_direction"], "mitigating")
        self.assertEqual(mfa_on_factor["affected_base_metrics"], ["AC"])
        self.assertEqual(mfa_on_data["real_risk_score"], 3.7)
        self.assertEqual(mfa_off_factor["effect_status"], "linked_inactive")
        self.assertEqual(mfa_off_factor["context_direction"], "no_op")
        self.assertEqual(mfa_off_factor["affected_base_metrics"], [])
        self.assertEqual(mfa_off_data["real_risk_score"], 5.3)

        # 7. Neutro
        res_neu = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "xss_endpoint_exposure": {"label": "Richiede Autenticazione Standard"}
                },
            },
            format="json",
        )
        self.assertEqual(res_neu.status_code, 200)
        neu_data = res_neu.json()
        neu_factor = neu_data["applied_triage_factors"][0]
        _assert_plain_fields(neu_factor, "POST Neutro")
        self.assertEqual(neu_factor["context_direction"], "neutral")
        self.assertEqual(neu_factor["effect_status"], "neutral")
        self.assertEqual(neu_factor["affected_base_metrics"], [])
        self.assertEqual(neu_data["real_risk_score"], neu_data["original_score"])

        # 8. Already covered / no-op + repeated call determinism + cache immutability
        noop_payload = {
            "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "active_countermeasures": ["CTRL-NET-SEG"],
        }
        res_noop_1 = client.post("/api/calculate/", noop_payload, format="json")
        res_noop_2 = client.post("/api/calculate/", noop_payload, format="json")
        self.assertEqual(res_noop_1.status_code, 200)
        self.assertEqual(res_noop_1.json(), res_noop_2.json())
        noop_mit = res_noop_1.json()["applied_mitigations"][0]
        _assert_plain_fields(noop_mit, "POST CTRL-NET-SEG already_covered")
        self.assertEqual(noop_mit["effect_status"], "already_covered")
        self.assertEqual(res_noop_1.json()["real_risk_score"], res_noop_1.json()["original_score"])

        # 9. OBS-01: C:N no-op in Phase 1 & Phase 2 + positive MC:H + CR:H upgrade in Phase 1
        res_cn_p1_noop = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}
                },
            },
            format="json",
        )
        self.assertEqual(res_cn_p1_noop.status_code, 200)
        cn_p1_data = res_cn_p1_noop.json()
        self.assertEqual(cn_p1_data["original_score"], 0.0)
        self.assertEqual(cn_p1_data["real_risk_score"], 0.0)
        self.assertIs(cn_p1_data["is_triage_aggravated"], False)
        cn_p1_factor = cn_p1_data["applied_triage_factors"][0]
        _assert_plain_fields(cn_p1_factor, "POST OBS-01 C:N Phase 1 no-op")
        self.assertEqual(cn_p1_factor["effect_status"], "already_covered")
        self.assertEqual(cn_p1_factor["context_direction"], "no_op")

        res_cn_p2_noop = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "sqli_data_exposure": {"label": "Catalogo Pubblico / Dati Non Sensibili"}
                },
            },
            format="json",
        )
        self.assertEqual(res_cn_p2_noop.status_code, 200)
        cn_p2_data = res_cn_p2_noop.json()
        self.assertEqual(cn_p2_data["original_score"], 7.5)
        self.assertEqual(cn_p2_data["real_risk_score"], 7.5)
        cn_p2_factor = cn_p2_data["applied_triage_factors"][0]
        _assert_plain_fields(cn_p2_factor, "POST OBS-01 C:N Phase 2 no-op")
        self.assertEqual(cn_p2_factor["effect_status"], "already_covered")
        self.assertEqual(cn_p2_factor["context_direction"], "no_op")

        res_cn_p1_eff = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "sqli_data_exposure": {"label": "Credenziali, Password Hash o PII Regolamentate"}
                },
            },
            format="json",
        )
        self.assertEqual(res_cn_p1_eff.status_code, 200)
        cn_eff_data = res_cn_p1_eff.json()
        self.assertEqual(cn_eff_data["original_score"], 7.5)
        self.assertGreater(cn_eff_data["real_risk_score"], 7.5)
        self.assertIs(cn_eff_data["is_triage_aggravated"], True)
        cn_eff_factor = cn_eff_data["applied_triage_factors"][0]
        _assert_plain_fields(cn_eff_factor, "POST OBS-01 C:N Phase 1 MC:H+CR:H effective")
        self.assertEqual(cn_eff_factor["effect_status"], "effective")
        self.assertIn("Confidentiality (C) e criticità dei dati", cn_eff_factor["plain_effect"])

        self.assertEqual(load_countermeasures_map(), cm_cache_before)
        self.assertEqual(load_triage_questions_map(), tq_cache_before)
        for cm_entry in load_countermeasures_map().values():
            self.assertNotIn("plain_effect", cm_entry)
            self.assertNotIn("context_direction", cm_entry)


class ApiEndpointTests(SimpleTestCase):
    def setUp(self):
        self.client = APIClient()

    def test_get_data_filters_malformed_vectors_and_hex_cwes(self):
        """TC-API-01: GET /api/data/ returns 284 valid cleaned vulnerabilities (275 baseline + 9 export 2026) and 16 countermeasures."""
        resp = self.client.get("/api/data/")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()

        vulns = body["vulnerabilities"]
        self.assertEqual(len(vulns), 284)
        for v in vulns:
            self.assertTrue(is_valid_cvss3_vector(v["cvss_vector"]))
            self.assertTrue(_is_valid_cwe(v["cwe_id"]), f"Expected valid CWE-xxx on {v.get('id')}, got {v.get('cwe_id')!r}")
            self.assertIn(v.get("cwe_source"), ("servicenow_official", "analyst_proposed"))
            self.assertNotIn("&#39;", v.get("threat", ""))
            self.assertNotIn("<p>", v.get("threat", ""))
            self.assertNotIn("<br", v.get("threat", ""))

        self.assertEqual(len(body["countermeasures"]), 17)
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
        self.assertEqual(len(vulns), 284)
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

    def test_calculate_endpoint_triage_validation_and_anti_tampering(self):
        """TC-API-07: Validate technical_answers type, enforce server-side anti-tampering, anti-cross-family, temporal stripping, and payload bounds."""
        vec_xss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
        for bad_ta in (["bad"], "bad", 123):
            resp = self.client.post(
                "/api/calculate/",
                {
                    "cvss_vector": vec_xss,
                    "active_countermeasures": [],
                    "technical_answers": bad_ta,
                },
                format="json",
            )
            self.assertEqual(
                resp.status_code,
                400,
                f"Expected HTTP 400 for technical_answers={bad_ta!r}, got {resp.status_code}",
            )
            self.assertIn("error", resp.json())

        # Anti-tampering: client attempts to forge posture=Aggravante & MC:H/MI:H on a Mitigante option
        tamper_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_xss,
                "active_countermeasures": [],
                "technical_answers": {
                    "xss_cookie_flags": {
                        "label": "HttpOnly Attivo (Sessione protetta da lettura JS)",
                        "posture": "Aggravante",
                        "triage_cvss_impact": {"modified_metrics": {"MC": "H", "MI": "H"}},
                    }
                },
            },
            format="json",
        )
        self.assertEqual(tamper_resp.status_code, 200)
        tamper_body = tamper_resp.json()
        self.assertIn("MC:L", tamper_body["modified_vector"])
        self.assertEqual(tamper_body["real_risk_score"], 6.1)
        self.assertIs(tamper_body["is_triage_aggravated"], False)

        # Non auto-iniezione linked_countermeasures when CTRL-MFA is not active in Tab 3
        no_inject_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "active_countermeasures": [],
                "technical_answers": {
                    "auth_mfa_enforced": {"label": "MFA Obbligatorio su Tutti gli Utenti"}
                },
            },
            format="json",
        )
        self.assertEqual(no_inject_resp.status_code, 200)
        no_inject_body = no_inject_resp.json()
        self.assertEqual(no_inject_body["real_risk_score"], 5.3)
        self.assertEqual(len(no_inject_body["applied_triage_factors"]), 1)
        effect = no_inject_body["applied_triage_factors"][0]["effect"]
        self.assertIn("non attivo", effect.lower())
        self.assertIn("CTRL-MFA", effect)

        # BLK-05.1: Anti-Cross-Family Injection
        cross_fam_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_xss,
                "active_countermeasures": [],
                "technical_answers": {
                    "xss_cookie_flags": {"label": "HttpOnly Attivo (Sessione protetta da lettura JS)"},
                    "sqli_privileges": {"label": "DBA / Root / sa (Superuser)"},
                },
            },
            format="json",
        )
        self.assertEqual(cross_fam_resp.status_code, 400)
        self.assertIn("error", cross_fam_resp.json())

        generic_mismatch_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_xss,
                "active_countermeasures": [],
                "triage_family": "generic",
                "technical_answers": {
                    "cloud_encryption": {"label": "Nessuna Cifratura"},
                },
            },
            format="json",
        )
        self.assertEqual(generic_mismatch_resp.status_code, 400)
        self.assertIn("error", generic_mismatch_resp.json())

        invalid_fam_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_xss,
                "active_countermeasures": [],
                "triage_family": "invalid_family",
            },
            format="json",
        )
        self.assertEqual(invalid_fam_resp.status_code, 400)
        self.assertIn("error", invalid_fam_resp.json())

        xss_with_generic_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_xss,
                "active_countermeasures": [],
                "triage_family": "xss",
                "technical_answers": {
                    "xss_cookie_flags": {"label": "HttpOnly Attivo (Sessione protetta da lettura JS)"},
                    "gen_logging_alerting": {"label": "Nessun Log dei Tentativi Falliti"},
                },
            },
            format="json",
        )
        self.assertEqual(xss_with_generic_resp.status_code, 200)
        self.assertEqual(len(xss_with_generic_resp.json()["applied_triage_factors"]), 2)

        # BLK-05.2: Temporal Metric Smuggling (E:, RL:, RC: strippati, nessuno sconto temporale)
        clean_base_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        smuggled_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U"
        clean_resp = self.client.post(
            "/api/calculate/",
            {"cvss_vector": clean_base_vec, "active_countermeasures": ["CTRL-WAF"]},
            format="json",
        )
        smuggled_resp = self.client.post(
            "/api/calculate/",
            {"cvss_vector": smuggled_vec, "active_countermeasures": ["CTRL-WAF"]},
            format="json",
        )
        self.assertEqual(clean_resp.status_code, 200)
        self.assertEqual(smuggled_resp.status_code, 200)
        clean_body = clean_resp.json()
        smuggled_body = smuggled_resp.json()
        for prefix in ("E:", "RL:", "RC:"):
            self.assertNotIn(prefix, smuggled_body["modified_vector"])
            self.assertNotIn(prefix, smuggled_body["aggravated_vector"])
        self.assertEqual(smuggled_body["modified_vector"], clean_body["modified_vector"])
        self.assertEqual(smuggled_body["real_risk_score"], clean_body["real_risk_score"])

        # BLK-05.4: Payload Bounds
        too_many_cms_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": clean_base_vec,
                "active_countermeasures": [f"CTRL-{i}" for i in range(65)],
            },
            format="json",
        )
        self.assertEqual(too_many_cms_resp.status_code, 400)
        self.assertIn("error", too_many_cms_resp.json())

        too_many_ta_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": clean_base_vec,
                "active_countermeasures": [],
                "technical_answers": {f"q_{i}": {"label": "x"} for i in range(33)},
            },
            format="json",
        )
        self.assertEqual(too_many_ta_resp.status_code, 400)
        self.assertIn("error", too_many_ta_resp.json())

        oversized_vec_resp = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": f"{clean_base_vec}/" + ("A" * 220),
                "active_countermeasures": [],
            },
            format="json",
        )
        self.assertEqual(oversized_vec_resp.status_code, 400)
        self.assertIn("error", oversized_vec_resp.json())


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
        """TC-MATCH-05: Verify matching of recovered/Cloud/2026 records, exclude_keywords for CTRL-MFA, and Tab 2 routing."""
        self.assertEqual(len(self.vulns_by_id), 284)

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
        # IDEA-20 G2: Unrestricted Outbound Security Group has catalog AV:L, so perimeter controls (required_av: N/A) are excluded
        self.assertIn("CTRL-SIEM", outbound_sg)
        self.assertNotIn("CTRL-NET-SEG", outbound_sg)
        self.assertNotIn("CTRL-IP-ALLOWLIST", outbound_sg)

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
            "Vettore Base di Catalogo",
        ):
            self.assertIn(token, source)

        for variants in (
            (
                "#### Profilazione Operativa CVSS (Tab 1):",
                "#### Profilazione Operativa CVSS (1. Profilazione & CVSS):",
                "#### Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS):",
                "#### 1. Profilazione & CVSS",
            ),
            (
                "Vettore Base Profilato (Tab 1)",
                "Vettore Base Profilato (1. Profilazione & CVSS)",
            ),
            (
                "Confermato invariato in Tab 1",
                "Confermato invariato in 1. Profilazione & CVSS",
                "confermato invariato in 1. Profilazione & CVSS",
            ),
        ):
            self.assertTrue(
                any(v in source for v in variants),
                f"None of expected Tab 1 / 1. Profilazione & CVSS variants found: {variants}",
            )

        self.assertNotIn("v-html", source)
        self.assertNotIn("CTRL-", source)
        self.assertNotIn("Riduzione", source)

    def test_frontend_app_vue_idea20_authoritative_pertinence_contract(self):
        """TC-UI-13: Static contract for IDEA-20 authoritative pertinence UI, Verbale/AVIT segregation, and hygiene."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        for token in (
            "vulnerability_id",
            "resolved_triage_family",
            "countermeasure_pertinence",
            "triage_question_pertinence",
            "non_pertinent_countermeasures",
            "non_pertinent_triage_factors",
            "showOutOfContextQuestions",
            "Mostra anche domande fuori contesto",
            "Fuori contesto · 0.0 impatto",
            "Presente sull'asset",
            "RISCONTRI TECNICI FUORI CONTESTO",
            "CONTROLLI PRESENTI SULL'ASSET",
        ):
            self.assertIn(token, source)

        self.assertNotIn("v-html", source)
        self.assertNotIn("CTRL-", source)
        self.assertNotIn("Forza Pertinente", source)

    def test_frontend_app_vue_idea15_tab2_sync_reset_and_aggravants(self):
        """TC-UI-09: Static check on frontend/src/App.vue for Idea 15 Tab 2 sync, reset controls, aggravants, and hygiene."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        for token in (
            "triage_family",
            "manualCMs",
            "suppressedAutoCMs",
            "autoCMsMapFromTab2",
            "isCountermeasureExcludedForVuln",
            "selectTriageOption",
            "clearTriageAnswer",
            "clearAllTriageAnswers",
            "Azzera risposta",
            "Azzera tutte le risposte",
            "Controllo fuori profilo",
            "applied_triage_factors",
            "calculationSignature",
        ):
            self.assertIn(token, source)

        for variants in (
            (
                "Attivata da Tab 2",
                "Attivata da 2. Domande Triage Ingegneria",
            ),
            (
                "Vettore con Aggravanti (Tab 2)",
                "Vettore con Aggravanti (2. Domande Triage Ingegneria)",
                "Vettore con Aggravanti Triage (2. Domande Triage Ingegneria)",
            ),
        ):
            self.assertTrue(
                any(v in source for v in variants),
                f"None of expected Tab 2 / 2. Domande Triage Ingegneria variants found: {variants}",
            )

        for forbidden in (
            "v-html",
            "CTRL-",
            "Riduzione",
            "currentRisk.technical_answers",
        ):
            self.assertNotIn(forbidden, source)

    def test_frontend_app_vue_idea16_fastweb_taxonomy_and_option_a_guidance(self):
        """TC-UI-10: Static check on frontend/src/App.vue for IDEA-16 Fastweb taxonomy, reference examples, Option A guidance, and hygiene."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        for token in (
            "is_default_for_cvss_value",
            "reference_examples",
            "expandedReferenceExamples",
            "triage_guidance",
            "questionGuidanceMap",
            "countermeasureGuidanceMap",
            "overlap_warning_label",
            "verify_hint_label",
            "Mitigazione o aggravante già considerata in 1. Profilazione & CVSS",
            "Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS)",
        ):
            self.assertIn(token, source)

        for forbidden in (
            "doppio sconto",
            "doppi sconti",
            "FW_",
            "CTRL-",
            "v-html",
            "Riduzione",
            "currentRisk.technical_answers",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIsNone(re.search(r"doppi[oa]\s+scont[io]", source, re.IGNORECASE))

        source_without_comments = re.sub(r"<!--.*?-->", "", source, flags=re.DOTALL)
        source_without_comments = re.sub(r"(?<!:)//[^\n]*", "", source_without_comments)
        self.assertIsNone(
            re.search(r"\bTab\s+[1-4]\b", source_without_comments, re.IGNORECASE),
            "Visible template/script strings must use real Tab titles instead of 'Tab 1..4'",
        )

    def test_frontend_app_vue_idea10_cwe_search_and_calculate_debounce(self):
        """TC-UI-11: Static check on frontend/src/App.vue for IDEA-10 CWE search, dropdown badge, /api/calculate/ debounce, hygiene, and real catalog CWE-89/CWE-79 coverage."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if app_vue.exists():
            source = app_vue.read_text(encoding="utf-8")

            # 1. CWE helper and searchVuln matching with numeric parsing & isValidCweCode guard
            self.assertIn("const isValidCweCode = (cwe) => typeof cwe === 'string' && /^CWE-\\d+$/i.test(cwe.trim())", source)
            search_match = re.search(
                r"const searchVuln = \(event\) => \{(?P<body>.*?)\n\}\n",
                source,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(search_match, "searchVuln function not found in frontend/src/App.vue")
            search_body = search_match.group("body")
            for token in (
                "isValidCweCode(vuln.cwe_id)",
                "/^(?:cwe[\\s-]?)?(\\d+)$/",
                "cwe-${cweMatch[1]}",
                "cweExact",
                "cwePartial",
            ):
                self.assertIn(token, search_body)

            # 2. CWE badge in AutoComplete dropdown (#option)
            option_match = re.search(
                r'<template #option="\{ option \}">(?P<body>.*?)</template>',
                source,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(option_match, "AutoComplete #option template not found in frontend/src/App.vue")
            option_body = option_match.group("body")
            self.assertIn("isValidCweCode(option.cwe_id)", option_body)
            self.assertIn("{{ option.cwe_id }}", option_body)

            # 3. Debounce on calculationSignature & lifecycle cleanup
            for token in (
                "let calcDebounceTimer = null",
                "const cancelPendingCalc = () =>",
                "clearTimeout(calcDebounceTimer)",
                "calcDebounceTimer = setTimeout(",
                "onBeforeUnmount(cancelPendingCalc)",
            ):
                self.assertIn(token, source)

            sig_watch_match = re.search(
                r"watch\(calculationSignature,\s*\(newSig\)\s*=>\s*\{(?P<body>.*?)\n\}\)",
                source,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(sig_watch_match, "watch(calculationSignature, ...) not found in frontend/src/App.vue")
            sig_watch_body = sig_watch_match.group("body")
            self.assertIn("cancelPendingCalc()", sig_watch_body)
            self.assertIn("calcDebounceTimer = setTimeout(", sig_watch_body)
            self.assertIn("calculateRisk()", sig_watch_body)

            # 4. Zero regressions on static hygiene constraints
            for forbidden in (
                "v-html",
                "CTRL-",
                "FW_",
                "Riduzione",
                "doppi sconti",
                "doppio sconto",
                "currentRisk.technical_answers",
            ):
                self.assertNotIn(forbidden, source)
            self.assertIsNone(re.search(r"doppi[oa]\s+scont[io]", source, re.IGNORECASE))

        # 5. Real catalog coverage: sn_vul_app_vul_entry_cleaned.json must serve valid CWE-89 and CWE-79 records
        with (DATA_DIR / "sn_vul_app_vul_entry_cleaned.json").open("r", encoding="utf-8") as f:
            raw_records = json.load(f).get("records", [])

        valid_cleaned = [
            clean_vulnerability_record(r)
            for r in raw_records
            if is_valid_cvss3_vector(r.get("cvss_vector"))
        ]
        valid_cwes = {
            rec.get("cwe_id", "").strip().upper()
            for rec in valid_cleaned
            if isinstance(rec.get("cwe_id"), str) and re.match(r"^CWE-\d+$", rec.get("cwe_id", "").strip(), re.IGNORECASE)
        }
        self.assertIn(
            "CWE-89",
            valid_cwes,
            f"Real catalog sn_vul_app_vul_entry_cleaned.json has no valid CWE-89 vulnerability (found valid CWEs: {sorted(valid_cwes)})",
        )
        self.assertIn(
            "CWE-79",
            valid_cwes,
            f"Real catalog sn_vul_app_vul_entry_cleaned.json has no valid CWE-79 vulnerability (found valid CWEs: {sorted(valid_cwes)})",
        )

        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

    def test_frontend_app_vue_idea18_priority_first_plain_language_and_policy_drawer(self):
        """TC-UI-12: Static check on frontend/src/App.vue for IDEA-18 Priority-First AVIT notes, plain_effect language, domain_note_severity, 1:1 examples drawer, and permanent hygiene guards."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")

        # 1. Priority-First hierarchy, ServiceNow AVIT notes, and default-closed Audit CVSS panel
        for token in (
            "Copia Note AVIT",
            "avitNotesText",
            "copyAvitNotes",
            "Note Giustificative per AVIT",
            "Base CVSS",
            "ServiceNow",
            "Dettaglio Tecnico & Audit CVSS",
            "showAuditDetail = ref(false)",
            "Vettore Tecnico Contestualizzato (Audit)",
            "Copia Verbale Tecnico completo",
        ):
            self.assertIn(token, source)

        self.assertNotIn("Vettore Ambientale Modificato", source)

        # 2. Plain-language effect (plain_effect) and zero CVSS Environmental abbreviations in visible UI
        for token in (
            "opt.plain_effect",
            "cm.plain_effect",
            "factor.plain_effect",
            "m.plain_effect",
        ):
            self.assertIn(token, source)

        for forbidden_helper in (
            "formatTriageModifiedMetrics",
            "triageFactorEffectClass",
        ):
            self.assertNotIn(forbidden_helper, source)

        source_without_comments = re.sub(r"<!--.*?-->", "", source, flags=re.DOTALL)
        source_without_comments = re.sub(r"(?<!:)//[^\n]*", "", source_without_comments)
        source_without_comments = re.sub(r"/\*.*?\*/", "", source_without_comments, flags=re.DOTALL)

        env_matches = re.findall(
            r"\b(?:MAV|MAC|MPR|MUI|MS|MC|MI|MA|CR|IR|AR)\b",
            source_without_comments,
        )
        self.assertEqual(
            env_matches,
            [],
            f"CVSS Environmental abbreviations must not appear in visible UI/script: {env_matches}",
        )

        # 3. Data-driven VPN policy severity (domain_note_severity) & 1:1 reference examples drawer
        for token in (
            "domain_note_severity",
            "fastweb_submetric_id",
            "also_applies_to_submetric_ids",
            "Altri esempi della stessa fascia CVSS",
            "Nessun esempio operativo specifico per questa label",
        ):
            self.assertIn(token, source)

        # 4. Permanent hygiene guards
        for forbidden in (
            "v-html",
            "CTRL-",
            "FW_",
            "Riduzione",
            "doppio sconto",
            "doppi sconti",
            "currentRisk.technical_answers",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIsNone(re.search(r"doppi[oa]\s+scont[io]", source, re.IGNORECASE))
        self.assertIsNone(
            re.search(r"\bTab\s+[1-4]\b", source_without_comments, re.IGNORECASE),
            "Visible template/script strings must use real Tab titles instead of 'Tab 1..4'",
        )


class PriorityMatrixTests(SimpleTestCase):
    """TC-PRI-01..26: IDEA-13 — Priority a 6 livelli, Risk SLA (Req. 20), CTRL-IP-ALLOWLIST, D-01..D-04, APPSEC-01..05 & Frontend Contract."""

    V_NOAUTH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
    V_WEAK = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"  # 9.9
    V_STRONG = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H"  # 9.1
    V_ACH = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"  # 9.0
    V_UIR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"  # 9.6
    V_SEVERE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
    V_MODERATE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 5.3

    def _prio(self, vector, ctx=None, cms=None):
        res = calculate_real_risk(vector, cms or [], priority_context=ctx)
        self.assertNotIn("error", res, res)
        return res

    def test_matrix_file_has_six_levels_with_official_sla(self):
        """TC-PRI-01: Matrice priority_sla_matrix.json espone 6 livelli con SLA ufficiali (7, 15, 30, 90, 180, 365 gg)."""
        from api.engine import load_priority_matrix
        levels = load_priority_matrix()["levels"]
        self.assertEqual(
            [(l["label"], l["sla_days"], l["sla_hours"]) for l in levels],
            [("Emergency", 7, 168), ("Urgent", 15, 360), ("Critical", 30, 720),
             ("High", 90, 2160), ("Medium", 180, 4320), ("Low", 365, 8760)],
        )

    def test_critical_impact_public_no_auth_corporate_vs_customer(self):
        """TC-PRI-02: Impatto critico pubblico senza auth -> P1 Emergency (7 gg) Corporate vs P2 Urgent (15 gg) Customer."""
        res = self._prio(self.V_NOAUTH)
        self.assertEqual(res["action_priority"], "P1 - Emergency")
        self.assertEqual(res["risk_sla"]["days"], 7)
        self.assertEqual(res["risk_sla"]["hours"], 168)
        res = self._prio(self.V_NOAUTH, {"asset_type": "customer_service"})
        self.assertEqual(res["action_priority"], "P2 - Urgent")
        self.assertEqual(res["risk_sla"]["days"], 15)

    def test_critical_impact_with_mitigating_factor_is_critical(self):
        """TC-PRI-03: Impatto critico con fattore mitigante (esposizione interna o auth debole) -> P3 Critical (30 gg)."""
        for vector, ctx in [
            (self.V_NOAUTH, {"exposure": "wide_internal"}),
            (self.V_NOAUTH, {"exposure": "restricted_internal"}),
            (self.V_WEAK, {"exposure": "public"}),
            (self.V_WEAK, {"exposure": "wide_internal"}),
        ]:
            res = self._prio(vector, ctx)
            self.assertEqual(res["action_priority"], "P3 - Critical", (vector, ctx))
            self.assertEqual(res["risk_sla"]["days"], 30)

    def test_critical_impact_not_immediately_exploitable_is_high(self):
        """TC-PRI-04: Impatto critico non immediatamente sfruttabile (PR:H, AC:H, UI:R, PR:L+restricted_internal) -> P4 High."""
        self.assertEqual(self._prio(self.V_STRONG)["action_priority"], "P4 - High")
        self.assertEqual(self._prio(self.V_ACH)["action_priority"], "P4 - High")
        self.assertEqual(self._prio(self.V_UIR)["action_priority"], "P4 - High")
        res = self._prio(self.V_WEAK, {"exposure": "restricted_internal"})
        self.assertEqual(res["action_priority"], "P4 - High")

    def test_severe_moderate_marginal_levels(self):
        """TC-PRI-05: Livelli Severo (P4 High), Moderato (P5 Medium, 180 gg) e Marginale (P6 Low, 365 gg)."""
        self.assertEqual(self._prio(self.V_SEVERE, {"exposure": "wide_internal"})["action_priority"], "P4 - High")
        self.assertEqual(self._prio(self.V_MODERATE)["action_priority"], "P5 - Medium")
        self.assertEqual(self._prio(self.V_MODERATE)["risk_sla"]["days"], 180)
        res = self._prio("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        self.assertEqual(res["action_priority"], "P6 - Low")
        self.assertEqual(res["risk_sla"]["days"], 365)

    def test_default_exposure_derived_from_av(self):
        """TC-PRI-06: Esposizione automatica derivata da AV effettivo (AV:L -> not_exposed, AV:N -> public)."""
        res = self._prio("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(res["priority_factors"]["exposure"], "not_exposed")
        self.assertTrue(res["priority_factors"]["exposure_defaulted_from_av"])
        self.assertEqual(res["action_priority"], "P4 - High")  # AV:L critico => non immediatamente sfruttabile
        res = self._prio(self.V_NOAUTH)
        self.assertEqual(res["priority_factors"]["exposure"], "public")

    def test_not_exploitable_is_low(self):
        """TC-PRI-07: Contesto non exploitabile (exploitable=False) -> P6 Low (salvo ACN)."""
        res = self._prio(self.V_NOAUTH, {"exploitable": False})
        self.assertEqual(res["action_priority"], "P6 - Low")

    def test_acn_floor_is_urgent_and_never_lowers(self):
        """TC-PRI-08: Floor normativo ACN (L. 90/2024) forza almeno P2 Urgent e non abbassa mai P1 Emergency."""
        res = self._prio(self.V_MODERATE, {"acn_notification": True})
        self.assertEqual(res["priority_proposed"]["label"], "Urgent")
        self.assertTrue(res["priority_factors"]["acn_floor_applied"])
        res = self._prio(self.V_NOAUTH, {"acn_notification": True})
        self.assertEqual(res["action_priority"], "P1 - Emergency")
        self.assertFalse(res["priority_factors"]["acn_floor_applied"])

    def test_itw_and_chain_are_informational_only(self):
        """TC-PRI-09: Flag attack chain resta esclusivamente informativo senza alterare la priority."""
        base = self._prio(self.V_MODERATE)["action_priority"]
        res = self._prio(self.V_MODERATE, {"chain_present": True})
        self.assertEqual(res["action_priority"], base)
        self.assertTrue(res["priority_informational"]["chain_present"])

    def test_2lod_override_requires_reason_and_tracks_proposed(self):
        """TC-PRI-10: Override 2LoD richiede motivazione >= 20 char, aggiorna SLA e traccia priority_proposed vs priority_final."""
        res = self._prio(self.V_NOAUTH, {"override": {"level": "high", "reason": "Asset in dismissione, rete isolata da cambio change #123"}})
        self.assertEqual(res["priority_proposed"]["label"], "Emergency")
        self.assertEqual(res["priority_final"]["label"], "High")
        self.assertEqual(res["action_priority"], "P4 - High")
        self.assertTrue(res["priority_override_applied"])
        self.assertIn("dismissione", res["priority_override_reason"])
        self.assertEqual(res["risk_sla"]["days"], 90)
        for bad in (
            {"level": "high", "reason": "corto"},
            {"level": "inesistente", "reason": "motivazione sufficientemente lunga"},
        ):
            res = calculate_real_risk(self.V_NOAUTH, [], priority_context={"override": bad})
            self.assertIn("error", res)

    def test_invalid_priority_context_is_rejected(self):
        """TC-PRI-11: Valori e tipi non validi in priority_context rifiutati con error."""
        for ctx in ({"asset_type": "x"}, {"exposure": "x"}, {"exploitable": "no"}, "str"):
            self.assertIn("error", calculate_real_risk(self.V_NOAUTH, [], priority_context=ctx))

    def test_priority_follows_effective_cia_after_mitigation(self):
        """TC-PRI-12: La priority segue i pilastri CIA effettivi dopo mitigazioni preventive (es. CTRL-CSP)."""
        res = self._prio(self.V_MODERATE, cms=["CTRL-CSP"])
        self.assertIn(res["action_priority"], ("P5 - Medium", "P6 - Low"))

    def test_api_exposes_matrix_and_accepts_priority_context(self):
        """TC-PRI-13: GET /api/data/ espone priority_matrix (6 livelli) e POST /api/calculate/ applica/valida priority_context."""
        client = APIClient()
        data = client.get("/api/data/").json()
        self.assertEqual(len(data["priority_matrix"]["levels"]), 6)
        resp = client.post(
            "/api/calculate/",
            {"cvss_vector": self.V_NOAUTH, "active_countermeasures": [],
             "priority_context": {"asset_type": "customer_service"}},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["action_priority"], "P2 - Urgent")
        resp = client.post(
            "/api/calculate/",
            {"cvss_vector": self.V_NOAUTH, "active_countermeasures": [],
             "priority_context": {"override": {"level": "low", "reason": "x"}}},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_single_high_on_public_unauthenticated_is_critical_impact(self):
        """TC-PRI-22: IDEA-13 — C:H, I:H o A:H da soli, pubblico senza auth => Emergency a prescindere dallo score."""
        for vector in (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        ):
            self.assertEqual(self._prio(vector)["action_priority"], "P1 - Emergency", vector)
            res = self._prio(vector, {"asset_type": "customer_service"})
            self.assertEqual(res["action_priority"], "P2 - Urgent", vector)
        # Stesso vettore ma non pubblico o con auth: resta Severo => High
        res = self._prio(self.V_SEVERE, {"exposure": "wide_internal"})
        self.assertEqual(res["action_priority"], "P4 - High")
        res = self._prio("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
        self.assertEqual(res["action_priority"], "P4 - High")
        # UI:R / AC:H restano fattori non immediatamente sfruttabili
        res = self._prio("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")
        self.assertEqual(res["action_priority"], "P4 - High")

    def test_non_network_attack_vector_with_critical_impact_is_high(self):
        """TC-PRI-23: IDEA-13 — Vettori non-network (AV:A/L/P) con impatto critico non raggiungono P1/P2 (P4 High)."""
        for av in ("A", "L", "P"):
            vector = f"CVSS:3.1/AV:{av}/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
            res = self._prio(vector)
            self.assertEqual(res["action_priority"], "P4 - High", vector)

    def test_public_self_registration_aggravates_pr_to_none(self):
        """TC-PRI-24: IDEA-13 — Self-registration pubblica in Tab 2 aggrava PR:L -> PR:N elevando da P3 Critical a P1 Emergency."""
        base = self._prio(self.V_WEAK)
        self.assertEqual(base["action_priority"], "P3 - Critical")
        res = calculate_real_risk(
            self.V_WEAK,
            [],
            technical_answers={"gen_account_provisioning": {"label": "Self-Registration Pubblica / Account Facilmente Ottenibili"}},
        )
        self.assertNotIn("error", res, res)
        self.assertEqual(res["priority_factors"]["authentication"], "none")
        self.assertEqual(res["action_priority"], "P1 - Emergency")

    def test_ip_allowlist_countermeasure_mitigates_av_and_is_conservative(self):
        """TC-PRI-14: CTRL-IP-ALLOWLIST (MAV:A) mitiga AV:N -> AV:A (P1 -> P4 High) e non duplica VPN AV:A."""
        res = self._prio(self.V_NOAUTH, cms=["CTRL-IP-ALLOWLIST"])
        self.assertEqual(res["real_risk_score"], 8.8)
        self.assertIn("MAV:A", res["modified_vector"])
        self.assertEqual(res["action_priority"], "P4 - High")
        # Su asset già dietro VPN (AV:A) non applica doppio sconto
        vpn_vec = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        res_vpn = self._prio(vpn_vec, cms=["CTRL-IP-ALLOWLIST"])
        self.assertEqual(res_vpn["real_risk_score"], res_vpn["original_score"])

    def test_acn_with_zero_score_or_non_exploitable_and_customer_service(self):
        """TC-PRI-15: MF-01 & OBS-04 — ACN floor Urgent vince su base 0.0, non-exploitabile e Customer service, con guidance coerente."""
        res_zero = self._prio("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", {"acn_notification": True})
        self.assertEqual(res_zero["action_priority"], "P2 - Urgent")
        self.assertEqual(res_zero["risk_sla"]["days"], 15)
        self.assertNotIn("nessuna remediation urgente", res_zero["action_guidance"].lower())
        res_noexpl = self._prio(self.V_NOAUTH, {"exploitable": False, "acn_notification": True})
        self.assertEqual(res_noexpl["action_priority"], "P2 - Urgent")
        res_cust = self._prio(self.V_MODERATE, {"asset_type": "customer_service", "acn_notification": True})
        self.assertEqual(res_cust["action_priority"], "P2 - Urgent")

    def test_priority_context_max_entries_validation(self):
        """TC-PRI-16: Hardening API — priority_context oltre 16 chiavi rifiutato con 400."""
        client = APIClient()
        oversized = {f"k{i}": True for i in range(17)}
        resp = client.post(
            "/api/calculate/",
            {"cvss_vector": self.V_NOAUTH, "active_countermeasures": [], "priority_context": oversized},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_d01_compensative_waf_floors_at_critical_and_mfa_ignores_pr_none(self):
        """TC-PRI-17: D-01 (Opzione A) — WAF (MAC:H compensativo) scende al max a P3 Critical (30 gg), mai P4; CTRL-MFA non abbassa endpoint PR:N."""
        res_waf = self._prio(self.V_NOAUTH, cms=["CTRL-WAF"])
        self.assertEqual(res_waf["action_priority"], "P3 - Critical")
        self.assertEqual(res_waf["risk_sla"]["days"], 30)
        # CTRL-MFA su endpoint PR:N non deve ridurre P1 Emergency
        res_mfa = self._prio(self.V_NOAUTH, cms=["CTRL-MFA"])
        self.assertEqual(res_mfa["action_priority"], "P1 - Emergency")
        # AC:H intrinseco (Base) continua a portare a P4 High (90 gg)
        res_ach = self._prio(self.V_ACH)
        self.assertEqual(res_ach["action_priority"], "P4 - High")

    def test_d02_weak_auth_scope_unchanged_multi_high_is_critical(self):
        """TC-PRI-18: D-02 — PR:L + S:U + C:H/I:H/A:H (score 8.8 < 9.0) entra in impatto Critico (>= 2 pilastri H) -> P3 Critical (30 gg)."""
        vec_88 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        res = self._prio(vec_88)
        self.assertEqual(res["original_score"], 8.8)
        self.assertEqual(res["priority_factors"]["impact_class"], "critical")
        self.assertEqual(res["action_priority"], "P3 - Critical")
        self.assertEqual(res["risk_sla"]["days"], 30)
        # Con PR:H resta P4 High (90 gg)
        vec_prh = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(self._prio(vec_prh)["action_priority"], "P4 - High")

    def test_d03_acn_server_side_exposure_lock_and_explicit_derogation(self):
        """TC-PRI-19: D-03 & APPSEC-02 — ACN rifiuta exposure != public, blocca downgrade sotto P2 senza deroga e lo consente con deroga tracciata."""
        # Exposure != public rifiutato con errore
        res_bad_exp = calculate_real_risk(self.V_NOAUTH, [], priority_context={"acn_notification": True, "exposure": "not_exposed"})
        self.assertIn("error", res_bad_exp)
        # Downgrade senza deroga bloccato
        res_no_derog = calculate_real_risk(
            self.V_MODERATE, [],
            priority_context={
                "acn_notification": True,
                "override": {"level": "low", "reason": "Tentativo di downgrade senza deroga formale ACN"},
            },
        )
        self.assertIn("error", res_no_derog)
        # Downgrade con deroga formale consentito e tracciato
        res_derog = self._prio(
            self.V_MODERATE,
            {
                "acn_notification": True,
                "acn_derogation_approved": True,
                "override": {"level": "medium", "reason": "Deroga formale concessa da ACN prot. 2026/999"},
            },
        )
        self.assertEqual(res_derog["action_priority"], "P5 - Medium")
        self.assertTrue(res_derog["priority_factors"]["acn_derogation_applied"])
        self.assertTrue(any("DEROGA FLOOR NORMATIVO ACN" in r for r in res_derog["priority_rationale"]))

    def test_d04_not_exposed_monotonicity_and_av_a_with_wide_internal(self):
        """TC-PRI-20: D-04 — not_exposed è sempre P4 High (monotonicità); AV:A/MAV:A con exposure=wide_internal e PR:N -> P3 Critical (30 gg)."""
        res_not_exp = self._prio(self.V_NOAUTH, {"exposure": "not_exposed"})
        self.assertEqual(res_not_exp["action_priority"], "P4 - High")
        # IP Allowlist su NAT corporate (wide_internal) -> P3 Critical (30 gg), non P4 High
        res_wide = self._prio(self.V_NOAUTH, {"exposure": "wide_internal"}, cms=["CTRL-IP-ALLOWLIST"])
        self.assertEqual(res_wide["action_priority"], "P3 - Critical")
        # IP Allowlist con exposure automatica (restricted_internal) -> P4 High (90 gg)
        res_restr = self._prio(self.V_NOAUTH, cms=["CTRL-IP-ALLOWLIST"])
        self.assertEqual(res_restr["action_priority"], "P4 - High")

    def test_appsec_fuzzing_unhashable_unknown_keys_and_reason_sanitization(self):
        """TC-PRI-21: APPSEC-01/03/04 — Unhashable types (-> 400, no 500), unknown keys (-> 400), whitespace/newline bypass blocked."""
        client = APIClient()
        for bad_ctx in (
            {"asset_type": []},
            {"exposure": {}},
            {"asset_type": 123},
            {"unknown_field": True},
            {"override": {"level": "low", "reason": "a" + "\n" * 25 + "b"}},
            {"override": {"level": "low", "reason": "motivazione valida oltre venti caratteri", "extra": 1}},
        ):
            resp = client.post(
                "/api/calculate/",
                {"cvss_vector": self.V_NOAUTH, "active_countermeasures": [], "priority_context": bad_ctx},
                format="json",
            )
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {bad_ctx}, got {resp.status_code}")

    def test_appsec_05_override_bidi_control_max_length_and_flag_validation(self):
        """TC-PRI-25: APPSEC-05 — Sanitizzazione bidi/control char in override.reason, limite 1000 char, override non-dict e flag booleani rigorosi."""
        client = APIClient()
        res_bidi = self._prio(
            self.V_NOAUTH,
            {"override": {"level": "high", "reason": "Asset\x00 isolato\u202e tramite change #456\tapprovato"}},
        )
        self.assertEqual(res_bidi["priority_override_reason"], "Asset isolato tramite change #456 approvato")
        self.assertNotIn("\u202e", res_bidi["priority_override_reason"])
        self.assertNotIn("\x00", res_bidi["priority_override_reason"])

        for bad_ctx in (
            {"override": {"level": "high", "reason": "abc" + "\u202e" * 25 + "\x00" * 10}},
            {"override": {"level": "high", "reason": "x" * 1001}},
            {"override": "high"},
            {"override": ["high"]},
            {"acn_notification": "true"},
            {"acn_derogation_approved": 1},
            {"chain_present": "yes"},
            {"chain_present": []},
        ):
            resp = client.post(
                "/api/calculate/",
                {"cvss_vector": self.V_NOAUTH, "active_countermeasures": [], "priority_context": bad_ctx},
                format="json",
            )
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {bad_ctx}, got {resp.status_code}")

    def test_frontend_app_vue_idea13_priority_context_acn_and_override_contract(self):
        """TC-PRI-26: Contratto Frontend IDEA-13 in frontend/src/App.vue (priority_context, avviso ACN esatto, deroga ACN, sanitizeSingleLine, Verbale/AVIT)."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        if not app_vue.exists():
            self.skipTest("frontend/src/App.vue not mounted inside backend container")

        source = app_vue.read_text(encoding="utf-8")
        for token in (
            "priority_context: priorityContextPayload.value",
            "priority_matrix",
            "ACN segnala solo tematiche su asset esposti",
            "acn_derogation_approved",
            "[DEROGA FLOOR NORMATIVO ACN L. 90/2024]",
            "Priorità &amp; SLA di Remediation (rischio tecnico)",
            "Override 2LoD (Priority finale)",
            'maxlength="1000"',
            "sanitizeSingleLine",
            "calcError",
            "priority_override_applied",
            "priority_override_reason",
        ):
            self.assertIn(token, source)

        for forbidden in ("v-html", "CTRL-"):
            self.assertNotIn(forbidden, source)

    def test_idea12_settings_hardening_defaults(self):
        """TC-SEC-03: IDEA-12 — settings.py usa env var con default sicuri (DEBUG=False, no wildcard ALLOWED_HOSTS/CORS)."""
        from django.conf import settings
        self.assertFalse(settings.DEBUG)
        self.assertFalse(settings.CORS_ALLOW_ALL_ORIGINS)
        self.assertNotIn("*", settings.ALLOWED_HOSTS)
        self.assertIn("http://localhost:5173", settings.CORS_ALLOWED_ORIGINS)


class CoherenceRulesTestCase(SimpleTestCase):
    """IDEA-19: Test suite per controllo di coerenza cross-tab (Tab 1 <-> Tab 2 <-> Tab 3)."""

    def test_get_data_exposes_coherence_config(self):
        """TC-COH-01: GET /api/data/ espone coherence_config con 6 motivazioni, min_chars=20 e avviso 2LoD."""
        resp = self.client.get("/api/data/")
        self.assertEqual(resp.status_code, 200)
        cfg = resp.json().get("coherence_config")
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg.get("reason_min_chars"), 20)
        self.assertTrue(cfg.get("anti_elusion_warning"))
        presets = cfg.get("justification_presets")
        self.assertEqual(len(presets), 6)
        self.assertTrue(any(p.get("requires_free_text") for p in presets))

    def test_tab1_tab2_confidentiality_vs_sqli_pii(self):
        """TC-COH-02: C:N / C:L in Tab 1 + Credenziali/PII in Tab 2 generano COH-R01A / COH-R01B; C:H nessun warning."""
        triage = {"sqli_data_exposure": "Credenziali, Password Hash o PII Regolamentate"}
        res_n = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L", [], triage)
        ids_n = [w["id"] for w in res_n["coherence_warnings"]]
        self.assertIn("COH-R01A", ids_n)
        self.assertNotIn("COH-R01B", ids_n)

        res_l = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L", [], triage)
        ids_l = [w["id"] for w in res_l["coherence_warnings"]]
        self.assertIn("COH-R01B", ids_l)

        res_h = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L", [], triage)
        ids_h = [w["id"] for w in res_h["coherence_warnings"]]
        self.assertNotIn("COH-R01A", ids_h)
        self.assertNotIn("COH-R01B", ids_h)

    def test_tab1_tab2_r02_requires_profile_modified(self):
        """TC-COH-03: COH-R02 (C:H vs Catalogo Pubblico) scatta solo se C è stata modificata in Tab 1."""
        triage = {"sqli_data_exposure": "Catalogo Pubblico / Dati Non Sensibili"}
        vec_h = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        vec_cat_l = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H"

        res_unmodified = calculate_real_risk(vec_h, [], triage, catalog_vector_str=vec_h)
        self.assertNotIn("COH-R02", [w["id"] for w in res_unmodified["coherence_warnings"]])

        res_modified = calculate_real_risk(vec_h, [], triage, catalog_vector_str=vec_cat_l)
        self.assertIn("COH-R02", [w["id"] for w in res_modified["coherence_warnings"]])

    def test_removed_false_positive_rules_do_not_trigger(self):
        """TC-COH-04: PR:N+Area Riservata attiva COH-R03C (IDEA-21); nessun falso positivo su S:C+Sandbox o S:U+DBA."""
        res_xss = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            [],
            {
                "xss_endpoint_exposure": "Area Riservata / Solo Operatori Interni",
                "xss_domain_isolation": "Dominio Dedicato / Sandbox Isolato",
            },
        )
        w_xss = {w["id"]: w for w in res_xss["coherence_warnings"]}
        self.assertIn("COH-R03C", w_xss)
        self.assertTrue(w_xss["COH-R03C"]["reduces_risk_warning"])
        self.assertEqual(len(w_xss), 1)

        res_sqli = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            [],
            {"sqli_privileges": "DBA / Root / sa (Superuser)"},
        )
        self.assertEqual(res_sqli["coherence_warnings"], [])

    def test_tab1_tab3_av_local_and_pr_none_pam_mfa(self):
        """TC-COH-05: AV:L+WAF -> COH-R08; PR:N+PAM -> COH-R09A; PR:N+MFA -> COH-R09B solo se famiglia != auth_session."""
        res_local = calculate_real_risk("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", ["CTRL-WAF"], {})
        w_local = {w["id"]: w for w in res_local["coherence_warnings"]}
        self.assertIn("COH-R08", w_local)
        self.assertTrue(w_local["COH-R08"]["reduces_risk_warning"])

        res_pam = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ["CTRL-PAM"], {})
        self.assertIn("COH-R09A", [w["id"] for w in res_pam["coherence_warnings"]])

        res_mfa_sqli = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-MFA"],
            {},
            triage_family="sqli",
        )
        self.assertIn("COH-R09B", [w["id"] for w in res_mfa_sqli["coherence_warnings"]])

        res_mfa_auth = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-MFA"],
            {},
            triage_family="auth_session",
        )
        self.assertNotIn("COH-R09B", [w["id"] for w in res_mfa_auth["coherence_warnings"]])

    def test_tab1_tab3_phase1_effective_guard_on_r10(self):
        """TC-COH-06: C:N+CTRL-ENC-REST attiva COH-R10 senza aggravanti, ma NON scatta se Tab 2 porta MC:H."""
        vec_cn = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L"
        res_plain = calculate_real_risk(vec_cn, ["CTRL-ENC-REST"], {})
        self.assertIn("COH-R10", [w["id"] for w in res_plain["coherence_warnings"]])

        res_aggr = calculate_real_risk(
            vec_cn,
            ["CTRL-ENC-REST"],
            {"sqli_data_exposure": "Credenziali, Password Hash o PII Regolamentate"},
        )
        ids_aggr = [w["id"] for w in res_aggr["coherence_warnings"]]
        self.assertIn("COH-R01A", ids_aggr)
        self.assertNotIn("COH-R10", ids_aggr)

    def test_tab2_tab3_direct_contradictions(self):
        """TC-COH-07: Contraddizioni dirette Tab 2 <-> Tab 3 (MFA, Rate Limit, Cifratura, SIEM, Egress, XSS Pubblico)."""
        vec = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        res_auth = calculate_real_risk(
            vec,
            ["CTRL-MFA", "CTRL-RATE-LIMIT", "CTRL-SIEM"],
            {
                "auth_mfa_enforced": "Nessun MFA (Solo Password Singola)",
                "auth_lockout_rate_limit": "Nessun Controllo sui Tentativi Falliti",
                "gen_logging_alerting": "Nessun Log dei Tentativi Falliti",
            },
        )
        ids_auth = [w["id"] for w in res_auth["coherence_warnings"]]
        self.assertIn("COH-R13", ids_auth)
        self.assertIn("COH-R14", ids_auth)
        self.assertIn("COH-R16", ids_auth)

        res_cloud = calculate_real_risk(
            vec,
            ["CTRL-ENC-REST"],
            {"cloud_encryption": "Nessuna Cifratura"},
        )
        self.assertIn("COH-R15", [w["id"] for w in res_cloud["coherence_warnings"]])

        res_ssrf = calculate_real_risk(
            vec,
            ["CTRL-NET-SEG"],
            {"ssrf_network_egress": "Nessun Filtro di Uscita verso la LAN/VPC"},
        )
        self.assertIn("COH-R18", [w["id"] for w in res_ssrf["coherence_warnings"]])

        res_xss = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            ["CTRL-IP-ALLOWLIST"],
            {"xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione"},
        )
        self.assertIn("COH-R19", [w["id"] for w in res_xss["coherence_warnings"]])

    def test_coherence_avit_summaries_have_no_raw_codes(self):
        """TC-COH-08: Nessun codice CVSS raw o ID CTRL- nei testi avit_summary di coherence_rules.json."""
        from .engine import load_coherence_rules
        cfg = load_coherence_rules()
        for rule in cfg.get("rules", []):
            avit = rule.get("avit_summary", "")
            self.assertNotIn("CTRL-", avit, f"Raw CTRL- ID found in {rule.get('id')}")
            for raw_code in ("MAV:", "MPR:", "MAC:", "AV:", "PR:", "C:N", "C:H", "I:N", "A:N"):
                self.assertNotIn(raw_code, avit, f"Raw CVSS token {raw_code} in {rule.get('id')}")

    def test_calculate_endpoint_coherence_warnings_non_blocking(self):
        """TC-COH-09: POST /api/calculate/ espone coherence_warnings (es. NoSQL Injection C:N + PII -> COH-R01A) senza alterare score o action_priority."""
        client = APIClient()

        # 1. End-to-end API: NoSQL Injection profilata C:N + PII -> COH-R01A
        resp = client.post(
            "/api/calculate/",
            {
                "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
                "catalog_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                "active_countermeasures": [],
                "technical_answers": {
                    "sqli_data_exposure": "Credenziali, Password Hash o PII Regolamentate"
                },
                "triage_family": "sqli",
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        warnings = {w["id"]: w for w in body.get("coherence_warnings", [])}
        self.assertIn("COH-R01A", warnings)
        self.assertEqual(warnings["COH-R01A"]["scope"], "tab1_tab2")
        self.assertEqual(warnings["COH-R01A"]["severity"], "high")
        self.assertEqual(warnings["COH-R01A"]["target_tab"], 1)
        self.assertEqual(warnings["COH-R01A"]["target_metric"], "C")
        self.assertFalse(warnings["COH-R01A"]["reduces_risk_warning"])
        self.assertTrue(warnings["COH-R01A"].get("avit_summary"))
        self.assertTrue(warnings["COH-R01A"].get("audit_detail"))

        # Scores and priority must match pure CVSS + Req. 20 (unaffected by coherence rule)
        self.assertEqual(body["original_score"], 6.5)
        self.assertEqual(body["aggravated_score"], float(CVSS3(body["aggravated_vector"]).environmental_score))
        self.assertEqual(body["real_risk_score"], body["aggravated_score"])
        self.assertEqual(body["priority_final"]["code"], "P1")
        self.assertIn("Emergency", body["action_priority"])

        # 2. Pure observational coherence rule (COH-R16: gen_logging_alerting Neutro + CTRL-SIEM Detective):
        # baseline vs warning-active produce identical scores & priority
        vec_h = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"

        res_no_coh = client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_h,
                "catalog_vector": vec_h,
                "active_countermeasures": [],
                "technical_answers": {},
            },
            format="json",
        )
        res_with_coh = client.post(
            "/api/calculate/",
            {
                "cvss_vector": vec_h,
                "catalog_vector": vec_h,
                "active_countermeasures": ["CTRL-SIEM"],
                "technical_answers": {
                    "gen_logging_alerting": "Nessun Log dei Tentativi Falliti",
                },
            },
            format="json",
        )
        self.assertEqual(res_no_coh.status_code, 200)
        self.assertEqual(res_with_coh.status_code, 200)
        d0 = res_no_coh.json()
        d1 = res_with_coh.json()
        self.assertEqual(d0["coherence_warnings"], [])
        self.assertEqual([w["id"] for w in d1["coherence_warnings"]], ["COH-R16"])
        self.assertEqual(d1["original_score"], d0["original_score"])
        self.assertEqual(d1["aggravated_score"], d0["aggravated_score"])
        self.assertEqual(d1["real_risk_score"], d0["real_risk_score"])
        self.assertEqual(d1["action_priority"], d0["action_priority"])

    def test_tab1_tab2_remaining_rules_r03_r05_r07(self):
        """TC-COH-10: Copertura completa regole Tab 1 <-> Tab 2 (COH-R03A, COH-R03A-LOW, COH-R03B, COH-R05A, COH-R05B, COH-R07A, COH-R07B)."""
        # COH-R03A (PR:H) & COH-R03A-LOW (PR:L) vs xss_endpoint_exposure Pubblico
        r03a = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
            [],
            {"xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione"},
        )
        self.assertIn("COH-R03A", [w["id"] for w in r03a["coherence_warnings"]])
        self.assertNotIn("COH-R03A-LOW", [w["id"] for w in r03a["coherence_warnings"]])

        r03a_low = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            [],
            {"xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione"},
        )
        self.assertIn("COH-R03A-LOW", [w["id"] for w in r03a_low["coherence_warnings"]])
        self.assertNotIn("COH-R03A", [w["id"] for w in r03a_low["coherence_warnings"]])

        # COH-R03B (PR:H vs Self-Registration Pubblica)
        r03b = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N",
            [],
            {"gen_account_provisioning": "Self-Registration Pubblica / Account Facilmente Ottenibili"},
        )
        self.assertIn("COH-R03B", [w["id"] for w in r03b["coherence_warnings"]])

        # PR:N should not trigger COH-R03A, COH-R03A-LOW, or COH-R03B
        r03_none = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            [],
            {
                "xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione",
                "gen_account_provisioning": "Self-Registration Pubblica / Account Facilmente Ottenibili",
            },
        )
        self.assertEqual(r03_none["coherence_warnings"], [])

        # COH-R05A (AV:L / AV:P vs Public exposure) & COH-R05B (AV:A vs Public exposure)
        for av_val in ("L", "P"):
            res_xss_pub = calculate_real_risk(
                f"CVSS:3.1/AV:{av_val}/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                [],
                {"xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione"},
            )
            self.assertIn("COH-R05A", [w["id"] for w in res_xss_pub["coherence_warnings"]])

            res_cloud_pub = calculate_real_risk(
                f"CVSS:3.1/AV:{av_val}/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                [],
                {"cloud_public_block": "Nessun Blocco Centralizzato"},
            )
            self.assertIn("COH-R05A", [w["id"] for w in res_cloud_pub["coherence_warnings"]])

        r05b_xss = calculate_real_risk(
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            [],
            {"xss_endpoint_exposure": "Pubblico / Nessuna Autenticazione"},
        )
        self.assertIn("COH-R05B", [w["id"] for w in r05b_xss["coherence_warnings"]])

        r05b_cloud = calculate_real_risk(
            "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            [],
            {"cloud_public_block": "Nessun Blocco Centralizzato"},
        )
        self.assertIn("COH-R05B", [w["id"] for w in r05b_cloud["coherence_warnings"]])

        # COH-R07A (I:N) & COH-R07B (A:N) vs DBA / Stacked Queries
        for ans in (
            {"sqli_privileges": "DBA / Root / sa (Superuser)"},
            {"sqli_stacked_queries": "Stacked Queries Abilitate"},
        ):
            r07_both = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", [], ans)
            ids_both = {w["id"] for w in r07_both["coherence_warnings"]}
            self.assertIn("COH-R07A", ids_both)
            self.assertIn("COH-R07B", ids_both)

            r07_none = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", [], ans)
            ids_none = {w["id"] for w in r07_none["coherence_warnings"]}
            self.assertNotIn("COH-R07A", ids_none)
            self.assertNotIn("COH-R07B", ids_none)

    def test_tab1_tab3_and_tab2_tab3_remaining_rules_r11_r12_r17_r20(self):
        """TC-COH-11: Copertura COH-R11 (I:N+DIG-SIGN), COH-R12 (A:N+DDOS), COH-R17 (Accesso Diretto+WAF/API-GW) e COH-R20 (No Cloud Block+NET-SEG/IP-ALLOWLIST)."""
        # COH-R11: I:N + CTRL-DIG-SIGN triggers, I:L does not, and Phase 1 MI:H suppresses COH-R11
        r11_hit = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:L", ["CTRL-DIG-SIGN"], {})
        self.assertIn("COH-R11", [w["id"] for w in r11_hit["coherence_warnings"]])

        r11_low = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L", ["CTRL-DIG-SIGN"], {})
        self.assertNotIn("COH-R11", [w["id"] for w in r11_low["coherence_warnings"]])

        r11_phase1 = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:L",
            ["CTRL-DIG-SIGN"],
            {"sqli_privileges": "DBA / Root / sa (Superuser)"},
        )
        ids_r11_p1 = [w["id"] for w in r11_phase1["coherence_warnings"]]
        self.assertIn("COH-R07A", ids_r11_p1)
        self.assertNotIn("COH-R11", ids_r11_p1)

        # COH-R12: A:N + CTRL-DDOS triggers, A:L does not, and Phase 1 MA:H suppresses COH-R12
        r12_hit = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", ["CTRL-DDOS"], {})
        self.assertIn("COH-R12", [w["id"] for w in r12_hit["coherence_warnings"]])

        r12_low = calculate_real_risk("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L", ["CTRL-DDOS"], {})
        self.assertNotIn("COH-R12", [w["id"] for w in r12_low["coherence_warnings"]])

        r12_phase1 = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            ["CTRL-DDOS"],
            {"sqli_stacked_queries": "Stacked Queries Abilitate"},
        )
        ids_r12_p1 = [w["id"] for w in r12_phase1["coherence_warnings"]]
        self.assertIn("COH-R07B", ids_r12_p1)
        self.assertNotIn("COH-R12", ids_r12_p1)

        # COH-R17: gen_reachability Accesso Diretto vs CTRL-WAF / CTRL-API-GW
        for cm_id in ("CTRL-WAF", "CTRL-API-GW"):
            r17 = calculate_real_risk(
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                [cm_id],
                {"gen_reachability": "Accesso Diretto all'Applicativo"},
            )
            w17 = {w["id"]: w for w in r17["coherence_warnings"]}
            self.assertIn("COH-R17", w17)
            self.assertTrue(w17["COH-R17"]["reduces_risk_warning"])
            self.assertIn(cm_id, w17["COH-R17"]["countermeasure_ids"])

        # COH-R20: cloud_public_block Nessun Blocco Centralizzato vs CTRL-NET-SEG / CTRL-IP-ALLOWLIST
        for cm_id in ("CTRL-NET-SEG", "CTRL-IP-ALLOWLIST"):
            r20 = calculate_real_risk(
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                [cm_id],
                {"cloud_public_block": "Nessun Blocco Centralizzato"},
            )
            w20 = {w["id"]: w for w in r20["coherence_warnings"]}
            self.assertIn("COH-R20", w20)
            self.assertTrue(w20["COH-R20"]["reduces_risk_warning"])
            self.assertIn(cm_id, w20["COH-R20"]["countermeasure_ids"])

    def test_coherence_rules_json_schema_integrity(self):
        """TC-COH-12: Integrità schema coherence_rules.json contro technical_triage_questions.json, countermeasures.json e metriche Base CVSS."""
        from .engine import load_coherence_rules, load_triage_families

        cfg = load_coherence_rules()
        families = load_triage_families()
        tq_map = load_triage_questions_map()
        cm_map = load_countermeasures_map()

        question_options = {
            qid: set(q.get("options_by_label", {}).keys())
            for qid, q in tq_map.items()
        }

        self.assertGreaterEqual(int(cfg.get("reason_min_chars", 0)), 20)
        self.assertTrue(cfg.get("anti_elusion_warning"))
        presets = cfg.get("justification_presets", [])
        self.assertEqual(len(presets), 6)
        self.assertTrue(any(p.get("requires_free_text") for p in presets))

        rules = cfg.get("rules", [])
        self.assertEqual(len(rules), 64)
        seen_ids = set()
        valid_base_metrics = set(REQUIRED_BASE_METRICS)
        valid_scopes = {"tab1_tab2", "tab1_tab3", "tab2_tab3", "finding_contradiction"}
        valid_severities = {"high", "medium", "info"}

        for rule in rules:
            rid = rule.get("id")
            self.assertTrue(rid, "Rule missing id")
            self.assertNotIn(rid, seen_ids, f"Duplicate coherence rule id: {rid}")
            seen_ids.add(rid)

            self.assertIn(rule.get("scope"), valid_scopes, f"Invalid scope in {rid}")
            self.assertIn(rule.get("severity"), valid_severities, f"Invalid severity in {rid}")
            self.assertIn(rule.get("target_tab"), {1, 2, 3}, f"Invalid target_tab in {rid}")
            self.assertIsInstance(rule.get("tabs"), list)
            self.assertTrue(all(t in {1, 2, 3} for t in rule["tabs"]), f"Invalid tabs in {rid}")
            for text_field in ("title", "message", "avit_summary", "audit_detail"):
                val = rule.get(text_field)
                self.assertTrue(val, f"Missing {text_field} in {rid}")
                # Only allowed placeholders {cms} and {cm_ids}
                stripped = val.replace("{cms}", "").replace("{cm_ids}", "")
                self.assertNotIn("{", stripped, f"Unexpected placeholder in {rid}.{text_field}: {val}")
                self.assertNotIn("}", stripped, f"Unexpected placeholder in {rid}.{text_field}: {val}")

            target_metric = rule.get("target_metric")
            if target_metric is not None:
                self.assertIn(target_metric, valid_base_metrics, f"Invalid target_metric {target_metric} in {rid}")

            top_qid = rule.get("question_id")
            if top_qid is not None:
                self.assertIn(top_qid, question_options, f"Unknown rule question_id {top_qid} in {rid}")

            when = rule.get("when", {})
            self.assertIsInstance(when, dict, f"Invalid when block in {rid}")

            bm = when.get("base_metric")
            if bm is not None:
                self.assertIn(bm.get("metric"), valid_base_metrics, f"Invalid when.base_metric in {rid}")
                self.assertTrue(bm.get("values"), f"Empty base_metric.values in {rid}")
                self.assertIn(bm.get("source", "base"), {"base", "phase1_effective"}, f"Invalid source in {rid}")

            for tc in when.get("triage_answers_any", []):
                qid = tc.get("question_id")
                self.assertIn(qid, question_options, f"Unknown triage question_id {qid} in {rid}")
                labels = tc.get("option_labels", [])
                self.assertTrue(labels, f"Empty option_labels for {qid} in {rid}")
                for lbl in labels:
                    self.assertIn(
                        lbl,
                        question_options[qid],
                        f"Unknown option label {lbl!r} for question {qid} in {rid}",
                    )

            for cid in when.get("countermeasure_ids_any", []):
                self.assertIn(cid, cm_map, f"Unknown countermeasure id {cid} in {rid}")

            for fam_id in when.get("exclude_triage_families", []):
                self.assertIn(fam_id, families, f"Unknown excluded triage family {fam_id} in {rid}")

    def test_frontend_coherence_static_contract(self):
        """TC-COH-13: Contratto frontend statico su App.vue e CoherenceWarningBox.vue (zero v-html, zero CTRL- hardcoded, wiring completo)."""
        app_vue = BASE_DIR.parent / "frontend" / "src" / "App.vue"
        box_vue = BASE_DIR.parent / "frontend" / "src" / "components" / "CoherenceWarningBox.vue"
        if not app_vue.exists() or not box_vue.exists():
            self.skipTest("frontend/src not mounted inside backend container")

        app_source = app_vue.read_text(encoding="utf-8")
        box_source = box_vue.read_text(encoding="utf-8")

        for label, src in (("App.vue", app_source), ("CoherenceWarningBox.vue", box_source)):
            self.assertNotIn("v-html", src, f"Forbidden v-html in {label}")
            self.assertNotIn("CTRL-", src, f"Hardcoded CTRL- ID found in {label}")

        for token in (
            "CoherenceWarningBox",
            "coherence_config",
            "coherence_warnings",
            "VERIFICA COERENZA CROSS-TAB",
            "Verifica di Coerenza Cross-Tab",
            "coherenceJustifications",
            "coherenceWarningKey",
            "getWarningStatus",
            "isWarningJustified",
            "coherenceOpenCountForTab",
            "actionItemCoherenceWarnings",
        ):
            self.assertIn(token, app_source, f"Missing {token!r} in App.vue")

        for token in (
            "antiElusionWarning",
            "reasonMinChars",
            "deactivate-cm",
            "select-preset",
            "update-custom-text",
            "clear-justification",
            "jump",
            'maxlength="1000"',
            "exclude_when_reduces_risk",
            "contextCmId",
            "Action Item aperto",
        ):
            self.assertIn(token, box_source, f"Missing {token!r} in CoherenceWarningBox.vue")

    def test_security_architect_hardening_phase1_pr_and_literal_braces(self):
        """TC-COH-14: Hardening Security Architect — COH-R09A/B su phase1_effective (PR:L+Self-Reg), safe literal braces, preset exclude_when_reduces_risk."""
        from .engine import evaluate_coherence_warnings, load_coherence_rules

        # 1. PR:L + Self-Registration Pubblica -> phase1 MPR:N -> COH-R09A (PAM) and COH-R09B (MFA non-auth)
        triage_self_reg = {
            "gen_account_provisioning": "Self-Registration Pubblica / Account Facilmente Ottenibili"
        }
        vec_pr_l = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"

        res_pam = calculate_real_risk(vec_pr_l, ["CTRL-PAM"], triage_self_reg, triage_family="sqli")
        self.assertIn("COH-R09A", [w["id"] for w in res_pam["coherence_warnings"]])

        res_mfa_sqli = calculate_real_risk(vec_pr_l, ["CTRL-MFA"], triage_self_reg, triage_family="sqli")
        self.assertIn("COH-R09B", [w["id"] for w in res_mfa_sqli["coherence_warnings"]])

        res_mfa_auth = calculate_real_risk(vec_pr_l, ["CTRL-MFA"], triage_self_reg, triage_family="auth_session")
        self.assertNotIn("COH-R09B", [w["id"] for w in res_mfa_auth["coherence_warnings"]])

        # 2. Literal braces in rule templates must never raise KeyError/ValueError
        synthetic_cfg = {
            "rules": [
                {
                    "id": "COH-TEST-BRACES",
                    "scope": "tab1_tab3",
                    "tabs": [1, 3],
                    "severity": "medium",
                    "target_tab": 3,
                    "when": {
                        "base_metric": {"metric": "AV", "values": ["L"], "source": "base"},
                        "countermeasure_ids_any": ["CTRL-WAF"],
                    },
                    "title": "Test payload {'$ne': null}",
                    "message": "Payload {'$ne': null} con {cms} e {cm_ids}",
                    "avit_summary": "Nota con {unknown_token} e {cms}",
                    "audit_detail": "Audit {cm_ids} {'k': 'v'}",
                }
            ]
        }
        cm_map = load_countermeasures_map()
        out = evaluate_coherence_warnings(
            base_metrics={"AV": "L"},
            phase1_state={},
            base_metric_changes=[],
            resolved_triage=[],
            resolved_cms=[cm_map["CTRL-WAF"]],
            coherence_config=synthetic_cfg,
        )
        self.assertEqual(len(out), 1)
        self.assertIn("{'$ne': null}", out[0]["message"])
        self.assertIn(cm_map["CTRL-WAF"]["name"], out[0]["message"])
        self.assertIn("{unknown_token}", out[0]["avit_summary"])

        # 3. Presets excluded on reduces_risk_warning
        cfg = load_coherence_rules()
        presets_by_id = {p["id"]: p for p in cfg.get("justification_presets", [])}
        self.assertTrue(presets_by_id["perimeter_only"].get("exclude_when_reduces_risk"))
        self.assertTrue(presets_by_id["servicenow_baseline_kept"].get("exclude_when_reduces_risk"))
        self.assertTrue(presets_by_id["open_action_item"].get("is_action_item"))


class AuthoritativePertinenceTests(SimpleTestCase):
    """IDEA-20: Authoritative Backend Pertinence (Tab 2 & Tab 3), Unified Coherence Axiom & Guardrails G1..G11."""

    def setUp(self):
        self.client = APIClient()

    def _vuln(self, query):
        rec = resolve_vulnerability_by_id(query)
        self.assertIsNotNone(rec, f"Catalog record not found: {query}")
        return rec

    def _vid(self, rec):
        return (rec.get("sys_id") or "").strip() or rec["id"]

    def test_g1_ip_allowlist_scope_and_anti_over_mitigation_guards(self):
        """TC-PERT-01 (G1): CTRL-IP-ALLOWLIST pertinent on SQLi/IDOR (MAV:A), excluded (0.0) on XSS/UI:R/CSRF/Clickjacking/CORS/TLS/DNS/Egress."""
        sqli = self._vuln("SQL Injection")
        res_sqli = calculate_real_risk(
            sqli["cvss_vector"],
            ["CTRL-IP-ALLOWLIST"],
            vulnerability_id=self._vid(sqli),
        )
        self.assertTrue(res_sqli["pertinence_evaluated"])
        self.assertEqual(res_sqli["countermeasure_pertinence"]["CTRL-IP-ALLOWLIST"]["status"], PERTINENCE_PERTINENT)
        self.assertIn("MAV:A", res_sqli["modified_vector"])
        self.assertLess(res_sqli["real_risk_score"], res_sqli["original_score"])
        self.assertEqual(len(res_sqli["applied_mitigations"]), 1)
        self.assertEqual(res_sqli["non_pertinent_countermeasures"], [])

        # Must be excluded with guaranteed 0.0 impact and zero Priority/SLA collapse on client-side, TLS, DNS, egress
        excluded_cases = [
            "DOM Based Cross-Site Scripting",
            "Stored Cross-Site Scripting (XSS)",
            "Reflected Cross-Site Scripting (XSS)",
            "Cross-Site Request Forgery (CSRF)",
            "Website Vulnerable to Clickjacking Attacks",
            "CORS Configuration",
            "Arbitrary URL Redirection",
            "Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)",
            "Clear Text Data Transmission (Unencrypted HTTP communications)",
            "DNS Spoofing",
            "Unrestricted Outbound Security Group",
            "Insecure Logging",
        ]
        for title in excluded_cases:
            rec = self._vuln(title)
            baseline = calculate_real_risk(
                rec["cvss_vector"], [], vulnerability_id=self._vid(rec)
            )
            with_ip = calculate_real_risk(
                rec["cvss_vector"], ["CTRL-IP-ALLOWLIST"], vulnerability_id=self._vid(rec)
            )
            self.assertEqual(
                with_ip["countermeasure_pertinence"]["CTRL-IP-ALLOWLIST"]["status"],
                PERTINENCE_EXCLUDED,
                f"Expected CTRL-IP-ALLOWLIST excluded on {title}",
            )
            self.assertEqual(with_ip["real_risk_score"], baseline["real_risk_score"], f"Score changed on {title}")
            self.assertEqual(with_ip["action_priority"], baseline["action_priority"], f"Priority collapsed on {title}")
            self.assertEqual(with_ip["applied_mitigations"], [])
            self.assertEqual(len(with_ip["non_pertinent_countermeasures"]), 1)
            self.assertEqual(with_ip["non_pertinent_countermeasures"][0]["countermeasure"], "CTRL-IP-ALLOWLIST")

    def test_g2_required_av_and_no_positive_matching_on_threat(self):
        """TC-PERT-02 (G2): Perimeter controls require AV in {N, A} (catalog OR Tab 1) and never match on narrative threat."""
        local_rec = self._vuln("Missing Hardening Control")  # AV:L
        res_local = calculate_real_risk(
            local_rec["cvss_vector"],
            ["CTRL-WAF", "CTRL-IP-ALLOWLIST", "CTRL-NET-SEG", "CTRL-API-GW", "CTRL-DDOS", "CTRL-ENC-TRANSIT", "CTRL-CSP", "CTRL-RATE-LIMIT"],
            vulnerability_id=self._vid(local_rec),
        )
        for cid in ("CTRL-WAF", "CTRL-IP-ALLOWLIST", "CTRL-NET-SEG", "CTRL-API-GW", "CTRL-DDOS", "CTRL-ENC-TRANSIT", "CTRL-CSP", "CTRL-RATE-LIMIT"):
            self.assertEqual(res_local["countermeasure_pertinence"][cid]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_local["real_risk_score"], res_local["original_score"])
        self.assertEqual(res_local["applied_mitigations"], [])
        self.assertEqual(len(res_local["non_pertinent_countermeasures"]), 8)

        # Synthetic record whose threat mentions 'SQL injection' and 'XSS', but title/CWE is unrelated IDOR
        synthetic_vuln = {
            "id": "Business Logic Price Abuse",
            "cwe_id": "CWE-840",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "threat": "Unlike SQL injection or cross-site scripting (XSS), this flaw abuses pricing logic.",
        }
        res_syn = calculate_real_risk(
            synthetic_vuln["cvss_vector"],
            ["CTRL-WAF", "CTRL-PREP-STMT", "CTRL-CSP"],
            vulnerability_context=synthetic_vuln,
        )
        for cid in ("CTRL-WAF", "CTRL-PREP-STMT", "CTRL-CSP"):
            self.assertFalse(res_syn["countermeasure_pertinence"][cid]["is_pertinent"])
        self.assertEqual(res_syn["real_risk_score"], res_syn["original_score"])

    def test_g3_catalog_cleanup_enc_rest_waf_xxe_net_seg(self):
        """TC-PERT-03 (G3): SQLi+ENC-REST=0.0, .bak+ENC-REST=0.0, DOM XSS+WAF=0.0, XXE/776->WAF/API-GW/RASP, NET-SEG vuln_specific."""
        sqli = self._vuln("SQL Injection")
        res_sqli_enc = calculate_real_risk(
            sqli["cvss_vector"],
            ["CTRL-ENC-REST", "CTRL-NET-SEG"],
            vulnerability_id=self._vid(sqli),
        )
        self.assertEqual(res_sqli_enc["countermeasure_pertinence"]["CTRL-ENC-REST"]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_sqli_enc["countermeasure_pertinence"]["CTRL-NET-SEG"]["status"], PERTINENCE_OUT_OF_SCOPE)
        self.assertEqual(res_sqli_enc["real_risk_score"], res_sqli_enc["original_score"])
        self.assertEqual(res_sqli_enc["applied_mitigations"], [])
        self.assertEqual(len(res_sqli_enc["non_pertinent_countermeasures"]), 2)

        bak = self._vuln("Backup or Unreferenced Files")
        res_bak = calculate_real_risk(
            bak["cvss_vector"], ["CTRL-ENC-REST"], vulnerability_id=self._vid(bak)
        )
        self.assertFalse(res_bak["countermeasure_pertinence"]["CTRL-ENC-REST"]["is_pertinent"])
        self.assertEqual(res_bak["real_risk_score"], res_bak["original_score"])

        dom_xss = self._vuln("DOM Based Cross-Site Scripting")
        res_dom = calculate_real_risk(
            dom_xss["cvss_vector"],
            ["CTRL-WAF"],
            {"xss_reflection_method": {"label": "Richiesta POST con Header Custom / JSON / Anti-CSRF"}},
            vulnerability_id=self._vid(dom_xss),
        )
        self.assertEqual(res_dom["countermeasure_pertinence"]["CTRL-WAF"]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_dom["triage_question_pertinence"]["xss_reflection_method"]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_dom["real_risk_score"], res_dom["original_score"])

        for xxe_title in ("XML External Entity Injection (XXE)", "XML Entity Expansion"):
            rec = self._vuln(xxe_title)
            res = calculate_real_risk(rec["cvss_vector"], [], vulnerability_id=self._vid(rec))
            for cid in ("CTRL-WAF", "CTRL-API-GW", "CTRL-RASP"):
                self.assertTrue(res["countermeasure_pertinence"][cid]["is_pertinent"], f"{cid} missing on {xxe_title}")
            self.assertFalse(res["countermeasure_pertinence"]["CTRL-ENC-REST"]["is_pertinent"])

    def test_g4_unified_coherence_axiom_and_coh_r21(self):
        """TC-PERT-04 (G4): Coherence alerts fire iff all involved sides are pertinent; COH-R08 & COH-R21 on manual AV downgrade."""
        # 1. SQLi + gen_reachability=Accesso Diretto + CTRL-WAF (both pertinent) -> COH-R17 fires
        sqli = self._vuln("SQL Injection")
        res_sqli = calculate_real_risk(
            sqli["cvss_vector"],
            ["CTRL-WAF"],
            {"gen_reachability": {"label": "Accesso Diretto all'Applicativo"}},
            vulnerability_id=self._vid(sqli),
        )
        self.assertIn("COH-R17", [w["id"] for w in res_sqli["coherence_warnings"]])

        # 2. IDOR + gen_reachability=Accesso Diretto + CTRL-WAF (WAF out of scope) -> 0.0 impact & ZERO COH-R17
        idor = self._vuln("Insecure Direct Object Reference")
        res_idor = calculate_real_risk(
            idor["cvss_vector"],
            ["CTRL-WAF"],
            {"gen_reachability": {"label": "Accesso Diretto all'Applicativo"}},
            vulnerability_id=self._vid(idor),
        )
        self.assertEqual(res_idor["real_risk_score"], res_idor["original_score"])
        self.assertNotIn("COH-R17", [w["id"] for w in res_idor["coherence_warnings"]])
        self.assertEqual(len(res_idor["non_pertinent_countermeasures"]), 1)

        # 3. Local AV:L issue + CTRL-WAF + gen_reachability=Reverse Proxy -> both non-pertinent, 0.0, ZERO COH-R08/COH-R21
        local_rec = self._vuln("Missing Hardening Control")
        res_local = calculate_real_risk(
            local_rec["cvss_vector"],
            ["CTRL-WAF"],
            {"gen_reachability": {"label": "Dietro Reverse Proxy / Gateway con Normalizzazione"}},
            vulnerability_id=self._vid(local_rec),
        )
        self.assertEqual(res_local["real_risk_score"], res_local["original_score"])
        w_ids_local = [w["id"] for w in res_local["coherence_warnings"]]
        self.assertNotIn("COH-R08", w_ids_local)
        self.assertNotIn("COH-R21", w_ids_local)

        # 4. SQLi (catalog AV:N) manually downgraded to AV:L in Tab 1 + CTRL-WAF + Reverse Proxy -> BOTH COH-R08 & COH-R21 fire!
        sqli_av_l = sqli["cvss_vector"].replace("AV:N", "AV:L")
        res_downgrade = calculate_real_risk(
            sqli_av_l,
            ["CTRL-WAF"],
            {"gen_reachability": {"label": "Dietro Reverse Proxy / Gateway con Normalizzazione"}},
            vulnerability_id=self._vid(sqli),
        )
        w_ids_down = [w["id"] for w in res_downgrade["coherence_warnings"]]
        self.assertIn("COH-R08", w_ids_down)
        self.assertIn("COH-R21", w_ids_down)

    def test_g4_g9_mfa_symmetry_weak_password_and_missing_mfa(self):
        """TC-PERT-05 (G4+G9): Weak Password (CWE-521) pertinent for MFA+COH-R13; Missing MFA / MFA Brute-Forcing excluded (0.0, no COH-R13)."""
        weak_pwd = self._vuln("Weak Password Complexity Requirements")
        res_wp = calculate_real_risk(
            weak_pwd["cvss_vector"],
            ["CTRL-MFA"],
            {"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
            vulnerability_id=self._vid(weak_pwd),
        )
        self.assertEqual(res_wp["resolved_triage_family"], "auth_session")
        self.assertTrue(res_wp["countermeasure_pertinence"]["CTRL-MFA"]["is_pertinent"])
        self.assertTrue(res_wp["triage_question_pertinence"]["auth_mfa_enforced"]["is_pertinent"])
        self.assertIn("COH-R13", [w["id"] for w in res_wp["coherence_warnings"]])

        for mfa_issue in (
            "Multi-Factor Authentication Not Used",
            "Missing MFA for Privileged Cloud Accounts",
            "Multi-Factor Authentication Brute-Forcing",
        ):
            rec = self._vuln(mfa_issue)
            res = calculate_real_risk(
                rec["cvss_vector"],
                ["CTRL-MFA"],
                {"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
                vulnerability_id=self._vid(rec),
            )
            self.assertEqual(res["countermeasure_pertinence"]["CTRL-MFA"]["status"], PERTINENCE_EXCLUDED, mfa_issue)
            self.assertEqual(res["triage_question_pertinence"]["auth_mfa_enforced"]["status"], PERTINENCE_EXCLUDED, mfa_issue)
            self.assertEqual(res["real_risk_score"], res["original_score"], mfa_issue)
            self.assertEqual(res["aggravated_score"], res["original_score"], mfa_issue)
            self.assertNotIn("COH-R13", [w["id"] for w in res["coherence_warnings"]], mfa_issue)

        # CTRL-SIEM universal + gen_logging_alerting -> COH-R16 always active
        res_siem = calculate_real_risk(
            weak_pwd["cvss_vector"],
            ["CTRL-SIEM"],
            {"gen_logging_alerting": {"label": "Nessun Log dei Tentativi Falliti"}},
            vulnerability_id=self._vid(weak_pwd),
        )
        self.assertIn("COH-R16", [w["id"] for w in res_siem["coherence_warnings"]])

    def test_g5_partitioning_blocks_aggravation_mitigation_and_priority_drop(self):
        """TC-PERT-06 (G5): Non-pertinent Tab 2 Aggravante & Tab 3 Preventive have 0.0 effect on scores & Priority Req. 20."""
        nosql = self._vuln("NoSQL Injection")
        res_nosql = calculate_real_risk(
            nosql["cvss_vector"],
            [],
            {"sqli_stacked_queries": {"label": "Stacked Queries Abilitate"}},
            vulnerability_id=self._vid(nosql),
        )
        self.assertEqual(res_nosql["triage_question_pertinence"]["sqli_stacked_queries"]["status"], PERTINENCE_EXCLUDED)
        self.assertFalse(res_nosql["is_triage_aggravated"])
        self.assertEqual(res_nosql["aggravated_score"], res_nosql["original_score"])
        self.assertEqual(res_nosql["applied_triage_factors"], [])
        self.assertEqual(len(res_nosql["non_pertinent_triage_factors"]), 1)

        # IDOR (AV:N/PR:N/C:H/I:H/A:H -> P1 Emergency on corporate public) + non-pertinent CTRL-WAF (MAC:H)
        # Must NOT drop Priority from P1 to P3!
        idor = self._vuln("Insecure Direct Object Reference")
        base_idor = calculate_real_risk(
            idor["cvss_vector"],
            [],
            priority_context={"asset_type": "corporate", "exposure": "public"},
            vulnerability_id=self._vid(idor),
        )
        waf_idor = calculate_real_risk(
            idor["cvss_vector"],
            ["CTRL-WAF"],
            priority_context={"asset_type": "corporate", "exposure": "public"},
            vulnerability_id=self._vid(idor),
        )
        self.assertEqual(base_idor["priority_final"]["id"], "emergency")
        self.assertEqual(waf_idor["priority_final"]["id"], "emergency")
        self.assertEqual(waf_idor["real_risk_score"], base_idor["real_risk_score"])

    def test_g9_account_provisioning_and_inbound_vs_outbound_sg(self):
        """TC-PERT-07 (G9): gen_account_provisioning follows catalog_PR OR tab1_PR; Inbound SG keeps cloud_public_block pertinent while Outbound SG excludes it."""
        sqli = self._vuln("SQL Injection")  # AV:N/PR:N
        res_pr_n = calculate_real_risk(
            sqli["cvss_vector"],
            [],
            {"gen_account_provisioning": {"label": "Self-Registration Pubblica / Account Facilmente Ottenibili"}},
            vulnerability_id=self._vid(sqli),
        )
        self.assertEqual(res_pr_n["triage_question_pertinence"]["gen_account_provisioning"]["status"], PERTINENCE_EXCLUDED)
        self.assertFalse(res_pr_n["is_triage_aggravated"])

        # Analyst updates Tab 1 to PR:L -> gen_account_provisioning becomes pertinent and aggravates MPR:N
        sqli_pr_l = sqli["cvss_vector"].replace("PR:N", "PR:L")
        res_pr_l = calculate_real_risk(
            sqli_pr_l,
            [],
            {"gen_account_provisioning": {"label": "Self-Registration Pubblica / Account Facilmente Ottenibili"}},
            vulnerability_id=self._vid(sqli),
        )
        self.assertEqual(res_pr_l["triage_question_pertinence"]["gen_account_provisioning"]["status"], PERTINENCE_PERTINENT)
        self.assertTrue(res_pr_l["is_triage_aggravated"])

        # Outbound SG vs Inbound SG
        outbound_sg = self._vuln("Unrestricted Outbound Security Group")
        res_out = calculate_real_risk(
            outbound_sg["cvss_vector"],
            [],
            {"cloud_public_block": {"label": "Nessun Blocco Centralizzato"}},
            vulnerability_id=self._vid(outbound_sg),
        )
        self.assertEqual(res_out["triage_question_pertinence"]["cloud_public_block"]["status"], PERTINENCE_EXCLUDED)
        self.assertFalse(res_out["is_triage_aggravated"])

        inbound_sg = {
            "id": "Unrestricted Inbound Security Group",
            "cwe_id": "CWE-923",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        }
        res_in = calculate_real_risk(
            inbound_sg["cvss_vector"],
            [],
            {"cloud_public_block": {"label": "SCP / Account-Level Block Public Access Attivo"}},
            vulnerability_context=inbound_sg,
        )
        self.assertEqual(res_in["resolved_triage_family"], "cloud_misconfig")
        self.assertEqual(res_in["triage_question_pertinence"]["cloud_public_block"]["status"], PERTINENCE_PERTINENT)
        self.assertLess(res_in["real_risk_score"], res_in["original_score"])

    def test_g6_g10_http_api_hardening_and_backward_compatibility(self):
        """TC-PERT-08 (G6+G10): HTTP API authoritative catalog_vector, fail-closed 400 on unknown ID/spoofing/vulnerability_context, legacy mode."""
        # 1. GET /api/data/ exposes resolved_triage_family on all valid records
        data_resp = self.client.get("/api/data/")
        self.assertEqual(data_resp.status_code, 200)
        vulns = data_resp.json()["vulnerabilities"]
        self.assertEqual(len(vulns), 284)
        self.assertTrue(all(v.get("resolved_triage_family") for v in vulns))

        # 2. POST /api/calculate/ with vulnerability_id overrides spoofed catalog_vector
        sqli = self._vuln("SQL Injection")
        resp_ok = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": sqli["cvss_vector"],
                "catalog_vector": "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
                "vulnerability_id": self._vid(sqli),
                "active_countermeasures": ["CTRL-ENC-REST"],
            },
            format="json",
        )
        self.assertEqual(resp_ok.status_code, 200)
        body = resp_ok.json()
        self.assertTrue(body["pertinence_evaluated"])
        self.assertEqual(body["pertinence_source"], "catalog_authoritative")
        self.assertEqual(body["catalog_vector"], sqli["cvss_vector"])
        self.assertEqual(body["resolved_triage_family"], "sqli")
        self.assertEqual(len(body["countermeasure_pertinence"]), 17)
        self.assertEqual(len(body["triage_question_pertinence"]), 27)

        # 3. Unknown vulnerability_id -> HTTP 400 (fail-closed)
        resp_400_id = self.client.post(
            "/api/calculate/",
            {"cvss_vector": sqli["cvss_vector"], "vulnerability_id": "nonexistent-sys-id-0000"},
            format="json",
        )
        self.assertEqual(resp_400_id.status_code, 400)

        # 4. vulnerability_context rejected on HTTP API (PO Decision #3)
        resp_400_ctx = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": sqli["cvss_vector"],
                "vulnerability_context": {"id": "SQL Injection", "cwe_id": "CWE-89"},
            },
            format="json",
        )
        self.assertEqual(resp_400_ctx.status_code, 400)

        # 5. Cross-family spoofing rejected with HTTP 400 (G10)
        resp_400_fam = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": sqli["cvss_vector"],
                "vulnerability_id": self._vid(sqli),
                "triage_family": "xss",
            },
            format="json",
        )
        self.assertEqual(resp_400_fam.status_code, 400)

        # 6. Empty-sys_id Cloud record resolves cleanly by id
        s3_rec = self._vuln("Publicly Accessible S3 Bucket")
        resp_cloud = self.client.post(
            "/api/calculate/",
            {
                "cvss_vector": s3_rec["cvss_vector"],
                "vulnerability_id": s3_rec["id"],
                "active_countermeasures": ["CTRL-ENC-REST"],
            },
            format="json",
        )
        self.assertEqual(resp_cloud.status_code, 200)
        self.assertEqual(resp_cloud.json()["resolved_triage_family"], "cloud_misconfig")
        self.assertTrue(resp_cloud.json()["countermeasure_pertinence"]["CTRL-ENC-REST"]["is_pertinent"])

        # 7. Legacy mode (no vulnerability_id) backward compatible
        resp_legacy = self.client.post(
            "/api/calculate/",
            {"cvss_vector": sqli["cvss_vector"], "active_countermeasures": ["CTRL-WAF"]},
            format="json",
        )
        self.assertEqual(resp_legacy.status_code, 200)
        self.assertFalse(resp_legacy.json()["pertinence_evaluated"])
        self.assertEqual(resp_legacy.json()["pertinence_source"], "legacy_unverified")

    def test_g8_g11_full_catalog_invariants_and_zero_hardcoded_ids(self):
        """TC-PERT-09 (G8+G11): Full 284-record audit invariants, 1:1 symmetry, zero hardcoded CM/TQ IDs in engine.py."""
        engine_src = (BASE_DIR / "api" / "engine.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"\bCTRL-[A-Z0-9-]+\b", engine_src), [])
        tq_map = load_triage_questions_map()
        for qid in tq_map:
            self.assertNotIn(qid, engine_src, f"Hardcoded triage question ID in engine.py: {qid}")

        cm_map = load_countermeasures_map()
        idx = load_vulnerability_catalog_index()
        recs = idx["records"]
        self.assertEqual(len(recs), 284)

        for rec in recs:
            vid = self._vid(rec)
            self.assertIsNotNone(resolve_vulnerability_by_id(vid))
            m = parse_vector_to_dict(rec["cvss_vector"])
            fam = resolve_triage_family(rec)
            cm_p = evaluate_all_countermeasures_pertinence(cm_map, rec, m, m)
            tq_p = evaluate_all_triage_questions_pertinence(tq_map, rec, m, m, fam, cm_p)

            # CTRL-SIEM universal
            self.assertTrue(cm_p["CTRL-SIEM"]["is_pertinent"])
            # 1:1 symmetry for pertinence_follows_countermeasure
            for qid, qm in tq_map.items():
                fcm = qm.get("pertinence_follows_countermeasure")
                if fcm and qm["family"] in (fam, "generic"):
                    self.assertEqual(tq_p[qid]["status"], cm_p[fcm]["status"], f"{rec['id']} {qid} vs {fcm}")
            # G1 invariant: CTRL-IP-ALLOWLIST never pertinent on UI:R or CWE-79/352/1021/319/326
            if m.get("UI") == "R" or rec.get("cwe_id") in ("CWE-79", "CWE-352", "CWE-1021", "CWE-319", "CWE-326"):
                self.assertFalse(
                    cm_p["CTRL-IP-ALLOWLIST"]["is_pertinent"],
                    f"G1 violation: CTRL-IP-ALLOWLIST pertinent on {rec['id']} ({rec.get('cwe_id')}, UI:{m.get('UI')})",
                )

    def test_security_architect_recalibrations_d1_to_d4_and_o1_to_o5(self):
        """TC-PERT-10: Regression tests for Security Architect Gate 08 recalibrations D1..D4 & O1..O5."""
        # D1: gen_reachability excluded on Hardcoded Secrets, Insecure Firmware Update, Password Storage (no P1 -> P3 drop)
        for title in ("Hardcoded Secrets", "Insecure Firmware Update", "Insecure Password Storage"):
            rec = self._vuln(title)
            res = calculate_real_risk(
                rec["cvss_vector"],
                [],
                {"gen_reachability": {"label": "Dietro Reverse Proxy / Gateway con Normalizzazione"}},
                priority_context={"asset_type": "corporate", "exposure": "public"},
                vulnerability_id=self._vid(rec),
            )
            self.assertEqual(res["triage_question_pertinence"]["gen_reachability"]["status"], PERTINENCE_EXCLUDED, title)
            self.assertEqual(res["real_risk_score"], res["original_score"], title)

        # D2: CTRL-IP-ALLOWLIST excluded on outbound firmware (CWE-494), Reused Secrets (CWE-522), Agent Goal Hijack
        for title in (
            "Insecure Firmware Update",
            "Missing Repository Checks",
            "Reused Secrets",
            "Agent Goal Hijack — Kill chain multi-stage",
            "Human-Agent Trust Exploitation",
            "Memory & Context Poisoning",
        ):
            rec = self._vuln(title)
            base_res = calculate_real_risk(
                rec["cvss_vector"], [], priority_context={"asset_type": "corporate", "exposure": "public"}, vulnerability_id=self._vid(rec)
            )
            ip_res = calculate_real_risk(
                rec["cvss_vector"], ["CTRL-IP-ALLOWLIST"], priority_context={"asset_type": "corporate", "exposure": "public"}, vulnerability_id=self._vid(rec)
            )
            self.assertEqual(ip_res["countermeasure_pertinence"]["CTRL-IP-ALLOWLIST"]["status"], PERTINENCE_EXCLUDED, title)
            self.assertEqual(ip_res["action_priority"], base_res["action_priority"], title)

        # D3: COH-R08 covers all 8 required_av perimeter controls on manual AV:N -> AV:L downgrade
        ssrf = self._vuln("Server-Side Request Forgery")
        res_ssrf_down = calculate_real_risk(
            ssrf["cvss_vector"].replace("AV:N", "AV:L"),
            ["CTRL-NET-SEG"],
            vulnerability_id=self._vid(ssrf),
        )
        self.assertIn("COH-R08", [w["id"] for w in res_ssrf_down["coherence_warnings"]])

        tls = self._vuln("Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)")
        res_tls_down = calculate_real_risk(
            tls["cvss_vector"].replace("AV:N", "AV:L"),
            ["CTRL-ENC-TRANSIT"],
            vulnerability_id=self._vid(tls),
        )
        self.assertIn("COH-R08", [w["id"] for w in res_tls_down["coherence_warnings"]])

        # D4: Cookie Without HttpOnly excludes xss_cookie_flags (no self-contradiction); Generic Input Validation -> generic (not xss)
        cookie_rec = self._vuln("Cookie Without HttpOnly Attribute")
        res_cookie = calculate_real_risk(
            cookie_rec["cvss_vector"],
            [],
            {"xss_cookie_flags": {"label": "HttpOnly Attivo (Sessione protetta da lettura JS)"}},
            vulnerability_id=self._vid(cookie_rec),
        )
        self.assertEqual(res_cookie["triage_question_pertinence"]["xss_cookie_flags"]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_cookie["real_risk_score"], res_cookie["original_score"])

        gen_val = self._vuln("Generic Input Validation for Web Applications")
        self.assertEqual(resolve_triage_family(gen_val), "generic")

        # O1/O2/O4/O5 checks
        weak_sq = self._vuln("Weak Security Questions")
        self.assertEqual(resolve_triage_family(weak_sq), "auth_session")
        res_sq = calculate_real_risk(weak_sq["cvss_vector"], ["CTRL-MFA"], vulnerability_id=self._vid(weak_sq))
        self.assertNotIn("COH-R09B", [w["id"] for w in res_sq["coherence_warnings"]])

        out_sg = self._vuln("Unrestricted Outbound Security Group")
        res_out_up = calculate_real_risk(
            out_sg["cvss_vector"].replace("AV:L", "AV:N"),
            ["CTRL-NET-SEG"],
            vulnerability_id=self._vid(out_sg),
        )
        self.assertEqual(res_out_up["countermeasure_pertinence"]["CTRL-NET-SEG"]["status"], PERTINENCE_EXCLUDED)

        # O4: padded vulnerability_id > 256 rejected before strip & static error message without input reflection
        resp_pad = self.client.post(
            "/api/calculate/",
            {"cvss_vector": ssrf["cvss_vector"], "vulnerability_id": (" " * 300) + "abc"},
            format="json",
        )
        self.assertEqual(resp_pad.status_code, 400)
        resp_unk = self.client.post(
            "/api/calculate/",
            {"cvss_vector": ssrf["cvss_vector"], "vulnerability_id": "probe-unique-token-xyz"},
            format="json",
        )
        self.assertEqual(resp_unk.status_code, 400)
        self.assertNotIn("probe-unique-token-xyz", resp_unk.json().get("error", ""))

    def test_finding_contradiction_rules_explicit_cases(self):
        """TC-PERT-11: Explicit finding-contradiction rules (COH-F01..F12) fire even on 0.0-excluded items without false alarms on orthogonal controls."""
        # 1. Cookie Without HttpOnly + HttpOnly Attivi / Token-Based Refresh Token HttpOnly -> COH-F01 fires, impact stays 0.0, reduces_risk_warning=False
        cookie = self._vuln("Cookie Without HttpOnly Attribute")
        for opt_lbl in ("HttpOnly Attivo (Sessione protetta da lettura JS)", "Architettura Token-Based con Refresh Token protetto"):
            res_cookie = calculate_real_risk(
                cookie["cvss_vector"],
                [],
                {"xss_cookie_flags": {"label": opt_lbl}},
                vulnerability_id=self._vid(cookie),
            )
            self.assertEqual(res_cookie["real_risk_score"], res_cookie["original_score"], opt_lbl)
            cookie_w = {w["id"]: w for w in res_cookie["coherence_warnings"]}
            self.assertIn("COH-F01", cookie_w, opt_lbl)
            self.assertEqual(cookie_w["COH-F01"]["scope"], "finding_contradiction")
            self.assertFalse(cookie_w["COH-F01"]["reduces_risk_warning"])

        # 2. Missing MFA (CWE-308) + MFA Obbligatorio / CTRL-MFA -> COH-F02A & COH-F02B fire (0.0 impact); Nessun MFA -> NO COH-F02A
        missing_mfa = self._vuln("Missing MFA for Privileged Cloud Accounts")
        res_mfa_yes = calculate_real_risk(
            missing_mfa["cvss_vector"],
            ["CTRL-MFA"],
            {"auth_mfa_enforced": {"label": "MFA Obbligatorio su Tutti gli Utenti"}},
            vulnerability_id=self._vid(missing_mfa),
        )
        self.assertEqual(res_mfa_yes["real_risk_score"], res_mfa_yes["original_score"])
        mfa_w_ids = {w["id"] for w in res_mfa_yes["coherence_warnings"]}
        self.assertIn("COH-F02A", mfa_w_ids)
        self.assertIn("COH-F02B", mfa_w_ids)
        self.assertNotIn("COH-R13", mfa_w_ids)

        res_mfa_no = calculate_real_risk(
            missing_mfa["cvss_vector"],
            [],
            {"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
            vulnerability_id=self._vid(missing_mfa),
        )
        self.assertIn("COH-F02E", [w["id"] for w in res_mfa_no["coherence_warnings"]])

        # 3. No Auditing or Logging Logic (CWE-778) + SIEM Real-time & CTRL-SIEM -> COH-F03A & COH-F03B
        no_log = self._vuln("No Auditing or Logging Logic")
        res_log = calculate_real_risk(
            no_log["cvss_vector"],
            ["CTRL-SIEM"],
            {"gen_logging_alerting": {"label": "Log Correlati nel SIEM con Alerting Real-time"}},
            vulnerability_id=self._vid(no_log),
        )
        log_w_ids = {w["id"] for w in res_log["coherence_warnings"]}
        self.assertIn("COH-F03A", log_w_ids)
        self.assertIn("COH-F03B", log_w_ids)

        # 4. Account Lockout + Lockout Rigidi & CTRL-RATE-LIMIT -> COH-F04A & COH-F04B
        ato = self._vuln("Account Takeover (ATO) Protections / Account Lockout After Failed Logins")
        res_ato = calculate_real_risk(
            ato["cvss_vector"],
            ["CTRL-RATE-LIMIT"],
            {"auth_lockout_rate_limit": {"label": "Lockout & Rate Limiting Rigidi"}},
            vulnerability_id=self._vid(ato),
        )
        ato_w_ids = {w["id"] for w in res_ato["coherence_warnings"]}
        self.assertIn("COH-F04A", ato_w_ids)
        self.assertIn("COH-F04B", ato_w_ids)

        # 5. WAF Bypass + CTRL-WAF -> COH-F05 (impact 0.0, reduces_risk_warning=False)
        waf_byp = self._vuln("WAF Bypass via Direct IP Access")
        res_wb = calculate_real_risk(
            waf_byp["cvss_vector"], ["CTRL-WAF"], vulnerability_id=self._vid(waf_byp)
        )
        self.assertEqual(res_wb["real_risk_score"], res_wb["original_score"])
        wb_w = {w["id"]: w for w in res_wb["coherence_warnings"]}
        self.assertIn("COH-F05", wb_w)
        self.assertFalse(wb_w["COH-F05"]["reduces_risk_warning"])

        # 6. CSP Misconfiguration + CTRL-CSP -> COH-F06; Outbound SG + CTRL-NET-SEG -> COH-F07 (0.0 & reduces_risk_warning=False)
        csp = self._vuln("Content Security Policy Misconfiguration")
        res_csp = calculate_real_risk(csp["cvss_vector"], ["CTRL-CSP"], vulnerability_id=self._vid(csp))
        self.assertIn("COH-F06", [w["id"] for w in res_csp["coherence_warnings"]])

        out_sg = self._vuln("Unrestricted Outbound Security Group")
        res_out = calculate_real_risk(out_sg["cvss_vector"], ["CTRL-NET-SEG"], vulnerability_id=self._vid(out_sg))
        out_w = {w["id"]: w for w in res_out["coherence_warnings"]}
        self.assertIn("COH-F07", out_w)
        self.assertFalse(out_w["COH-F07"]["reduces_risk_warning"])

        # 7. Extended semantic finding contradictions (COH-F02C/D, F03C, F04A/B MFA Brute, F05B, F06..F14)
        checks = [
            ("Multi-Factor Authentication Brute-Forcing", [], {"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}}, "COH-F02C"),
            ("Missing MFA for Privileged Cloud Accounts", [], {"auth_mfa_enforced": {"label": "MFA Facoltativo / Solo su Amministratori"}}, "COH-F02D"),
            ("No Auditing or Logging Logic", [], {"gen_logging_alerting": {"label": "Log Standard su File Locale senza Allerta"}}, "COH-F03C"),
            ("Multi-Factor Authentication Brute-Forcing", ["CTRL-RATE-LIMIT"], {"auth_lockout_rate_limit": {"label": "Lockout & Rate Limiting Rigidi"}}, "COH-F04A"),
            ("WAF Bypass via Direct IP Access", [], {"gen_reachability": {"label": "Dietro Reverse Proxy / Gateway con Normalizzazione"}}, "COH-F05B"),
            ("Missing/Misconfigured Security-Related HTTP Headers", ["CTRL-CSP"], {}, "COH-F06"),
            ("NACL Misconfiguration", ["CTRL-NET-SEG"], {}, "COH-F07"),
            ("Firewall Design Flaw", ["CTRL-NET-SEG"], {}, "COH-F07"),
            ("Missing Hardening Control", ["CTRL-HARDENING"], {}, "COH-F08"),
            ("Linux ASLR Configuration", ["CTRL-HARDENING"], {}, "COH-F08"),
            ("Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)", ["CTRL-ENC-TRANSIT"], {}, "COH-F09"),
            ("Lack of Perfect Forward Secrecy (PFS)", ["CTRL-ENC-TRANSIT"], {}, "COH-F09"),
            ("Lack of Mutual Authentication", ["CTRL-ENC-TRANSIT"], {}, "COH-F09"),
            ("Unencrypted Logs", ["CTRL-ENC-REST"], {}, "COH-F10"),
            ("Insecure Secrets Storage", ["CTRL-ENC-REST"], {}, "COH-F10"),
            ("JWT Missing Signature Verification", ["CTRL-DIG-SIGN"], {}, "COH-F11"),
            ("JWT 'None' Algorithm", ["CTRL-DIG-SIGN"], {}, "COH-F11"),
            ("JWT Expiry Excessive / Unverified", ["CTRL-DIG-SIGN"], {}, "COH-F11"),
            ("Third Party Script Included Without Subresource Integrity (SRI) Hash", ["CTRL-DIG-SIGN"], {}, "COH-F11"),
            ("Insecure AWS IMDS Configuration", [], {"ssrf_imds_access": {"label": "IMDSv2 Obbligatorio (Token Required) o IMDS Disabilitato"}}, "COH-F12"),
            ("Email Address Not Validated Upon Registration", [], {"gen_account_provisioning": {"label": "Account Assegnati e Controllati dall'Azienda"}}, "COH-F13"),
            ("Root Login Enabled", ["CTRL-PAM"], {}, "COH-F14"),
            ("Default Credential in Use", ["CTRL-PAM"], {}, "COH-F14"),
            ("Hardcoded Secrets", ["CTRL-PAM"], {}, "COH-F14"),
        ]
        for title, cms, ans, expected_id in checks:
            rec = self._vuln(title)
            res = calculate_real_risk(rec["cvss_vector"], cms, ans, vulnerability_id=self._vid(rec))
            self.assertIn(expected_id, [w["id"] for w in res["coherence_warnings"]], f"Expected {expected_id} on {title}")

        # 8. Zero false contradiction on legitimate compensating control (S3 Bucket + SCP) or orthogonal controls (SQLi+ENC-REST, IDOR+WAF)
        s3 = self._vuln("Publicly Accessible S3 Bucket")
        res_s3 = calculate_real_risk(
            s3["cvss_vector"],
            [],
            {"cloud_public_block": {"label": "SCP / Account-Level Block Public Access Attivo"}},
            vulnerability_id=self._vid(s3),
        )
        self.assertEqual(res_s3["coherence_warnings"], [])

        sqli = self._vuln("SQL Injection")
        res_sqli = calculate_real_risk(sqli["cvss_vector"], ["CTRL-ENC-REST"], vulnerability_id=self._vid(sqli))
        self.assertEqual(res_sqli["coherence_warnings"], [])

    def test_idea21_security_architect_recalibration(self):
        """TC-ARCH-21: IDEA-21 — COH-R03C/D, COH-R01C/D, cookie split, intrinsic_ac, CTRL-HARDENING PR:N, catalogo UI:R."""
        # 1. PR:N + Richiede Autenticazione Standard -> COH-R03D
        res_r03d = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
            [],
            {"xss_endpoint_exposure": {"label": "Richiede Autenticazione Standard"}},
            triage_family="xss",
        )
        self.assertIn("COH-R03D", [w["id"] for w in res_r03d["coherence_warnings"]])

        # 2. C:L + xss_cookie_flags (LocalStorage/senza HttpOnly) -> COH-R01C; opzione neutra -> 0.0 delta
        res_r01c = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            [],
            {"xss_cookie_flags": {"label": "Sessione memorizzata in LocalStorage / Cookie senza HttpOnly"}},
            triage_family="xss",
        )
        self.assertIn("COH-R01C", [w["id"] for w in res_r01c["coherence_warnings"]])

        res_cookie_neutral = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            [],
            {"xss_cookie_flags": {"label": "Cookie non di sessione / Nessun dato sensibile accessibile via JS"}},
            triage_family="xss",
        )
        self.assertEqual(res_cookie_neutral["total_delta"], 0.0)
        self.assertNotIn("COH-R01C", [w["id"] for w in res_cookie_neutral["coherence_warnings"]])

        # 3. auth_cookie_transport_samesite pertinente su auth_session ed esclusa su Reflected XSS
        rxss = self._vuln("Reflected Cross-Site Scripting (XSS)")
        res_rxss = calculate_real_risk(
            rxss["cvss_vector"],
            [],
            {},
            vulnerability_id=self._vid(rxss),
        )
        self.assertEqual(
            res_rxss["triage_question_pertinence"]["auth_cookie_transport_samesite"]["status"],
            PERTINENCE_OUT_OF_SCOPE,
        )
        missing_mfa = self._vuln("Missing MFA for Privileged Cloud Accounts")
        res_auth_cookie = calculate_real_risk(
            missing_mfa["cvss_vector"],
            [],
            {"auth_cookie_transport_samesite": {"label": "Secure e SameSite (Lax/Strict) Attivi"}},
            vulnerability_id=self._vid(missing_mfa),
        )
        self.assertTrue(res_auth_cookie["triage_question_pertinence"]["auth_cookie_transport_samesite"]["is_pertinent"])

        # 4. intrinsic_ac ancorato a base_metrics['AC']: AC:H + 'Nessun MFA' (MAC:L) resta P4 - High
        res_ac_h = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            [],
            {"auth_mfa_enforced": {"label": "Nessun MFA (Solo Password Singola)"}},
            triage_family="auth_session",
        )
        self.assertEqual(res_ac_h["action_priority"], "P4 - High")

        # 5. COH-R09A copre anche CTRL-HARDENING su PR:N effettivo
        res_hard = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ["CTRL-HARDENING"],
            {},
        )
        w_hard = {w["id"]: w for w in res_hard["coherence_warnings"]}
        self.assertIn("COH-R09A", w_hard)
        self.assertTrue(w_hard["COH-R09A"]["reduces_risk_warning"])

        # 6. cloud_encryption 'Nessuna Cifratura' su OCI Security Posture (0.0) resta 0.0 / P6 - Low; su caso cloud_misconfig pertinente con C:L attiva COH-R01D
        oci = self._vuln("OCI Security Posture Misconfiguration")
        res_oci = calculate_real_risk(
            oci["cvss_vector"],
            [],
            {"cloud_encryption": {"label": "Nessuna Cifratura"}},
            vulnerability_id=self._vid(oci),
        )
        self.assertEqual(res_oci["real_risk_score"], 0.0)
        self.assertEqual(res_oci["action_priority"], "P6 - Low")

        res_cloud_coh = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            [],
            {"cloud_encryption": {"label": "Nessuna Cifratura"}},
            triage_family="cloud_misconfig",
        )
        self.assertIn("COH-R01D", [w["id"] for w in res_cloud_coh["coherence_warnings"]])

        # 7. Catalogo bonificato: UI:R sui 4 record client-side / cross-origin e DOM XSS non salta mai a P1 - Emergency
        for title in (
            "DOM Based Cross-Site Scripting",
            "CORS Configuration",
            "Insecure Cross-Domain Policy",
            "Overly Permissive Flash Cross-domain Policy",
        ):
            rec = self._vuln(title)
            self.assertIn("/UI:R/", rec["cvss_vector"], f"Expected UI:R on {title}")

        dom_xss = self._vuln("DOM Based Cross-Site Scripting")
        res_dom = calculate_real_risk(
            dom_xss["cvss_vector"],
            [],
            {"xss_cookie_flags": {"label": "Sessione memorizzata in LocalStorage / Cookie senza HttpOnly"}},
            vulnerability_id=self._vid(dom_xss),
        )
        self.assertNotEqual(res_dom["action_priority"], "P1 - Emergency")
        self.assertEqual(res_dom["action_priority"], "P4 - High")


class Idea09TriageFamiliesTests(SimpleTestCase):
    """IDEA-09: 5 new Tab 2 triage families (csrf, idor, rce, tls_crypto, secrets_storage) — routing, pertinence, Priority Req. 20, coherence."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        idx = load_vulnerability_catalog_index()
        cls.records = idx["records"]
        cls.by_title = {r["id"]: r for r in cls.records}

    def _vuln(self, title):
        self.assertIn(title, self.by_title, f"Missing catalog record {title!r}")
        return self.by_title[title]

    def _vid(self, rec):
        return rec.get("sys_id") or rec["id"]

    def test_routing_matrix_zero_cannibalization_and_ordering(self):
        """TC-IDEA09-01: 284-record routing counts, zero cannibalization of existing families, allow_threat_fallback=False, ordering before generic."""
        with (DATA_DIR / "technical_triage_questions.json").open("r", encoding="utf-8") as f:
            tq_data = json.load(f)
        families = tq_data["families"]
        fam_order = list(families.keys())
        new_fams = ["csrf", "idor", "rce", "tls_crypto", "secrets_storage"]
        self.assertEqual(
            fam_order,
            ["xss", "sqli", "ssrf", "auth_session", "cloud_misconfig", *new_fams, "generic"],
        )
        for nf in new_fams:
            self.assertIs(families[nf].get("allow_threat_fallback"), False, f"{nf} must set allow_threat_fallback=False")

        counts = {}
        for rec in self.records:
            fam = resolve_triage_family(rec)
            counts[fam] = counts.get(fam, 0) + 1

        self.assertEqual(len(self.records), 284)
        self.assertEqual(
            counts,
            {
                "auth_session": 60,
                "cloud_misconfig": 8,
                "xss": 11,
                "sqli": 2,
                "ssrf": 2,
                "csrf": 4,
                "idor": 6,
                "rce": 5,
                "tls_crypto": 11,
                "secrets_storage": 12,
                "generic": 163,
            },
        )

        # Spot-check boundary records
        self.assertEqual(resolve_triage_family(self._vuln("Cookie Without SameSite Attribute")), "csrf")
        self.assertEqual(resolve_triage_family(self._vuln("Cookie Without Secure Flag")), "generic")
        self.assertEqual(resolve_triage_family(self._vuln("Cookie Without HttpOnly Attribute")), "xss")
        self.assertEqual(resolve_triage_family(self._vuln("Mail Functionality Could be Abused")), "generic")
        self.assertEqual(resolve_triage_family(self._vuln("Uploaded File Types Not Restricted")), "rce")
        self.assertEqual(resolve_triage_family(self._vuln("Missing MFA for Privileged Cloud Accounts")), "auth_session")
        self.assertEqual(resolve_triage_family(self._vuln("Publicly Accessible S3 Bucket")), "cloud_misconfig")

    def test_pertinence_exclusions_and_d1_preservation(self):
        """TC-IDEA09-02: Pertinence guards on idor_object_id_entropy (2/6), tls_weak_channel_scope (6/11), and D1 gen_reachability exclusion on Hardcoded Secrets."""
        cm_map = load_countermeasures_map()
        tq_map = load_triage_questions_map()

        idor_pert, idor_excl = [], []
        tls_pert, tls_excl = [], []
        for rec in self.records:
            fam = resolve_triage_family(rec)
            m = parse_vector_to_dict(rec["cvss_vector"])
            cm_p = evaluate_all_countermeasures_pertinence(cm_map, rec, m, m)
            if fam == "idor":
                ev = evaluate_all_triage_questions_pertinence(tq_map, rec, m, m, fam, cm_p)["idor_object_id_entropy"]
                (idor_pert if ev["is_pertinent"] else idor_excl).append(rec["id"])
            elif fam == "tls_crypto":
                ev = evaluate_all_triage_questions_pertinence(tq_map, rec, m, m, fam, cm_p)["tls_weak_channel_scope"]
                (tls_pert if ev["is_pertinent"] else tls_excl).append(rec["id"])

        self.assertEqual(len(idor_pert), 2)
        self.assertEqual(len(idor_excl), 4)
        self.assertIn("Insecure Direct Object Reference", idor_pert)
        self.assertIn("Direct URL Access", idor_excl)
        self.assertIn("Broken Access Controls", idor_excl)

        self.assertEqual(len(tls_pert), 6)
        self.assertEqual(len(tls_excl), 5)
        self.assertIn("Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)", tls_pert)
        self.assertIn("Deprecated Public Key Length", tls_excl)
        self.assertIn("HTTP Strict Transport Security (HSTS) Header Not Used", tls_excl)

        # D1 regression: Hardcoded Secrets in secrets_storage still excludes gen_reachability
        hc = self._vuln("Hardcoded Secrets")
        self.assertEqual(resolve_triage_family(hc), "secrets_storage")
        res_hc = calculate_real_risk(
            hc["cvss_vector"],
            [],
            {"gen_reachability": {"label": "Dietro Reverse Proxy / Gateway con Normalizzazione"}},
            priority_context={"asset_type": "corporate", "exposure": "public"},
            vulnerability_id=self._vid(hc),
        )
        self.assertEqual(res_hc["triage_question_pertinence"]["gen_reachability"]["status"], PERTINENCE_EXCLUDED)
        self.assertEqual(res_hc["real_risk_score"], res_hc["original_score"])

    def test_priority_req20_and_anti_over_mitigation_guards(self):
        """TC-IDEA09-03: Priority Req. 20 behavior across RCE, IDOR, TLS, Secrets, and CSRF guardrails."""
        ctx_pub = {"asset_type": "corporate", "exposure": "public"}

        # 1. RCE: non-root is Neutro (stays P1); verified confinement -> P3 floor (never P4, no COH-R09A)
        rce = self._vuln("OS Command Injection")
        res_rce_neut = calculate_real_risk(
            rce["cvss_vector"],
            [],
            {"rce_runtime_confinement": "Processo Non-Root senza Confinamento Verificato"},
            priority_context=ctx_pub,
            vulnerability_id=self._vid(rce),
        )
        self.assertEqual(res_rce_neut["priority_final"]["code"], "P1")
        self.assertEqual(res_rce_neut["real_risk_score"], res_rce_neut["original_score"])

        res_rce_conf = calculate_real_risk(
            rce["cvss_vector"],
            [],
            {"rce_runtime_confinement": "Runtime Confinato e Verificato (Distroless / Senza Shell / Seccomp / FS Read-Only)"},
            priority_context=ctx_pub,
            vulnerability_id=self._vid(rce),
        )
        self.assertEqual(res_rce_conf["priority_final"]["code"], "P3")
        self.assertNotIn("COH-R09A", [w["id"] for w in res_rce_conf["coherence_warnings"]])

        # Gate 08 non-regression: rce_runtime_confinement Mitigante (MAC:H) must NOT cancel MS:C from rce_post_exploitation_reach Aggravante
        deser = self._vuln("Insecure Deserialization")
        res_rce_combo = calculate_real_risk(
            deser["cvss_vector"],
            [],
            {
                "rce_runtime_confinement": "Runtime Confinato e Verificato (Distroless / Senza Shell / Seccomp / FS Read-Only)",
                "rce_post_exploitation_reach": "Segreti Cloud / Credenziali Accessibili e Rete Interna Raggiungibile (Movimento Laterale)",
            },
            priority_context=ctx_pub,
            vulnerability_id=self._vid(deser),
        )
        self.assertIn("/MS:C", res_rce_combo["modified_vector"])
        self.assertIn("/MAC:H", res_rce_combo["modified_vector"])
        self.assertEqual(res_rce_combo["real_risk_score"], 9.0)
        self.assertEqual(res_rce_combo["severity_rating"], "Critical")
        self.assertEqual(res_rce_combo["priority_final"]["code"], "P3")

        # 2. IDOR: MAC:H verified opaque IDs -> P1 to P3 floor
        idor = self._vuln("Insecure Direct Object Reference")
        res_idor_id = calculate_real_risk(
            idor["cvss_vector"],
            [],
            {"idor_object_id_entropy": "ID Opachi Non Predicibili e Non Enumerabili (Verificato)"},
            priority_context=ctx_pub,
            vulnerability_id=self._vid(idor),
        )
        self.assertEqual(res_idor_id["priority_final"]["code"], "P3")

        # 3. TLS: backend-only weak channel (MAV:A) -> P1 to P3
        tls = self._vuln("Weak TLS Configuration (Weak SSL/TLS Protocol, Cipher Suites, Parameters, etc.)")
        res_tls_int = calculate_real_risk(
            tls["cvss_vector"],
            [],
            {"tls_weak_channel_scope": "Solo Tratta Backend Interna Isolata dietro Terminazione TLS Esterna Conforme"},
            priority_context=ctx_pub,
            vulnerability_id=self._vid(tls),
        )
        self.assertEqual(res_tls_int["priority_final"]["code"], "P3")

        # 4. Secrets: Exposed Google API Key + active prod high-priv secret (MC:H, MI:H, no MS:C) -> P1 (9.1, not 10.0)
        gkey = self._vuln("Exposed Google API Key")
        res_gkey = calculate_real_risk(
            gkey["cvss_vector"],
            [],
            {"secrets_validity_privileges": "Credenziale Attiva di Produzione con Privilegi Elevati o Valida su Più Sistemi"},
            priority_context=ctx_pub,
            vulnerability_id=self._vid(gkey),
        )
        self.assertEqual(res_gkey["priority_final"]["code"], "P1")
        self.assertNotIn("/MS:C", res_gkey["aggravated_vector"])
        self.assertLess(res_gkey["aggravated_score"], 10.0)

        # 5. CSRF: no option modifies MPR or MUI
        tq_map = load_triage_questions_map()
        for qid in ("csrf_credential_transport", "csrf_action_criticality"):
            for opt in tq_map[qid]["options_by_label"].values():
                mods = opt["triage_cvss_impact"]["modified_metrics"]
                self.assertNotIn("MPR", mods)
                self.assertNotIn("MUI", mods)

    def test_new_cross_tab_coherence_rules(self):
        """TC-IDEA09-04: Cross-tab coherence rules COH-R01E/F, COH-R02B/C, COH-R03E/E-LOW/F, COH-R05C/D, COH-R07C."""
        # COH-R01E (C:N) & COH-R07C (I:N) on Exposed Google API Key + active prod secret
        gkey = self._vuln("Exposed Google API Key")
        res_r01e = calculate_real_risk(
            gkey["cvss_vector"],
            [],
            {"secrets_validity_privileges": "Credenziale Attiva di Produzione con Privilegi Elevati o Valida su Più Sistemi"},
            vulnerability_id=self._vid(gkey),
        )
        w_r01e = {w["id"]: w for w in res_r01e["coherence_warnings"]}
        self.assertIn("COH-R01E", w_r01e)
        self.assertIn("COH-R07C", w_r01e)
        self.assertFalse(w_r01e["COH-R01E"]["reduces_risk_warning"])
        self.assertFalse(w_r01e["COH-R07C"]["reduces_risk_warning"])

        # COH-R01F (C:L)
        res_r01f = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
            [],
            {"idor_blast_radius": "Cross-Tenant con Dati Personali o Finanziari di Massa"},
            triage_family="idor",
        )
        self.assertIn("COH-R01F", [w["id"] for w in res_r01f["coherence_warnings"]])

        # COH-R02B (C:H modified) & COH-R02C (I:H modified) with reduces_risk_warning=True
        res_r02 = calculate_real_risk(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            [],
            {"rce_post_exploitation_reach": "Worker Effimero Isolato senza Segreti, Dati Persistenti né Rete Interna"},
            catalog_vector_str="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            triage_family="rce",
        )
        w_r02 = {w["id"]: w for w in res_r02["coherence_warnings"]}
        self.assertIn("COH-R02B", w_r02)
        self.assertIn("COH-R02C", w_r02)
        self.assertTrue(w_r02["COH-R02B"]["reduces_risk_warning"])
        self.assertTrue(w_r02["COH-R02C"]["reduces_risk_warning"])

        # COH-R03E (PR:H), COH-R03E-LOW (PR:L), COH-R05C (AV:L), COH-R05D (AV:A) on secrets_exposure_point Aggravante
        pub_opt = "Artefatto Pubblico o Distribuito a Terzi (Repository Pubblico, App Client, Bundle, Firmware)"
        res_r03e = calculate_real_risk(
            "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
            [],
            {"secrets_exposure_point": pub_opt},
            triage_family="secrets_storage",
        )
        ids_r03e = {w["id"] for w in res_r03e["coherence_warnings"]}
        self.assertIn("COH-R03E", ids_r03e)
        self.assertIn("COH-R05C", ids_r03e)

        res_r03e_low = calculate_real_risk(
            "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            [],
            {"secrets_exposure_point": pub_opt},
            triage_family="secrets_storage",
        )
        ids_r03e_low = {w["id"] for w in res_r03e_low["coherence_warnings"]}
        self.assertIn("COH-R03E-LOW", ids_r03e_low)
        self.assertIn("COH-R05D", ids_r03e_low)

        # COH-R03F (PR:N + restricted access) with reduces_risk_warning=True
        hc = self._vuln("Hardcoded Secrets")
        res_r03f = calculate_real_risk(
            hc["cvss_vector"],
            [],
            {"secrets_exposure_point": "Accesso Ristretto a Pochi Utenti Autorizzati e Artefatto Non Distribuito"},
            vulnerability_id=self._vid(hc),
        )
        w_r03f = {w["id"]: w for w in res_r03f["coherence_warnings"]}
        self.assertIn("COH-R03F", w_r03f)
        self.assertTrue(w_r03f["COH-R03F"]["reduces_risk_warning"])

    def test_new_finding_contradiction_rules_f15_to_f17(self):
        """TC-IDEA09-05: Finding-contradiction rules COH-F15, COH-F16, COH-F17 fire only on matching findings with reduces_risk_warning=True."""
        # COH-F15: CSRF finding + explicit header/CORS -> fires; Cookie Without SameSite -> does not fire
        csrf_rec = self._vuln("Cross-Site Request Forgery (CSRF)")
        res_f15 = calculate_real_risk(
            csrf_rec["cvss_vector"],
            [],
            {"csrf_credential_transport": "Header Esplicito (Bearer / Custom) o JSON con Preflight CORS Restrittivo"},
            vulnerability_id=self._vid(csrf_rec),
        )
        w_f15 = {w["id"]: w for w in res_f15["coherence_warnings"]}
        self.assertIn("COH-F15", w_f15)
        self.assertTrue(w_f15["COH-F15"]["reduces_risk_warning"])

        samesite_rec = self._vuln("Cookie Without SameSite Attribute")
        res_f15_no = calculate_real_risk(
            samesite_rec["cvss_vector"],
            [],
            {"csrf_credential_transport": "Header Esplicito (Bearer / Custom) o JSON con Preflight CORS Restrittivo"},
            vulnerability_id=self._vid(samesite_rec),
        )
        self.assertNotIn("COH-F15", [w["id"] for w in res_f15_no["coherence_warnings"]])

        # COH-F16: Resources related with other customers + intra-tenant metadata -> fires; generic IDOR -> does not fire
        other_cust = self._vuln("Resources related with other customers")
        res_f16 = calculate_real_risk(
            other_cust["cvss_vector"],
            [],
            {"idor_blast_radius": "Solo Metadati Minori o Risorse Non Sensibili dello Stesso Perimetro"},
            vulnerability_id=self._vid(other_cust),
        )
        w_f16 = {w["id"]: w for w in res_f16["coherence_warnings"]}
        self.assertIn("COH-F16", w_f16)
        self.assertTrue(w_f16["COH-F16"]["reduces_risk_warning"])

        idor_rec = self._vuln("Insecure Direct Object Reference")
        res_f16_no = calculate_real_risk(
            idor_rec["cvss_vector"],
            [],
            {"idor_blast_radius": "Solo Metadati Minori o Risorse Non Sensibili dello Stesso Perimetro"},
            vulnerability_id=self._vid(idor_rec),
        )
        self.assertNotIn("COH-F16", [w["id"] for w in res_f16_no["coherence_warnings"]])

        # COH-F17: Reused Secrets / Production Data Leakage + revoked/test -> fires; Hardcoded Secrets -> does not fire
        for title in ("Reused Secrets", "Production Data Leakage in Non-Production Environment"):
            rec = self._vuln(title)
            res_f17 = calculate_real_risk(
                rec["cvss_vector"],
                [],
                {"secrets_validity_privileges": "Segreto Revocato / Ambiente di Test Isolato senza Dati Reali"},
                vulnerability_id=self._vid(rec),
            )
            w_f17 = {w["id"]: w for w in res_f17["coherence_warnings"]}
            self.assertIn("COH-F17", w_f17, title)
            self.assertTrue(w_f17["COH-F17"]["reduces_risk_warning"], title)

        hc = self._vuln("Hardcoded Secrets")
        res_f17_no = calculate_real_risk(
            hc["cvss_vector"],
            [],
            {"secrets_validity_privileges": "Segreto Revocato / Ambiente di Test Isolato senza Dati Reali"},
            vulnerability_id=self._vid(hc),
        )
        self.assertNotIn("COH-F17", [w["id"] for w in res_f17_no["coherence_warnings"]])






