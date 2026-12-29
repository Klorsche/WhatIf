import json
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .engine import (
    DATA_DIR,
    SUBMETRICS_FILE,
    TECH_QUESTIONS_FILE,
    calculate_real_risk,
    clean_vulnerability_record,
    enrich_countermeasures_for_api,
    enrich_triage_questions_for_api,
    get_coherence_ui_config,
    is_valid_cvss3_vector,
    load_cvss_submetrics,
    load_priority_matrix,
    load_triage_families,
    load_vulnerability_catalog_index,
    resolve_triage_family,
)

VULN_FILE = DATA_DIR / "sn_vul_app_vul_entry_cleaned.json"
CM_FILE = DATA_DIR / "countermeasures.json"
QUESTIONS_FILE = DATA_DIR / "context_questions.json"


def _load_json(path, default):
    if path.exists():
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    return default


@api_view(["GET"])
def get_data(request):
    cms = _load_json(CM_FILE, {}).get("countermeasures", [])
    submetrics = load_cvss_submetrics()
    questions = _load_json(QUESTIONS_FILE, {})
    tech_questions = _load_json(TECH_QUESTIONS_FILE, {})

    cm_map = {
        cm["id"]: cm
        for cm in cms
        if isinstance(cm, dict) and cm.get("id")
    }
    enriched_cms = enrich_countermeasures_for_api(cms, cm_map)
    enriched_tech_questions = enrich_triage_questions_for_api(tech_questions, cm_map)

    vuln_index = load_vulnerability_catalog_index(VULN_FILE)
    valid_vulns = [
        {
            **rec,
            "resolved_triage_family": resolve_triage_family(rec, tech_questions),
        }
        for rec in vuln_index["records"]
    ]

    return Response({
        "vulnerabilities": valid_vulns,
        "countermeasures": enriched_cms,
        "cvss_submetrics": submetrics,
        "context_questions": questions,
        "technical_triage_questions": enriched_tech_questions,
        "priority_matrix": load_priority_matrix(),
        "coherence_config": get_coherence_ui_config(),
    })


@api_view(["GET"])
def get_submetrics(request):
    if SUBMETRICS_FILE.exists():
        return Response(load_cvss_submetrics())
    return Response({"error": "cvss_submetrics.json not found"}, status=404)


@api_view(["GET"])
def get_context_questions(request):
    if QUESTIONS_FILE.exists():
        return Response(_load_json(QUESTIONS_FILE, {}))
    return Response({"error": "context_questions.json not found"}, status=404)


@api_view(["POST"])
def calculate_risk(request):
    data = request.data
    if not isinstance(data, dict):
        return Response({"error": "Request payload must be a JSON object"}, status=400)

    vector = data.get("cvss_vector")
    active_cms = data.get("active_countermeasures", [])
    technical_answers = data.get("technical_answers")
    if technical_answers is None:
        technical_answers = data.get("context_answers")
    catalog_vector = data.get("catalog_vector", None)
    triage_family = data.get("triage_family", None)
    priority_context = data.get("priority_context", None)
    vulnerability_id = data.get("vulnerability_id", None)

    # G6 / PO Decision #3: vulnerability_context is strictly internal Python-only in MVP
    if "vulnerability_context" in data:
        return Response(
            {"error": "vulnerability_context is not accepted on HTTP API"},
            status=400,
        )

    if not vector:
        return Response({"error": "Missing cvss_vector"}, status=400)

    if not isinstance(vector, str) or len(vector) > 256:
        return Response({"error": "Invalid cvss_vector"}, status=400)

    if technical_answers is not None:
        if not isinstance(technical_answers, dict):
            return Response({"error": "technical_answers must be an object"}, status=400)
        if len(technical_answers) > 32:
            return Response(
                {"error": "technical_answers exceeds maximum allowed entries (32)"},
                status=400,
            )

    if (
        not isinstance(active_cms, list)
        or len(active_cms) > 64
        or not all(isinstance(x, str) and len(x) <= 64 for x in active_cms)
    ):
        return Response(
            {
                "error": (
                    "active_countermeasures must be a list of at most 64 strings "
                    "(each up to 64 characters)"
                )
            },
            status=400,
        )

    if "catalog_vector" in data and catalog_vector is not None:
        if (
            not isinstance(catalog_vector, str)
            or len(catalog_vector) > 256
            or not is_valid_cvss3_vector(catalog_vector)
        ):
            return Response({"error": "Invalid catalog_vector"}, status=400)

    if triage_family is not None:
        if not isinstance(triage_family, str) or len(triage_family) > 64:
            return Response({"error": "Invalid triage_family"}, status=400)
        if triage_family and triage_family not in load_triage_families():
            return Response({"error": "Invalid triage_family"}, status=400)

    if priority_context is not None:
        if not isinstance(priority_context, dict):
            return Response({"error": "priority_context must be an object"}, status=400)
        if len(priority_context) > 16:
            return Response(
                {"error": "priority_context exceeds maximum allowed entries (16)"},
                status=400,
            )

    if vulnerability_id is not None:
        if (
            not isinstance(vulnerability_id, str)
            or len(vulnerability_id) > 256
            or not vulnerability_id.strip()
        ):
            return Response({"error": "Invalid vulnerability_id"}, status=400)

    result = calculate_real_risk(
        vector,
        active_cms,
        technical_answers,
        catalog_vector_str=catalog_vector,
        triage_family=triage_family or None,
        priority_context=priority_context,
        vulnerability_id=vulnerability_id.strip() if isinstance(vulnerability_id, str) else None,
    )
    if "error" in result:
        return Response(result, status=400)
    return Response(result)
