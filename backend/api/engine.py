import html
import json
import re
from pathlib import Path
from cvss import CVSS3

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
COUNTERMEASURES_FILE = DATA_DIR / "countermeasures.json"

ENVIRONMENTAL_PREFIXES = (
    "MAV:", "MAC:", "MPR:", "MUI:", "MS:", "MC:", "MI:", "MA:",
    "CR:", "IR:", "AR:",
)

MODIFIED_TO_BASE = {
    "MAV": "AV",
    "MAC": "AC",
    "MPR": "PR",
    "MUI": "UI",
    "MS": "S",
    "MC": "C",
    "MI": "I",
    "MA": "A",
}

# Ordered from highest risk (0) to strongest mitigation (max).
# A preventive countermeasure may only move a metric to a strictly higher rank.
METRIC_MITIGATION_RANK = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "AC": {"L": 0, "H": 1},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "R": 1},
    "S": {"C": 0, "U": 1},
    "C": {"H": 0, "L": 1, "N": 2},
    "I": {"H": 0, "L": 1, "N": 2},
    "A": {"H": 0, "L": 1, "N": 2},
}

REQUIRED_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
CWE_CODE_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)
SERVICENOW_SYS_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
BR_TAG_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
LI_START_TAG_RE = re.compile(r"<li(?:\s[^>]*)?>", re.IGNORECASE)
BLOCK_END_TAG_RE = re.compile(r"</(?:p|div|li|ul|ol|h[1-6])>", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"</?[a-zA-Z][a-zA-Z0-9]*(?:\s[^>]*)?/?>")

_CM_CACHE = {"path": None, "mtime": None, "data": {}}


def load_countermeasures_map(cm_file=None):
    """Load countermeasures indexed by ID from JSON, cached by file mtime."""
    path = Path(cm_file) if cm_file else COUNTERMEASURES_FILE
    if not path.exists():
        return {}

    mtime = path.stat().st_mtime
    if _CM_CACHE["path"] == path and _CM_CACHE["mtime"] == mtime:
        return _CM_CACHE["data"]

    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    cm_map = {
        cm["id"]: cm
        for cm in payload.get("countermeasures", [])
        if isinstance(cm, dict) and cm.get("id")
    }
    _CM_CACHE["path"] = path
    _CM_CACHE["mtime"] = mtime
    _CM_CACHE["data"] = cm_map
    return cm_map


def parse_vector_to_dict(vector_str):
    res = {}
    parts = vector_str.split("/")
    for p in parts[1:]:
        if ":" in p:
            k, v = p.split(":", 1)
            res[k] = v
    return res


def is_valid_cvss3_vector(vector_str):
    """Strictly validate a CVSS 3.0/3.1 vector with all 8 base metrics."""
    if not isinstance(vector_str, str) or not vector_str.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return False
    metrics = parse_vector_to_dict(vector_str)
    if any(k not in metrics or not metrics[k] for k in REQUIRED_BASE_METRICS):
        return False
    try:
        CVSS3(vector_str)
        return True
    except Exception:
        return False


def normalize_cwe_id(raw_cwe):
    """
    Normalize a CWE field:
    - 'cwe-79' -> ('CWE-79', None)
    - 32-char ServiceNow hex sys_id -> ('', '<sys_id>')
    - empty / invalid -> ('', None)
    """
    if not isinstance(raw_cwe, str):
        return "", None
    cleaned = raw_cwe.strip()
    if not cleaned:
        return "", None
    m = CWE_CODE_RE.match(cleaned)
    if m:
        return f"CWE-{m.group(1)}", None
    if SERVICENOW_SYS_ID_RE.match(cleaned):
        return "", cleaned
    return "", None


def sanitize_text_field(val):
    """Unescape HTML entities, strip HTML markup tags, and normalize whitespace/newlines."""
    text = html.unescape(val).replace("\xa0", " ")
    text = BR_TAG_RE.sub("\n", text)
    text = LI_START_TAG_RE.sub("- ", text)
    text = BLOCK_END_TAG_RE.sub("\n", text)
    text = HTML_TAG_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    normalized = "\n".join(lines)
    normalized = re.sub(r"\n{3,}", "\n\n", normalized)
    return normalized.strip()


def clean_vulnerability_record(record):
    """Return a shallow-copied vulnerability record with normalized CWE and sanitized text."""
    item = dict(record)
    cwe_code, cwe_sys_id = normalize_cwe_id(item.get("cwe_id", ""))
    item["cwe_id"] = cwe_code
    if cwe_sys_id:
        item["cwe_sys_id"] = cwe_sys_id

    for field in ("id", "threat", "mitigation_description", "short_description", "summary"):
        val = item.get(field)
        if isinstance(val, str) and val:
            item[field] = sanitize_text_field(val)
    return item


def score_to_severity(score):
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def _metric_rank(base_metric, value):
    return METRIC_MITIGATION_RANK.get(base_metric, {}).get(value)


def _is_strictly_stronger(base_metric, candidate_val, current_val):
    cand_rank = _metric_rank(base_metric, candidate_val)
    curr_rank = _metric_rank(base_metric, current_val)
    if cand_rank is None or curr_rank is None:
        return False
    return cand_rank > curr_rank


def merge_countermeasure_modifiers(active_countermeasures, base_metrics, countermeasures_map):
    """
    Data-driven, order-independent merge of countermeasure CVSS modifiers.

    Rules:
    - Detective controls (or controls without modified_metrics) never alter CVSS.
    - Preventive modifiers are applied ONLY if strictly stronger than the base
      metric value (never worsen a metric, e.g. never set MA=L when A=N).
    - When multiple countermeasures target the same metric, the strongest
      mitigation always wins regardless of selection order.
    """
    seen = set()
    unique_ids = []
    for cm_id in active_countermeasures or []:
        if cm_id and cm_id not in seen:
            seen.add(cm_id)
            unique_ids.append(cm_id)

    # Pass 1: compute the strongest (order-independent) modified metrics across all active CMs.
    final_modified = {}
    resolved_cms = []
    for cm_id in unique_ids:
        cm = countermeasures_map.get(cm_id)
        if not cm:
            continue
        resolved_cms.append(cm)

        if cm.get("type") == "Detective":
            continue

        declared_mods = (cm.get("cvss_impact") or {}).get("modified_metrics") or {}
        for mod_key, target_val in declared_mods.items():
            base_key = MODIFIED_TO_BASE.get(mod_key)
            if not base_key:
                continue
            base_val = base_metrics.get(base_key)
            current_val = final_modified.get(mod_key, base_val)
            if current_val is None:
                continue
            if _is_strictly_stronger(base_key, target_val, current_val):
                final_modified[mod_key] = target_val

    # Pass 2: produce transparent justifications for each active countermeasure.
    applied_mitigations = []
    for cm in resolved_cms:
        cm_id = cm["id"]
        cm_type = cm.get("type", "Preventive")
        cvss_impact = cm.get("cvss_impact") or {}
        declared_mods = cvss_impact.get("modified_metrics") or {}
        justification = cvss_impact.get("justification") or cm.get("description", "")

        if cm_type == "Detective" or not declared_mods:
            effect = "Controllo Detective (0.0 variazione CVSS)"
        else:
            effective_changes = []
            superseded_changes = []
            no_op_changes = []

            for mod_key, target_val in declared_mods.items():
                base_key = MODIFIED_TO_BASE.get(mod_key)
                if not base_key:
                    continue
                base_val = base_metrics.get(base_key)
                if base_val is None:
                    continue

                if _is_strictly_stronger(base_key, target_val, base_val):
                    winning_val = final_modified.get(mod_key, target_val)
                    if winning_val == target_val:
                        effective_changes.append(f"{mod_key}: {base_val} → {target_val}")
                    else:
                        superseded_changes.append(
                            f"{mod_key}: {target_val} (coperto da mitigazione più forte {winning_val})"
                        )
                else:
                    no_op_changes.append(f"{mod_key} invariato ({base_key}={base_val})")

            if effective_changes:
                effect = ", ".join(effective_changes)
            elif superseded_changes:
                effect = ", ".join(superseded_changes)
            else:
                effect = "Controllo attivo (nessuna ulteriore riduzione CVSS su questo vettore)"

        applied_mitigations.append({
            "countermeasure": cm_id,
            "name": cm.get("name", cm_id),
            "type": cm_type,
            "effect": effect,
            "justification": justification,
        })

    return final_modified, applied_mitigations


def calculate_real_risk(
    original_vector_str,
    active_countermeasures,
    technical_answers=None,
    countermeasures_map=None,
):
    if not is_valid_cvss3_vector(original_vector_str):
        return {"error": f"Invalid CVSS Vector: {original_vector_str}"}

    cvss_obj = CVSS3(original_vector_str)
    original_score = float(cvss_obj.base_score)
    base_metrics = parse_vector_to_dict(original_vector_str)

    cm_map = countermeasures_map if countermeasures_map is not None else load_countermeasures_map()
    modified_metrics, applied_mitigations = merge_countermeasure_modifiers(
        active_countermeasures, base_metrics, cm_map
    )

    parts = original_vector_str.split("/")
    clean_parts = [p for p in parts if not p.startswith(ENVIRONMENTAL_PREFIXES)]

    # Append modified metrics in canonical CVSS order for deterministic vector strings.
    for mod_key in ("MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"):
        if mod_key in modified_metrics:
            clean_parts.append(f"{mod_key}:{modified_metrics[mod_key]}")

    modified_vector_str = "/".join(clean_parts)

    try:
        new_cvss_obj = CVSS3(modified_vector_str)
        calc_environmental = float(new_cvss_obj.environmental_score)
    except Exception:
        calc_environmental = original_score

    # Golden rule: a defensive countermeasure can never increase the risk score.
    real_risk_score = min(original_score, calc_environmental)
    severity_rating = score_to_severity(real_risk_score)
    has_preventive_reduction = real_risk_score < original_score

    if original_score == 0.0:
        action_priority = "P4 - Informational / None"
        action_guidance = (
            "Finding informativo con CVSS Base 0.0: nessuna remediation urgente richiesta; "
            "valutare eventuali miglioramenti di hardening a backlog."
        )
    elif real_risk_score >= 9.0:
        action_priority = "P1 - Critical Priority"
        if has_preventive_reduction:
            action_guidance = (
                "Severità critica non sufficientemente mitigata dalle difese attive: "
                "richiede rilascio hotfix o blocco perimetrale prioritario."
            )
        else:
            action_guidance = (
                "Severità critica senza riduzione preventiva: "
                "richiede rilascio hotfix immediato o intervento di contenimento perimetrale prioritario."
            )
    elif real_risk_score >= 7.0:
        action_priority = "P2 - High Priority"
        if has_preventive_reduction:
            action_guidance = (
                "Severità elevata nonostante la parziale riduzione delle contromisure attive: "
                "pianificare la remediation strutturale nel ciclo di sprint corrente."
            )
        else:
            action_guidance = (
                "Severità elevata non mitigata: "
                "pianificare la remediation strutturale nel ciclo di sprint corrente."
            )
    elif real_risk_score >= 4.0:
        action_priority = "P3 - Medium Priority"
        if has_preventive_reduction:
            action_guidance = (
                "Rischio moderato / ben controllato dalle contromisure attive: "
                "gestione ordinaria a backlog."
            )
        else:
            action_guidance = (
                "Rischio moderato senza riduzione preventiva applicata: "
                "pianificare la remediation ordinaria a backlog."
            )
    elif real_risk_score > 0.0:
        if has_preventive_reduction:
            action_priority = "P4 - Low / Mitigated"
            action_guidance = (
                "Rischio residuale minimo: contromisure compensative efficaci, monitoraggio standard."
            )
        else:
            action_priority = "P4 - Low Priority"
            action_guidance = (
                "Rischio intrinsecamente basso: nessuna urgenza immediata, "
                "valutare remediation ordinaria a backlog."
            )
    else:
        action_priority = "P4 - Fully Contained"
        action_guidance = (
            "Rischio neutralizzato a zero dalle contromisure attive. Nessuna azione immediata richiesta."
        )

    return {
        "original_score": original_score,
        "real_risk_score": real_risk_score,
        "contextualized_severity_score": real_risk_score,
        "severity_rating": severity_rating,
        "original_vector": original_vector_str,
        "modified_vector": modified_vector_str,
        "applied_mitigations": applied_mitigations,
        "action_priority": action_priority,
        "action_guidance": action_guidance,
        "technical_answers": technical_answers,
    }
