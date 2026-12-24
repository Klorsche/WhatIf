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
MOJIBAKE_LEAD_RE = re.compile(r"[\u00c2-\u00f4]")

# WHATWG Windows-1252 / Latin-1 continuation byte reverse map (0x80..0xBF):
# covers standard cp1252 glyphs (e.g. '€' -> 0x80, '™' -> 0x99, '“' -> 0x93)
# as well as raw C1 control codepoints (\x80..\x9f, including \x81/\x8d/\x8f/\x90/\x9d).
_CP1252_CONT_MAP = {
    bytes([b]).decode("cp1252"): b
    for b in range(0x80, 0xC0)
    if b not in (0x81, 0x8D, 0x8F, 0x90, 0x9D)
}
for _c1_byte in range(0x80, 0xA0):
    _CP1252_CONT_MAP[chr(_c1_byte)] = _c1_byte

_CANONICAL_PUNCT_TABLE = str.maketrans({
    "\xa0": " ",
    "\u2018": "'",
    "\u2019": "'",
    "\u201a": "'",
    "\u201b": "'",
    "\u02bc": "'",
    "\u00b4": "'",
    "`": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u201e": '"',
    "\u00ab": '"',
    "\u00bb": '"',
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2015": "-",
    "\u2212": "-",
})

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


def _repair_mojibake_once(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        lead = ord(ch)
        if 0xC2 <= lead <= 0xDF:
            seq_len = 2
        elif 0xE0 <= lead <= 0xEF:
            seq_len = 3
        elif 0xF0 <= lead <= 0xF4:
            seq_len = 4
        else:
            out.append(ch)
            i += 1
            continue

        if i + seq_len <= n and all(text[i + k] in _CP1252_CONT_MAP for k in range(1, seq_len)):
            # Guard against accented Latin word endings (ä..é) immediately followed by
            # two Windows-1252 typographic dashes/quotes decoding into a CJK ideograph.
            if (
                seq_len == 3
                and 0xE4 <= lead <= 0xE9
                and i > 0
                and text[i - 1].isalpha()
                and ord(text[i + 1]) > 0xFF
                and ord(text[i + 2]) > 0xFF
            ):
                out.append(ch)
                i += 1
                continue

            raw_bytes = bytes(
                [lead, *(_CP1252_CONT_MAP[text[i + k]] for k in range(1, seq_len))]
            )
            try:
                decoded = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                decoded = None

            if decoded is not None and not any(0x80 <= ord(c) <= 0x9F for c in decoded):
                out.append(decoded)
                i += seq_len
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def repair_mojibake(text):
    """Deterministically repair UTF-8 byte sequences misdecoded as cp1252/latin-1."""
    if not isinstance(text, str) or not text:
        return ""
    current = text
    for _ in range(2):
        if not MOJIBAKE_LEAD_RE.search(current):
            break
        repaired = _repair_mojibake_once(current)
        if repaired == current:
            break
        current = repaired
    return current


def _unescape_html_stabilized(text, max_passes=2):
    current = text
    for _ in range(max_passes):
        unescaped = html.unescape(current)
        if unescaped == current:
            break
        current = unescaped
    return current


def canonicalize_lookup_key(text):
    """Produce an idempotent canonical lookup key tolerant to mojibake, HTML entities, and Unicode punctuation."""
    if not isinstance(text, str) or not text:
        return ""
    val = repair_mojibake(text)
    val = _unescape_html_stabilized(val, max_passes=2)
    val = repair_mojibake(val)
    val = val.translate(_CANONICAL_PUNCT_TABLE).lower()
    return re.sub(r"\s+", " ", val).strip()


def sanitize_text_field(val):
    """Repair mojibake, unescape HTML entities, strip HTML markup tags, and normalize whitespace/newlines."""
    if not isinstance(val, str) or not val:
        return ""
    text = repair_mojibake(val)
    text = _unescape_html_stabilized(text, max_passes=2)
    text = repair_mojibake(text)
    text = text.replace("\xa0", " ")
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
    """Return a shallow-copied vulnerability record with preserved roundtrip metadata, normalized CWE, and sanitized text."""
    item = dict(record)

    raw_source_id = item.get("source_id_raw")
    if not isinstance(raw_source_id, str) or not raw_source_id:
        orig_id = record.get("id")
        item["source_id_raw"] = orig_id if isinstance(orig_id, str) else ""

    had_cwe_sys_id = "cwe_sys_id" in item
    existing_cwe_sys_id = item.get("cwe_sys_id") if isinstance(item.get("cwe_sys_id"), str) else ""
    cwe_code, extracted_cwe_sys_id = normalize_cwe_id(item.get("cwe_id", ""))
    item["cwe_id"] = cwe_code
    resolved_cwe_sys_id = extracted_cwe_sys_id or existing_cwe_sys_id
    if resolved_cwe_sys_id:
        item["cwe_sys_id"] = resolved_cwe_sys_id
    elif had_cwe_sys_id:
        item["cwe_sys_id"] = ""

    if isinstance(item.get("source_aliases"), list):
        item["source_aliases"] = list(item["source_aliases"])

    note_val = item.get("cvss_vector_note")
    if isinstance(note_val, str) and note_val:
        item["cvss_vector_note"] = sanitize_text_field(note_val)

    for field in ("id", "threat", "mitigation_description", "short_description", "summary"):
        val = item.get(field)
        if isinstance(val, str) and val:
            item[field] = sanitize_text_field(val)

    threat_val = item.get("threat")
    short_desc_val = item.get("short_description")
    if (
        (not isinstance(threat_val, str) or not threat_val.strip())
        and isinstance(short_desc_val, str)
        and short_desc_val.strip()
    ):
        item["threat"] = short_desc_val

    if is_valid_cvss3_vector(item.get("cvss_vector")):
        catalog_base_score = float(CVSS3(item["cvss_vector"]).base_score)
        item["catalog_base_score"] = catalog_base_score
        item["catalog_severity_rating"] = score_to_severity(catalog_base_score)
    else:
        item["catalog_base_score"] = None
        item["catalog_severity_rating"] = ""

    return item


def get_servicenow_roundtrip_keys(record):
    """Extract lossless ServiceNow roundtrip keys (preserving empty cvss_vector_raw on Cloud records)."""
    if not isinstance(record, dict):
        return {
            "sys_id": "",
            "source_id_raw": "",
            "cvss_vector_raw": "",
            "cwe_sys_id": "",
        }

    sys_id = record.get("sys_id")
    raw_source_id = record.get("source_id_raw")
    fallback_id = record.get("id")

    if "cvss_vector_raw" in record and record["cvss_vector_raw"] is not None:
        cvss_raw = record["cvss_vector_raw"] if isinstance(record["cvss_vector_raw"], str) else str(record["cvss_vector_raw"])
    else:
        fallback_vec = record.get("cvss_vector")
        cvss_raw = fallback_vec if isinstance(fallback_vec, str) else ""

    existing_cwe_sys = record.get("cwe_sys_id")
    if isinstance(existing_cwe_sys, str) and existing_cwe_sys:
        cwe_sys_id = existing_cwe_sys
    else:
        cwe_sys_id = normalize_cwe_id(record.get("cwe_id", ""))[1] or ""

    return {
        "sys_id": sys_id if isinstance(sys_id, str) else "",
        "source_id_raw": (
            raw_source_id
            if isinstance(raw_source_id, str) and raw_source_id != ""
            else (fallback_id if isinstance(fallback_id, str) else "")
        ),
        "cvss_vector_raw": cvss_raw,
        "cwe_sys_id": cwe_sys_id,
    }


def resolve_vulnerability_record(query, catalog):
    """
    Resolve a vulnerability record across 4 sequential passes over the full catalog:
    1. Non-empty sys_id (case-insensitive)
    2. source_id_raw (exact, then case-insensitive)
    3. id (exact, then case-insensitive)
    4. source_aliases (exact/case-insensitive), then canonicalize_lookup_key across (id, source_id_raw, *source_aliases)
    """
    if not isinstance(query, str) or not catalog:
        return None
    q = query.strip()
    if not q:
        return None
    records = [r for r in catalog if isinstance(r, dict)]
    if not records:
        return None

    q_low = q.lower()

    # Pass 1: sys_id (never match empty sys_id)
    for rec in records:
        rec_sys = rec.get("sys_id")
        if isinstance(rec_sys, str):
            rec_sys_clean = rec_sys.strip()
            if rec_sys_clean and rec_sys_clean.lower() == q_low:
                return rec

    # Pass 2: source_id_raw (exact first, then case-insensitive)
    for rec in records:
        raw_id = rec.get("source_id_raw")
        if isinstance(raw_id, str):
            raw_id_clean = raw_id.strip()
            if raw_id_clean and raw_id_clean == q:
                return rec
    for rec in records:
        raw_id = rec.get("source_id_raw")
        if isinstance(raw_id, str):
            raw_id_clean = raw_id.strip()
            if raw_id_clean and raw_id_clean.lower() == q_low:
                return rec

    # Pass 3: id (exact first, then case-insensitive)
    for rec in records:
        rec_id = rec.get("id")
        if isinstance(rec_id, str):
            rec_id_clean = rec_id.strip()
            if rec_id_clean and rec_id_clean == q:
                return rec
    for rec in records:
        rec_id = rec.get("id")
        if isinstance(rec_id, str):
            rec_id_clean = rec_id.strip()
            if rec_id_clean and rec_id_clean.lower() == q_low:
                return rec

    # Pass 4: source_aliases (exact/case-insensitive), then canonicalize_lookup_key
    for rec in records:
        aliases = rec.get("source_aliases")
        if isinstance(aliases, (list, tuple)):
            for alias in aliases:
                if isinstance(alias, str):
                    alias_clean = alias.strip()
                    if alias_clean and alias_clean == q:
                        return rec
    for rec in records:
        aliases = rec.get("source_aliases")
        if isinstance(aliases, (list, tuple)):
            for alias in aliases:
                if isinstance(alias, str):
                    alias_clean = alias.strip()
                    if alias_clean and alias_clean.lower() == q_low:
                        return rec

    q_canon = canonicalize_lookup_key(q)
    if q_canon:
        for rec in records:
            aliases = rec.get("source_aliases")
            alias_list = aliases if isinstance(aliases, (list, tuple)) else ()
            for cand in (rec.get("id"), rec.get("source_id_raw"), *alias_list):
                if isinstance(cand, str) and cand:
                    if canonicalize_lookup_key(cand) == q_canon:
                        return rec

    return None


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


def _round_delta(val):
    rounded = round(val, 1)
    if rounded == 0.0:
        return 0.0
    return rounded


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
    catalog_vector_str=None,
):
    if not is_valid_cvss3_vector(original_vector_str):
        return {"error": f"Invalid CVSS Vector: {original_vector_str}"}

    if catalog_vector_str is None:
        effective_catalog_vector = original_vector_str
    else:
        if not is_valid_cvss3_vector(catalog_vector_str):
            return {"error": f"Invalid catalog CVSS Vector: {catalog_vector_str}"}
        effective_catalog_vector = catalog_vector_str

    cvss_obj = CVSS3(original_vector_str)
    original_score = float(cvss_obj.base_score)
    original_severity_rating = score_to_severity(original_score)
    base_metrics = parse_vector_to_dict(original_vector_str)

    catalog_score = float(CVSS3(effective_catalog_vector).base_score)
    catalog_severity_rating = score_to_severity(catalog_score)
    catalog_metrics = parse_vector_to_dict(effective_catalog_vector)

    base_metric_changes = [
        {"metric": k, "from": catalog_metrics[k], "to": base_metrics[k]}
        for k in REQUIRED_BASE_METRICS
        if catalog_metrics.get(k) != base_metrics.get(k)
    ]
    is_profile_modified = len(base_metric_changes) > 0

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

    profile_delta = _round_delta(original_score - catalog_score)
    countermeasure_delta = _round_delta(real_risk_score - original_score)
    total_delta = _round_delta(real_risk_score - catalog_score)

    return {
        "original_score": original_score,
        "original_severity_rating": original_severity_rating,
        "real_risk_score": real_risk_score,
        "contextualized_severity_score": real_risk_score,
        "severity_rating": severity_rating,
        "original_vector": original_vector_str,
        "modified_vector": modified_vector_str,
        "catalog_vector": effective_catalog_vector,
        "catalog_score": catalog_score,
        "catalog_severity_rating": catalog_severity_rating,
        "base_metric_changes": base_metric_changes,
        "is_profile_modified": is_profile_modified,
        "profile_delta": profile_delta,
        "countermeasure_delta": countermeasure_delta,
        "total_delta": total_delta,
        "applied_mitigations": applied_mitigations,
        "action_priority": action_priority,
        "action_guidance": action_guidance,
        "technical_answers": technical_answers,
    }
