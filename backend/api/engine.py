import copy
import functools
import html
import json
import logging
import re
from pathlib import Path
from cvss import CVSS3

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
VULN_CATALOG_FILE = DATA_DIR / "sn_vul_app_vul_entry_cleaned.json"
COUNTERMEASURES_FILE = DATA_DIR / "countermeasures.json"
TECH_QUESTIONS_FILE = DATA_DIR / "technical_triage_questions.json"
PRIORITY_MATRIX_FILE = DATA_DIR / "priority_sla_matrix.json"
SUBMETRICS_FILE = DATA_DIR / "cvss_submetrics.json"
COHERENCE_RULES_FILE = DATA_DIR / "coherence_rules.json"

PERTINENCE_PERTINENT = "pertinent"
PERTINENCE_EXCLUDED = "not_pertinent_excluded"
PERTINENCE_OUT_OF_SCOPE = "not_pertinent_out_of_scope"

_SINGLE_ALNUM_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$", re.IGNORECASE)
_THREAT_PAREN_EXAMPLE_RE = re.compile(r"\(\s*(?:e\.g\.|es\.|for example|ad es\.)[^)]*\)", re.IGNORECASE)
_PASS2_AMBIGUOUS_FAMILY_KWS = frozenset({"password", "credential", "credentials"})
_STORAGE_OR_UPLOAD_TITLE_RE = re.compile(
    r"\b(?:secrets?|storage|plain\s*text|plaintext|encryption|upload(?:ed)?|file\s+types?)\b",
    re.IGNORECASE,
)

ENVIRONMENTAL_PREFIXES = (
    "MAV:", "MAC:", "MPR:", "MUI:", "MS:", "MC:", "MI:", "MA:",
    "CR:", "IR:", "AR:",
)
TEMPORAL_PREFIXES = ("E:", "RL:", "RC:")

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

CANONICAL_ENV_METRIC_ORDER = (
    "CR", "IR", "AR",
    "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
)

ENV_TO_RANK_KEY = {
    **MODIFIED_TO_BASE,
    "CR": "CR",
    "IR": "IR",
    "AR": "AR",
}

# Ordered from highest risk / severity (0) to strongest mitigation / lowest requirement (max).
# Aggravating factors move a metric to a strictly lower rank; mitigations move it to a strictly higher rank.
METRIC_MITIGATION_RANK = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "AC": {"L": 0, "H": 1},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "R": 1},
    "S": {"C": 0, "U": 1},
    "C": {"H": 0, "L": 1, "N": 2},
    "I": {"H": 0, "L": 1, "N": 2},
    "A": {"H": 0, "L": 1, "N": 2},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}

REQUIRED_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

BASE_METRIC_PLAIN_NAMES = {
    "AV": "Attack Vector (AV)",
    "AC": "Attack Complexity (AC)",
    "PR": "Privileges Required (PR)",
    "UI": "User Interaction (UI)",
    "S": "Scope (S)",
    "C": "Confidentiality (C)",
    "I": "Integrity (I)",
    "A": "Availability (A)",
}

REQUIREMENT_TO_BASE = {
    "CR": "C",
    "IR": "I",
    "AR": "A",
}

REQUIREMENT_TO_MODIFIED = {
    "CR": "MC",
    "IR": "MI",
    "AR": "MA",
}

REQUIREMENT_PLAIN_ASPECT = {
    "C": "criticità dei dati",
    "I": "criticità dell'integrità",
    "A": "criticità del servizio",
}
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

_CM_CACHE = {"path": None, "mtime_ns": None, "data": {}}
_TQ_CACHE = {"path": None, "mtime_ns": None, "data": {}}
_TQ_FAMILIES_CACHE = {"path": None, "mtime_ns": None, "data": frozenset()}
_TQ_FAMILY_RULES_CACHE = {"path": None, "mtime_ns": None, "data": ()}
_VULN_INDEX_CACHE = {"path": None, "mtime_ns": None, "data": None}
_SUBMETRICS_CACHE = {"path": None, "mtime_ns": None, "data": {}}
_PRIORITY_MATRIX_CACHE = {"path": None, "mtime_ns": None, "data": None}
_COHERENCE_RULES_CACHE = {"path": None, "mtime_ns": None, "data": {}}


@functools.lru_cache(maxsize=1024)
def _compile_keyword_regex(keyword_lower):
    """Compile and cache word-boundary regex for single alphanumeric/hyphen tokens."""
    return re.compile(
        rf"(?<![a-z0-9]){re.escape(keyword_lower)}(?![a-z0-9])",
        re.IGNORECASE,
    )


def _matches_keyword(haystack, keyword):
    """Deterministic keyword match: word-boundary regex for single tokens, substring for phrases."""
    if not isinstance(haystack, str) or not haystack or not isinstance(keyword, str):
        return False
    kw = keyword.strip().lower()
    if not kw:
        return False
    if " " not in kw and "\t" not in kw and _SINGLE_ALNUM_TOKEN_RE.match(kw):
        return bool(_compile_keyword_regex(kw).search(haystack))
    return kw in haystack.lower()


def _extract_canonical_vuln_title(vuln_record):
    """Return canonical title text for positive/negative keyword matching (id + optional name; never threat)."""
    if not isinstance(vuln_record, dict):
        return ""
    parts = []
    for key in ("id", "name"):
        val = vuln_record.get(key)
        if isinstance(val, str):
            cleaned = val.strip()
            if cleaned and cleaned.lower() not in {p.lower() for p in parts}:
                parts.append(cleaned)
    return " ".join(parts).lower()


def load_countermeasures_map(cm_file=None):
    """Load countermeasures indexed by ID from JSON, cached atomically by file mtime_ns."""
    global _CM_CACHE
    path = Path(cm_file) if cm_file else COUNTERMEASURES_FILE
    if not path.exists():
        return {}

    mtime_ns = path.stat().st_mtime_ns
    cached = _CM_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    cm_map = {
        cm["id"]: cm
        for cm in payload.get("countermeasures", [])
        if isinstance(cm, dict) and cm.get("id")
    }
    _CM_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": cm_map}
    return cm_map


def _refresh_triage_questions_caches(path, mtime_ns):
    global _TQ_CACHE, _TQ_FAMILIES_CACHE, _TQ_FAMILY_RULES_CACHE
    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    tq_map = {}
    valid_families = set()
    family_rules = []
    idx = 0
    families = payload.get("families")
    if isinstance(families, dict):
        for fam_key, fam in families.items():
            if not isinstance(fam_key, str) or not fam_key or not isinstance(fam, dict):
                continue
            valid_families.add(fam_key)
            if fam_key != "generic":
                kws = tuple(
                    kw.strip().lower()
                    for kw in (fam.get("match_keywords") or [])
                    if isinstance(kw, str) and kw.strip()
                )
                allow_threat_fallback = bool(fam.get("allow_threat_fallback", True))
                family_rules.append((fam_key, kws, allow_threat_fallback))
            questions = fam.get("questions")
            if not isinstance(questions, list):
                continue
            for q in questions:
                if not isinstance(q, dict):
                    continue
                q_id = q.get("id")
                if not isinstance(q_id, str) or not q_id:
                    continue
                options_by_label = {}
                for opt in q.get("options") or []:
                    if isinstance(opt, dict) and isinstance(opt.get("label"), str):
                        opt_label = opt["label"].strip()
                        if opt_label:
                            options_by_label[opt_label] = opt
                tq_map[q_id] = {
                    "id": q_id,
                    "family": fam_key,
                    "title": q.get("title", q_id),
                    "order": idx,
                    "options_by_label": options_by_label,
                    "pertinence_follows_countermeasure": q.get("pertinence_follows_countermeasure"),
                    "required_av": list(q.get("required_av") or []),
                    "required_pr": list(q.get("required_pr") or []),
                    "exclude_catalog_metrics": dict(q.get("exclude_catalog_metrics") or {}),
                    "exclude_cwes": list(q.get("exclude_cwes") or []),
                    "exclude_keywords": list(q.get("exclude_keywords") or []),
                }
                idx += 1

    frozen_families = frozenset(valid_families)
    frozen_rules = tuple(family_rules)
    _TQ_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": tq_map}
    _TQ_FAMILIES_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": frozen_families}
    _TQ_FAMILY_RULES_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": frozen_rules}
    return tq_map, frozen_families


def load_triage_family_rules(tq_file=None):
    """Load ordered (family_key, match_keywords) pairs for server-side triage family resolution."""
    path = Path(tq_file) if tq_file else TECH_QUESTIONS_FILE
    if not path.exists():
        return ()

    mtime_ns = path.stat().st_mtime_ns
    cached = _TQ_FAMILY_RULES_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    _refresh_triage_questions_caches(path, mtime_ns)
    return _TQ_FAMILY_RULES_CACHE["data"]


def load_vulnerability_catalog_index(vuln_file=None):
    """Load and index scorable ServiceNow vulnerability records in O(1), cached by mtime_ns."""
    global _VULN_INDEX_CACHE
    path = Path(vuln_file) if vuln_file else VULN_CATALOG_FILE
    if not path.exists():
        return {
            "records": [],
            "by_sys_id": {},
            "by_source_id_raw": {},
            "by_source_id_raw_low": {},
            "by_id": {},
            "by_id_low": {},
            "by_alias": {},
            "by_alias_low": {},
            "by_canon": {},
        }

    mtime_ns = path.stat().st_mtime_ns
    cached = _VULN_INDEX_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns and cached["data"] is not None:
        return cached["data"]

    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    raw_records = payload.get("records", []) if isinstance(payload, dict) else []
    records = []
    by_sys_id = {}
    by_source_id_raw = {}
    by_source_id_raw_low = {}
    by_id = {}
    by_id_low = {}
    by_alias = {}
    by_alias_low = {}
    by_canon = {}

    for raw in raw_records:
        if not isinstance(raw, dict) or not is_valid_cvss3_vector(raw.get("cvss_vector")):
            continue
        rec = clean_vulnerability_record(raw)
        records.append(rec)

        rec_sys = rec.get("sys_id")
        if isinstance(rec_sys, str) and rec_sys.strip():
            by_sys_id.setdefault(rec_sys.strip().lower(), rec)

        raw_id = rec.get("source_id_raw")
        if isinstance(raw_id, str) and raw_id.strip():
            raw_clean = raw_id.strip()
            by_source_id_raw.setdefault(raw_clean, rec)
            by_source_id_raw_low.setdefault(raw_clean.lower(), rec)

        rec_id = rec.get("id")
        if isinstance(rec_id, str) and rec_id.strip():
            id_clean = rec_id.strip()
            by_id.setdefault(id_clean, rec)
            by_id_low.setdefault(id_clean.lower(), rec)

        aliases = rec.get("source_aliases")
        alias_list = aliases if isinstance(aliases, (list, tuple)) else ()
        for alias in alias_list:
            if isinstance(alias, str) and alias.strip():
                a_clean = alias.strip()
                by_alias.setdefault(a_clean, rec)
                by_alias_low.setdefault(a_clean.lower(), rec)

        for cand in (rec.get("id"), rec.get("source_id_raw"), *alias_list):
            if isinstance(cand, str) and cand:
                canon = canonicalize_lookup_key(cand)
                if canon:
                    by_canon.setdefault(canon, rec)

    index_data = {
        "records": records,
        "by_sys_id": by_sys_id,
        "by_source_id_raw": by_source_id_raw,
        "by_source_id_raw_low": by_source_id_raw_low,
        "by_id": by_id,
        "by_id_low": by_id_low,
        "by_alias": by_alias,
        "by_alias_low": by_alias_low,
        "by_canon": by_canon,
    }
    _VULN_INDEX_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": index_data}
    return index_data


def resolve_vulnerability_by_id(vulnerability_id, vuln_file=None):
    """O(1) authoritative lookup by sys_id (primary) with deterministic fallback to source_id_raw/id/aliases."""
    if not isinstance(vulnerability_id, str):
        return None
    q = vulnerability_id.strip()
    if not q or len(q) > 256:
        return None
    idx = load_vulnerability_catalog_index(vuln_file)
    q_low = q.lower()

    hit = idx["by_sys_id"].get(q_low)
    if hit is not None:
        return hit
    hit = idx["by_source_id_raw"].get(q) or idx["by_source_id_raw_low"].get(q_low)
    if hit is not None:
        return hit
    hit = idx["by_id"].get(q) or idx["by_id_low"].get(q_low)
    if hit is not None:
        return hit
    hit = idx["by_alias"].get(q) or idx["by_alias_low"].get(q_low)
    if hit is not None:
        return hit
    q_canon = canonicalize_lookup_key(q)
    if q_canon:
        return idx["by_canon"].get(q_canon)
    return None


def resolve_triage_family(vuln_record, tech_questions=None):
    """Authoritative server-side triage family resolution (Pass 1: CWE + canonical title; Pass 2: cleaned threat)."""
    if not isinstance(vuln_record, dict):
        return "generic"

    if isinstance(tech_questions, dict) and isinstance(tech_questions.get("families"), dict):
        family_rules = [
            (
                fam_key,
                tuple(
                    kw.strip().lower()
                    for kw in (fam.get("match_keywords") or [])
                    if isinstance(kw, str) and kw.strip()
                ),
                bool(fam.get("allow_threat_fallback", True)),
            )
            for fam_key, fam in tech_questions["families"].items()
            if isinstance(fam_key, str) and fam_key and fam_key != "generic" and isinstance(fam, dict)
        ]
    else:
        family_rules = load_triage_family_rules()

    if not family_rules:
        return "generic"

    vuln_cwe = normalize_cwe_id(vuln_record.get("cwe_id", ""))[0].lower()
    vuln_title = _extract_canonical_vuln_title(vuln_record)
    pass1_text = " ".join(p for p in (vuln_cwe, vuln_title) if p)

    for fam_key, kws, _ in family_rules:
        if any(_matches_keyword(pass1_text, kw) for kw in kws):
            return fam_key

    raw_threat = vuln_record.get("threat") or ""
    if isinstance(raw_threat, str) and raw_threat.strip():
        cleaned_threat = _THREAT_PAREN_EXAMPLE_RE.sub(" ", raw_threat).lower().strip()
        if cleaned_threat:
            is_storage_or_upload = bool(_STORAGE_OR_UPLOAD_TITLE_RE.search(vuln_title))
            for fam_key, kws, allow_threat_fallback in family_rules:
                if not allow_threat_fallback:
                    continue
                if fam_key == "auth_session" and is_storage_or_upload:
                    continue
                filtered_kws = [kw for kw in kws if kw not in _PASS2_AMBIGUOUS_FAMILY_KWS]
                if any(_matches_keyword(cleaned_threat, kw) for kw in filtered_kws):
                    return fam_key

    return "generic"


def evaluate_countermeasure_pertinence(cm, vuln_record, catalog_metrics, base_metrics):
    """Data-driven pertinence evaluation of a single Tab 3 countermeasure against a security issue (G1..G3, G8)."""
    cm_id = cm.get("id", "")
    scope = cm.get("applicability_scope") or "vuln_specific"
    title_text = _extract_canonical_vuln_title(vuln_record)
    vuln_cwe = normalize_cwe_id(vuln_record.get("cwe_id", ""))[0]

    def _pack(status, reason_code, reason):
        return {
            "countermeasure_id": cm_id,
            "status": status,
            "is_pertinent": status == PERTINENCE_PERTINENT,
            "scope": scope,
            "reason_code": reason_code,
            "reason": reason,
        }

    # 1. Required Attack Vector guard (G2: catalog_AV in required_av OR current_tab1_AV in required_av)
    required_av = cm.get("required_av") or []
    if required_av:
        cat_av = (catalog_metrics or {}).get("AV")
        cur_av = (base_metrics or {}).get("AV")
        if cat_av not in required_av and cur_av not in required_av:
            return _pack(
                PERTINENCE_EXCLUDED,
                "excluded_av",
                f"Controllo di rete/perimetro non applicabile a una vulnerabilità con vettore locale o fisico (AV:{cat_av or cur_av}).",
            )

    # 2. Catalog metric exclusion guard (G1: e.g. UI:R on network_exposure controls)
    exclude_cat_metrics = cm.get("exclude_catalog_metrics") or {}
    if isinstance(exclude_cat_metrics, dict):
        for m_key, bad_vals in exclude_cat_metrics.items():
            if not isinstance(bad_vals, list):
                continue
            cat_val = (catalog_metrics or {}).get(m_key)
            if cat_val in bad_vals:
                return _pack(
                    PERTINENCE_EXCLUDED,
                    "excluded_catalog_metric",
                    f"Controllo escluso per profilo di catalogo {m_key}:{cat_val} (vettore client-side / interazione utente non mitigato dal filtro IP perimetrale).",
                )

    # 3. Exact CWE exclusion guard
    exclude_cwes = {
        c.strip().upper()
        for c in (cm.get("exclude_cwes") or [])
        if isinstance(c, str) and c.strip()
    }
    if vuln_cwe and vuln_cwe in exclude_cwes:
        return _pack(
            PERTINENCE_EXCLUDED,
            "excluded_cwe",
            f"Controllo escluso per questa classe di vulnerabilità ({vuln_cwe}): non neutralizza il vettore tecnico.",
        )

    # 4. Keyword exclusion guard (canonical title only)
    for kw in cm.get("exclude_keywords") or []:
        if isinstance(kw, str) and _matches_keyword(title_text, kw):
            return _pack(
                PERTINENCE_EXCLUDED,
                "excluded_keyword",
                f"Controllo escluso per questa specifica vulnerabilità (criterio di esclusione '{kw}').",
            )

    # 5. Applicability scope evaluation
    if scope == "universal":
        return _pack(
            PERTINENCE_PERTINENT,
            "universal",
            "Controllo detective universale sempre pertinente per visibilità, logging e correlazione SOC.",
        )

    if scope == "network_exposure":
        return _pack(
            PERTINENCE_PERTINENT,
            "network_exposure",
            "Controllo perimetrale pertinente per ridurre la superficie di esposizione di rete dell'asset.",
        )

    # Default: vuln_specific (G2: positive matching ONLY on exact CWE-xxx + canonical title keywords, NEVER threat)
    cwe_affs = cm.get("cwe_affinity") or []
    if vuln_cwe and any(
        isinstance(a, str) and normalize_cwe_id(a)[0] == vuln_cwe for a in cwe_affs
    ):
        return _pack(
            PERTINENCE_PERTINENT,
            "cwe_match",
            f"Controllo pertinente per affinità diretta con {vuln_cwe}.",
        )

    for kw in cm.get("match_keywords") or []:
        if isinstance(kw, str) and _matches_keyword(title_text, kw):
            return _pack(
                PERTINENCE_PERTINENT,
                "keyword_match",
                f"Controllo pertinente per la tipologia di vulnerabilità ('{kw}').",
            )

    return _pack(
        PERTINENCE_OUT_OF_SCOPE,
        "out_of_scope",
        "Controllo non pertinente per questa tipologia di vulnerabilità: può essere annotato come presente sull'asset senza incidere sul rischio.",
    )


def evaluate_all_countermeasures_pertinence(cm_map, vuln_record, catalog_metrics, base_metrics):
    """Evaluate pertinence for every countermeasure in cm_map."""
    return {
        cm_id: evaluate_countermeasure_pertinence(cm, vuln_record, catalog_metrics, base_metrics)
        for cm_id, cm in (cm_map or {}).items()
        if isinstance(cm, dict) and cm_id
    }


def evaluate_triage_question_pertinence(
    q_meta,
    vuln_record,
    catalog_metrics,
    base_metrics,
    resolved_triage_family,
    cm_pertinence_map,
):
    """Data-driven pertinence evaluation of a single Tab 2 triage question (G4, G8, G9, G10)."""
    q_id = q_meta.get("id", "")
    q_family = q_meta.get("family", "generic")
    follows_cm = q_meta.get("pertinence_follows_countermeasure")
    title_text = _extract_canonical_vuln_title(vuln_record)
    vuln_cwe = normalize_cwe_id(vuln_record.get("cwe_id", ""))[0]

    def _pack(status, reason_code, reason):
        return {
            "question_id": q_id,
            "family": q_family,
            "status": status,
            "is_pertinent": status == PERTINENCE_PERTINENT,
            "reason_code": reason_code,
            "reason": reason,
            "follows_countermeasure": follows_cm if isinstance(follows_cm, str) and follows_cm else None,
        }

    # 1. Family membership gate (non-generic questions must match resolved_triage_family)
    if q_family != "generic" and resolved_triage_family and q_family != resolved_triage_family:
        return _pack(
            PERTINENCE_OUT_OF_SCOPE,
            "different_family",
            f"Domanda appartenente alla famiglia '{q_family}', fuori contesto rispetto alla vulnerabilità corrente.",
        )

    # 2. 1:1 Symmetry with linked countermeasure (G4: pertinence_follows_countermeasure)
    if isinstance(follows_cm, str) and follows_cm and isinstance(cm_pertinence_map, dict):
        cm_info = cm_pertinence_map.get(follows_cm)
        if isinstance(cm_info, dict):
            return _pack(
                cm_info["status"],
                cm_info["reason_code"],
                cm_info["reason"],
            )

    # 3. Required Attack Vector guard
    required_av = q_meta.get("required_av") or []
    if required_av:
        cat_av = (catalog_metrics or {}).get("AV")
        cur_av = (base_metrics or {}).get("AV")
        if cat_av not in required_av and cur_av not in required_av:
            return _pack(
                PERTINENCE_EXCLUDED,
                "excluded_av",
                f"Domanda di raggiungibilità/esposizione di rete non applicabile a vettore locale o fisico (AV:{cat_av or cur_av}).",
            )

    # 4. Required Privileges Required guard (G9: catalog_PR OR current_tab1_PR)
    required_pr = q_meta.get("required_pr") or []
    if required_pr:
        cat_pr = (catalog_metrics or {}).get("PR")
        cur_pr = (base_metrics or {}).get("PR")
        if cat_pr not in required_pr and cur_pr not in required_pr:
            return _pack(
                PERTINENCE_EXCLUDED,
                "excluded_pr",
                "Domanda pertinente solo se la vulnerabilità richiede autenticazione (PR:L o PR:H).",
            )

    # 5. Catalog metric exclusions
    exclude_cat_metrics = q_meta.get("exclude_catalog_metrics") or {}
    if isinstance(exclude_cat_metrics, dict):
        for m_key, bad_vals in exclude_cat_metrics.items():
            if not isinstance(bad_vals, list):
                continue
            cat_val = (catalog_metrics or {}).get(m_key)
            if cat_val in bad_vals:
                return _pack(
                    PERTINENCE_EXCLUDED,
                    "excluded_catalog_metric",
                    f"Domanda esclusa per profilo di catalogo {m_key}:{cat_val}.",
                )

    # 6. Exact CWE exclusions
    exclude_cwes = {
        c.strip().upper()
        for c in (q_meta.get("exclude_cwes") or [])
        if isinstance(c, str) and c.strip()
    }
    if vuln_cwe and vuln_cwe in exclude_cwes:
        return _pack(
            PERTINENCE_EXCLUDED,
            "excluded_cwe",
            f"Domanda fuori contesto per questa classe di vulnerabilità ({vuln_cwe}).",
        )

    # 7. Keyword exclusions (canonical title only)
    for kw in q_meta.get("exclude_keywords") or []:
        if isinstance(kw, str) and _matches_keyword(title_text, kw):
            return _pack(
                PERTINENCE_EXCLUDED,
                "excluded_keyword",
                f"Domanda fuori contesto per questa specifica vulnerabilità (criterio '{kw}').",
            )

    return _pack(
        PERTINENCE_PERTINENT,
        "pertinent",
        "Domanda pertinente per la valutazione di questa security issue.",
    )


def evaluate_all_triage_questions_pertinence(
    tq_map,
    vuln_record,
    catalog_metrics,
    base_metrics,
    resolved_triage_family,
    cm_pertinence_map,
):
    """Evaluate pertinence for every triage question in tq_map."""
    return {
        q_id: evaluate_triage_question_pertinence(
            q_meta,
            vuln_record,
            catalog_metrics,
            base_metrics,
            resolved_triage_family,
            cm_pertinence_map,
        )
        for q_id, q_meta in (tq_map or {}).items()
        if isinstance(q_meta, dict) and q_id
    }


def load_triage_questions_map(tq_file=None):
    """Load technical triage questions indexed by question ID from JSON, cached atomically by mtime_ns."""
    path = Path(tq_file) if tq_file else TECH_QUESTIONS_FILE
    if not path.exists():
        return {}

    mtime_ns = path.stat().st_mtime_ns
    cached = _TQ_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    tq_map, _ = _refresh_triage_questions_caches(path, mtime_ns)
    return tq_map


def load_triage_families(tq_file=None):
    """Load valid triage family keys from technical_triage_questions.json, cached atomically by mtime_ns."""
    path = Path(tq_file) if tq_file else TECH_QUESTIONS_FILE
    if not path.exists():
        return frozenset()

    mtime_ns = path.stat().st_mtime_ns
    cached = _TQ_FAMILIES_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    _, frozen_families = _refresh_triage_questions_caches(path, mtime_ns)
    return frozen_families


def load_cvss_submetrics(submetrics_file=None):
    """Load CVSS Fastweb submetrics payload from JSON, cached atomically by file mtime_ns."""
    global _SUBMETRICS_CACHE
    path = Path(submetrics_file) if submetrics_file else SUBMETRICS_FILE
    if not path.exists():
        return {}

    mtime_ns = path.stat().st_mtime_ns
    cached = _SUBMETRICS_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    data = payload if isinstance(payload, dict) else {}
    _SUBMETRICS_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": data}
    return data


def load_coherence_rules(rules_file=None):
    """Load cross-tab coherence rules and justification presets from JSON, cached by mtime_ns."""
    global _COHERENCE_RULES_CACHE
    path = Path(rules_file) if rules_file else COHERENCE_RULES_FILE
    if not path.exists():
        return {}

    mtime_ns = path.stat().st_mtime_ns
    cached = _COHERENCE_RULES_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns:
        return cached["data"]

    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)

    data = payload if isinstance(payload, dict) else {}
    _COHERENCE_RULES_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": data}
    return data


def get_coherence_ui_config(rules_file=None):
    """Return frontend-facing coherence metadata (presets, min reason length, anti-elusion warning)."""
    cfg = load_coherence_rules(rules_file)
    return {
        "version": cfg.get("version", "1.0"),
        "reason_min_chars": int(cfg.get("reason_min_chars", 20)),
        "anti_elusion_warning": cfg.get("anti_elusion_warning", ""),
        "justification_presets": list(cfg.get("justification_presets", [])),
    }


def evaluate_coherence_warnings(
    base_metrics,
    phase1_state,
    base_metric_changes,
    resolved_triage,
    resolved_cms,
    effective_triage_family=None,
    coherence_config=None,
    vuln_record=None,
    all_resolved_triage=None,
    all_resolved_cms=None,
):
    """Evaluate data-driven cross-tab coherence rules and explicit finding contradictions with zero hardcoded IDs."""
    cfg = coherence_config if coherence_config is not None else load_coherence_rules()
    rules = cfg.get("rules") if isinstance(cfg, dict) else None
    if not isinstance(rules, list) or not rules:
        return []

    modified_base_metrics = {
        c.get("metric") for c in (base_metric_changes or []) if isinstance(c, dict) and c.get("metric")
    }
    pertinent_triage_map = {
        q_meta["id"]: opt_meta.get("label")
        for q_meta, opt_meta in (resolved_triage or [])
        if isinstance(q_meta, dict) and q_meta.get("id") and isinstance(opt_meta, dict)
    }
    pertinent_cm_map = {
        cm["id"]: cm
        for cm in (resolved_cms or [])
        if isinstance(cm, dict) and cm.get("id")
    }
    all_triage_src = all_resolved_triage if all_resolved_triage is not None else resolved_triage
    all_cms_src = all_resolved_cms if all_resolved_cms is not None else resolved_cms
    all_triage_map = {
        q_meta["id"]: opt_meta.get("label")
        for q_meta, opt_meta in (all_triage_src or [])
        if isinstance(q_meta, dict) and q_meta.get("id") and isinstance(opt_meta, dict)
    }
    all_cm_map = {
        cm["id"]: cm
        for cm in (all_cms_src or [])
        if isinstance(cm, dict) and cm.get("id")
    }

    vuln_cwe = normalize_cwe_id(vuln_record.get("cwe_id", ""))[0] if isinstance(vuln_record, dict) else ""
    vuln_title = _extract_canonical_vuln_title(vuln_record) if isinstance(vuln_record, dict) else ""

    warnings = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        cond = rule.get("when")
        if not isinstance(cond, dict):
            continue

        scope = rule.get("scope", "")
        is_finding_rule = scope == "finding_contradiction"

        if is_finding_rule:
            if not isinstance(vuln_record, dict):
                continue
            finding_cwes = {
                c.strip().upper()
                for c in (cond.get("finding_cwes_any") or [])
                if isinstance(c, str) and c.strip()
            }
            finding_kws = [
                kw for kw in (cond.get("finding_keywords_any") or []) if isinstance(kw, str) and kw.strip()
            ]
            cwe_hit = bool(vuln_cwe and vuln_cwe in finding_cwes)
            kw_hit = any(_matches_keyword(vuln_title, kw) for kw in finding_kws)
            if not (cwe_hit or kw_hit):
                continue
            selected_triage = all_triage_map
            active_cm_map = all_cm_map
        else:
            selected_triage = pertinent_triage_map
            active_cm_map = pertinent_cm_map

        excluded_families = cond.get("exclude_triage_families")
        if (
            isinstance(excluded_families, list)
            and effective_triage_family
            and effective_triage_family in excluded_families
        ):
            continue

        bm_cond = cond.get("base_metric")
        if isinstance(bm_cond, dict):
            m_key = bm_cond.get("metric")
            allowed_vals = bm_cond.get("values") or []
            source = bm_cond.get("source", "base")
            if source == "phase1_effective":
                actual_val = (phase1_state or {}).get(f"M{m_key}") or (base_metrics or {}).get(m_key)
            else:
                actual_val = (base_metrics or {}).get(m_key)
            if actual_val not in allowed_vals:
                continue
            if bm_cond.get("require_profile_modified") and m_key not in modified_base_metrics:
                continue

        matched_question_id = None
        matched_option_label = None
        triage_conds = cond.get("triage_answers_any")
        if isinstance(triage_conds, list) and triage_conds:
            for tc in triage_conds:
                if not isinstance(tc, dict):
                    continue
                q_id = tc.get("question_id")
                allowed_labels = tc.get("option_labels") or []
                if q_id in selected_triage and selected_triage[q_id] in allowed_labels:
                    matched_question_id = q_id
                    matched_option_label = selected_triage[q_id]
                    break
            if not matched_question_id:
                continue

        matched_cms = []
        cm_cond_ids = cond.get("countermeasure_ids_any")
        if isinstance(cm_cond_ids, list) and cm_cond_ids:
            matched_cms = [active_cm_map[cid] for cid in cm_cond_ids if cid in active_cm_map]
            if not matched_cms:
                continue

        reduces_risk_warning = bool(rule.get("reduces_risk_warning", False))
        if is_finding_rule and reduces_risk_warning:
            cm_can_reduce = any(
                cm["id"] in pertinent_cm_map and cm.get("type") != "Detective"
                for cm in matched_cms
            )
            triage_can_reduce = bool(matched_question_id and matched_question_id in pertinent_triage_map)
            if not (cm_can_reduce or triage_can_reduce):
                reduces_risk_warning = False

        cm_names_str = ", ".join(cm.get("name", cm["id"]) for cm in matched_cms)
        cm_ids_str = ", ".join(cm["id"] for cm in matched_cms)

        def _render_template(raw_text):
            return (
                str(raw_text or "")
                .replace("{cms}", cm_names_str)
                .replace("{cm_ids}", cm_ids_str)
            )

        message = _render_template(rule.get("message", ""))
        avit_summary = _render_template(rule.get("avit_summary", ""))
        audit_detail = _render_template(rule.get("audit_detail", ""))

        warnings.append({
            "id": rule.get("id", ""),
            "scope": scope,
            "tabs": list(rule.get("tabs", [])),
            "severity": rule.get("severity", "medium"),
            "reduces_risk_warning": reduces_risk_warning,
            "target_tab": rule.get("target_tab", 1),
            "target_metric": rule.get("target_metric"),
            "question_id": matched_question_id or rule.get("question_id"),
            "option_label": matched_option_label,
            "countermeasure_ids": [cm["id"] for cm in matched_cms],
            "countermeasure_names": [cm.get("name", cm["id"]) for cm in matched_cms],
            "title": rule.get("title", ""),
            "message": message,
            "avit_summary": avit_summary,
            "audit_detail": audit_detail,
        })

    return warnings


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
    except Exception as exc:
        logger.warning("Invalid CVSS3 vector rejected (%r): %s", vector_str, exc)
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


def normalize_fastweb_submetric_key(text):
    """Normalize a Fastweb CVSS submetric lookup key (mojibake, dashes, slashes, and whitespace)."""
    if not isinstance(text, str):
        return ""
    cleaned = text.strip()
    if not cleaned or len(cleaned) > 256:
        return ""
    val = canonicalize_lookup_key(cleaned)
    if not val:
        return ""
    val = re.sub(r"\s*-\s*", "-", val)
    val = re.sub(r"\s*/\s*", "/", val)
    return re.sub(r"\s+", " ", val).strip()


def _get_fastweb_submetrics_for_metric(metric_key, submetrics_data=None):
    """Return only primary Fastweb submetrics for a base metric (never reference_examples)."""
    if not isinstance(metric_key, str):
        return []
    m_key = metric_key.strip().upper()
    if m_key not in REQUIRED_BASE_METRICS:
        return []

    data = submetrics_data if isinstance(submetrics_data, dict) else load_cvss_submetrics()
    metrics_map = data.get("metrics")
    if isinstance(metrics_map, dict):
        m_entry = metrics_map.get(m_key)
        values_map = m_entry.get("values") if isinstance(m_entry, dict) else None
        if isinstance(values_map, dict):
            results = []
            for val_entry in values_map.values():
                if not isinstance(val_entry, dict):
                    continue
                subs = val_entry.get("submetrics")
                if not isinstance(subs, list):
                    continue
                for sm in subs:
                    if isinstance(sm, dict):
                        results.append(sm)
            return results

    flat = data.get("flat_submetrics")
    if isinstance(flat, list):
        return [sm for sm in flat if isinstance(sm, dict) and sm.get("metric") == m_key]
    return []


def get_default_fastweb_submetric(metric, cvss_value, submetrics_data=None):
    """Return a deep copy of the default Fastweb submetric for (metric, cvss_value), or None."""
    if not isinstance(metric, str) or not isinstance(cvss_value, str):
        return None
    m_key = metric.strip().upper()
    v_key = cvss_value.strip().upper()
    if not m_key or not v_key or m_key not in REQUIRED_BASE_METRICS:
        return None

    candidates = [
        sm
        for sm in _get_fastweb_submetrics_for_metric(m_key, submetrics_data)
        if sm.get("cvss_value") == v_key
    ]
    if not candidates:
        return None

    for sm in candidates:
        if sm.get("is_default_for_cvss_value") is True:
            return copy.deepcopy(sm)
    return copy.deepcopy(candidates[0])


def resolve_fastweb_submetric(metric, raw_label, submetrics_data=None):
    """
    Resolve a Fastweb submetric exclusively among the primary Fastweb entries of `metric`
    (never matching `reference_examples`) across 4 sequential passes:
    1. Exact match on `servicenow_label`
    2. Exact match on `label` or `id`
    3. Exact match on `servicenow_aliases`
    4. Normalized match via `normalize_fastweb_submetric_key` on `servicenow_label`, `label`, and `servicenow_aliases`
    """
    if not isinstance(metric, str) or not isinstance(raw_label, str):
        return None
    m_key = metric.strip().upper()
    cleaned = raw_label.strip()
    if not m_key or not cleaned or len(cleaned) > 256 or m_key not in REQUIRED_BASE_METRICS:
        return None

    candidates = _get_fastweb_submetrics_for_metric(m_key, submetrics_data)
    if not candidates:
        return None

    # Pass 1: exact match on servicenow_label
    for sm in candidates:
        sn_label = sm.get("servicenow_label")
        if isinstance(sn_label, str) and sn_label.strip() == cleaned:
            return copy.deepcopy(sm)

    # Pass 2: exact match on label or id
    for sm in candidates:
        lbl = sm.get("label")
        sm_id = sm.get("id")
        if (isinstance(lbl, str) and lbl.strip() == cleaned) or (
            isinstance(sm_id, str) and sm_id.strip() == cleaned
        ):
            return copy.deepcopy(sm)

    # Pass 3: exact match on servicenow_aliases
    for sm in candidates:
        aliases = sm.get("servicenow_aliases")
        if isinstance(aliases, (list, tuple)):
            for alias in aliases:
                if isinstance(alias, str) and alias.strip() == cleaned:
                    return copy.deepcopy(sm)

    # Pass 4: normalized match on servicenow_label, label, and servicenow_aliases
    norm_query = normalize_fastweb_submetric_key(cleaned)
    if norm_query:
        for sm in candidates:
            aliases = sm.get("servicenow_aliases")
            alias_list = aliases if isinstance(aliases, (list, tuple)) else ()
            for cand in (sm.get("servicenow_label"), sm.get("label"), *alias_list):
                if isinstance(cand, str) and cand:
                    if normalize_fastweb_submetric_key(cand) == norm_query:
                        return copy.deepcopy(sm)

    return None


def resolve_fastweb_cvss_profile(raw_labels_by_metric, fallback_vector_str=None, submetrics_data=None):
    """
    Resolve a dict of `{metric: raw_label}` across all 8 Base CVSS v3.1 metrics,
    optionally filling omitted/unresolvable metrics from a valid `fallback_vector_str`.
    """
    data = submetrics_data if isinstance(submetrics_data, dict) else load_cvss_submetrics()

    normalized_inputs = {}
    if isinstance(raw_labels_by_metric, dict):
        for k, v in raw_labels_by_metric.items():
            if isinstance(k, str):
                mk = k.strip().upper()
                if mk in REQUIRED_BASE_METRICS:
                    normalized_inputs[mk] = v

    fallback_metrics = (
        parse_vector_to_dict(fallback_vector_str)
        if is_valid_cvss3_vector(fallback_vector_str)
        else {}
    )

    base_metrics = {}
    selected_submetric_ids = {}
    servicenow_labels = {}
    resolved_submetrics = {}
    resolution_sources = {}
    unresolved_metrics = []

    for metric in REQUIRED_BASE_METRICS:
        raw_val = normalized_inputs.get(metric)
        has_explicit_input = raw_val is not None and (
            not isinstance(raw_val, str) or bool(raw_val.strip())
        )

        if has_explicit_input:
            resolved = (
                resolve_fastweb_submetric(metric, raw_val, submetrics_data=data)
                if isinstance(raw_val, str)
                else None
            )
            if resolved is not None:
                base_metrics[metric] = resolved["cvss_value"]
                selected_submetric_ids[metric] = resolved["id"]
                servicenow_labels[metric] = resolved["servicenow_label"]
                resolved_submetrics[metric] = resolved
                resolution_sources[metric] = "label"
                continue

            unresolved_metrics.append(metric)

        fb_cvss_val = fallback_metrics.get(metric)
        fb_resolved = (
            get_default_fastweb_submetric(metric, fb_cvss_val, submetrics_data=data)
            if fb_cvss_val
            else None
        )
        if fb_resolved is not None:
            base_metrics[metric] = fb_resolved["cvss_value"]
            selected_submetric_ids[metric] = fb_resolved["id"]
            servicenow_labels[metric] = fb_resolved["servicenow_label"]
            resolved_submetrics[metric] = fb_resolved
            resolution_sources[metric] = "fallback_vector"
        else:
            if metric not in unresolved_metrics:
                unresolved_metrics.append(metric)
            resolution_sources[metric] = "unresolved"

    is_complete = all(m in base_metrics for m in REQUIRED_BASE_METRICS)
    cvss_vector = (
        "CVSS:3.1/" + "/".join(f"{m}:{base_metrics[m]}" for m in REQUIRED_BASE_METRICS)
        if is_complete
        else None
    )
    if cvss_vector is not None and not is_valid_cvss3_vector(cvss_vector):
        is_complete = False
        cvss_vector = None

    return {
        "is_complete": is_complete,
        "has_unresolved": len(unresolved_metrics) > 0,
        "cvss_vector": cvss_vector,
        "base_metrics": base_metrics,
        "selected_submetric_ids": selected_submetric_ids,
        "servicenow_labels": servicenow_labels,
        "resolved_submetrics": resolved_submetrics,
        "resolution_sources": resolution_sources,
        "unresolved_metrics": unresolved_metrics,
    }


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


def _metric_rank(rank_key, value):
    return METRIC_MITIGATION_RANK.get(rank_key, {}).get(value)


def _is_strictly_stronger(rank_key, candidate_val, current_val):
    cand_rank = _metric_rank(rank_key, candidate_val)
    curr_rank = _metric_rank(rank_key, current_val)
    if cand_rank is None or curr_rank is None:
        return False
    return cand_rank > curr_rank


def _is_strictly_more_severe(rank_key, candidate_val, current_val):
    cand_rank = _metric_rank(rank_key, candidate_val)
    curr_rank = _metric_rank(rank_key, current_val)
    if cand_rank is None or curr_rank is None:
        return False
    return cand_rank < curr_rank


def _extract_base_metric_dimensions(env_keys):
    """Map environmental keys onto ordered unique Base metric dimensions plus mod/req sets."""
    mod_bases = set()
    req_bases = set()
    for raw_key in env_keys or ():
        if not isinstance(raw_key, str):
            continue
        k = raw_key.strip().upper()
        if k in MODIFIED_TO_BASE:
            mod_bases.add(MODIFIED_TO_BASE[k])
        elif k in REQUIREMENT_TO_BASE:
            req_bases.add(REQUIREMENT_TO_BASE[k])
        elif k in REQUIRED_BASE_METRICS:
            mod_bases.add(k)
    involved = mod_bases | req_bases
    ordered = [m for m in REQUIRED_BASE_METRICS if m in involved]
    return ordered, mod_bases, req_bases


def _join_italian_conjunction(items):
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} e {items[1]}"
    return f"{', '.join(items[:-1])} e {items[-1]}"


def format_affected_base_metrics(env_keys):
    """Format environmental keys as human-readable Base Score metric names with Italian conjunctions."""
    ordered, mod_bases, req_bases = _extract_base_metric_dimensions(env_keys)
    total = len(ordered)
    phrases = []
    for base_k in ordered:
        plain_name = BASE_METRIC_PLAIN_NAMES[base_k]
        if base_k in REQUIREMENT_PLAIN_ASPECT:
            aspect = REQUIREMENT_PLAIN_ASPECT[base_k]
            has_mod = base_k in mod_bases
            has_req = base_k in req_bases
            if has_mod and not has_req:
                phrases.append(plain_name)
            elif has_mod and has_req:
                if total == 1:
                    phrases.append(f"{plain_name} e {aspect}")
                else:
                    phrases.append(f"{plain_name} (inclusa {aspect})")
            else:
                phrases.append(f"{plain_name} ({aspect})")
        else:
            phrases.append(plain_name)
    return _join_italian_conjunction(phrases)


def _get_phase1_effective_impact(req_key, baseline_fn, aggravated_metrics=None, declared_mods=None):
    """Return the effective Phase 1 impact value ('N', 'L', 'H') for a CR/IR/AR requirement key."""
    mod_impact_key = REQUIREMENT_TO_MODIFIED.get(req_key)
    if not mod_impact_key:
        return None
    base_impact = baseline_fn(mod_impact_key) if callable(baseline_fn) else None
    if isinstance(aggravated_metrics, dict) and mod_impact_key in aggravated_metrics:
        return aggravated_metrics[mod_impact_key]
    if isinstance(declared_mods, dict) and mod_impact_key in declared_mods and base_impact is not None:
        cand_val = declared_mods[mod_impact_key]
        if _is_strictly_more_severe(ENV_TO_RANK_KEY[mod_impact_key], cand_val, base_impact):
            return cand_val
    return base_impact


def _get_phase2_effective_impact(req_key, phase1_state, phase2_state, declared_mods=None):
    """Return the effective Phase 2 impact value ('N', 'L', 'H') for a CR/IR/AR requirement key."""
    mod_impact_key = REQUIREMENT_TO_MODIFIED.get(req_key)
    if not mod_impact_key:
        return None
    base_impact_key = REQUIREMENT_TO_BASE[req_key]
    p1 = phase1_state if isinstance(phase1_state, dict) else {}
    p2 = phase2_state if isinstance(phase2_state, dict) else {}
    if mod_impact_key in p2:
        return p2[mod_impact_key]
    if base_impact_key in p2:
        return p2[base_impact_key]
    p1_impact = p1.get(mod_impact_key, p1.get(base_impact_key))
    if isinstance(declared_mods, dict) and mod_impact_key in declared_mods and p1_impact is not None:
        cand_val = declared_mods[mod_impact_key]
        if _is_strictly_stronger(ENV_TO_RANK_KEY[mod_impact_key], cand_val, p1_impact):
            return cand_val
    return p1_impact


def _evaluate_mitigation_keys(declared_mods, phase1_state, phase2_state):
    """Classify declared mitigation environmental keys into (effective, superseded, already_covered)."""
    eff_keys = []
    sup_keys = []
    cov_keys = []
    if not isinstance(declared_mods, dict):
        return eff_keys, sup_keys, cov_keys
    p1 = phase1_state if isinstance(phase1_state, dict) else {}
    p2 = phase2_state if isinstance(phase2_state, dict) else {}
    for mod_key, target_val in declared_mods.items():
        rank_key = ENV_TO_RANK_KEY.get(mod_key)
        ref_val = p1.get(mod_key)
        if not rank_key or ref_val is None:
            continue
        if (
            mod_key in REQUIREMENT_TO_MODIFIED
            and _get_phase2_effective_impact(mod_key, p1, p2, declared_mods) == "N"
        ):
            cov_keys.append(mod_key)
            continue
        if _is_strictly_stronger(rank_key, target_val, ref_val):
            winning_val = p2.get(mod_key, target_val)
            if winning_val == target_val:
                eff_keys.append(mod_key)
            else:
                sup_keys.append(mod_key)
        else:
            cov_keys.append(mod_key)
    return eff_keys, sup_keys, cov_keys


def _evaluate_aggravation_keys(declared_mods, baseline_fn, aggravated_metrics):
    """Classify declared aggravation environmental keys into (effective, superseded, already_covered)."""
    eff_keys = []
    sup_keys = []
    cov_keys = []
    if not isinstance(declared_mods, dict) or not callable(baseline_fn):
        return eff_keys, sup_keys, cov_keys
    agg_map = aggravated_metrics if isinstance(aggravated_metrics, dict) else {}
    for mod_key, target_val in declared_mods.items():
        rank_key = ENV_TO_RANK_KEY.get(mod_key)
        base_val = baseline_fn(mod_key)
        if not rank_key or base_val is None:
            continue
        if (
            mod_key in REQUIREMENT_TO_MODIFIED
            and _get_phase1_effective_impact(mod_key, baseline_fn, aggravated_metrics, declared_mods) == "N"
        ):
            cov_keys.append(mod_key)
            continue
        if _is_strictly_more_severe(rank_key, target_val, base_val):
            winning_agg = agg_map.get(mod_key, target_val)
            if winning_agg == target_val:
                eff_keys.append(mod_key)
            else:
                sup_keys.append(mod_key)
        else:
            cov_keys.append(mod_key)
    return eff_keys, sup_keys, cov_keys


def build_plain_context_effect(
    *,
    kind="countermeasure",
    cm_type=None,
    posture=None,
    modified_metrics=None,
    linked_countermeasures=None,
    cm_map=None,
    is_runtime=False,
    effective_keys=None,
    superseded_keys=None,
    already_covered_keys=None,
    active_cm_ids=None,
    phase1_state=None,
    phase2_state=None,
    baseline_fn=None,
    aggravated_metrics=None,
):
    """
    Single Source of Truth helper producing the 4 plain-language context descriptor fields:
    - plain_effect: str
    - context_direction: str
    - effect_status: str
    - affected_base_metrics: list[str]
    """
    mods = modified_metrics if isinstance(modified_metrics, dict) else {}
    linked_cms = [
        cid
        for cid in (linked_countermeasures or ())
        if isinstance(cid, str) and cid
    ]
    resolved_cm_map = cm_map if isinstance(cm_map, dict) else {}

    if kind == "countermeasure":
        if cm_type == "Detective":
            return {
                "plain_effect": (
                    "Controllo di rilevamento → riduce i tempi di scoperta (MTTD), "
                    "punteggio CVSS invariato"
                ),
                "context_direction": "detective",
                "effect_status": "operational_only",
                "affected_base_metrics": [],
            }
        if not mods:
            return {
                "plain_effect": "Mitiga il contesto operativo → punteggio CVSS invariato",
                "context_direction": "mitigating_operational",
                "effect_status": "operational_only",
                "affected_base_metrics": [],
            }
        if not is_runtime:
            ordered_bases, _, _ = _extract_base_metric_dimensions(mods.keys())
            phrases = format_affected_base_metrics(mods.keys())
            return {
                "plain_effect": f"Mitiga il contesto → incide su: {phrases}",
                "context_direction": "mitigating",
                "effect_status": "effective",
                "affected_base_metrics": ordered_bases,
            }

        eff_k, sup_k, cov_k = effective_keys, superseded_keys, already_covered_keys
        if eff_k is None and sup_k is None and cov_k is None and isinstance(phase1_state, dict):
            eff_k, sup_k, cov_k = _evaluate_mitigation_keys(mods, phase1_state, phase2_state)
        eff_k = list(eff_k or ())
        sup_k = list(sup_k or ())
        cov_k = list(cov_k or ())

        if eff_k:
            ordered_bases, _, _ = _extract_base_metric_dimensions(eff_k)
            phrases = format_affected_base_metrics(eff_k)
            return {
                "plain_effect": f"Mitiga il contesto → incide su: {phrases}",
                "context_direction": "mitigating",
                "effect_status": "effective",
                "affected_base_metrics": ordered_bases,
            }
        if sup_k:
            ordered_bases, _, _ = _extract_base_metric_dimensions(sup_k)
            phrases = format_affected_base_metrics(sup_k)
            return {
                "plain_effect": (
                    f"Mitigazione già coperta da un controllo attivo più restrittivo su: {phrases}"
                ),
                "context_direction": "mitigating",
                "effect_status": "superseded",
                "affected_base_metrics": ordered_bases,
            }
        used_keys = cov_k or list(mods.keys())
        ordered_bases, _, _ = _extract_base_metric_dimensions(used_keys)
        phrases = format_affected_base_metrics(used_keys)
        return {
            "plain_effect": f"Controllo attivo → già riflesso nella profilazione base su: {phrases}",
            "context_direction": "no_op",
            "effect_status": "already_covered",
            "affected_base_metrics": ordered_bases,
        }

    # kind == "triage_option"
    if posture == "Neutro":
        return {
            "plain_effect": "Contesto neutro → conferma il profilo base senza variazioni",
            "context_direction": "neutral",
            "effect_status": "neutral",
            "affected_base_metrics": [],
        }

    if posture == "Aggravante":
        if not mods:
            return {
                "plain_effect": (
                    "Aggrava il contesto operativo → ritarda il rilevamento (MTTD), "
                    "punteggio CVSS invariato"
                ),
                "context_direction": "aggravating_operational",
                "effect_status": "operational_only",
                "affected_base_metrics": [],
            }
        if not is_runtime:
            ordered_bases, _, _ = _extract_base_metric_dimensions(mods.keys())
            phrases = format_affected_base_metrics(mods.keys())
            return {
                "plain_effect": f"Aggrava il contesto → incide su: {phrases}",
                "context_direction": "aggravating",
                "effect_status": "effective",
                "affected_base_metrics": ordered_bases,
            }

        eff_k, sup_k, cov_k = effective_keys, superseded_keys, already_covered_keys
        if eff_k is None and sup_k is None and cov_k is None and callable(baseline_fn):
            eff_k, sup_k, cov_k = _evaluate_aggravation_keys(mods, baseline_fn, aggravated_metrics)
        eff_k = list(eff_k or ())
        sup_k = list(sup_k or ())
        cov_k = list(cov_k or ())

        if eff_k:
            ordered_bases, _, _ = _extract_base_metric_dimensions(eff_k)
            phrases = format_affected_base_metrics(eff_k)
            return {
                "plain_effect": f"Aggrava il contesto → incide su: {phrases}",
                "context_direction": "aggravating",
                "effect_status": "effective",
                "affected_base_metrics": ordered_bases,
            }
        if sup_k:
            ordered_bases, _, _ = _extract_base_metric_dimensions(sup_k)
            phrases = format_affected_base_metrics(sup_k)
            return {
                "plain_effect": f"Aggravante già coperto da un fattore più severo su: {phrases}",
                "context_direction": "aggravating",
                "effect_status": "superseded",
                "affected_base_metrics": ordered_bases,
            }
        used_keys = cov_k or list(mods.keys())
        ordered_bases, _, _ = _extract_base_metric_dimensions(used_keys)
        phrases = format_affected_base_metrics(used_keys)
        return {
            "plain_effect": f"Già riflesso nella profilazione base su: {phrases}",
            "context_direction": "no_op",
            "effect_status": "already_covered",
            "affected_base_metrics": ordered_bases,
        }

    # posture == "Mitigante"
    if linked_cms:
        if not is_runtime:
            preventive_keys = []
            has_detective = False
            for cid in linked_cms:
                cm_obj = resolved_cm_map.get(cid)
                if not isinstance(cm_obj, dict):
                    continue
                if cm_obj.get("type") == "Detective":
                    has_detective = True
                else:
                    cm_mods = (cm_obj.get("cvss_impact") or {}).get("modified_metrics")
                    if isinstance(cm_mods, dict):
                        preventive_keys.extend(cm_mods.keys())
            if preventive_keys:
                ordered_bases, _, _ = _extract_base_metric_dimensions(preventive_keys)
                phrases = format_affected_base_metrics(preventive_keys)
                return {
                    "plain_effect": f"Mitiga il contesto → incide su: {phrases}",
                    "context_direction": "mitigating",
                    "effect_status": "effective",
                    "affected_base_metrics": ordered_bases,
                }
            if has_detective:
                return {
                    "plain_effect": (
                        "Controllo di rilevamento → riduce i tempi di scoperta (MTTD), "
                        "punteggio CVSS invariato"
                    ),
                    "context_direction": "detective",
                    "effect_status": "operational_only",
                    "affected_base_metrics": [],
                }
            return {
                "plain_effect": "Mitiga il contesto operativo → punteggio CVSS invariato",
                "context_direction": "mitigating_operational",
                "effect_status": "operational_only",
                "affected_base_metrics": [],
            }

        active_set = set(active_cm_ids or ())
        active_linked_ids = [cid for cid in linked_cms if cid in active_set]
        if not active_linked_ids:
            return {
                "plain_effect": (
                    "Controllo collegato non attivo in 3. Contromisure Pertinenti → "
                    "nessuna variazione applicata"
                ),
                "context_direction": "no_op",
                "effect_status": "linked_inactive",
                "affected_base_metrics": [],
            }

        active_preventive_cms = []
        has_active_detective = False
        for cid in active_linked_ids:
            cm_obj = resolved_cm_map.get(cid)
            if not isinstance(cm_obj, dict):
                continue
            if cm_obj.get("type") == "Detective":
                has_active_detective = True
            else:
                active_preventive_cms.append(cm_obj)

        if active_preventive_cms:
            all_eff = []
            all_sup = []
            all_cov = []
            all_declared = []
            for cm_obj in active_preventive_cms:
                cm_mods = (cm_obj.get("cvss_impact") or {}).get("modified_metrics")
                if not isinstance(cm_mods, dict):
                    continue
                all_declared.extend(cm_mods.keys())
                c_eff, c_sup, c_cov = _evaluate_mitigation_keys(cm_mods, phase1_state, phase2_state)
                all_eff.extend(c_eff)
                all_sup.extend(c_sup)
                all_cov.extend(c_cov)

            if all_eff:
                ordered_bases, _, _ = _extract_base_metric_dimensions(all_eff)
                phrases = format_affected_base_metrics(all_eff)
                return {
                    "plain_effect": (
                        f"Mitiga il contesto (controllo collegato attivo) → incide su: {phrases}"
                    ),
                    "context_direction": "mitigating",
                    "effect_status": "effective",
                    "affected_base_metrics": ordered_bases,
                }
            if all_sup:
                ordered_bases, _, _ = _extract_base_metric_dimensions(all_sup)
                phrases = format_affected_base_metrics(all_sup)
                return {
                    "plain_effect": (
                        f"Mitigazione già coperta da un controllo attivo più restrittivo su: {phrases}"
                    ),
                    "context_direction": "mitigating",
                    "effect_status": "superseded",
                    "affected_base_metrics": ordered_bases,
                }
            used_keys = all_cov or all_declared
            ordered_bases, _, _ = _extract_base_metric_dimensions(used_keys)
            phrases = format_affected_base_metrics(used_keys)
            return {
                "plain_effect": (
                    f"Controllo collegato attivo → già riflesso nella profilazione base su: {phrases}"
                ),
                "context_direction": "no_op",
                "effect_status": "already_covered",
                "affected_base_metrics": ordered_bases,
            }

        if has_active_detective:
            return {
                "plain_effect": (
                    "Controllo di rilevamento attivo → riduce i tempi di scoperta (MTTD), "
                    "punteggio CVSS invariato"
                ),
                "context_direction": "detective",
                "effect_status": "operational_only",
                "affected_base_metrics": [],
            }

        return {
            "plain_effect": "Mitiga il contesto operativo → punteggio CVSS invariato",
            "context_direction": "mitigating_operational",
            "effect_status": "operational_only",
            "affected_base_metrics": [],
        }

    if not mods:
        return {
            "plain_effect": "Mitiga il contesto operativo → punteggio CVSS invariato",
            "context_direction": "mitigating_operational",
            "effect_status": "operational_only",
            "affected_base_metrics": [],
        }

    if not is_runtime:
        ordered_bases, _, _ = _extract_base_metric_dimensions(mods.keys())
        phrases = format_affected_base_metrics(mods.keys())
        return {
            "plain_effect": f"Mitiga il contesto → incide su: {phrases}",
            "context_direction": "mitigating",
            "effect_status": "effective",
            "affected_base_metrics": ordered_bases,
        }

    eff_k, sup_k, cov_k = effective_keys, superseded_keys, already_covered_keys
    if eff_k is None and sup_k is None and cov_k is None and isinstance(phase1_state, dict):
        eff_k, sup_k, cov_k = _evaluate_mitigation_keys(mods, phase1_state, phase2_state)
    eff_k = list(eff_k or ())
    sup_k = list(sup_k or ())
    cov_k = list(cov_k or ())

    if eff_k:
        ordered_bases, _, _ = _extract_base_metric_dimensions(eff_k)
        phrases = format_affected_base_metrics(eff_k)
        return {
            "plain_effect": f"Mitiga il contesto → incide su: {phrases}",
            "context_direction": "mitigating",
            "effect_status": "effective",
            "affected_base_metrics": ordered_bases,
        }
    if sup_k:
        ordered_bases, _, _ = _extract_base_metric_dimensions(sup_k)
        phrases = format_affected_base_metrics(sup_k)
        return {
            "plain_effect": (
                f"Mitigazione già coperta da un controllo attivo più restrittivo su: {phrases}"
            ),
            "context_direction": "mitigating",
            "effect_status": "superseded",
            "affected_base_metrics": ordered_bases,
        }
    used_keys = cov_k or list(mods.keys())
    ordered_bases, _, _ = _extract_base_metric_dimensions(used_keys)
    phrases = format_affected_base_metrics(used_keys)
    return {
        "plain_effect": f"Già riflesso nella profilazione base su: {phrases}",
        "context_direction": "no_op",
        "effect_status": "already_covered",
        "affected_base_metrics": ordered_bases,
    }


def enrich_countermeasures_for_api(cms, cm_map=None):
    """Return a deep-copied countermeasures list enriched with plain-language context descriptors."""
    if not isinstance(cms, list):
        return []
    cloned = copy.deepcopy(cms)
    effective_cm_map = (
        cm_map
        if isinstance(cm_map, dict)
        else {c["id"]: c for c in cloned if isinstance(c, dict) and c.get("id")}
    )
    for cm in cloned:
        if not isinstance(cm, dict):
            continue
        mods = (cm.get("cvss_impact") or {}).get("modified_metrics")
        plain_ctx = build_plain_context_effect(
            kind="countermeasure",
            cm_type=cm.get("type", "Preventive"),
            modified_metrics=mods if isinstance(mods, dict) else {},
            cm_map=effective_cm_map,
            is_runtime=False,
        )
        cm.update(plain_ctx)
    return cloned


def enrich_triage_questions_for_api(tech_questions, cm_map=None):
    """Return a deep-copied technical triage questions payload enriched with plain-language option descriptors."""
    if not isinstance(tech_questions, dict):
        return {}
    cloned = copy.deepcopy(tech_questions)
    effective_cm_map = cm_map if isinstance(cm_map, dict) else load_countermeasures_map()
    families = cloned.get("families")
    if not isinstance(families, dict):
        return cloned
    for fam in families.values():
        if not isinstance(fam, dict):
            continue
        questions = fam.get("questions")
        if not isinstance(questions, list):
            continue
        for q in questions:
            if not isinstance(q, dict):
                continue
            options = q.get("options")
            if not isinstance(options, list):
                continue
            for opt in options:
                if not isinstance(opt, dict):
                    continue
                tci = opt.get("triage_cvss_impact") or {}
                mods = (
                    tci.get("modified_metrics")
                    if isinstance(tci.get("modified_metrics"), dict)
                    else {}
                )
                linked = [
                    cid
                    for cid in (opt.get("linked_countermeasures") or [])
                    if isinstance(cid, str) and cid
                ]
                plain_ctx = build_plain_context_effect(
                    kind="triage_option",
                    posture=opt.get("posture", "Neutro"),
                    modified_metrics=mods,
                    linked_countermeasures=linked,
                    cm_map=effective_cm_map,
                    is_runtime=False,
                )
                opt.update(plain_ctx)
    return cloned


def _resolve_triage_answers(technical_answers, tq_map):
    """
    Server-side anti-tampering resolution of technical_answers.
    Only question IDs and option labels are read from client input; posture,
    linked countermeasures, and CVSS modifiers are always resolved from tq_map.
    """
    if not isinstance(technical_answers, dict) or not tq_map:
        return []

    resolved = []
    for q_id, raw_ans in technical_answers.items():
        if not isinstance(q_id, str):
            continue
        q_meta = tq_map.get(q_id)
        if not q_meta:
            continue

        if isinstance(raw_ans, dict):
            label = raw_ans.get("label")
        elif isinstance(raw_ans, str):
            label = raw_ans
        else:
            label = None

        if not isinstance(label, str):
            continue
        cleaned_label = label.strip()
        if not cleaned_label:
            continue

        opt_meta = q_meta.get("options_by_label", {}).get(cleaned_label)
        if isinstance(opt_meta, dict):
            norm_q = {
                "id": q_meta.get("id") or q_id,
                "family": q_meta.get("family"),
                "title": q_meta.get("title") or q_id,
                "order": q_meta.get("order", 0),
            }
            norm_opt = {
                **opt_meta,
                "label": opt_meta.get("label") or cleaned_label,
            }
            resolved.append((norm_q, norm_opt))

    resolved.sort(key=lambda pair: (pair[0].get("order", 0), pair[0]["id"]))
    return resolved


def _build_applied_mitigations(resolved_cms, phase1_state, phase2_state):
    """Produce transparent justifications for each active countermeasure evaluated against phase1_state."""
    applied_mitigations = []
    for cm in resolved_cms:
        cm_id = cm["id"]
        cm_type = cm.get("type", "Preventive")
        cvss_impact = cm.get("cvss_impact") or {}
        declared_mods = cvss_impact.get("modified_metrics") or {}
        justification = cvss_impact.get("justification") or cm.get("description", "")

        eff_keys = []
        sup_keys = []
        cov_keys = []

        if cm_type == "Detective" or not isinstance(declared_mods, dict) or not declared_mods:
            effect = "Controllo Detective (0.0 variazione CVSS)"
        else:
            effective_changes = []
            superseded_changes = []
            no_op_changes = []

            for mod_key, target_val in declared_mods.items():
                rank_key = ENV_TO_RANK_KEY.get(mod_key)
                if not rank_key:
                    continue
                ref_val = phase1_state.get(mod_key)
                if ref_val is None:
                    continue

                if (
                    mod_key in REQUIREMENT_TO_MODIFIED
                    and _get_phase2_effective_impact(
                        mod_key, phase1_state, phase2_state, declared_mods
                    )
                    == "N"
                ):
                    impact_base = REQUIREMENT_TO_BASE[mod_key]
                    no_op_changes.append(f"{mod_key} invariato ({impact_base}=N)")
                    cov_keys.append(mod_key)
                    continue

                if _is_strictly_stronger(rank_key, target_val, ref_val):
                    winning_val = phase2_state.get(mod_key, target_val)
                    if winning_val == target_val:
                        effective_changes.append(f"{mod_key}: {ref_val} → {target_val}")
                        eff_keys.append(mod_key)
                    else:
                        superseded_changes.append(
                            f"{mod_key}: {target_val} (coperto da mitigazione più forte {winning_val})"
                        )
                        sup_keys.append(mod_key)
                else:
                    label_key = MODIFIED_TO_BASE.get(mod_key, mod_key)
                    no_op_changes.append(f"{mod_key} invariato ({label_key}={ref_val})")
                    cov_keys.append(mod_key)

            if effective_changes:
                effect = ", ".join(effective_changes)
            elif superseded_changes:
                effect = ", ".join(superseded_changes)
            else:
                effect = "Controllo attivo (nessuna ulteriore riduzione CVSS su questo vettore)"

        plain_ctx = build_plain_context_effect(
            kind="countermeasure",
            cm_type=cm_type,
            modified_metrics=declared_mods if isinstance(declared_mods, dict) else {},
            is_runtime=True,
            effective_keys=eff_keys,
            superseded_keys=sup_keys,
            already_covered_keys=cov_keys,
            phase1_state=phase1_state,
            phase2_state=phase2_state,
        )

        applied_mitigations.append({
            "countermeasure": cm_id,
            "name": cm.get("name", cm_id),
            "type": cm_type,
            "effect": effect,
            "justification": justification,
            **plain_ctx,
        })
    return applied_mitigations


def _build_applied_triage_factors(
    resolved_triage,
    baseline_fn,
    aggravated_metrics,
    phase1_state,
    phase2_state,
    active_cm_ids,
    cm_map=None,
    cm_pertinence_map=None,
):
    """Produce deterministic effect & justification descriptors for all resolved triage answers."""
    effective_cm_map = cm_map if isinstance(cm_map, dict) else load_countermeasures_map()
    applied_factors = []
    for q_meta, opt_meta in resolved_triage:
        posture = opt_meta.get("posture", "Neutro")
        linked_cms = [
            cid
            for cid in (opt_meta.get("linked_countermeasures") or [])
            if isinstance(cid, str) and cid
        ]
        tci = opt_meta.get("triage_cvss_impact") or {}
        declared_mods = tci.get("modified_metrics") if isinstance(tci.get("modified_metrics"), dict) else {}
        justification = tci.get("justification") or opt_meta.get("details", "")

        eff_keys = []
        sup_keys = []
        cov_keys = []

        if posture == "Neutro":
            effect = "Postura neutra (0.0 variazione CVSS)"
        elif posture == "Aggravante":
            if not declared_mods:
                effect = "Aggravante operativo / MTTD (0.0 variazione CVSS)"
            else:
                effective_changes = []
                superseded_changes = []
                already_reflected = []
                for mod_key, target_val in declared_mods.items():
                    rank_key = ENV_TO_RANK_KEY.get(mod_key)
                    base_val = baseline_fn(mod_key)
                    if not rank_key or base_val is None:
                        continue
                    if (
                        mod_key in REQUIREMENT_TO_MODIFIED
                        and _get_phase1_effective_impact(
                            mod_key, baseline_fn, aggravated_metrics, declared_mods
                        )
                        == "N"
                    ):
                        impact_base = REQUIREMENT_TO_BASE[mod_key]
                        already_reflected.append(f"{impact_base}=N")
                        cov_keys.append(mod_key)
                        continue
                    if _is_strictly_more_severe(rank_key, target_val, base_val):
                        winning_agg = aggravated_metrics.get(mod_key, target_val)
                        if winning_agg == target_val:
                            effective_changes.append(f"{mod_key}: {base_val} → {target_val}")
                            eff_keys.append(mod_key)
                        else:
                            superseded_changes.append(
                                f"{mod_key}: {target_val} (coperto da aggravante più severo {winning_agg})"
                            )
                            sup_keys.append(mod_key)
                    else:
                        label_key = MODIFIED_TO_BASE.get(mod_key, mod_key)
                        already_reflected.append(f"{label_key}={base_val}")
                        cov_keys.append(mod_key)

                if effective_changes:
                    effect = ", ".join(effective_changes)
                elif superseded_changes:
                    effect = ", ".join(superseded_changes)
                elif already_reflected:
                    effect = f"Già riflesso nel vettore base ({', '.join(already_reflected)})"
                else:
                    effect = "Già riflesso nel vettore base (0.0 variazione CVSS)"
        else:
            # posture == "Mitigante"
            if linked_cms:
                non_pertinent_linked = [
                    cid
                    for cid in linked_cms
                    if isinstance(cm_pertinence_map, dict)
                    and cid in cm_pertinence_map
                    and not cm_pertinence_map[cid].get("is_pertinent", True)
                ]
                pertinent_linked = [cid for cid in linked_cms if cid not in non_pertinent_linked]
                active_linked = [cid for cid in pertinent_linked if cid in active_cm_ids]
                inactive_linked = [cid for cid in pertinent_linked if cid not in active_cm_ids]
                if non_pertinent_linked and not pertinent_linked:
                    effect = (
                        f"Controllo collegato non pertinente per questa vulnerabilità "
                        f"({', '.join(non_pertinent_linked)}: 0.0 variazione CVSS)"
                    )
                elif active_linked and not inactive_linked and not non_pertinent_linked:
                    effect = f"Controllo collegato attivo ({', '.join(active_linked)})"
                elif not active_linked and not non_pertinent_linked:
                    effect = (
                        f"Controllo collegato non attivo ({', '.join(inactive_linked)} disattivato: "
                        f"0.0 variazione CVSS)"
                    )
                else:
                    parts_eff = []
                    if active_linked:
                        parts_eff.append(f"Controllo collegato attivo ({', '.join(active_linked)})")
                    if inactive_linked:
                        parts_eff.append(f"non attivo ({', '.join(inactive_linked)})")
                    if non_pertinent_linked:
                        parts_eff.append(f"non pertinente ({', '.join(non_pertinent_linked)})")
                    effect = "; ".join(parts_eff)
            elif not declared_mods:
                effect = "Mitigante operativo (0.0 variazione CVSS)"
            else:
                effective_changes = []
                superseded_changes = []
                no_op_changes = []
                for mod_key, target_val in declared_mods.items():
                    rank_key = ENV_TO_RANK_KEY.get(mod_key)
                    ref_val = phase1_state.get(mod_key)
                    if not rank_key or ref_val is None:
                        continue
                    if (
                        mod_key in REQUIREMENT_TO_MODIFIED
                        and _get_phase2_effective_impact(
                            mod_key, phase1_state, phase2_state, declared_mods
                        )
                        == "N"
                    ):
                        impact_base = REQUIREMENT_TO_BASE[mod_key]
                        no_op_changes.append(f"{impact_base}=N")
                        cov_keys.append(mod_key)
                        continue
                    if _is_strictly_stronger(rank_key, target_val, ref_val):
                        winning_val = phase2_state.get(mod_key, target_val)
                        if winning_val == target_val:
                            effective_changes.append(f"{mod_key}: {ref_val} → {target_val}")
                            eff_keys.append(mod_key)
                        else:
                            superseded_changes.append(
                                f"{mod_key}: {target_val} (coperto da mitigazione più forte {winning_val})"
                            )
                            sup_keys.append(mod_key)
                    else:
                        label_key = MODIFIED_TO_BASE.get(mod_key, mod_key)
                        no_op_changes.append(f"{label_key}={ref_val}")
                        cov_keys.append(mod_key)

                if effective_changes:
                    effect = ", ".join(effective_changes)
                elif superseded_changes:
                    effect = ", ".join(superseded_changes)
                elif no_op_changes:
                    effect = f"Nessuna ulteriore riduzione CVSS ({', '.join(no_op_changes)})"
                else:
                    effect = "Nessuna ulteriore riduzione CVSS su questo vettore"

        plain_ctx = build_plain_context_effect(
            kind="triage_option",
            posture=posture,
            modified_metrics=declared_mods,
            linked_countermeasures=linked_cms,
            cm_map=effective_cm_map,
            is_runtime=True,
            effective_keys=eff_keys,
            superseded_keys=sup_keys,
            already_covered_keys=cov_keys,
            active_cm_ids=active_cm_ids,
            phase1_state=phase1_state,
            phase2_state=phase2_state,
            baseline_fn=baseline_fn,
            aggravated_metrics=aggravated_metrics,
        )

        applied_factors.append({
            "question_id": q_meta["id"],
            "question_title": q_meta["title"],
            "answer_label": opt_meta["label"],
            "posture": posture,
            "effect": effect,
            "justification": justification,
            "linked_countermeasures": linked_cms,
            **plain_ctx,
        })
    return applied_factors


_ALLOWED_PRIORITY_CTX_KEYS = frozenset({
    "asset_type",
    "exposure",
    "exploitable",
    "acn_notification",
    "acn_derogation_approved",
    "chain_present",
    "override",
})
_ALLOWED_OVERRIDE_KEYS = frozenset({"level", "reason"})
_CONTROL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def load_priority_matrix():
    """Load the 6-level Priority / Risk SLA matrix (Req. 20) from backend/data, cached by mtime_ns."""
    global _PRIORITY_MATRIX_CACHE
    path = PRIORITY_MATRIX_FILE
    mtime_ns = path.stat().st_mtime_ns
    cached = _PRIORITY_MATRIX_CACHE
    if cached["path"] == path and cached["mtime_ns"] == mtime_ns and cached["data"] is not None:
        return cached["data"]
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    _PRIORITY_MATRIX_CACHE = {"path": path, "mtime_ns": mtime_ns, "data": data}
    return data


def _effective_metric(base_metrics, modified_metrics, key):
    mod = (modified_metrics or {}).get("M" + key)
    if mod and mod != "X":
        return mod
    return base_metrics.get(key)


def _resolve_level(matrix, value):
    if not isinstance(value, str):
        return None
    needle = value.strip().lower()
    for lvl in matrix["levels"]:
        if needle in (lvl["id"], lvl["label"].lower(), lvl["code"].lower()):
            return lvl
    return None


def _sanitize_override_reason(raw):
    if not isinstance(raw, str):
        return ""
    cleaned = _CONTROL_BIDI_RE.sub(" ", raw)
    return re.sub(r"\s+", " ", cleaned).strip()


def compute_priority(
    base_metrics,
    modified_metrics,
    aggravated_score,
    priority_context=None,
    phase1_modified_metrics=None,
    compensative_ac_h_eligible=True,
):
    """Technical 6-level priority (Req. 20). Returns dict or {"error": ...}.

    Deterministic decision tree driven by backend/data/priority_sla_matrix.json.
    ITW / attack chain are informational only (technical risk, no double counting).
    """
    matrix = load_priority_matrix()
    rules = matrix["rules"]
    levels = {lvl["id"]: lvl for lvl in matrix["levels"]}
    ctx = priority_context if priority_context is not None else {}
    if not isinstance(ctx, dict):
        return {"error": "priority_context must be an object"}

    unknown_keys = set(ctx.keys()) - _ALLOWED_PRIORITY_CTX_KEYS
    if unknown_keys:
        return {"error": f"Unknown priority_context keys: {', '.join(sorted(str(k) for k in unknown_keys))}"}

    asset_ids = {a["id"] for a in rules["asset_types"]}
    exposure_ids = {e["id"] for e in rules["exposures"]}

    asset_type = ctx.get("asset_type", "corporate")
    if not isinstance(asset_type, str) or asset_type not in asset_ids:
        return {"error": "Invalid priority_context.asset_type"}

    for flag in ("exploitable", "acn_notification", "acn_derogation_approved", "chain_present"):
        if flag in ctx and not isinstance(ctx[flag], bool):
            return {"error": f"priority_context.{flag} must be a boolean"}
    exploitable = ctx.get("exploitable", True)
    acn = ctx.get("acn_notification", False)
    acn_derogation_approved = ctx.get("acn_derogation_approved", False)

    av = _effective_metric(base_metrics, modified_metrics, "AV")
    pr = _effective_metric(base_metrics, modified_metrics, "PR")
    ac = _effective_metric(base_metrics, modified_metrics, "AC")
    intrinsic_ac = _effective_metric(base_metrics, phase1_modified_metrics, "AC")
    ui = _effective_metric(base_metrics, modified_metrics, "UI")

    raw_exposure = ctx.get("exposure")
    exposure_defaulted = raw_exposure in (None, "")
    if not exposure_defaulted:
        if not isinstance(raw_exposure, str) or raw_exposure not in exposure_ids:
            return {"error": "Invalid priority_context.exposure"}
        if acn and raw_exposure != "public":
            return {"error": "Notifica ACN (L. 90/2024): l'esposizione deve essere 'public' (ACN segnala solo tematiche su asset esposti)."}
        exposure = raw_exposure
    else:
        exposure = "public" if acn else rules["exposure_default_from_av"].get(av, "public")

    cia = {k: _effective_metric(base_metrics, modified_metrics, k) for k in ("C", "I", "A")}
    high_pillars = sum(1 for v in cia.values() if v == "H")
    has_high = high_pillars > 0
    has_low = "L" in cia.values()
    auth = rules["authentication_from_pr"].get(pr, "none")
    crit_min = rules["impact_classes"]["critical_min_score"]
    crit_min_pillars = rules["impact_classes"].get("critical_min_high_pillars", 2)
    is_crit_by_pillars = high_pillars >= crit_min_pillars
    is_crit_by_score = has_high and aggravated_score >= crit_min
    is_crit_by_public_noauth = has_high and exposure == "public" and auth == "none"
    if is_crit_by_pillars or is_crit_by_score or is_crit_by_public_noauth:
        impact_class = "critical"
    elif has_high:
        impact_class = "severe"
    elif has_low:
        impact_class = "moderate"
    else:
        impact_class = "marginal"

    is_compensative_ac_h = (ac == "H" and intrinsic_ac != "H" and compensative_ac_h_eligible)

    rationale = []
    if not exploitable:
        level_id = rules["not_exploitable_level"]
        rationale.append("Issue non exploitabile nel contesto attuale: Low.")
    elif impact_class == "marginal":
        level_id = rules["marginal_level"]
        rationale.append("Impatto tecnico marginale (C/I/A tutti None).")
    elif impact_class == "moderate":
        level_id = rules["moderate_level"]
        rationale.append("Impatto tecnico moderato (solo componenti Low su C/I/A).")
    elif impact_class == "severe":
        level_id = rules["severe_level"]
        rationale.append("Impatto tecnico severo (un componente C/I/A High senza condizioni di criticità immediata).")
    else:
        matrix_cfg = rules["critical_impact_matrix"]
        if is_crit_by_pillars and is_crit_by_public_noauth:
            rationale.append("Impatto tecnico critico (più pilastri C/I/A High effettivi su asset esposto pubblicamente senza autenticazione).")
        elif is_crit_by_pillars:
            rationale.append("Impatto tecnico critico (compromissione su più pilastri C/I/A High effettivi).")
        elif is_crit_by_score and is_crit_by_public_noauth:
            rationale.append("Impatto tecnico critico (C/I/A High effettivo con severità critica su asset esposto pubblicamente senza autenticazione).")
        elif is_crit_by_score:
            rationale.append("Impatto tecnico critico (C/I/A High effettivo con severità tecnica critica).")
        else:
            rationale.append("Impatto tecnico critico (almeno un componente C/I/A High su asset esposto pubblicamente senza autenticazione).")

        not_immediate = []
        if auth == "strong":
            not_immediate.append("autenticazione forte (PR:H)")
        if exposure == "not_exposed":
            not_immediate.append("asset non esposto")
        elif exposure == "restricted_internal" and (auth != "none" or av == "A"):
            not_immediate.append("accesso interno ristretto (VPN/IP Allowlist o autenticazione richiesta)")
        if av in ("L", "P"):
            not_immediate.append("accesso locale/fisico (AV:L/P)")
        if intrinsic_ac == "H":
            not_immediate.append("complessità intrinseca alta (AC:H)")
        if ui == "R":
            not_immediate.append("interazione utente richiesta (UI:R)")

        if not_immediate:
            level_id = matrix_cfg["not_immediately_exploitable"]
            rationale.append("Non immediatamente sfruttabile: " + "; ".join(not_immediate) + ".")
        elif exposure == "public" and auth == "none" and not is_compensative_ac_h and av != "A":
            level_id = matrix_cfg["public_no_auth"][asset_type]
            rationale.append("Esposizione pubblica senza autenticazione su "
                             + ("asset corporate." if asset_type == "corporate" else "prodotto/servizio clienti."))
        else:
            level_id = matrix_cfg["mitigated_default"]
            mit_reasons = []
            if is_compensative_ac_h:
                mit_reasons.append("controllo compensativo L7 attivo (floor P3 - Critical)")
            if av == "A" and exposure in ("wide_internal", "public"):
                mit_reasons.append("restrizione di rete AV:A su esposizione " + ("ampia interna" if exposure == "wide_internal" else "pubblica"))
            if not mit_reasons:
                mit_reasons.append("esposizione non pubblica, ampia superficie interna o autenticazione debole")
            rationale.append("Fattore mitigante applicato (" + "; ".join(mit_reasons) + ").")

    acn_floor_applied = False
    acn_derogation_applied = False
    floor = levels[rules["acn_floor_level"]]
    if acn:
        if levels[level_id]["rank"] > floor["rank"]:
            level_id = floor["id"]
            acn_floor_applied = True
            rationale.append("Floor di policy: notifica ACN (L. 90/2024) -> almeno Urgent (15 giorni).")
        else:
            rationale.append("Notifica ACN (L. 90/2024) già coperta dal livello calcolato.")

    proposed = levels[level_id]
    final = proposed
    override_applied = False
    sanitized_reason = None
    override = ctx.get("override")
    if override not in (None, {}):
        if not isinstance(override, dict):
            return {"error": "priority_context.override must be an object"}
        unknown_ov_keys = set(override.keys()) - _ALLOWED_OVERRIDE_KEYS
        if unknown_ov_keys:
            return {"error": f"Unknown priority_context.override keys: {', '.join(sorted(str(k) for k in unknown_ov_keys))}"}
        ov_level = _resolve_level(matrix, override.get("level"))
        if ov_level is None:
            return {"error": "Invalid priority_context.override.level"}
        reason = _sanitize_override_reason(override.get("reason"))
        if len(reason) < rules["override_reason_min_chars"]:
            return {"error": f"Override 2LoD: motivazione obbligatoria (min. {rules['override_reason_min_chars']} caratteri)"}
        if len(reason) > 1000:
            return {"error": "Override 2LoD: motivazione troppo lunga (max 1000 caratteri)"}
        if acn and ov_level["rank"] > floor["rank"]:
            if not acn_derogation_approved:
                return {
                    "error": (
                        "Notifica ACN (L. 90/2024): impossibile scendere sotto P2 - Urgent (15 giorni) "
                        "senza approvazione esplicita della deroga formale ACN."
                    )
                }
            acn_derogation_applied = True
            rationale.append("[DEROGA FLOOR NORMATIVO ACN L. 90/2024] Downgrade sotto P2 - Urgent autorizzato con deroga formale.")
        if ov_level["id"] != proposed["id"]:
            final = ov_level
            override_applied = True
            sanitized_reason = reason

    def _pack(lvl):
        return {
            "id": lvl["id"],
            "code": lvl["code"],
            "label": lvl["label"],
            "display": f"{lvl['code']} - {lvl['label']}",
            "sla_days": lvl["sla_days"],
            "sla_hours": lvl["sla_hours"],
            "sla_text": lvl["sla_text"],
        }

    return {
        "proposed": _pack(proposed),
        "final": _pack(final),
        "override_applied": override_applied,
        "override_reason": sanitized_reason,
        "guidance": final["guidance"],
        "rationale": rationale,
        "factors": {
            "asset_type": asset_type,
            "exposure": exposure,
            "exposure_defaulted_from_av": exposure_defaulted,
            "authentication": auth,
            "impact_class": impact_class,
            "effective_cia": cia,
            "exploitable": exploitable,
            "acn_notification": acn,
            "acn_floor_applied": acn_floor_applied,
            "acn_derogation_applied": acn_derogation_applied,
        },
        "informational": {
            "chain_present": ctx.get("chain_present"),
        },
    }


def _build_non_pertinent_countermeasures(non_pertinent_cms, cm_pertinence_map):
    """Build neutral audit/UI descriptors for active Tab 3 controls that are non-pertinent (0.0 impact)."""
    items = []
    for cm in non_pertinent_cms:
        cm_id = cm["id"]
        cm_type = cm.get("type", "Preventive")
        p_info = (cm_pertinence_map or {}).get(cm_id) or {}
        reason = p_info.get("reason") or "Controllo non pertinente per questa vulnerabilità."
        items.append({
            "countermeasure": cm_id,
            "name": cm.get("name", cm_id),
            "type": cm_type,
            "pertinence_status": p_info.get("status", PERTINENCE_OUT_OF_SCOPE),
            "pertinence_reason_code": p_info.get("reason_code", "out_of_scope"),
            "pertinence_reason": reason,
            "effect": "Presente sull'asset — Non mitigante per questa security issue (0.0 variazione CVSS)",
            "plain_effect": "Presente sull'asset — Non mitigante per questa security issue (0.0 impatto)",
            "plain_effect_kind": "non_pertinent",
            "justification": reason,
        })
    return items


def _build_non_pertinent_triage_factors(non_pertinent_triage, tq_pertinence_map):
    """Build neutral audit/UI descriptors for answered Tab 2 questions that are out of context (0.0 impact)."""
    items = []
    for q_meta, opt_meta in non_pertinent_triage:
        q_id = q_meta["id"]
        p_info = (tq_pertinence_map or {}).get(q_id) or {}
        reason = p_info.get("reason") or "Domanda fuori contesto per questa vulnerabilità."
        linked_cms = [
            cid
            for cid in (opt_meta.get("linked_countermeasures") or [])
            if isinstance(cid, str) and cid
        ]
        items.append({
            "question_id": q_id,
            "question_title": q_meta["title"],
            "answer_label": opt_meta["label"],
            "posture": opt_meta.get("posture", "Neutro"),
            "pertinence_status": p_info.get("status", PERTINENCE_OUT_OF_SCOPE),
            "pertinence_reason_code": p_info.get("reason_code", "out_of_scope"),
            "pertinence_reason": reason,
            "effect": "Fuori contesto per questa security issue (0.0 variazione CVSS)",
            "plain_effect": "Fuori contesto — 0.0 impatto su questa issue",
            "plain_effect_kind": "non_pertinent",
            "justification": reason,
            "linked_countermeasures": linked_cms,
        })
    return items


def calculate_real_risk(
    original_vector_str,
    active_countermeasures,
    technical_answers=None,
    countermeasures_map=None,
    catalog_vector_str=None,
    triage_questions_map=None,
    triage_family=None,
    priority_context=None,
    vulnerability_id=None,
    vulnerability_context=None,
):
    if not is_valid_cvss3_vector(original_vector_str):
        return {"error": f"Invalid CVSS Vector: {original_vector_str}"}

    # Authoritative vulnerability context resolution (G6, G10)
    resolved_vuln_record = None
    pertinence_evaluated = False
    pertinence_source = "legacy_unverified"
    authoritative_triage_family = None

    if vulnerability_id is not None:
        if not isinstance(vulnerability_id, str) or len(vulnerability_id) > 256 or not vulnerability_id.strip():
            return {"error": "Invalid vulnerability_id"}
        resolved_vuln_record = resolve_vulnerability_by_id(vulnerability_id)
        if resolved_vuln_record is None:
            return {"error": "Unknown vulnerability_id"}
        pertinence_evaluated = True
        pertinence_source = "catalog_authoritative"
        effective_catalog_vector = resolved_vuln_record["cvss_vector"]
        authoritative_triage_family = resolve_triage_family(resolved_vuln_record)
    elif vulnerability_context is not None:
        if not isinstance(vulnerability_context, dict):
            return {"error": "Invalid vulnerability_context"}
        resolved_vuln_record = clean_vulnerability_record(vulnerability_context)
        pertinence_evaluated = True
        pertinence_source = "internal_context"
        ctx_vec = resolved_vuln_record.get("cvss_vector")
        if is_valid_cvss3_vector(ctx_vec):
            effective_catalog_vector = ctx_vec
        elif catalog_vector_str is not None:
            if not is_valid_cvss3_vector(catalog_vector_str):
                return {"error": f"Invalid catalog CVSS Vector: {catalog_vector_str}"}
            effective_catalog_vector = catalog_vector_str
        else:
            effective_catalog_vector = original_vector_str
        authoritative_triage_family = resolve_triage_family(resolved_vuln_record)
    else:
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
    tq_map = triage_questions_map if triage_questions_map is not None else load_triage_questions_map()

    resolved_triage = _resolve_triage_answers(technical_answers, tq_map)

    non_generic_families = {
        q_meta["family"]
        for q_meta, _ in resolved_triage
        if q_meta.get("family") and q_meta["family"] != "generic"
    }
    if len(non_generic_families) > 1:
        return {
            "error": "technical_answers cannot mix questions from multiple vulnerability families"
        }

    if triage_family is not None:
        if not isinstance(triage_family, str):
            return {"error": "Invalid triage_family"}
        if pertinence_evaluated and triage_family and triage_family != authoritative_triage_family:
            return {
                "error": (
                    f"triage_family '{triage_family}' does not match authoritative family "
                    f"'{authoritative_triage_family}' for this vulnerability"
                )
            }
        if triage_family:
            for q_meta, _ in resolved_triage:
                if q_meta.get("family") not in (triage_family, "generic"):
                    return {
                        "error": f"Question '{q_meta['id']}' does not belong to triage_family '{triage_family}'"
                    }

    if pertinence_evaluated and authoritative_triage_family:
        for q_meta, _ in resolved_triage:
            if q_meta.get("family") not in (authoritative_triage_family, "generic"):
                return {
                    "error": (
                        f"Question '{q_meta['id']}' does not belong to authoritative triage_family "
                        f"'{authoritative_triage_family}'"
                    )
                }

    seen_cm_ids = set()
    unique_cm_ids = []
    for cm_id in active_countermeasures or []:
        if isinstance(cm_id, str) and cm_id and cm_id not in seen_cm_ids:
            seen_cm_ids.add(cm_id)
            unique_cm_ids.append(cm_id)
    resolved_cms = [cm_map[cm_id] for cm_id in unique_cm_ids if cm_id in cm_map]

    effective_triage_family = (
        authoritative_triage_family
        if pertinence_evaluated
        else (
            triage_family
            or (next(iter(non_generic_families)) if len(non_generic_families) == 1 else None)
        )
    )

    # Authoritative pertinence evaluation & partitioning BEFORE Phase 1, Phase 2, Priority, and Coherence (G4, G5, G7, G10)
    if pertinence_evaluated and resolved_vuln_record is not None:
        countermeasure_pertinence = evaluate_all_countermeasures_pertinence(
            cm_map, resolved_vuln_record, catalog_metrics, base_metrics
        )
        triage_question_pertinence = evaluate_all_triage_questions_pertinence(
            tq_map,
            resolved_vuln_record,
            catalog_metrics,
            base_metrics,
            authoritative_triage_family,
            countermeasure_pertinence,
        )
        pertinent_triage = [
            pair
            for pair in resolved_triage
            if triage_question_pertinence.get(pair[0]["id"], {}).get("is_pertinent", False)
        ]
        non_pertinent_triage = [
            pair
            for pair in resolved_triage
            if not triage_question_pertinence.get(pair[0]["id"], {}).get("is_pertinent", False)
        ]
        pertinent_cms = [
            cm
            for cm in resolved_cms
            if countermeasure_pertinence.get(cm["id"], {}).get("is_pertinent", False)
        ]
        non_pertinent_cms = [
            cm
            for cm in resolved_cms
            if not countermeasure_pertinence.get(cm["id"], {}).get("is_pertinent", False)
        ]
    else:
        countermeasure_pertinence = {}
        triage_question_pertinence = {}
        pertinent_triage = list(resolved_triage)
        non_pertinent_triage = []
        pertinent_cms = list(resolved_cms)
        non_pertinent_cms = []

    active_pertinent_cm_ids = {cm["id"] for cm in pertinent_cms}

    def _baseline_val(env_key):
        if env_key in ("CR", "IR", "AR"):
            return "M"
        base_key = MODIFIED_TO_BASE.get(env_key)
        return base_metrics.get(base_key) if base_key else None

    parts = original_vector_str.split("/")
    clean_parts = [
        p for p in parts if not p.startswith(ENVIRONMENTAL_PREFIXES + TEMPORAL_PREFIXES)
    ]

    # PHASE 1: Aggravating factors from Tab 2 (ONLY pertinent answers; non-pertinent have guaranteed 0.0 impact).
    aggravated_metrics = {}
    for _, opt_meta in pertinent_triage:
        if opt_meta.get("posture") != "Aggravante":
            continue
        tci = opt_meta.get("triage_cvss_impact") or {}
        declared_mods = tci.get("modified_metrics") or {}
        if not isinstance(declared_mods, dict):
            continue
        for mod_key, target_val in declared_mods.items():
            rank_key = ENV_TO_RANK_KEY.get(mod_key)
            if not rank_key:
                continue
            curr_val = aggravated_metrics.get(mod_key, _baseline_val(mod_key))
            if curr_val is None:
                continue
            if _is_strictly_more_severe(rank_key, target_val, curr_val):
                aggravated_metrics[mod_key] = target_val

    for req_key in REQUIREMENT_TO_MODIFIED:
        if req_key in aggravated_metrics:
            if _get_phase1_effective_impact(req_key, _baseline_val, aggravated_metrics) == "N":
                del aggravated_metrics[req_key]

    aggravated_parts = list(clean_parts)
    for env_key in CANONICAL_ENV_METRIC_ORDER:
        if env_key in aggravated_metrics:
            aggravated_parts.append(f"{env_key}:{aggravated_metrics[env_key]}")
    aggravated_vector = "/".join(aggravated_parts)

    if not aggravated_metrics:
        calc_aggravated = original_score
    else:
        try:
            calc_aggravated = float(CVSS3(aggravated_vector).environmental_score)
        except Exception as exc:
            logger.warning(
                "Failed to compute environmental_score for aggravated_vector %r: %s",
                aggravated_vector,
                exc,
            )
            calc_aggravated = original_score

    aggravated_score = max(original_score, calc_aggravated)
    aggravated_severity_rating = score_to_severity(aggravated_score)
    is_triage_aggravated = len(aggravated_metrics) > 0
    triage_aggravation_delta = _round_delta(aggravated_score - original_score)

    # PHASE 2: Direct Mitigante answers (pertinent Tab 2) + Preventive countermeasures (pertinent Tab 3) over phase1_state.
    phase1_state = {
        env_key: aggravated_metrics.get(env_key, _baseline_val(env_key))
        for env_key in CANONICAL_ENV_METRIC_ORDER
    }
    phase2_state = dict(phase1_state)

    for _, opt_meta in pertinent_triage:
        if opt_meta.get("posture") != "Mitigante":
            continue
        tci = opt_meta.get("triage_cvss_impact") or {}
        declared_mods = tci.get("modified_metrics") or {}
        if not isinstance(declared_mods, dict):
            continue
        for mod_key, target_val in declared_mods.items():
            rank_key = ENV_TO_RANK_KEY.get(mod_key)
            if not rank_key:
                continue
            curr_val = phase2_state.get(mod_key)
            if curr_val is None:
                continue
            if _is_strictly_stronger(rank_key, target_val, curr_val):
                phase2_state[mod_key] = target_val

    for cm in pertinent_cms:
        if cm.get("type") == "Detective":
            continue
        declared_mods = (cm.get("cvss_impact") or {}).get("modified_metrics") or {}
        if not isinstance(declared_mods, dict):
            continue
        for mod_key, target_val in declared_mods.items():
            rank_key = ENV_TO_RANK_KEY.get(mod_key)
            if not rank_key:
                continue
            curr_val = phase2_state.get(mod_key)
            if curr_val is None:
                continue
            if _is_strictly_stronger(rank_key, target_val, curr_val):
                phase2_state[mod_key] = target_val

    for req_key in REQUIREMENT_TO_MODIFIED:
        if phase2_state.get(req_key) != phase1_state.get(req_key):
            if _get_phase2_effective_impact(req_key, phase1_state, phase2_state) == "N":
                phase2_state[req_key] = phase1_state.get(req_key)

    final_modified_metrics = {
        env_key: phase2_state[env_key]
        for env_key in CANONICAL_ENV_METRIC_ORDER
        if phase2_state.get(env_key) is not None and phase2_state[env_key] != _baseline_val(env_key)
    }

    modified_parts = list(clean_parts)
    for env_key in CANONICAL_ENV_METRIC_ORDER:
        if env_key in final_modified_metrics:
            modified_parts.append(f"{env_key}:{final_modified_metrics[env_key]}")
    modified_vector_str = "/".join(modified_parts)

    if not final_modified_metrics:
        calc_environmental = original_score
    else:
        try:
            calc_environmental = float(CVSS3(modified_vector_str).environmental_score)
        except Exception as exc:
            logger.warning(
                "Failed to compute environmental_score for modified_vector %r: %s",
                modified_vector_str,
                exc,
            )
            calc_environmental = aggravated_score

    # Golden rule: defensive mitigations in Phase 2 can never increase the Phase 1 aggravated risk score.
    real_risk_score = min(aggravated_score, calc_environmental)
    severity_rating = score_to_severity(real_risk_score)
    has_preventive_reduction = real_risk_score < aggravated_score

    applied_mitigations = _build_applied_mitigations(pertinent_cms, phase1_state, phase2_state)
    applied_triage_factors = _build_applied_triage_factors(
        pertinent_triage,
        _baseline_val,
        aggravated_metrics,
        phase1_state,
        phase2_state,
        active_pertinent_cm_ids,
        cm_map=cm_map,
        cm_pertinence_map=countermeasure_pertinence if pertinence_evaluated else None,
    )
    non_pertinent_countermeasures = _build_non_pertinent_countermeasures(
        non_pertinent_cms, countermeasure_pertinence
    )
    non_pertinent_triage_factors = _build_non_pertinent_triage_factors(
        non_pertinent_triage, triage_question_pertinence
    )

    effective_pr = _effective_metric(base_metrics, final_modified_metrics, "PR")
    triage_contributed_ac_h = any(
        opt_meta.get("posture") == "Mitigante"
        and ((opt_meta.get("triage_cvss_impact") or {}).get("modified_metrics") or {}).get("MAC") == "H"
        for _, opt_meta in pertinent_triage
    )
    cm_contributed_eligible_ac_h = any(
        cm.get("type") != "Detective"
        and ((cm.get("cvss_impact") or {}).get("modified_metrics") or {}).get("MAC") == "H"
        and not ((cm.get("cvss_impact") or {}).get("priority_requires_authenticated_base") and effective_pr == "N")
        for cm in pertinent_cms
    )
    compensative_ac_h_eligible = triage_contributed_ac_h or cm_contributed_eligible_ac_h

    priority_result = compute_priority(
        base_metrics,
        final_modified_metrics,
        aggravated_score,
        priority_context,
        phase1_modified_metrics=aggravated_metrics,
        compensative_ac_h_eligible=compensative_ac_h_eligible,
    )
    if "error" in priority_result:
        return priority_result
    action_priority = priority_result["final"]["display"]
    action_guidance = priority_result["guidance"]
    if aggravated_score == 0.0 and priority_result["final"]["id"] == "low":
        action_guidance = (
            "Finding informativo con CVSS Base 0.0: nessuna remediation urgente richiesta; "
            "valutare eventuali miglioramenti di hardening a backlog."
        )

    profile_delta = _round_delta(original_score - catalog_score)
    countermeasure_delta = _round_delta(real_risk_score - aggravated_score)
    total_delta = _round_delta(real_risk_score - catalog_score)

    # Unified Coherence Axiom (G4 / FA-15) + explicit finding contradictions (COH-F*):
    # cross-tab rules use only pertinent sides; finding_contradiction rules inspect all selections against the finding itself.
    coherence_warnings = evaluate_coherence_warnings(
        base_metrics=base_metrics,
        phase1_state=phase1_state,
        base_metric_changes=base_metric_changes,
        resolved_triage=pertinent_triage,
        resolved_cms=pertinent_cms,
        effective_triage_family=effective_triage_family,
        vuln_record=resolved_vuln_record,
        all_resolved_triage=resolved_triage,
        all_resolved_cms=resolved_cms,
    )

    return {
        "original_score": original_score,
        "original_severity_rating": original_severity_rating,
        "aggravated_score": aggravated_score,
        "aggravated_severity_rating": aggravated_severity_rating,
        "aggravated_vector": aggravated_vector,
        "is_triage_aggravated": is_triage_aggravated,
        "triage_aggravation_delta": triage_aggravation_delta,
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
        "applied_triage_factors": applied_triage_factors,
        "non_pertinent_countermeasures": non_pertinent_countermeasures,
        "non_pertinent_triage_factors": non_pertinent_triage_factors,
        "countermeasure_pertinence": countermeasure_pertinence,
        "triage_question_pertinence": triage_question_pertinence,
        "pertinence_evaluated": pertinence_evaluated,
        "pertinence_source": pertinence_source,
        "resolved_triage_family": effective_triage_family,
        "action_priority": action_priority,
        "action_guidance": action_guidance,
        "priority_proposed": priority_result["proposed"],
        "priority_final": priority_result["final"],
        "risk_sla": {
            "days": priority_result["final"]["sla_days"],
            "hours": priority_result["final"]["sla_hours"],
            "text": priority_result["final"]["sla_text"],
        },
        "priority_override_applied": priority_result["override_applied"],
        "priority_override_reason": priority_result["override_reason"],
        "priority_rationale": priority_result["rationale"],
        "priority_factors": priority_result["factors"],
        "priority_informational": priority_result["informational"],
        "coherence_warnings": coherence_warnings,
        "technical_answers": technical_answers,
    }
