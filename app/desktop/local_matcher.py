"""מנוע התאמה מקומי (אופליין) לאפליקציית המחשב.

טוען את נתוני ה-Finder מתוך finder_dataset.json (שמסונכרן מ-docs/finder-data.js)
ומחשב את אותם סטטוסים של docs/finder-engine.js ללא צורך בדפדפן או ברשת.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

DATASET_PATH = Path(__file__).resolve().parent / "finder_dataset.json"
KMI_BRANCHES = ("5.10", "5.15", "6.1", "6.6", "6.12", "6.18")

_KERNEL_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
_RC_RE = re.compile(r"-rc(\d+)")
_ANDROID_HINT_RE = re.compile(r"-android(\d+)(?:-(\d+(?:\.\d+)?))?")
_VER_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-rc(\d+))?$")
_SPL_RE = re.compile(r"(\d{4})-(\d{1,2})(?:-(\d{1,2}))?")

_BRAND_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("samsung", re.compile(r"galaxy|samsung|\bsm-[a-z]\d")),
    ("google", re.compile(r"pixel|chromecast|sabrina")),
    ("xiaomi", re.compile(r"xiaomi|redmi|\bpoco\b|mitv|mi tv|\b(prague|dada|vermeer|popsicle|pudding|xmen)\b")),
    ("oneplus", re.compile(r"oneplus|\bopd2415\b|\bplz110\b|\bpyb110\b|\bace 6\b|\bop13\b")),
    ("oppo", re.compile(r"\boppo\b|\bpkb110\b|find x8|\bpkt110\b")),
    ("realme", re.compile(r"realme|\brmx\d")),
    ("vivo", re.compile(r"\bvivo\b|\biqoo\b|neo ?\d|\bpd2505\b|\bv23\d\d")),
    ("honor", re.compile(r"\bhonor\b|magicpad|\bylp-w00\b")),
    ("nothing", re.compile(r"\bnothing\b|\bphone 2\b|\bpong\b")),
    ("lenovo", re.compile(r"lenovo|legion|y700|tab pro|\btb\d{3}")),
    ("tmobile", re.compile(r"revvl|t-mobile")),
    ("meta", re.compile(r"\bquest\b")),
    ("amazon", re.compile(r"fire ?tv|amazon")),
    ("amlogic", re.compile(r"amlogic|s905")),
)


@lru_cache(maxsize=2)
def load_dataset(path: Path = DATASET_PATH) -> dict[str, Any]:
    """טוען את קובץ הנתונים המקומי של ה-Finder."""
    return json.loads(path.read_text(encoding="utf-8"))


def norm(text: Any) -> str:
    """מנרמל מחרוזת להשוואה אחידה ללא תלות ברישיות ורווחים."""
    return re.sub(r"\s+", " ", "" if text is None else str(text)).lower().strip()


def parse_kernel(raw: Any) -> dict[str, Any] | None:
    """מחלץ major/minor/patch/rc/branch מתוך מחרוזת uname -r."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    match = _KERNEL_RE.search(text)
    if not match:
        return None
    major, minor = int(match.group(1)), int(match.group(2))
    patch = int(match.group(3)) if match.group(3) else 0
    rc_match = _RC_RE.search(text)
    and_match = _ANDROID_HINT_RE.search(text)
    return {
        "raw": text,
        "major": major,
        "minor": minor,
        "patch": patch,
        "rc": int(rc_match.group(1)) if rc_match else None,
        "branch": f"{major}.{minor}",
        "ver": f"{major}.{minor}.{patch}",
        "androidHint": int(and_match.group(1)) if and_match else None,
    }


def parse_ver(text: str) -> dict[str, Any] | None:
    """מפרק גרסת יעד כמו 6.12.86 או 7.2-rc3."""
    match = _VER_RE.match(str(text))
    if not match:
        return None
    return {
        "major": int(match.group(1)),
        "minor": int(match.group(2)),
        "patch": int(match.group(3)) if match.group(3) else 0,
        "rc": int(match.group(4)) if match.group(4) else None,
    }


def cmp_ver(left: dict[str, Any], right: dict[str, Any]) -> int:
    """משווה שתי גרסאות קרנל כולל סיומת rc (שחרור מלא גדול מ-rc)."""
    for key in ("major", "minor", "patch"):
        if left[key] != right[key]:
            return -1 if left[key] < right[key] else 1
    if left["rc"] is None and right["rc"] is None:
        return 0
    if left["rc"] is None:
        return 1
    if right["rc"] is None:
        return -1
    return 0 if left["rc"] == right["rc"] else (-1 if left["rc"] < right["rc"] else 1)


def ver_gte(kernel: dict[str, Any], target: str) -> bool:
    parsed = parse_ver(target)
    return parsed is not None and cmp_ver(kernel, parsed) >= 0


def ver_lt(kernel: dict[str, Any], target: str) -> bool:
    parsed = parse_ver(target)
    return parsed is not None and cmp_ver(kernel, parsed) < 0


def parse_spl(raw: Any) -> dict[str, Any] | None:
    """מפרק מחרוזת Security Patch Level לתאריך מספרי."""
    if not raw:
        return None
    match = _SPL_RE.search(str(raw))
    if not match:
        return None
    year, month = int(match.group(1)), int(match.group(2))
    day = int(match.group(3)) if match.group(3) else 1
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    return {"y": year, "m": month, "d": day, "raw": match.group(0)}


def spl_gte(spl: dict[str, Any], year: int, month: int, day: int) -> bool:
    return (spl["y"], spl["m"], spl["d"]) >= (year, month, day)


def infer_manufacturer(model_text: str) -> str:
    """מנחש יצרן מתוך טקסט הדגם כאשר היצרן לא סופק במפורש."""
    cleaned = norm(model_text)
    if not cleaned:
        return ""
    for brand, pattern in _BRAND_HINTS:
        if pattern.search(cleaned):
            return brand
    return ""


def _match_deeppipe(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "חסר uname -r — כדי לבדוק Dirty Pipe (קרנל 5.8–5.16) יש להזין את הקרנל."}
    if ver_lt(k, "5.8"):
        return {"status": "na", "reason": f"קרנל {k['ver']} — מתחת ל-5.8; Dirty Pipe לא קיים בענף."}
    if k["major"] > 5 or (k["major"] == 5 and k["minor"] >= 17):
        return {"status": "na", "reason": f"קרנל {k['ver']} — אחרי התיקון upstream (5.17)."}
    fixed = (
        (k["minor"] == 16 and ver_gte(k, "5.16.11"))
        or (k["minor"] == 15 and ver_gte(k, "5.15.25"))
        or (k["minor"] == 10 and ver_gte(k, "5.10.102"))
    )
    if fixed:
        return {"status": "patched", "reason": f"קרנל {k['ver']} — גרסה מתוקנת (5.16.11 / 5.15.25 / 5.10.102)."}
    if device["spl"] and spl_gte(device["spl"], 2022, 4, 1):
        return {"status": "patched", "reason": f"SPL {device['spl']['raw']} — התיקון נכנס באנדרואיד באפריל 2022."}
    return {"status": "likely", "reason": f"קרנל {k['ver']} בטווח הפגיע 5.8–5.16. ל-DeepPipe (runas-su) נדרש בנוסף SELinux Disabled/Permissive מראש."}


def _match_ghostlock(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "הזן גרסת קרנל (uname -r) כדי לבדוק מול 6.1.175, 6.6.140, 6.12.86, 6.18.27, 7.0.4."}
    if ver_lt(k, "2.6.39"):
        return {"status": "na", "reason": "הקרנל ישן מ-2.6.39 — מחוץ לטווח הפגיע של CVE-2026-43499."}
    fixes = {"6.1": "6.1.175", "6.6": "6.6.140", "6.12": "6.12.86", "6.18": "6.18.27", "7.0": "7.0.4"}
    if k["branch"] in fixes:
        fix = fixes[k["branch"]]
        if ver_gte(k, fix):
            return {"status": "patched", "reason": f"הקרנל {k['ver']} ≥ {fix} — תוקן בענף {k['branch']} (CVE-2026-43499)."}
        return {"status": "likely", "reason": f"הקרנל {k['ver']} לפני התיקון {fix} בענף {k['branch']} — פגיע אם CONFIG_FUTEX_PI=y; נדרש פורט/offsets ל-build."}
    if k["major"] > 7 or (k["major"] == 7 and k["minor"] >= 1):
        return {"status": "patched", "reason": "התיקון נכנס ב-7.0.4 ולכן קיים ב-7.1+."}
    return {"status": "unknown", "reason": f"אין גרסה מתוקנת מוצהרת לענף {k['branch']}; הטווח הפגיע הוא 2.6.39–7.1."}


def _match_dirtyfrag(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "DirtyFrag תלוי קרנל/build. מודולי KMI מובנים לענפים 5.10–6.18."}
    if k["branch"] in KMI_BRANCHES:
        extra = " ב-Samsung חובה diabl0w/KernelSU." if device["manufacturer"] == "samsung" else ""
        return {"status": "check", "reason": f"ענף {k['branch']} — קיים מודול KMI מובנה; הבדיקה מתבצעת בזמן ריצה.{extra}"}
    return {"status": "unknown", "reason": f"אין מודול KMI מובנה לענף {k['branch']}."}


def _match_dirtywrap(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "DirtyWrap דורש CONFIG_TLS וקרנל לא מתוקן."}
    if k["branch"] in KMI_BRANCHES:
        return {"status": "check", "reason": f"ענף {k['branch']}: דרוש CONFIG_TLS, adb shell (uid 2000) ו-log buffer פעיל."}
    return {"status": "unknown", "reason": f"אין KMI-genid מובנה לענף {k['branch']}."}


def _match_rebirthroot(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "RebirthRoot אומת על Nothing Phone 2 (5.10.252) ודורש Shizuku."}
    if k["branch"] == "5.10" and k["patch"] == 252:
        return {"status": "likely", "reason": "הקרנל 5.10.252 אומת עבור RebirthRoot (Nothing Phone 2, דורש Shizuku ו-offsets תואמים)."}
    if k["branch"] == "5.10":
        return {"status": "check", "reason": "ענף 5.10 — UAR תוקן ב-commit 8cc3aef0cb19; נדרש פורט/בדיקת build."}
    return {"status": "unknown", "reason": "RebirthRoot אומת רק על Nothing Phone 2 (5.10.252); נדרשים offsets ופורט."}


def _match_98260(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "CVE-2026-98260 תלוי build/offsets (תוקן ראשון ב-6.12.112)."}
    if k["branch"] == "6.12":
        if ver_gte(k, "6.12.112"):
            return {"status": "patched", "reason": f"הקרנל {k['ver']} ≥ 6.12.112 — תוקן upstream d9ae467e617c."}
        return {"status": "likely", "reason": f"הקרנל {k['ver']} < 6.12.112 — בטווח הפגיע; דרוש tracefs ופורט לפי build."}
    if k["branch"] in KMI_BRANCHES:
        return {"status": "check", "reason": f"ענף {k['branch']}: כנראה פגיע אם אין backport של d9ae467e617c; דרוש פורט לפי build."}
    return {"status": "unknown", "reason": f"אין מידע מתועד לענף {k['branch']}."}


def _match_99491(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "CVE-2026-99491 תלוי build, דרייבר wacom ו-/dev/uhid (GKI 5.15–6.18)."}
    if k["branch"] in ("5.15", "6.1", "6.6", "6.12", "6.18"):
        return {"status": "check", "reason": f"ענף {k['branch']}: תלוי build (backport ef32877368a7), דרייבר wacom וגישה ל-/dev/uhid."}
    return {"status": "unknown", "reason": f"הפורטים המתועדים הם ל-GKI 5.15–6.18; אין מידע לענף {k['branch']}."}


def _match_64560(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "CVE-2026-64560 הוצג ב-5.7 ותוקן ב-mainline 920f893f735e."}
    if ver_lt(k, "5.7"):
        return {"status": "na", "reason": "הקרנל ישן מ-5.7 — הבאג הוצג רק ב-5.7."}
    fixes = {
        "5.10": "5.10.262", "5.15": "5.15.213", "6.1": "6.1.180", "6.6": "6.6.147",
        "6.12": "6.12.100", "6.18": "6.18.41", "7.1": "7.1.5", "7.2": "7.2-rc3",
    }
    if k["branch"] in fixes:
        fix = fixes[k["branch"]]
        if ver_gte(k, fix):
            return {"status": "patched", "reason": f"הקרנל {k['ver']} ≥ {fix} — תוקן בענף {k['branch']}."}
        return {"status": "likely", "reason": f"הקרנל {k['ver']} < {fix} בענף {k['branch']} — פגיע לפי הגרסה; נדרש פורט קהילתי."}
    if ver_gte(k, "7.2-rc3"):
        return {"status": "patched", "reason": f"הקרנל {k['ver']} ≥ 7.2-rc3 — תוקן ב-mainline."}
    return {"status": "unknown", "reason": f"אין גרסת תיקון מוצהרת לענף {k['branch']}; הטווח הפגיע הוא 5.7+."}


def _match_ffwheel(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "CVE-2026-43049 תלוי build ו-SPL (Bulletin 2026-09)."}
    spl_patched = bool(device["spl"] and spl_gte(device["spl"], 2026, 9, 1))
    if spl_patched and k["branch"] in KMI_BRANCHES:
        return {"status": "patched", "reason": f"SPL {device['spl']['raw']} ≥ 2026-09-01 — מתוקן אם נכללו ה-backports."}
    if k["branch"] in KMI_BRANCHES:
        return {"status": "check", "reason": f"ענף {k['branch']}: מאומת על Pixel דרך pixel-ksu-root (RECIPE=ffwheel); דרוש /dev/uhid ו-offsets."}
    return {"status": "unknown", "reason": f"אין מידע מתועד לענף {k['branch']}."}


def _match_sesame(device: dict[str, Any]) -> dict[str, str]:
    k = device["kernel"]
    if not k:
        return {"status": "unknown", "reason": "Sesame תומך בקרנלים 5.10–6.12 (77 פרופילים)."}
    if k["branch"] == "5.4":
        return {"status": "unknown", "reason": "קרנל 5.4: פרופילים ניסיוניים בלבד (Xiaomi 11)."}
    if k["branch"] in ("5.10", "5.15", "6.1", "6.6", "6.12"):
        return {"status": "check", "reason": f"ענף {k['branch']} נתמך ב-Sesame; נדרש פרופיל מדויק ל-build."}
    return {"status": "unknown", "reason": f"אין מידע מתועד לענף {k['branch']} ב-Sesame."}


def _match_oplus_family(device: dict[str, Any], name: str) -> dict[str, str]:
    mfr = device["manufacturer"]
    if mfr and mfr not in ("oneplus", "oppo", "realme"):
        return {"status": "na", "reason": f"{name} מתועד ל-OnePlus / OPPO / realme בלבד."}
    if not device["kernel"]:
        return {"status": "unknown", "reason": f"{name} מתאים פרופיל לפי uname -r מלא — הזן קרנל."}
    return {"status": "check", "reason": f"{name}: מסלול 99491 או 98260 לפי uname -r מלא (root זמני)."}


def _match_unisoc(device: dict[str, Any]) -> dict[str, str]:
    if device["manufacturer"] != "unisoc" and device["chipset"] not in ("unisoc", "spreadtrum"):
        return {"status": "na", "reason": "מיועד ל-Unisoc / Spreadtrum בלבד."}
    if device["android"] is not None and device["android"] >= 14:
        return {"status": "patched", "reason": "מאנדרואיד 14 הוסר sharedUserId ולכן SELinux חוסם (CVE-2025-31710)."}
    return {"status": "check", "reason": "Unisoc / Spreadtrum עד Android 13 דרך EngineerMode ו-cmd_services."}


def _match_mtk(device: dict[str, Any]) -> dict[str, str]:
    if device["manufacturer"] != "mediatek" and device["chipset"] != "mediatek":
        return {"status": "na", "reason": "מיועד ל-MediaTek בלבד."}
    k = device["kernel"]
    if k and k["branch"] in KMI_BRANCHES:
        return {"status": "unknown", "reason": f"MediaTek על קרנל {k['branch']}: mtk-su מיועד בעיקר לקרנלים ישנים (3.10–4.14)."}
    return {"status": "check", "reason": "MediaTek: mtk-su (2019) — רלוונטי בעיקר ל-FW ישנים ולא מתוקנים."}


def _match_utgard(device: dict[str, Any]) -> dict[str, str]:
    model = norm(device["model"])
    is_amlogic = device["chipset"] == "amlogic" or device["manufacturer"] == "amlogic"
    is_mitv = device["manufacturer"] in ("xiaomi", "") and bool(re.search(r"mitv|mi tv|mitv4|xmen|ansm0|tv", model))
    if not is_amlogic and not is_mitv:
        return {"status": "na", "reason": "מיועד ל-Xiaomi MiTV4 / Amlogic Mali-400 Utgard בלבד."}
    exact = bool(re.search(r"mitv4|mitv 4|xmen|ansm0|s905l2", model)) or (
        is_amlogic and bool(device["kernel"]) and device["kernel"]["branch"] == "3.14"
    )
    if exact:
        return {"status": "likely", "reason": "MiTV4 / Mali-400 Utgard (Linux 3.14.29, Android 6) — מאומת על חומרה."}
    return {"status": "unknown", "reason": "Amlogic / Mali Utgard: אומת על MiTV4 (3.14.29); מכשיר אחר דורש פורט."}


EXPLOIT_MATCHERS: dict[str, Callable[[dict[str, Any]], dict[str, str]]] = {
    "deeppipe": _match_deeppipe,
    "cve-2026-43499-ghostlock": _match_ghostlock,
    "dirtyfrag": _match_dirtyfrag,
    "dirtywrap": _match_dirtywrap,
    "rebirthroot": _match_rebirthroot,
    "cve-2026-98260": _match_98260,
    "cve-2026-99491": _match_99491,
    "cve-2026-64560": _match_64560,
    "cve-2026-43049-ffwheel": _match_ffwheel,
    "sesame": _match_sesame,
    "shark-en": lambda d: _match_oplus_family(d, "Shark-en"),
    "oplus-multi-root": lambda d: _match_oplus_family(d, "Oplus Multi Root"),
    "unisoc-su": _match_unisoc,
    "mtk-su": _match_mtk,
    "mitv4-utgard-lpe": _match_utgard,
}


def match_ports(device: dict[str, Any], dataset: dict[str, Any]) -> list[dict[str, Any]]:
    """מתאים פורטים קהילתיים לפי דגם, קרנל, יצרן ואנדרואיד."""
    model = norm(device["model"])
    has_model = bool(model)
    has_kernel = device["kernel"] is not None
    has_android = device["android"] is not None
    explicit_brand = device["manufacturer"]
    eff_brand = explicit_brand or infer_manufacturer(device["model"])
    if not any((explicit_brand, has_model, has_kernel, has_android, device["chipset"])):
        return []

    matched: list[dict[str, Any]] = []
    for port in dataset["PORTS"]:
        item = _evaluate_port(port, device, model, eff_brand, explicit_brand, has_model, has_kernel, has_android)
        if item is not None:
            matched.append(item)
    matched.sort(key=lambda entry: (-entry["score"], entry["meta"]["name"]))
    return matched


def _evaluate_port(
    port: dict[str, Any],
    device: dict[str, Any],
    model: str,
    eff_brand: str,
    explicit_brand: str,
    has_model: bool,
    has_kernel: bool,
    has_android: bool,
) -> dict[str, Any] | None:
    if port.get("chipset") and device["chipset"] and device["chipset"] not in port["chipset"]:
        return None
    is_generic = "*" in port["mfr"]
    brand_hit = bool(eff_brand) and eff_brand in port["mfr"]
    models = port.get("models") or []
    best_kw_len = 0
    model_hit = False
    if has_model and models:
        for raw_kw in models:
            kw = norm(raw_kw)
            if kw and kw in model:
                model_hit = True
                best_kw_len = max(best_kw_len, len(kw))
    branches = port.get("branches") or []
    exact = port.get("exact") or []
    branch_hit = has_kernel and device["kernel"]["branch"] in branches
    exact_hit = has_kernel and device["kernel"]["ver"] in exact
    android_hit = has_android and device["android"] in (port.get("android") or [])

    if is_generic:
        include = (branch_hit or exact_hit) if (has_kernel and (branches or exact)) else True
    elif has_model and models:
        include = model_hit and (not explicit_brand or brand_hit)
        if include and has_kernel and (branches or exact):
            include = branch_hit or exact_hit
    elif eff_brand:
        include = brand_hit
        if include and has_kernel and (branches or exact):
            include = branch_hit or exact_hit
    else:
        include = False

    if not include:
        return None

    score = 0
    reasons: list[str] = []
    if model_hit:
        score += 60 + best_kw_len * 4
        reasons.append("לפי דגם")
    if exact_hit:
        score += 50
        reasons.append(f"קרנל מדויק {device['kernel']['ver']}")
    elif branch_hit:
        score += 22
        reasons.append(f"ענף קרנל {device['kernel']['branch']}")
    if brand_hit:
        score += 30
        reasons.append("יצרן" if explicit_brand else "יצרן (זוהה מהדגם)")
    if is_generic:
        score += 5
        if not model_hit:
            reasons.append("כלי כללי")
    if android_hit:
        score += 10
        reasons.append(f"אנדרואיד {device['android']}")
    if port.get("verified"):
        score += 9
    if port.get("shizuku") and device["shizuku"]:
        score += 4
        reasons.append("Shizuku ✓")
    if not reasons:
        reasons.append("כלי כללי")
    return {"meta": port, "score": score, "reasons": reasons}


def _match_research_item(item_id: str, d: dict[str, Any]) -> dict[str, str] | None:
    k = d["kernel"]
    if item_id == "bad-epoll":
        if not k:
            return None
        if k["branch"] == "5.15" and ver_gte(k, "5.15.209"):
            return {"status": "check", "reason": "5.15.209+ בטווח המתועד (ללא exploit פומבי מלא)."}
        if k["branch"] == "6.1" and ver_gte(k, "6.1.175"):
            return {"status": "check", "reason": "6.1.175+ בטווח המתועד (ללא exploit פומבי מלא)."}
        if k["major"] == 6 and 4 <= k["minor"] <= 17:
            return {"status": "check", "reason": "6.4 עד <6.18.33 בטווח המתועד."}
        if k["major"] == 6 and k["minor"] == 18 and not ver_gte(k, "6.18.33"):
            return {"status": "check", "reason": "6.18 לפני 6.18.33 בטווח המתועד."}
        if (k["major"] == 6 and k["minor"] == 19) or (k["major"] == 7 and k["minor"] == 0 and not ver_gte(k, "7.0.10")):
            return {"status": "check", "reason": "6.19–7.0 לפני 7.0.10 בטווח המתועד."}
        return {"status": "na", "reason": "מחוץ לטווח או מתוקן."}
    if item_id == "adreno":
        if d["chipset"] != "snapdragon" and d["manufacturer"] != "qualcomm":
            return {"status": "na", "reason": ""} if (d["chipset"] or d["manufacturer"]) else None
        if d["spl"] and spl_gte(d["spl"], 2025, 6, 1):
            return {"status": "na", "reason": "תוקן ב-SPL יוני 2025."}
        return {"status": "check", "reason": "Qualcomm Adreno KGSL (CVE-2025-21479)."}
    if item_id == "21385":
        if d["chipset"] != "snapdragon" and d["manufacturer"] != "qualcomm":
            return {"status": "na", "reason": ""} if (d["chipset"] or d["manufacturer"]) else None
        if d["spl"] and spl_gte(d["spl"], 2026, 3, 5):
            return {"status": "na", "reason": "תוקן ב-SPL 2026-03-05."}
        return {"status": "check", "reason": "Qualcomm graphics integer overflow (CVE-2026-21385)."}
    if item_id == "tlpe":
        if d["android"] is None:
            return None
        if d["android"] < 17 or (d["spl"] and spl_gte(d["spl"], 2026, 9, 1)):
            return {"status": "na", "reason": "לא רלוונטי או תוקן."}
        return {"status": "check", "reason": "Android 17 Telecom logic bug (שלב ביניים, לא root)."}
    if item_id == "zygote":
        if d["android"] is None:
            return None
        if d["android"] > 14 or (d["spl"] and spl_gte(d["spl"], 2024, 6, 1)):
            return {"status": "na", "reason": "תוקן."}
        return {"status": "check", "reason": "Zygote command injection (CVE-2024-31317, uid 1000)."}
    if item_id == "magica":
        if d["android"] is None:
            return None
        if not (10 <= d["android"] <= 16):
            return {"status": "na", "reason": "Magica מתועדת ל-Android 10–16."}
        return {"status": "info", "reason": "כלי המשך לעקיפת seccomp כש-SELinux כבר permissive."}
    if item_id == "uar-variant":
        return {"status": "info", "reason": "UAR variant (IPV6_ADDRFORM) — תוקן ב-31c5ea8a3296."} if k else None
    if item_id == "43074":
        return {"status": "info", "reason": "N-day פתוח של NebuSec — טרם נבדק לעומק."}
    if item_id == "ripimali":
        is_hit = d["chipset"] == "amlogic" or d["manufacturer"] == "amlogic" or (
            d["manufacturer"] == "xiaomi" and bool(re.search(r"mitv|mi tv", d["model"], re.I))
        )
        return {"status": "info", "reason": "prior art ל-Mali Utgard."} if is_hit else {"status": "na", "reason": ""}
    if item_id == "c98499":
        if not k:
            return None
        return {"status": "info", "reason": "ToolSerial OOB read — KASLR leak לשרשרת 99491."} if k["branch"] in KMI_BRANCHES else {"status": "na", "reason": ""}
    return None


def _parse_android(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(str(value).strip().split(".")[0])
    except ValueError:
        return None


def evaluate(
    raw_input: dict[str, Any] | None = None,
    dataset: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """מריץ התאמה מקומית מלאה ומחזיר תוצאות ממוינות בדומה ל-finder-engine.js."""
    data = dataset or load_dataset()
    inp = raw_input or {}
    channel = str(inp.get("channel") or "").strip()
    device: dict[str, Any] = {
        "manufacturer": str(inp.get("manufacturer") or "").strip(),
        "model": str(inp.get("model") or "").strip(),
        "android": _parse_android(inp.get("android")),
        "chipset": str(inp.get("chipset") or "").strip(),
        "kernelRaw": str(inp.get("kernelRaw") or "").strip(),
        "splRaw": str(inp.get("splRaw") or "").strip(),
        "shizuku": bool(inp.get("shizuku")),
        "channel": channel,
    }
    device["kernel"] = parse_kernel(device["kernelRaw"])
    device["spl"] = parse_spl(device["splRaw"])
    status_map = data["STATUS"]

    exploits = []
    for meta in data["EXPLOITS"]:
        matcher = EXPLOIT_MATCHERS.get(meta["id"])
        verdict = matcher(device) if matcher else {"status": "unknown", "reason": ""}
        exploits.append(
            {
                "meta": meta,
                "status": verdict["status"],
                "reason": verdict.get("reason", ""),
                "pendingKernel": device["kernel"] is None and meta.get("category") == "kernel",
            }
        )
    exploits.sort(key=lambda item: status_map.get(item["status"], {"order": 9})["order"])

    research = []
    for meta in data.get("RESEARCH", []):
        verdict = _match_research_item(meta["id"], device)
        if verdict and verdict["status"] not in ("na", "patched"):
            research.append({"meta": meta, "status": verdict["status"], "reason": verdict["reason"]})
    research.sort(key=lambda item: status_map.get(item["status"], {"order": 9})["order"])

    ports = match_ports(device, data)
    if channel:
        exploits = [item for item in exploits if item["meta"].get("channel", "none") == channel]
        ports = [item for item in ports if item["meta"].get("channel", "none") == channel]
        research = [item for item in research if item["meta"].get("channel", "none") == channel]

    has_any = any(
        (
            device["manufacturer"],
            device["model"],
            device["android"] is not None,
            device["chipset"],
            device["kernelRaw"],
            device["splRaw"],
            device["shizuku"],
            channel,
        )
    )
    return {
        "device": device,
        "exploits": exploits,
        "ports": ports,
        "research": research,
        "hasAnyInput": has_any,
    }


def match_report(
    report: dict[str, Any],
    channel: str = "",
    shizuku: bool = False,
    dataset: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """מתרגם דוח אבחון של אפליקציית המחשב להרצת התאמה מקומית."""
    device = report.get("device") if isinstance(report.get("device"), dict) else {}
    android = report.get("android") if isinstance(report.get("android"), dict) else {}
    kernel = report.get("kernel") if isinstance(report.get("kernel"), dict) else {}
    model = str(device.get("model") or "").strip()
    codename = str(device.get("device") or "").strip()
    if codename and codename.lower() not in model.lower():
        model = f"{model} {codename}".strip()
    return evaluate(
        {
            "manufacturer": str(device.get("manufacturer") or ""),
            "model": model,
            "android": str(android.get("major") or android.get("release") or ""),
            "chipset": str(device.get("chipset") or ""),
            "kernelRaw": str(kernel.get("raw") or kernel.get("version") or ""),
            "splRaw": str(android.get("security_patch") or ""),
            "channel": channel,
            "shizuku": shizuku,
        },
        dataset=dataset,
    )


def format_match_summary(result: dict[str, Any], dataset: dict[str, Any] | None = None) -> str:
    """מייצר תקציר עברי קריא של תוצאות ההתאמה המקומית (אופליין)."""
    data = dataset or load_dataset()
    status_labels = data["STATUS"]
    channel_labels = data["CHANNEL"]
    exploits = result.get("exploits") or []
    ports = result.get("ports") or []
    research = result.get("research") or []
    active = [item for item in exploits if item["status"] != "na"]

    lines = [
        "=== התאמה מקומית (אופליין, מבוסס finder-data.js) ===",
        f"כלים פעילים: {len(active)} · פורטים תואמים: {len(ports)} · מחקרים: {len(research)}",
        "",
        "אקספלויטים וכלים מתועדים:",
    ]
    if not active:
        lines.append("  אין כלים רלוונטיים לפי הנתונים הקיימים.")
    for item in active:
        meta = item["meta"]
        st_label = status_labels.get(item["status"], {}).get("label", item["status"])
        ch_label = channel_labels.get(meta.get("channel", "none"), {}).get("label", "")
        lines.append(f"  - [{st_label}] {meta['name']} ({ch_label}): {item['reason']}")

    lines.append("")
    lines.append("פורטים קהילתיים מובילים:")
    if not ports:
        lines.append("  לא נמצאו פורטים תואמים.")
    for entry in ports[:10]:
        meta = entry["meta"]
        reasons = ", ".join(entry["reasons"])
        lines.append(f"  - {meta['name']} [{reasons}] — {meta['note']}")

    if research:
        lines.append("")
        lines.append("מחקרים וכלים מוגבלים:")
        for item in research:
            meta = item["meta"]
            st_label = status_labels.get(item["status"], {}).get("label", item["status"])
            lines.append(f"  - [{st_label}] {meta['name']}: {item['reason']}")

    lines.append("")
    lines.append("הערה: ההתאמה היא כלי אבחון בלבד ואינה מאשרת התאמת offsets/build או הרצת ניצול.")
    return "\n".join(lines)
