"""מסנכרן את app/desktop/finder_dataset.json מתוך docs/finder-data.js.

מקור האמת נשאר docs/finder-data.js של מנוע ההתאמה בדפדפן.
הרצה: python app/desktop/sync_finder_dataset.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

DESKTOP_DIR = Path(__file__).resolve().parent
REPO_DIR = DESKTOP_DIR.parents[1]
FINDER_DATA_JS = REPO_DIR / "docs" / "finder-data.js"
FINDER_ENGINE_JS = REPO_DIR / "docs" / "finder-engine.js"
OUTPUT_JSON = DESKTOP_DIR / "finder_dataset.json"

_EXPORT_SCRIPT = """
const data = require(process.argv[1]);
const eng = require(process.argv[2]);
const research = eng.RESEARCH.map(({ match, ...meta }) => meta);
const payload = {
  schema: 1,
  source: 'docs/finder-data.js + docs/finder-engine.js',
  REPO: data.REPO,
  DOCS: data.DOCS,
  MFR_LABEL: data.MFR_LABEL,
  CHIPSET_LABEL: data.CHIPSET_LABEL,
  KMI_HINT: data.KMI_HINT,
  STATUS: data.STATUS,
  CHANNEL: data.CHANNEL,
  FAMILY: data.FAMILY,
  EXPLOITS: data.EXPLOITS,
  PORTS: data.PORTS,
  RESEARCH: research,
};
process.stdout.write(JSON.stringify(payload, null, 2) + '\\n');
"""


def export_dataset(
    finder_data_js: Path = FINDER_DATA_JS,
    finder_engine_js: Path = FINDER_ENGINE_JS,
    output_json: Path = OUTPUT_JSON,
) -> dict[str, object]:
    """מייצא את נתוני ה-Finder ל-JSON מקומי לעבודה אופליין."""
    result = subprocess.run(
        ["node", "-e", _EXPORT_SCRIPT, str(finder_data_js), str(finder_engine_js)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "כשל בייצוא נתוני ה-Finder.")
    dataset = json.loads(result.stdout)
    output_json.write_text(
        json.dumps(dataset, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return dataset


if __name__ == "__main__":
    try:
        exported = export_dataset()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"שגיאה: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(
        f"סונכרנו {len(exported['EXPLOITS'])} כלים, "
        f"{len(exported['PORTS'])} פורטים ו-{len(exported['RESEARCH'])} מחקרים -> {OUTPUT_JSON}"
    )
