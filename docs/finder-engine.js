/* No-Bootloader Root Toolkit — מנוע ההתאמה (לוגיקה טהורה, ללא DOM).
   חשוף כ-FINDER_ENGINE בדפדפן וכ-module.exports ב-Node. */
(function (root) {
  'use strict';

  var DATA = root.FINDER_DATA;
  if (!DATA && typeof require !== 'undefined') DATA = require('./finder-data.js');
  var STATUS = DATA.STATUS;
  var DOCS = DATA.DOCS;

  /* ---------- זיהוי גרסאות ---------- */
  function parseKernel(raw) {
    if (raw == null) return null;
    var s = String(raw).trim();
    if (!s) return null;
    var m = s.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
    if (!m) return null;
    var major = parseInt(m[1], 10), minor = parseInt(m[2], 10), patch = m[3] ? parseInt(m[3], 10) : 0;
    var rcM = s.match(/-rc(\d+)/);
    var rc = rcM ? parseInt(rcM[1], 10) : null;
    var andM = s.match(/-android(\d+)(?:-(\d+(?:\.\d+)?))?/);
    return {
      raw: s, major: major, minor: minor, patch: patch, rc: rc,
      branch: major + '.' + minor, ver: major + '.' + minor + '.' + patch,
      androidHint: andM ? parseInt(andM[1], 10) : null
    };
  }

  function parseVer(str) {
    var m = String(str).match(/^(\d+)\.(\d+)(?:\.(\d+))?(?:-rc(\d+))?$/);
    if (!m) return null;
    return { major: +m[1], minor: +m[2], patch: m[3] ? +m[3] : 0, rc: m[4] ? +m[4] : null };
  }

  function cmpVer(a, b) {
    if (a.major !== b.major) return a.major < b.major ? -1 : 1;
    if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
    if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
    if (a.rc == null && b.rc == null) return 0;
    if (a.rc == null) return 1;   /* release > rc */
    if (b.rc == null) return -1;
    return a.rc === b.rc ? 0 : (a.rc < b.rc ? -1 : 1);
  }
  function verCmp(k, t) { return cmpVer(k, parseVer(t)); }
  function verGte(k, t) { return verCmp(k, t) >= 0; }
  function verLt(k, t) { return verCmp(k, t) < 0; }

  function parseSpl(raw) {
    if (!raw) return null;
    var m = String(raw).match(/(\d{4})-(\d{1,2})(?:-(\d{1,2}))?/);
    if (!m) return null;
    var mo = parseInt(m[2], 10), d = m[3] ? parseInt(m[3], 10) : 1;
    if (mo < 1 || mo > 12 || d < 1 || d > 31) return null;
    return { y: parseInt(m[1], 10), m: mo, d: d, raw: m[0] };
  }
  function splGte(spl, y, m, d) {
    return spl.y > y || (spl.y === y && (spl.m > m || (spl.m === m && spl.d >= d)));
  }

  function norm(s) {
    return String(s == null ? '' : s).toLowerCase().replace(/\s+/g, ' ').trim();
  }

  /* ניחוש יצרן משם הדגם כשהיצרן לא נבחר בטופס */
  var BRAND_HINTS = [
    ['samsung', /galaxy|samsung|\bsm-[a-z]\d/],
    ['google', /pixel|chromecast|sabrina/],
    ['xiaomi', /xiaomi|redmi|\bpoco\b|mitv|mi tv|\b(prague|dada|vermeer|popsicle|pudding|xmen)\b/],
    ['oneplus', /oneplus|\bopd2415\b|\bplz110\b|\bpyb110\b|\bace 6\b|\bop13\b/],
    ['oppo', /\boppo\b|\bpkb110\b|find x8|\bpkt110\b/],
    ['realme', /realme|\brmx\d/],
    ['vivo', /\bvivo\b|\biqoo\b|neo ?\d|\bpd2505\b|\bv23\d\d/],
    ['honor', /\bhonor\b|magicpad|\bylp-w00\b/],
    ['nothing', /\bnothing\b|\bphone 2\b|\bpong\b/],
    ['lenovo', /lenovo|legion|y700|tab pro|\btb\d{3}/],
    ['tmobile', /revvl|t-mobile/],
    ['meta', /\bquest\b/],
    ['amazon', /fire ?tv|amazon/],
    ['amlogic', /amlogic|s905/]
  ];
  function inferManufacturer(modelText) {
    var m = norm(modelText);
    if (!m) return '';
    for (var i = 0; i < BRAND_HINTS.length; i++) {
      if (BRAND_HINTS[i][1].test(m)) return BRAND_HINTS[i][0];
    }
    return '';
  }

  /* ---------- 15 הכלים המתועדים ---------- */
  var KMI_BRANCHES = ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'];

  function matchGhostLock(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'הזן גרסת קרנל (uname -r) כדי לבדוק מול גרסאות התיקון: 6.1.175, 6.6.140, 6.12.86, 6.18.27, 7.0.4.' };
    var fixes = { '6.1': '6.1.175', '6.6': '6.6.140', '6.12': '6.12.86', '6.18': '6.18.27', '7.0': '7.0.4' };
    if (verLt(k, '2.6.39')) {
      return { status: 'na', reason: 'הקרנל ישן מ-2.6.39 — מחוץ לטווח הפגיע של CVE-2026-43499.' };
    }
    if (fixes[k.branch]) {
      if (verGte(k, fixes[k.branch])) {
        return { status: 'patched', reason: 'הקרנל ' + k.ver + ' ≥ ' + fixes[k.branch] + ' — תוקן בענף ' + k.branch + ' (CVE-2026-43499). אם ה-build שלך לא מכיל את ה-backport, ה-exploit יראה בזמן ריצה.' };
      }
      return { status: 'likely', reason: 'הקרנל ' + k.ver + ' לפני התיקון ' + fixes[k.branch] + ' בענף ' + k.branch + ' — פגיע אם CONFIG_FUTEX_PI=y. נדרש פורט/offsets ל-build שלך (או בנייה מהמקור של NebuSec). הטווח הפגיע: 2.6.39–7.1.' };
    }
    if (k.major > 7 || (k.major === 7 && k.minor >= 1)) {
      return { status: 'patched', reason: 'התיקון נכנס ב-7.0.4 ולכן קיים ב-7.1+, לכאורה מתוקן (טווח המחקר המקורי: 2.6.39–7.1).' };
    }
    return { status: 'unknown', reason: 'אין גרסה מתוקנת מוצהרת לענף ' + k.branch + ' (התיקונים המתועדים: 6.1.175, 6.6.140, 6.12.86, 6.18.27, 7.0.4). הטווח הפגיע הוא 2.6.39–7.1 ויש פורטים קהילתיים גם ל-4.19 — ייתכן שפגיע; בדוק עם הכלי/הקהילה.' };
  }

  function matchDirtyFrag(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'DirtyFrag תלוי קרנל/build. מודולי KMI מובנים לענפים 5.10, 5.15, 6.1, 6.6, 6.12, 6.18 — הזן קרנל כדי לבדוק.' };
    var samsung = d.manufacturer === 'samsung';
    if (KMI_BRANCHES.indexOf(k.branch) >= 0) {
      return { status: 'check', reason: 'ענף ' + k.branch + ' — קיים מודול KMI מובנה. DirtyFrag/DFRoot בודקים את הקרנל בזמן ריצה; אם הלוג מציג "patching failed / device isn\'t vulnerable", כנראה שהקרנל תוקן או שיש מיטיגציה (נפוץ ב-6.1). דורש מנהל SU עם libksud.so' + (samsung ? '; ב-Samsung חובה diabl0w/KernelSU.' : '.') + ' ה-root זמני — reboot מנקה.' };
    }
    return { status: 'unknown', reason: 'אין מודול KMI מובנה לענף ' + k.branch + ' (הענפים הנתמכים: 5.10, 5.15, 6.1, 6.6, 6.12, 6.18). ייתכן שנדרש פורט, או שהקרנל מתוקן.' };
  }

  function matchDirtyWrap(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'DirtyWrap דורש CONFIG_TLS (מודול tls נטען) וקרנל לא מתוקן. ה-KMI-genids נבנו לענפים 5.10, 5.15, 6.1, 6.6, 6.12, 6.18 — הזן קרנל.' };
    if (KMI_BRANCHES.indexOf(k.branch) >= 0) {
      var tested = k.branch === '6.6' && (k.patch === 144 || k.patch === 118);
      return { status: 'check', reason: 'ענף ' + k.branch + ': דרוש CONFIG_TLS (מודול tls זמין/טעון), adb shell (uid 2000) ו-log buffer לא במצב Off. ' + (tested ? 'הגרסה ' + k.ver + ' נבדקה בפועל על OnePlus CPH2653 / OPPO PKB110.' : 'ה-KMI-genids נבנו והוטמעו אך לא נבדקו על חומרה; ה-chain נבדק על OnePlus CPH2653 (6.6.144) ו-OPPO PKB110 (6.6.118) בלבד.') + ' אם ה-flag של cursor-wrap תוקן בקרנל, לא פגיע.' };
    }
    return { status: 'unknown', reason: 'אין KMI-genid מובנה לענף ' + k.branch + '. DirtyWrap דורש CONFIG_TLS; ייתכן שדרוש פורט.' };
  }

  function matchRebirthRoot(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'RebirthRoot אומת על Nothing Phone 2 (Android 16, 5.10.252) ודורש Shizuku; הזן קרנל כדי לבדוק.' };
    if (k.branch === '5.10' && k.patch === 252) {
      return { status: 'likely', reason: 'הקרנל 5.10.252 הוא הגרסה שעליה RebirthRoot אומת (Nothing Phone 2, Android 16 / Nothing OS 4.1, build B4.1-261014-1615). ה-exploit ספציפי ל-build/offsets ודורש Shizuku פעיל' + (d.shizuku ? ' (סומן כפעיל ✓)' : ' (לא סומן בשאלון)') + '; אם הקרנל כולל את commit 8cc3aef0cb19 — לא פגיע.' };
    }
    if (k.branch === '5.10') {
      return { status: 'check', reason: 'ענף 5.10 — UAR (CVE-2026-143204) תוקן ב-commit 8cc3aef0cb19 ואין גרסת stable מתועדת. RebirthRoot אומת רק על Nothing Phone 2 עם 5.10.252; לקרנל 5.10 אחר נדרש פורט/בדיקת build.' };
    }
    return { status: 'unknown', reason: 'UAR (CVE-2026-143204) הוא באג ב-TCP/IP שתוקן ב-commit 8cc3aef0cb19. RebirthRoot אומת רק על Nothing Phone 2 (Android 16, קרנל 5.10.252); למכשיר/קרנל אחר נדרשים offsets ופורט (תבנית: CVE-2026-143204-UAR-Android).' };
  }

  function match98260(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'CVE-2026-98260 תלוי build/offsets מדויקים. תוקן upstream d9ae467e617c (ראשון ב-6.12.112) — הזן קרנל.' };
    if (k.branch === '6.12') {
      if (verGte(k, '6.12.112')) return { status: 'patched', reason: 'הקרנל ' + k.ver + ' ≥ 6.12.112 — התיקון upstream d9ae467e617c נכנס לראשונה בגרסה זו.' };
      return { status: 'likely', reason: 'הקרנל ' + k.ver + ' < 6.12.112 — בטווח הפגיע (תוקן upstream d9ae467e617c, ראשון ב-6.12.112). נדרשים tracefs קריא, הרשאת shell, ופורט/offsets ל-build (למשל Xiaomi 17 6.12.69, Honor MagicPad3 Pro 6.12.38). אין להרוג תהליך parked.' };
    }
    if (KMI_BRANCHES.indexOf(k.branch) >= 0) {
      return { status: 'check', reason: 'אין גרסת תיקון מתועדת בענף ' + k.branch + ' (התיקון upstream d9ae467e617c, ראשון ב-6.12.112). קיימים פורטים מאומתים/קהילתיים ל-6.1.138, 6.1.145, 6.6.118, 6.12.69, 6.18.21 — כנראה פגיע אם אין backport. דורש tracefs קריא ופורט לפי build.' };
    }
    return { status: 'unknown', reason: 'אין מידע מתועד לענף ' + k.branch + '. התיקון upstream d9ae467e617c, ראשון ב-6.12.112; פורטים מתועדים בעיקר ל-6.1, 6.6, 6.12, 6.18.' };
  }

  function match99491(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'CVE-2026-99491 תלוי build (offsets, טבלת סמלים, נוכחות דרייבר wacom). פורטים מתועדים ל-GKI 5.15–6.18 — הזן קרנל.' };
    var all = ['5.15', '6.1', '6.6', '6.12', '6.18'];
    if (all.indexOf(k.branch) < 0) {
      return { status: 'unknown', reason: 'הפורטים המתועדים של CVE-2026-99491 הם ל-GKI 5.15–6.18; לענף ' + k.branch + ' אין מידע מתועד.' };
    }
    var exacts = { '6.18.21': 'OnePlus 16 PYB110', '6.12.58': 'iQOO 15 PD2505', '5.15.178': 'Redmi K70 vermeer' };
    if (exacts[k.ver]) {
      return { status: 'check', reason: 'קיים פורט מאומת ל-' + exacts[k.ver] + ' (' + k.ver + '). תוקן upstream ef32877368a7 (backport 6.12: 1178927ffa54) והתיקון לא נוכח ב-build-ים המכוונים — אך עדיין תלוי ב-build המדויק ובנוכחות דרייבר wacom; נדרש /dev/uhid מה-shell.' };
    }
    return { status: 'check', reason: 'ענף ' + k.branch + ': הפגיעוּת תלויה ב-build (האם נכלל ה-backport ef32877368a7 / 1178927ffa54) ובנוכחות דרייבר wacom; /dev/uhid נדרש. פורטים מתועדים ל-OnePlus 16 (6.18.21), iQOO 15 (6.12.58), Redmi K70 (5.15.178), uhidroot (35 builds) ו-1Root-S26.' };
  }

  function match64560(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'CVE-2026-64560: הוצג ב-5.7 ותוקן mainline 920f893f735e (2026-07-29). הזן קרנל כדי לבדוק מול 5.10.262, 5.15.213, 6.1.180, 6.6.147, 6.12.100, 6.18.41, 7.1.5, 7.2-rc3.' };
    if (verLt(k, '5.7')) return { status: 'na', reason: 'הקרנל ישן מ-5.7 — הבאג הוצג רק ב-5.7 (commit 55e8c8eb2c7b).' };
    var fixes = { '5.10': '5.10.262', '5.15': '5.15.213', '6.1': '6.1.180', '6.6': '6.6.147', '6.12': '6.12.100', '6.18': '6.18.41', '7.1': '7.1.5', '7.2': '7.2-rc3' };
    var splNote = '';
    if (d.spl && !splGte(d.spl, 2026, 8, 1)) splNote = ' SPL ' + d.spl.raw + ' ≤ 2026-08-01 — כמעט תמיד חסר את התיקון.';
    if (fixes[k.branch]) {
      if (verGte(k, fixes[k.branch])) {
        return { status: 'patched', reason: 'הקרנל ' + k.ver + ' ≥ ' + fixes[k.branch] + ' — תוקן בענף ' + k.branch + ' (mainline 920f893f735e).' };
      }
      return { status: 'likely', reason: 'הקרנל ' + k.ver + ' < ' + fixes[k.branch] + ' בענף ' + k.branch + ' — פגיע לפי הגרסה.' + splNote + ' ה-PoC הציבורי הוא trigger בלבד; ל-root נדרש פורט קהילתי (Xiaomi 18 Pro 6.18.21, OnePlus 15T 6.12.69, OnePlus Ace 6, Xiaomi 15, OnePlus 13, realme RMX5010, OnePlus Pad 3 6.6.118, realme RMX6699 6.6.118).' };
    }
    if (verGte(k, '7.2-rc3')) {
      return { status: 'patched', reason: 'הקרנל ' + k.ver + ' ≥ 7.2-rc3 — תוקן ב-mainline (commit 920f893f735e).' };
    }
    return { status: 'unknown', reason: 'אין גרסה מתוקנת מוצהרת לענף ' + k.branch + ' (התיקונים המתועדים: 5.10.262, 5.15.213, 6.1.180, 6.6.147, 6.12.100, 6.18.41, 7.1.5, 7.2-rc3; mainline 920f893f735e). הטווח הפגיע הוא 5.7 ומעלה — ייתכן שפגיע.' + splNote };
  }

  function matchFFWheel(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'CVE-2026-43049 תלוי build (offsets, קונפיג HID, נוכחות hid-logitech-hidpp). תוקן ב-f7a4c78bfeb3 עם backports 20130e92480a / 0e9b1ff406b1 (Bulletin 2026-09) — הזן קרנל ו-SPL.' };
    var spl = d.spl && splGte(d.spl, 2026, 9, 1);
    if (spl && KMI_BRANCHES.indexOf(k.branch) >= 0) {
      return { status: 'patched', reason: 'SPL ' + d.spl.raw + ' ≥ 2026-09-01 — אם ה-build מכיל את ה-backports של CVE-2026-43049 (20130e92480a / 0e9b1ff406b1), הוא מתוקן. המסלול המתועד מאומת על חומרה רק ב-Pixel; בכל מקרה נדרשים offsets ל-build.' };
    }
    if (KMI_BRANCHES.indexOf(k.branch) >= 0) {
      var splNote = d.spl && !spl ? ' SPL ' + d.spl.raw + ' < 2026-09-01 — סביר שחסר את ה-backports.' : '';
      return { status: 'check', reason: 'ענף ' + k.branch + ': FFWheel (hidpp_probe UAF דרך /dev/uhid) מאומת על חומרה ב-Pixel דרך recipe ffwheel של pixel-ksu-root. תוקן upstream f7a4c78bfeb3, backports 20130e92480a / 0e9b1ff406b1 (Bulletin 2026-09).' + splNote + ' נדרשים offsets/build מדויקים, גישה ל-/dev/uhid מה-shell והגדרת RECIPE/TARGET.' };
    }
    return { status: 'unknown', reason: 'אין מידע מתועד לענף ' + k.branch + ' (המסלול המתועד הוא GKI/Pixel). התיקון: f7a4c78bfeb3, backports 20130e92480a / 0e9b1ff406b1.' + (d.spl ? ' SPL ' + d.spl.raw + '.' : '') };
  }

  function matchSesame(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'Sesame מריץ GhostLock (43499) או InfinityCore Timer (98260) לפי הקרנל; 77 פרופילים ל-38 דגמים בקרנלים 5.10–6.12. הזן קרנל.' };
    if (k.branch === '5.4') {
      return { status: 'unknown', reason: 'קרנל 5.4: קיימים רק פרופילים ניסיוניים מובנים ל-Xiaomi 11 / 11 Pro, ומחולל הפרופילים לא תומך ב-5.4. אין נתוני הצלחה מתועדים.' };
    }
    if (['5.10', '5.15', '6.1', '6.6', '6.12'].indexOf(k.branch) >= 0) {
      var sam = d.manufacturer === 'samsung' ? ' ב-Samsung חובה מנהל diabl0w/KernelSU.' : '';
      return { status: 'check', reason: 'ענף ' + k.branch + ' נתמך: הכלי בוחר בין GhostLock ל-InfinityCore Timer ובונה פרופיל מה-kernel image (Qualcomm: xbl_config/uefi; MediaTek: vendor_boot/dtbo). שיעורי הצלחה מדודים משתנים לפי מסלול (select_stack 10/10, tcp_zerocopy 8/10, sigreturn 7/10).' + sam + ' צריך פרופיל ל-build המדויק — אין להעביר פרופיל בין קרנלים.' };
    }
    return { status: 'unknown', reason: 'אין מידע מתועד לענף ' + k.branch + ' ב-Sesame (הטווח: 5.10–6.12; 5.4 ניסיוני בלבד).' };
  }

  function matchSharkEn(d) {
    var mfr = d.manufacturer;
    if (mfr && ['oneplus', 'oppo', 'realme'].indexOf(mfr) < 0) {
      return { status: 'na', reason: 'Shark-en מתועד ל-OnePlus / OPPO / realme בלבד (התאמה לפי uname -r מלא).' };
    }
    if (!d.kernel) return { status: 'unknown', reason: 'Shark-en מתאים פרופיל לפי uname -r מלא (99491 WACOM או 98260 runner/Timer) — הזן קרנל.' };
    return { status: 'check', reason: 'OnePlus / OPPO / realme: מסלול 99491 או 98260 לפי ה-uname -r המלא; דרוש Stellar או Shizuku ואחד מ-7 מנהלי SU. קרנל שלא נכלל לא ירוץ. זהירות: CPH2841 (6.12.69) — reboot אקראי; V2502W (6.12.81) — 25/28 ריצות.' };
  }

  function matchOplusMultiRoot(d) {
    var mfr = d.manufacturer;
    if (mfr && ['oneplus', 'oppo', 'realme'].indexOf(mfr) < 0) {
      return { status: 'na', reason: 'Oplus Multi Root מתועד ל-OPPO / OnePlus / realme בלבד.' };
    }
    if (!d.kernel) return { status: 'unknown', reason: 'Oplus Multi Root מתאים פרופיל לפי uname -r מלא (99491 או 98260) — הזן קרנל.' };
    return { status: 'check', reason: 'OPPO / OnePlus / realme: מריץ 99491 או 98260 כ-shell דרך Shizuku או ADB אלחוטי מובנה, ואז טוען LKM של המנהל. ההתאמה לפי uname -r מלא; אחרי reboot עובר אוטומטית למסלול האחר. root זמני.' };
  }

  function matchUnisocSu(d) {
    var isUnisoc = d.manufacturer === 'unisoc' || d.chipset === 'unisoc' || (d.chipset === 'spreadtrum');
    if (!isUnisoc) {
      return { status: 'na', reason: "מיועד ל-Unisoc / Spreadtrum בלבד. בחר צ'יפסט או יצרן Unisoc אם המכשיר שלך כזה." };
    }
    if (d.android != null && d.android >= 14) {
      return { status: 'patched', reason: 'מאנדרואיד 14 הוסר sharedUserId ולכן SELinux חוסם את המימוש (CVE-2025-31710).' };
    }
    return { status: 'check', reason: "Unisoc / Spreadtrum עד Android 13: ניצול com.sprd.engineermode להתחברות ל-socket cmd_skt של cmd_services שרץ כ-root. SELinux נשאר Enforcing; תהליך רב-שלבי עם תזמון קריטי." };
  }

  function matchMtkSu(d) {
    var isMtk = d.manufacturer === 'mediatek' || d.chipset === 'mediatek';
    if (!isMtk) {
      return { status: 'na', reason: "מיועד ל-MediaTek (MT67xx, MT816x, MT817x, MT8183, MT6580) בלבד." };
    }
    var k = d.kernel;
    if (k && KMI_BRANCHES.indexOf(k.branch) >= 0) {
      return { status: 'unknown', reason: 'MediaTek על קרנל ' + k.branch + ': mtk-su הוא אקספלויט מ-2019, רלוונטי בעיקר ל-FW ישנים (קרנל 3.10–4.14) ומתוקן ב-FW חדשים. כנראה לא יעבוד — בדוק את גרסת ה-FW.' };
    }
    return { status: 'check', reason: "MediaTek: mtk-su (2019) — בינארי יחיד שמנצל חולשה בעיצוב התוכנה של MediaTek להעלאת shell ל-root זמני. רלוונטי בעיקר לקרנלים/FW ישנים (3.10–4.14, 2019 ומטה) ולא מוקשח; מתוקן ב-FW חדשים." };
  }

  function matchUtgard(d) {
    var model = norm(d.model);
    var isAmlogic = d.chipset === 'amlogic' || d.manufacturer === 'amlogic';
    var isMitv = (d.manufacturer === 'xiaomi' || !d.manufacturer) && /mitv|mi tv|mitv4|xmen|ansm0|tv/.test(model);
    if (!isAmlogic && !isMitv) {
      return { status: 'na', reason: 'מיועד ל-Xiaomi MiTV4 (Amlogic S905L2, Mali-400 Utgard, Linux 3.14.29, Android 6) או מכשיר Amlogic/TV ישן דומה. לא רלוונטי למכשיר זה.' };
    }
    var exact = /mitv4|mitv 4|xmen|ansm0|s905l2/.test(model) || (isAmlogic && d.kernel && d.kernel.branch === '3.14');
    if (exact) {
      return { status: 'likely', reason: 'MiTV4 / Mali-400 Utgard (ללא CVE): mali_mem_validation_check() == return OK → GPU DMA write → sys_call_table → kallsyms_lookup_name/memcpy → SELinux permissive → core_pattern. מאומת על MiTV4-ANSM0 (xmen), Android 6.0.1, Linux 3.14.29; משנה /system (מתקין su).' };
    }
    return { status: 'unknown', reason: 'Amlogic / Mali Utgard: ה-exploit המתועד אומת רק על Xiaomi MiTV4-ANSM0 (xmen), Linux 3.14.29, Android 6. מכשיר Amlogic אחר דורש פורט/בדיקה (prior art: RIPMaliUtgard).' };
  }

  var MATCHERS = {
    'deeppipe': matchDeepPipe,
    'cve-2026-43499-ghostlock': matchGhostLock,
    'dirtyfrag': matchDirtyFrag,
    'dirtywrap': matchDirtyWrap,
    'rebirthroot': matchRebirthRoot,
    'cve-2026-98260': match98260,
    'cve-2026-99491': match99491,
    'cve-2026-64560': match64560,
    'cve-2026-43049-ffwheel': matchFFWheel,
    'sesame': matchSesame,
    'shark-en': matchSharkEn,
    'oplus-multi-root': matchOplusMultiRoot,
    'unisoc-su': matchUnisocSu,
    'mtk-su': matchMtkSu,
    'mitv4-utgard-lpe': matchUtgard
  };

  /* ---------- פורטים ---------- */
  function matchPorts(d) {
    var hasModel = !!norm(d.model), hasKernel = !!d.kernel, hasAndroid = d.android != null;
    var explicitBrand = d.manufacturer || '';
    var effBrand = explicitBrand || inferManufacturer(d.model);
    var model = norm(d.model);
    if (!explicitBrand && !hasModel && !hasKernel && !hasAndroid && !d.chipset) return [];
    var out = [];
    DATA.PORTS.forEach(function (p) {
      if (p.chipset && p.chipset.length && d.chipset && p.chipset.indexOf(d.chipset) < 0) return;
      var isGeneric = p.mfr.indexOf('*') >= 0;
      var brandHit = !!effBrand && p.mfr.indexOf(effBrand) >= 0;
      var hasModels = !!(p.models && p.models.length);
      var bestKwLen = 0, modelHit = false;
      if (hasModel && hasModels) {
        for (var i = 0; i < p.models.length; i++) {
          var kw = norm(p.models[i]);
          if (kw && model.indexOf(kw) >= 0) {
            modelHit = true;
            if (kw.length > bestKwLen) bestKwLen = kw.length;
          }
        }
      }
      var branchHit = hasKernel && p.branches && p.branches.indexOf(d.kernel.branch) >= 0;
      var exactHit = hasKernel && p.exact && p.exact.indexOf(d.kernel.ver) >= 0;
      var androidHit = hasAndroid && p.android && p.android.indexOf(d.android) >= 0;
      var include = false;

      if (isGeneric) {
        if (hasKernel && (p.branches || p.exact)) include = branchHit || exactHit;
        else include = true;
      } else if (hasModel && hasModels) {
        /* פורט לדגמים ספציפיים — רק אם הדגם תואם (וליצרן שנבחר אין סתירה) */
        include = modelHit && (!explicitBrand || brandHit);
        if (include && hasKernel && (p.branches || p.exact)) include = branchHit || exactHit;
      } else if (effBrand) {
        include = brandHit;
        if (include && hasKernel && (p.branches || p.exact)) include = branchHit || exactHit;
      }
      if (!include) return;

      var score = 0, reasons = [];
      if (modelHit) { score += 60 + bestKwLen * 4; reasons.push('לפי דגם'); }
      if (exactHit) { score += 50; reasons.push('קרנל מדויק ' + d.kernel.ver); }
      else if (branchHit) { score += 22; reasons.push('ענף קרנל ' + d.kernel.branch); }
      if (brandHit) { score += 30; reasons.push('יצרן' + (explicitBrand ? '' : ' (זוהה מהדגם)')); }
      if (isGeneric) { score += 5; if (!modelHit) reasons.push('כלי כללי'); }
      if (androidHit) { score += 10; reasons.push('אנדרואיד ' + d.android); }
      if (p.verified) score += 9;
      if (p.shizuku && d.shizuku) { score += 4; reasons.push('Shizuku ✓'); }
      if (!reasons.length) reasons.push('כלי כללי');
      out.push({ meta: p, score: score, reasons: reasons });
    });
    out.sort(function (a, b) { return b.score - a.score || (a.meta.name < b.meta.name ? -1 : 1); });
    return out;
  }

  /* ---------- מחקרים וכלים מוגבלים ---------- */
  function matchBadEpoll(d) {
    var k = d.kernel;
    if (!k) return null;
    var tail = ' אין exploit פומבי מלא — מחקר/מידע.';
    var outOfRange = { status: 'na', reason: 'מחוץ לטווחים הפגיעים המתועדים של Bad Epoll (5.15.209→<5.16 · 6.1.175→<6.2 · 6.4→<6.18.33 · 6.19→<7.0.10) או שכבר תוקן.' };
    if (k.branch === '5.15') {
      return verGte(k, '5.15.209') ? { status: 'check', reason: '5.15.209 ומעלה (לפני 5.16) בטווח המתועד.' + tail } : outOfRange;
    }
    if (k.branch === '6.1') {
      return verGte(k, '6.1.175') ? { status: 'check', reason: '6.1.175 ומעלה (לפני 6.2) בטווח המתועד.' + tail } : outOfRange;
    }
    if (k.major === 6 && k.minor >= 4 && k.minor <= 17) {
      return { status: 'check', reason: '6.4 ומעלה עד לפני 6.18.33 בטווח המתועד.' + tail };
    }
    if (k.major === 6 && k.minor === 18) {
      return verGte(k, '6.18.33') ? { status: 'na', reason: 'תוקן ב-6.18.33.' } : { status: 'check', reason: '6.18 לפני 6.18.33 בטווח המתועד.' + tail };
    }
    if (k.major === 6 && k.minor === 19) {
      return { status: 'check', reason: '6.19 עד <7.0.10 בטווח המתועד.' + tail };
    }
    if (k.major === 7 && k.minor === 0) {
      return verGte(k, '7.0.10') ? { status: 'na', reason: 'תוקן ב-7.0.10.' } : { status: 'check', reason: '7.0 עד <7.0.10 בטווח המתועד.' + tail };
    }
    if (k.major > 7 || (k.major === 7 && k.minor >= 1)) return { status: 'na', reason: 'תוקן מ-7.1-rc1+.' };
    return outOfRange;
  }

  function matchAdreno(d) {
    var q = d.chipset === 'snapdragon' || d.manufacturer === 'qualcomm';
    if (!q) {
      if (d.chipset || d.manufacturer) return { status: 'na' };
      return null;
    }
    if (d.spl) {
      if (splGte(d.spl, 2025, 6, 1)) return { status: 'na', reason: 'SPL ≥ 2025-06 — תוקן ב-Qualcomm Security Bulletin יוני 2025.' };
      return { status: 'check', reason: 'SPL לפני יוני 2025 — ייתכן שפגיע ל-Adreno KGSL (CVE-2025-21479). רלוונטי ל-Adreno 7xx (Snapdragon 8-class); פורטים קהילתיים ל-iQOO Neo8, Legion Y700, REVVL 7 Pro 5G, Quest 3/3S. לא ל-Dimensity/Exynos/Unisoc.' };
    }
    return { status: 'check', reason: 'Qualcomm / Adreno: תוקן ב-Qualcomm Security Bulletin יוני 2025 — הזן SPL כדי לחדד. פורטים קהילתיים ל-Adreno 7xx: iQOO Neo8, Neo7 竞速版, Legion Y700, REVVL 7 Pro 5G, Quest 3/3S.' };
  }

  function match21385(d) {
    var q = d.chipset === 'snapdragon' || d.manufacturer === 'qualcomm';
    if (!q) {
      if (d.chipset || d.manufacturer) return { status: 'na' };
      return null;
    }
    if (d.spl) {
      if (splGte(d.spl, 2026, 3, 5)) return { status: 'na', reason: 'SPL ≥ 2026-03-05 — תוקן.' };
      return { status: 'check', reason: 'SPL לפני 2026-03-05 — ייתכן שפגיע ל-CVE-2026-21385 (Qualcomm graphics integer overflow, נוצל in-the-wild). אין כלי root פומבי מאומת.' };
    }
    return { status: 'check', reason: 'Qualcomm graphics — תוקן ב-SPL 2026-03-05+; הזן SPL. נוצל in-the-wild; אין כלי root פומבי מאומת.' };
  }

  function matchTlpe(d) {
    if (d.android == null) return null;
    if (d.android < 17) return { status: 'na', reason: 'הבאג הוצג באנדרואיד 17.' };
    if (d.spl && splGte(d.spl, 2026, 9, 1)) return { status: 'na', reason: 'תוקן ב-SPL 2026-09-01.' };
    return { status: 'check', reason: 'Android 17' + (d.spl ? ' עם SPL ' + d.spl.raw + ' (לפני 2026-09-01)' : ' (אם SPL < 2026-09-01)') + ': באג לוגי ב-Telecom (InCallController.serviceClassExists) → קוד Java בתוך system_server, uid 1000. שלב ביניים בלבד, לא root — משמש ב-LSPromise (Pixel 10) יחד עם DirtyFrag.' };
  }

  function matchZygote(d) {
    if (d.android == null) return null;
    if (d.android > 14) return { status: 'na', reason: 'תוקן מאנדרואיד 15.' };
    if (d.spl && splGte(d.spl, 2024, 6, 1)) return { status: 'na', reason: 'תוקן ב-SPL 2024-06-01.' };
    return { status: 'check', reason: 'Android 14 ומטה עם SPL ≤ 2024-05-01 — Zygote command injection (CVE-2024-31317); נותן uid 1000 / uid של אפליקציה, לא root ואינו עוקף SELinux. כלי מחקרי ותיק.' };
  }

  function matchMagica(d) {
    if (d.android == null) return null;
    if (d.android < 10 || d.android > 16) return { status: 'na', reason: 'Magica מתועדת ל-Android 10–16.' };
    return { status: 'info', reason: 'כלי המשך בלבד: עקיפת seccomp של setuid/gid כש-SELinux כבר permissive. אינה אקספלויט — דורשת שכבר הושגה פריצה/הרשאת root אחרת.' };
  }

  function matchUarVariant(d) {
    if (!d.kernel) return null;
    return { status: 'info', reason: 'UAR variant (IPV6_ADDRFORM / pinet6) — תוקן ב-commit 31c5ea8a3296; לא בשימוש ב-RebirthRoot.' };
  }

  function match43074() {
    return { status: 'info', reason: 'N-day פתוח של NebuSec ל-Linux/Android — טרם נבדק לעומק בפרויקט.' };
  }

  function matchRipMali(d) {
    if (!(d.chipset === 'amlogic' || d.manufacturer === 'amlogic' || (d.manufacturer === 'xiaomi' && /mitv|mi tv/i.test(d.model || '')))) {
      return { status: 'na' };
    }
    return { status: 'info', reason: 'prior art ל-Mali Utgard (r6p2+, פברואר 2026) — מחקר, ללא CVE. למימוש מאומת על MiTV4 ראו mitv4-utgard-lpe.' };
  }

  function match98499(d) {
    if (!d.kernel) return null;
    if (KMI_BRANCHES.indexOf(d.kernel.branch) >= 0) {
      return { status: 'info', reason: 'ToolSerial usage OOB read → דליפת KASLR; משמש בשרשרת CVE-2026-99491, אינו root בעצמו.' };
    }
    return { status: 'na' };
  }

  /* ---------- DeepPipe (selfbuilt, CVE-2022-0847) ---------- */
  function matchDeepPipe(d) {
    var k = d.kernel;
    if (!k) return { status: 'unknown', reason: 'חסר uname -r — כדי לבדוק Dirty Pipe (קרנל 5.8–5.16) יש להזין את הקרנל.' };
    if (verLt(k, '5.8')) return { status: 'na', reason: 'קרנל ' + k.ver + ' — מתחת ל-5.8; Dirty Pipe לא קיים בענף.' };
    if (k.major > 5 || (k.major === 5 && k.minor >= 17)) return { status: 'na', reason: 'קרנל ' + k.ver + ' — אחרי התיקון upstream (5.17).' };
    var fixed = (k.minor === 16 && verGte(k, '5.16.11')) ||
                (k.minor === 15 && verGte(k, '5.15.25')) ||
                (k.minor === 10 && verGte(k, '5.10.102'));
    if (fixed) return { status: 'patched', reason: 'קרנל ' + k.ver + ' — גרסה מתוקנת (5.16.11 / 5.15.25 / 5.10.102).' };
    if (d.spl && splGte(d.spl, 2022, 4, 1)) return { status: 'patched', reason: 'SPL ' + d.spl.raw + ' — התיקון נכנס באנדרואיד באפריל 2022.' };
    return { status: 'likely', reason: 'קרנל ' + k.ver + ' בטווח הפגיע 5.8–5.16. ל-DeepPipe (runas-su) נדרש בנוסף SELinux Disabled/Permissive מראש (head units / TV boxes); על enforcing — לא עובד.' };
  }

  var RESEARCH = [
    { id: 'bad-epoll', channel: 'none', name: 'Bad Epoll', cve: 'CVE-2026-46242', kind: 'UAF ב-eventpoll (ep_remove מול __fput)', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/achrafzaryouh/CVE-2026-46242', match: matchBadEpoll },
    { id: 'adreno', channel: 'none', name: 'Adreno KGSL', cve: 'CVE-2025-21479', kind: 'GPU micronode / SMMU → arbitrary physical R/W', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/zhuowei/cheese', match: matchAdreno },
    { id: '21385', channel: 'none', name: 'CVE-2026-21385', cve: 'CVE-2026-21385', kind: 'Qualcomm graphics integer overflow (נוצל in-the-wild)', docs: DOCS + 'research-and-limited.md', repo: '', match: match21385 },
    { id: 'tlpe', channel: 'none', name: 'TLPE', cve: 'CVE-2026-49881', kind: 'Telecom logic bug → קוד Java ב-system_server', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/Supersonic/TLPE', match: matchTlpe },
    { id: 'zygote', channel: 'none', name: 'Zygote command injection', cve: 'CVE-2024-31317', kind: 'Zygote command injection (uid 1000, לא root)', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/rabits/zygote-CVE-2024-31317', match: matchZygote },
    { id: 'magica', channel: 'none', name: 'Magica', cve: '', kind: 'עקיפת seccomp כש-SELinux כבר permissive', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/vvb2060/Magica', match: matchMagica },
    { id: 'uar-variant', channel: 'none', name: 'UAR variant — IPV6_ADDRFORM', cve: 'CVE-2026-143466', kind: 'UAR variant (pinet6)', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/V4bel/UAR', match: matchUarVariant },
    { id: '43074', channel: 'none', name: 'N-day — NebuSec', cve: 'CVE-2026-43074', kind: 'LPE ל-Linux/Android — טרם נבדק לעומק', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/NebuSec/CyberMeowfia/tree/main/security-research/Ndays/Android-CVE-2026-43074', match: match43074 },
    { id: 'ripimali', channel: 'none', name: 'RIPMaliUtgard', cve: '', kind: 'Mali Utgard GPU LPE (prior art)', docs: DOCS + 'research-and-limited.md', repo: 'https://github.com/lr-m/RIPMaliUtgard', match: matchRipMali },
    { id: 'c98499', channel: 'none', name: 'CVE-2026-98499', cve: 'CVE-2026-98499', kind: 'ToolSerial OOB read (KASLR leak לשלב בשרשרת 99491)', docs: DOCS + 'cve-2026-99491.md', repo: 'https://github.com/woshigenm/CVE-2026-99491', match: match98499 }
  ];

  /* ---------- היסטוריה ---------- */
  function matchHistory(d) {
    var out = [], k = d.kernel, a = d.android;
    if ((k && verLt(k, '3.14.5')) || (a != null && a <= 4)) {
      out.push({ name: 'Towelroot (CVE-2014-3153)', note: 'אקספלויט futex — אנדרואיד 4.4 ומטה / קרנל < ~3.14.5; מתוקן מאז 2014.' });
    }
    if (a != null && a <= 4) out.push({ name: 'Framaroot', note: 'אפליקציה מרובת אקספלויטים לאנדרואיד 4.x — היסטורי.' });
    if (a != null && a <= 9) out.push({ name: 'KingoRoot / KingRoot / iRoot', note: 'כלים סגורים לאנדרואיד ישן — לא מומלץ (קוד סגור, פרטיות).' });
    if (k && verGte(k, '2.6.22') && (k.major < 4 || (k.major === 4 && k.minor < 9))) {
      out.push({ name: 'Dirty COW (CVE-2016-5195)', note: 'אקספלויט COW — קרנל 2.6.22–4.8; מתוקן.' });
    }
    if (k && k.major === 4 && k.minor >= 4 && k.minor <= 14) {
      out.push({ name: 'CVE-2019-2215', note: 'binder UAF — קרנל 4.4–4.14 (למשל Pixel 2); מתוקן.' });
    }
    if ((k && verGte(k, '5.8') && verLt(k, '5.17')) || (!k && a != null && a >= 11 && a <= 12)) {
      out.push({ name: 'Dirty Pipe (CVE-2022-0847)', note: 'pipe-buffer overflow — קרנל 5.8–5.16 / אנדרואיד 12; מתוקן.' });
    }
    return out;
  }

  function evaluate(input) {
    input = input || {};
    var android = input.android;
    if (android === '' || android == null) android = null;
    else android = parseInt(android, 10);
    if (isNaN(android)) android = null;
    var d = {
      manufacturer: input.manufacturer || '',
      model: String(input.model || '').trim(),
      android: android,
      chipset: input.chipset || '',
      kernelRaw: String(input.kernelRaw || '').trim(),
      splRaw: String(input.splRaw || '').trim(),
      shizuku: !!input.shizuku,
      channel: input.channel || ''
    };
    d.kernel = parseKernel(d.kernelRaw);
    d.spl = parseSpl(d.splRaw);
    d.androidInferred = null;
    if (d.android == null && d.kernel && d.kernel.androidHint && d.kernel.androidHint >= 10 && d.kernel.androidHint <= 19) {
      d.androidInferred = d.kernel.androidHint;
    }

    var exploits = DATA.EXPLOITS.map(function (meta) {
      var r = MATCHERS[meta.id] ? MATCHERS[meta.id](d) : { status: 'unknown', reason: '' };
      return {
        meta: meta, status: r.status, reason: r.reason || '',
        pendingKernel: !d.kernel && meta.category === 'kernel'
      };
    });
    exploits.sort(function (a, b) {
      return (STATUS[a.status] || { order: 9 }).order - (STATUS[b.status] || { order: 9 }).order;
    });

    var research = [];
    RESEARCH.forEach(function (meta) {
      var r = meta.match(d);
      if (r && r.status !== 'na' && r.status !== 'patched') research.push({ meta: meta, status: r.status, reason: r.reason || '' });
    });
    research.sort(function (a, b) { return (STATUS[a.status] || { order: 9 }).order - (STATUS[b.status] || { order: 9 }).order; });

    var hasAny = !!(d.manufacturer || d.model || d.android != null || d.chipset || d.kernelRaw || d.splRaw || d.shizuku || d.channel);
    return { device: d, exploits: exploits, ports: matchPorts(d), research: research, history: matchHistory(d), hasAnyInput: hasAny };
  }

  var API = {
    parseKernel: parseKernel, parseSpl: parseSpl, parseVer: parseVer, cmpVer: cmpVer,
    verCmp: verCmp, verGte: verGte, verLt: verLt, splGte: splGte,
    evaluate: evaluate, matchPorts: matchPorts, matchHistory: matchHistory,
    inferManufacturer: inferManufacturer, norm: norm,
    RESEARCH: RESEARCH, MATCHERS: MATCHERS
  };
  root.FINDER_ENGINE = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
})(typeof window !== 'undefined' ? window : globalThis);
