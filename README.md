# No-Bootloader Root Toolkit

אוסף מתועד של כלים, אקספלויטים ומחקרים להשגת **ROOT באנדרואיד ללא פתיחת bootloader**.

- 🌐 **אתר הפרויקט:** https://unisocsu.github.io/nobootloader-root-toolkit/
- 🧭 **מנוע התאמה (אתר):** https://unisocsu.github.io/nobootloader-root-toolkit/finder.html — הזן יצרן, דגם, Android, קרנל (`uname -r`) וצ'יפסט וקבל כלים, פורטים ומחקרים מותאמים.
- 💻 **ריפו:** https://github.com/unisocsu/nobootloader-root-toolkit

> **סטטוס הפרויקט:** עבודה בתהליך. הרשימה נבנית בהדרגה; כל ערך מתועד בקובץ נפרד עם מקור, תנאי תאימות ומדריך שימוש.
> **עודכן 2026-12-21:** נוסף סעיף **GhostLock (CVE-2026-43499)** באפליקציית האנדרואיד — בדיקת התאמה בקריאה בלבד (קרנל, Exynos, `CONFIG_FUTEX_PI`, ABI, root ואפליקציית LSPrivilege), פתיחת האפליקציה הרשמית המותקנת, מדריך הרצה ופקודות ADB. build אופציונלי (`-PbundleGhostLockFork=true`) אורז APK של פורק קהילתי Android 11 שלא נבדק (arm64-v8a, minSdk 30, ללא פרופיל Exynos/Android 11) ומעביר אותו למתקין של אנדרואיד לאחר אזהרה ואישור המשתמש; build אופציונלי שני (`-PbundleKernelSuManager=true`, או יחד עם הפורק) אורז את APK של מנהל **BakaSU v1.0.0** ממשפחת KernelSU (`com.resukisu.resukisu`, GPL-3.0, arm64-v8a, minSdk 26) ומוסיף כפתור **התקנת BakaSU** עם אותה זרימת אישור והעברה למתקין של אנדרואיד. התקנת BakaSU לבדה אינה מעניקה root ואינה טוענת את KernelSU; לפי מחרוזות ה-KMI ב-`libksud.so` שלו אין בו Android 11 (5.4) או 4.14/4.19, ולפורק אין פרופיל Exynos/Android 11 — ולכן השילוב עדיין אינו פותר את התאמת הטאבלט. אין התקנה שקטה ואין הרצת ניצול אוטומטית.
> **עודכן 2026-12-20:** נוספו DirtyFrag/DFRoot, DirtyWrap/DWRoot, RebirthRoot (UAR), CVE-2026-98260, CVE-2026-99491 (+98499), CVE-2026-64560, CVE-2026-43049 (FFWheel), כלי-העל Sesame / Shark-en / Oplus Multi Root, MiTV4 Utgard LPE, מדור [מחקרים וכלים מוגבלים](docs/research-and-limited.md) ו-[מנוע ההתאמה](https://unisocsu.github.io/nobootloader-root-toolkit/finder.html).

---

## ⚠️ הצהרה

התוכן כאן הוא למטרות **מחקר אבטחה, למידה ובדיקה על מכשירים בבעלותך בלבד**.
- שימוש בכלי root עלול לגרום ל-**אובדן נתונים, bootloop, Brick מלא**.
- שימוש על מכשיר שאינו שלך מהווה עבירה פלילית.
- אין אחריות לכל נזק. גבה לפני שאתה נוגע במשהו.

---

## מה זה "root ללא bootloader"?

רוב שיטות ה-root המודרניות דורשות `fastboot oem unlock` — פעולה שמוחקת את המכשיר, מבטלת אחריות, ולעיתים קרובות חסומה על ידי היצרן או המפעיל.

השיטות ברשימה הזו **עוקפות** את הצורך הזה, בדרך כלל באחת מאלה:

| גישה | תיאור |
|---|---|
| **אקספלויט בקרנל** | ניצול חולשת UAF / OOB / page-cache write בקרנל כדי להשיג קריאה/כתיבה, לשנות `cred` ולהעביר את SELinux ל-Permissive |
| **אקספלויט בדרייבר יצרן** | ניצול דרייברים ספציפיים ל-MediaTek / Unisoc / Qualcomm / Mali |
| **ממשק יצרן לא מאובטח** | שירות או socket שרץ כ-root וחושף הרצת פקודות |
| **temp-root → KernelSU / LKM** | root זמני (לרוב דרך page-cache write או UAF) שמשמש לטעינת מודול KernelSU לא חתום (`ksud late-load`) ולפתרון עמיד יותר |

---

## רשימת הכלים

| # | כלי | קטגוריה | צ'יפסט / טווח | סטטוס | תיעוד |
|---|---|---|---|---|---|
| 1 | **mtk-su** | אקספלויט דרייבר יצרן | MediaTek (2019) | תלוי פאץ' בטחוני | [docs/mtk-su.md](docs/mtk-su.md) |
| 2 | **unisoc-su** | ממשק יצרן לא מאובטח (CVE-2025-31710) | Unisoc, עד אנדרואיד 13 | חסום מאנדרואיד 14 | [docs/unisoc-su.md](docs/unisoc-su.md) |
| 3 | **GhostLock (CVE-2026-43499)** | UAF ב-futex-PI (`remove_waiter`) | קרנל Linux 2.6.39–7.1 עם `CONFIG_FUTEX_PI=y` | exploit פומבי מלא; תוקן בקרנלים עדכניים | [docs/cve-2026-43499-ghostlock.md](docs/cve-2026-43499-ghostlock.md) |
| 4 | **DirtyFrag / DFRoot (CVE-2026-43284)** | page-cache write דרך XFRM/ESP (AES-CBC) | קרנלים פגיעים; Samsung-first + פורטים ל-OPPO/OnePlus/Xiaomi/vivo | פעיל (DirtyFrag v1.19); 8 מודולי KMI | [docs/dirtyfrag.md](docs/dirtyfrag.md) |
| 5 | **DirtyWrap / DWRoot (CVE-2026-145930)** | page-cache write דרך kTLS (`sk_msg_clone`) | דורש `CONFIG_TLS`; נבדק על OnePlus CPH2653 ו-OPPO PKB110 | DWRoot בוחר אוטומטית DirtyWrap / DirtyFrag | [docs/dirtywrap.md](docs/dirtywrap.md) |
| 6 | **RebirthRoot (CVE-2026-143204 — UAR)** | UAF ב-TCP/IP (Use-After-Rebirth) | Nothing Phone 2 (Android 16, 5.10.252) | v1.1; דורש Shizuku | [docs/rebirthroot.md](docs/rebirthroot.md) |
| 7 | **CVE-2026-98260** | UAF ב-POSIX CPU timers → `rb_erase()` zero-write | GKI 5.10–6.18, התאמה לפי build | פורטים מאומתים (Xiaomi 17, iQOO Z9 Turbo ועוד) | [docs/cve-2026-98260.md](docs/cve-2026-98260.md) |
| 8 | **CVE-2026-99491 (+ CVE-2026-98499)** | UAF ב-wacom HID דרך `/dev/uhid` | GKI 5.15–6.18, התאמה לפי build | מאומת על OnePlus 16 / iQOO 15 / Redmi K70 | [docs/cve-2026-99491.md](docs/cve-2026-99491.md) |
| 9 | **CVE-2026-64560** | UAF ב-POSIX CPU timers — non-leader `exec()` race | Linux 5.7+ עד תיקוני 2026-08 | PoC trigger ציבורי + פורטים קהילתיים | [docs/cve-2026-64560.md](docs/cve-2026-64560.md) |
| 10 | **MiTV4 / Amlogic Utgard LPE** (ללא CVE) | GPU DMA write (Mali-400) | Xiaomi MiTV4, Android 6.0.1, Linux 3.14.29 | מאומת על חומרה; מתקין `su` ב-`/system` | [docs/mitv4-utgard-lpe.md](docs/mitv4-utgard-lpe.md) |
| 11 | **FFWheel (CVE-2026-43049)** | UAF ב-HID (`hidpp_probe`) דרך `/dev/uhid` | GKI Pixel, התאמה לפי build | מאומת על חומרה; recipe ב-`pixel-ksu-root` | [docs/cve-2026-43049-ffwheel.md](docs/cve-2026-43049-ffwheel.md) |
| 12 | **Sesame** | כלי-על: GhostLock (43499) + InfinityCore Timer (98260) | קרנלים 5.10–6.12; 77 פרופילים / 38 דגמים | מחולל פרופילים + מסלולי page-free | [docs/sesame.md](docs/sesame.md) |
| 13 | **Shark-en** | כלי-על: 99491 (WACOM) + 98260 (runner/Timer) | OnePlus / OPPO / realme לפי `uname -r` | 2.6.4; 7 מנהלי SU | [docs/shark-en.md](docs/shark-en.md) |
| 14 | **Oplus Multi Root** | כלי-על: 99491 + 98260 | OPPO / OnePlus / realme | Shizuku או ADB אלחוטי מובנה | [docs/oplus-multi-root.md](docs/oplus-multi-root.md) |

בנוסף ב-[TOOLS.md](TOOLS.md): טבלאות תאימות וגרסאות מתוקנות, **פורטים ואפליקציות קהילתיות** (DirtyFrag, 98260, 99491, 64560, Adreno, GhostLock וכלי-העל Sesame / Shark-en / Oplus Multi Root / Chillet's Laboratory / yuehong), **7 אקספלויטים היסטוריים** (Towelroot, Dirty COW, Dirty Pipe, CVE-2019-2215 ועוד) ומדור [מחקרים וכלים מוגבלים](docs/research-and-limited.md) — Bad Epoll (CVE-2026-46242), Adreno KGSL (CVE-2025-21479), CVE-2026-49881, Zygote (CVE-2024-31317), Magica, CVE-2026-21385, UAR variant (CVE-2026-143466) ועוד.

ה-dataset של מנוע ההתאמה כולל 72 רשומות פורטים/כלים/מחקרים נלווים (66 כרטיסי הפורטים באתר בתוספת פורטים מתוך TOOLS.md), 14 כלים מתועדים ו-10 מחקרים.

---

## 🧭 מנוע התאמה (מכשיר ↔ כלים ופורטים)

דף אינטראקטיבי סטטי ב-[docs/finder.html](docs/finder.html) (זמין גם באתר: `…/finder.html`) שמאפשר להזין פרטי מכשיר ולקבל רשימה ממוינת של כלים, פורטים ומחקרים מתוך התיעוד בריפו.

**מה מזינים:** יצרן, דגם / שם קוד / מספר דגם, גרסת Android, גרסת קרנל (`uname -r` חופשי — המנוע מחלץ `major.minor.patch`, ענף וסיומת `rc`), צ'יפסט/GPU, SPL (אופציונלי) וסימון Shizuku.

**מה מקבלים:**

- **פורטים ואפליקציות מותאמים** — קודם כל פורטים שה-dגם/שם הקוד שהוזנו מופיע בהם, ואחר כך התאמות לפי יצרן, ענף קרנל וכלים כלליים. כל כרטיס מציג למה הוא הותאם, הערה מתועדת וקישור לתיעוד.
- **אקספלויטים מתועדים** — לכל אחד מ-14 הכלים המתועדים סטטוס: *כנראה פגיע*, *דורש בדיקה / תלוי build*, *תוקן*, *לא ידוע — חסר מידע* או *לא רלוונטי*, עם הסבר, תנאי סף וקישורים.
- **מחקרים וכלים מוגבלים** — התאמה לפי צ'יפסט / SPL / Android (Adreno, Bad Epoll, TLPE, Zygote, Magica ועוד).
- **אקספלויטים היסטוריים** — התאמה בסיסית לקרנל/Android ישנים.

**עקרונות:**

- הכול רץ בדפדפן (JavaScript וניל, ללא backend, ללא שליחת נתונים). אפשר לשתף תוצאה בקישור עם פרמטרים (`?mfr=…&model=…&android=…&kernel=…`).
- המנוע מבוסס **רק** על מה שמתועד ב-[TOOLS.md](TOOLS.md), ב-[docs/](docs/) ובאתר. מה שאין עליו מידע מתועד מסומן כ"לא ידוע" — לא מנוחש.
- ה-dataset נמצא ב-[docs/finder-data.js](docs/finder-data.js), הלוגיקה ב-[docs/finder-engine.js](docs/finder-engine.js), וה-UI ב-[docs/finder-ui.js](docs/finder-ui.js).
- המנוע אינו אישור לפעולה: "כנראה פגיע" לפי גרסה אינו מחליף אימות build/offsets/KMI.

---

## 📱 אפליקציית companion (`app/`)

תיקיית `app/` מכילה כלי עזר שמלווה את התיעוד (והוא אינו חלק מאתר ה-Pages):

- **דסקטופ (Python 3.11+ / PySide6)** — מזהה מכשיר ב-ADB, קורא מאפיינים לקריאה בלבד בקריאה אחת, מפרש את הקרנל, מציג דוח ומפיק JSON; הממשק, העזרה והתקציר בעברית עם כיוון RTL. *סריקה עמוקה* (אופציונלית) מוסיפה רשימת מחיצות מ-`/dev/block/by-name` (זיהוי A/B ומחיצות boot) וגדלים מ-`/proc/partitions`, מצב SELinux, verified boot ומצב נעילת bootloader — הכול בקריאה בלבד (`ls`, `cat /proc/partitions`, `getenforce`). כפתור *פתיחה ב-Finder* (או `--finder`) פותח את מנוע ההתאמה עם `mfr`, `model`, `android`, `kernel`, `chipset` ו-`spl` — רק כשהם ידועים.
- **אנדרואיד (Java)** — אפליקציית companion שמציגה מידע build ציבורי, משתפת דוח JSON ופותחת/מעתיקה קישור ל-Finder. תואמת מ-**Android 4.2 (API 17)** — שדות Build שנוספו ב-API 21/23/31 מוגנים ומדווחים `unknown` במקום לקרוס. בנוסף היא מציגה **קטלוג של 14 הכלים המתועדים** לפי מידת ההרצה מהמכשיר: 7 רצים במלואם במכשיר, 5 חלקית (פורט/אפליקציה במכשיר, אך השרשרת הרשמית דורשת ADB) ו-2 רק בעזרת מחשב — עם דרישות, מנהל SU, שרידות ל-reboot וקישורים למאגר המקור ולתיעוד כאן. הקטלוג הוא מטא-דאטה בלבד: אין בו קוד ניצול, APK או מודול קרנל, והוא פותח אפליקציה רק לפי שם חבילה מתועד. בנוסף, האפליקציה מריצה **mtk-su** במכשירי MediaTek מתאימים (Android 9 ומטה) ומספקת root זמני עם שדה לפקודות; הבינארי מאומת ב-SHA-256, נמשך מהמקור בזמן ריצה או נארז לתוך ה-APK ב-build אופליין ייעודי (`-PbundleMtkSu=true`), ואינו נכנס ל-repo. בסעיף **Root access (Unisoc-SU)** היא בודקת תאימות למכשירי Unisoc (עד Android 13), פותחת את EngineerMode/החייגן, מתחברת ל-system shell ש-EngineerMode חושף ב-`127.0.0.1:1234` (מאמת את דומיין `u:r:sprd_engineermode_app`), מורידה סקריפט `unisoc-su.sh` מ-commit מוצמד עם אימות SHA-256 ומריצה אותו דרך ה-shell ל-`cli-pie` (מתוך `com.sammy.systools`) שמוביל ל-`cmd_services`; שלבי ההפעלה ב-EngineerMode נשארים ידניים. בשני סעיפי ה-root יש כפתורי **העתקת פלט** ו**ניקוי פלט**, כפתורי **פקודות מהירות** (`id`, `getprop`, `uname -r`), שורת מקור/מצב שמראה אם `mtk-su` מוצמד או יורד ואם `unisoc-su.sh` נטען, נעילת כפתורים בזמן פעולה ומסך **אודות**. סעיף **GhostLock (CVE-2026-43499)** מציג בדיקת התאמה בקריאה בלבד (טווח/תיקוני קרנל, סימן Exynos, `CONFIG_FUTEX_PI` מתוך `/proc/config.gz` אם זמין, ABI, root ואפליקציית LSPrivilege), פותח את האפליקציה הרשמית `org.lsposed.lsprivilege` רק אם היא מותקנת, ומספק מדריך הרצה, קישור ל-Finder והעתקת פקודות ADB. ב-build ברירת המחדל אין APK או קוד ניצול של GhostLock; build אופציונלי נפרד (`-PbundleGhostLockFork=true`, CI artifact `root-toolkit-companion-debug-ghostlock-fork`) אורז APK שאומת ב-SHA-256 של פורק קהילתי Android 11 לא מאומת (`markyogi585-bot/ghostlock-app` v1.2-android11, חבילה `com.ghostlock.app`, arm64-v8a, minSdk 30, ללא פרופיל Exynos/Samsung/Android 11) ומאפשר להעבירו למתקין של אנדרואיד רק לאחר דיאלוג אזהרה, הרשאת "אפליקציות לא מוכרות" ואישור במסך המערכת — אין התקנה שקטה, אין הפעלה אוטומטית ואין הרצת ניצול. נדרש פורט/offsets ל-build מדויק, האפליקציה הרשמית דורשת Android 12+ ואין פורט Exynos מאומת ל-Android 11 בתיעוד. רשימת מחיצות אינה זמינה לאפליקציה רגילה, ולכן נשארת בדסקטופ.
- **בטיחות** — הדיאגנוסטיקה והדסקטופ בקריאה בלבד: אין כתיבה למחיצות ואין `flash`/`dd`. באנדרואיד, root מושג רק בלחיצה מפורשת בסעיפי MTK-SU / Unisoc-SU, ואין ניחוש של ערכים חסרים. פירוט, סכמת הדוח והרצה: [app/README.md](app/README.md).

---

## מבנה הפרויקט

```
.
├── README.md                          ← אתה כאן
├── TOOLS.md                           ← טבלת מאסטר מלאה + פורטים + היסטוריה
├── app/
│   ├── README.md                      ← סכמת דוח, בטיחות, roadmap
│   ├── desktop/                       ← בדיקת ADB לקריאה בלבד + מחיצות + דוח JSON + Finder
│   │   ├── main.py
│   │   ├── requirements.txt
│   │   └── tests/                     ← 108 בדיקות Python + בדיקות Node למנוע Finder
│   └── android/                       ← companion ב-Java + קטלוג 14 כלים + סקלט Gradle
└── docs/
    ├── index.html                     ← אתר GitHub Pages
    ├── finder.html                    ← מנוע התאמה (דף נפרד)
    ├── finder-data.js                 ← dataset המנוע (15 כלים, 72 פורטים/כלים, 10 מחקרים)
    ├── finder-engine.js               ← לוגיקת ההתאמה (טהורה, ללא DOM)
    ├── finder-ui.js                   ← שכבת UI/טופס/קישור ישיר
    ├── style.css
    ├── favicon.svg
    ├── mtk-su.md
    ├── unisoc-su.md
    ├── cve-2026-43499-ghostlock.md
    ├── dirtyfrag.md                   ← DirtyFrag / DFRoot / DFReroot / DirtyInit / LSPromise
    ├── dirtywrap.md                   ← DirtyWrap / DWRoot / LSPrivilege
    ├── rebirthroot.md                 ← CVE-2026-143204 (UAR)
    ├── cve-2026-98260.md
    ├── cve-2026-99491.md              ← CVE-2026-99491 + CVE-2026-98499
    ├── cve-2026-64560.md
    ├── cve-2026-43049-ffwheel.md      ← CVE-2026-43049 (FFWheel / hidpp_probe)
    ├── sesame.md                      ← Sesame (43499 + 98260 + מחולל פרופילים)
    ├── shark-en.md                    ← Shark-en (99491 + 98260)
    ├── oplus-multi-root.md            ← Oplus Multi Root (99491 + 98260)
    ├── mitv4-utgard-lpe.md
    ├── no-adb-paths.md                ← ערוצי root: אפליקציה / ADB-שיזוקו / bootloader
    ├── kernel-build-samsung.md        ← מקור GPL של Samsung, config, vermagic, MODVERSIONS
    └── research-and-limited.md        ← Bad Epoll, Adreno, TLPE, Zygote, Magica ועוד
```

---

## איך לקרוא ערך

כל קובץ תיעוד בנוי לפי אותו מבנה:

1. **מזהה** — שם, מקור, קטגוריה, CVE
2. **תאימות** — צ'יפסט, גרסאות אנדרואיד/קרנל, תנאי סף, גרסה מתוקנת
3. **איך זה עובד** — מנגנון הניצול ברמה טכנית
4. **מדריך שימוש** — שלבים מדויקים
5. **מגבלות וסיכונים**
6. **סטטוס** — עובד / מיושן / מתוקן

---

## מקורות

- [NebuSec — IonStack Part II / III](https://nebusec.ai/research/ionstack-part-3/)
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)
- [Skorpion96/unisoc-su](https://github.com/Skorpion96/unisoc-su)
- [pikpikcu/mtk-su](https://github.com/pikpikcu/mtk-su)
- [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag) · [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot) · [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag)
- [agus.red/DirtyWrap](https://agus.red/DirtyWrap) · [HoneyWhiteCloud/DirtyWrap-Android](https://github.com/HoneyWhiteCloud/DirtyWrap-Android) · [VoidInTheShell/DWRoot](https://github.com/VoidInTheShell/DWRoot)
- [xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot) · [V4bel/UAR](https://github.com/V4bel/UAR)
- [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260) · [Dream-Rainy/CVE-2026-98260](https://github.com/Dream-Rainy/CVE-2026-98260)
- [Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491) · [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) · [aapplle/uhidroot](https://github.com/aapplle/uhidroot)
- [villager1314/CVE-2026-64560-Analysis](https://github.com/villager1314/CVE-2026-64560-Analysis) · [Feng1586/CVE-2026-64560-public](https://github.com/Feng1586/CVE-2026-64560-public)
- [Yeuoly/mitv4-utgard-lpe](https://github.com/Yeuoly/mitv4-utgard-lpe) · [lr-m/RIPMaliUtgard](https://github.com/lr-m/RIPMaliUtgard)
- [JingMatrix/pixel-ksu-root](https://github.com/JingMatrix/pixel-ksu-root) · [Haoyu-UT/sesame-root](https://github.com/Haoyu-UT/sesame-root) · [kpgc10kai/Shark-en](https://github.com/kpgc10kai/Shark-en) · [touchscale/Oplus-Multi-Root](https://github.com/touchscale/Oplus-Multi-Root)
- [fynks/awesome-temporary-root](https://github.com/fynks/awesome-temporary-root)
