/* No-Bootloader Root Toolkit — נתוני מנוע ההתאמה.
   מבוסס על docs/, TOOLS.md ו-README.md בריפו. אין כאן נתונים שלא מתועדים בריפו. */
(function (root) {
  'use strict';

  var REPO = 'https://github.com/unisocsu/nobootloader-root-toolkit';
  var DOCS = REPO + '/blob/main/docs/';

  var MFR_LABEL = {
    samsung: 'Samsung (Galaxy)', google: 'Google (Pixel / Chromecast)',
    xiaomi: 'Xiaomi / Redmi / POCO / MiTV', oneplus: 'OnePlus', oppo: 'OPPO',
    realme: 'realme', vivo: 'vivo / iQOO', honor: 'Honor', nothing: 'Nothing',
    lenovo: 'Lenovo', motorola: 'Motorola', sony: 'Sony', amazon: 'Amazon (Fire TV)',
    tcl: 'TCL', meta: 'Meta (Quest)', tmobile: 'T-Mobile (REVVL)',
    mediatek: 'MediaTek (כללי)', unisoc: 'Unisoc / Spreadtrum (כללי)',
    amlogic: 'Amlogic (כללי)', qualcomm: 'Qualcomm (כללי)', other: 'אחר'
  };

  var CHIPSET_LABEL = {
    snapdragon: 'Qualcomm Snapdragon (Adreno)', mediatek: 'MediaTek / Dimensity / Helio',
    exynos: 'Samsung Exynos', tensor: 'Google Tensor', unisoc: 'Unisoc / Spreadtrum',
    amlogic: 'Amlogic', kirin: 'Huawei Kirin', other: 'אחר'
  };

  var KMI_HINT = {
    '5.10': 'android12-5.10 / android13-5.10', '5.15': 'android13-5.15 / android14-5.15',
    '6.1': 'android14-6.1', '6.6': 'android15-6.6', '6.12': 'android16-6.12', '6.18': 'android17-6.18'
  };

  var STATUS = {
    likely:  { label: 'כנראה פגיע',              chip: 'ok',   order: 0 },
    check:   { label: 'דורש בדיקה / תלוי build', chip: 'warn', order: 1 },
    unknown: { label: 'לא ידוע — חסר מידע',       chip: 'info', order: 2 },
    info:    { label: 'מחקר / מידע',              chip: 'info', order: 3 },
    patched: { label: 'תוקן — לא פגיע',           chip: 'bad',  order: 4 },
    na:      { label: 'לא רלוונטי למכשיר',        chip: 'bad',  order: 5 }
  };

  var CHANNEL = {
    app:        { label: 'אפליקציה בלבד',        chip: 'ok',   order: 0 },
    adb:        { label: 'דורש shell (ADB/Shizuku)', chip: 'warn', order: 1 },
    bootloader: { label: 'דורש bootloader',       chip: 'bad',  order: 2 },
    none:       { label: 'לא ערוץ root',          chip: 'info', order: 3 }
  };

  var FAMILY = {
    ghostlock: { label: 'GhostLock',               chip: 'info' },
    dirty:     { label: 'DirtyFrag / DirtyWrap',   chip: 'info' },
    c98260:    { label: 'CVE-2026-98260',          chip: 'info' },
    c99491:    { label: 'CVE-2026-99491',          chip: 'info' },
    c64560:    { label: 'CVE-2026-64560',          chip: 'info' },
    uar:       { label: 'RebirthRoot · UAR',       chip: 'info' },
    ffwheel:   { label: 'FFWheel · CVE-2026-43049', chip: 'info' },
    super:     { label: 'כלי-על · 43499/98260/99491', chip: 'info' },
    adreno:    { label: 'Adreno · CVE-2025-21479', chip: 'warn' },
    utgard:    { label: 'Mali Utgard · MiTV4',     chip: 'warn' },
    research:  { label: 'מחקר',                   chip: 'warn' }
  };

  /* 15 הכלים המתועדים לעומק. match מוגדר ב-finder-engine.js לפי id. */
  var EXPLOITS = [
    /* DeepPipe — selfbuilt: מוצב בראש המערך כך שעל מכשיר רלוונטי (קרנל 5.8–5.16
       לא מתוקן) הוא התוצאה הראשונה (סטטוס likely = order 0, מיין יציב). */
    {
      id: 'deeppipe', name: 'DeepPipe (selfbuilt)', cve: 'CVE-2022-0847',
      channel: 'adb',
      tag: 'pipe-buffer overflow · selfbuilt', category: 'kernel', registry: 'selfbuilt',
      docs: DOCS + 'dirty-pipe.md',
      repo: 'https://github.com/unisocsu/deeppipe/releases/tag/v1.0.2',
      result: 'Dirty Pipe → run-as → daemon root על 127.0.0.1 → su לכל אפליקציה (כש-SELinux כבוי) · גרסת fullroot ללינוקס',
      req: ['קרנל 5.8–5.16 לא מתוקן (תוקן: 5.16.11 / 5.15.25 / 5.10.102; באנדרואיד SPL 2022-04)', 'runas-su: SELinux Disabled/Permissive מראש (head units / TV boxes / דגמים זולים)', 'run-as setuid קיים (למסלול האנדרואיד)'],
      note: 'שם קוד DeepPipe — מחווה ל-DeepSeek V4.1 Flash; פותח כאן מסקריפט PoC לכלי su לכל אפליקציה. יש APK (DeepPipe-v1.0.2.apk) וגם runas-su ל-adb. לא עובד על SELinux enforcing (domain runas חסום ל-setenforce); זמני — reboot מנקה.'
    },
    {
      id: 'cve-2026-43499-ghostlock', name: 'GhostLock', cve: 'CVE-2026-43499',
      channel: 'adb',
      tag: 'futex-PI UAF', category: 'kernel', registry: 'modern',
      docs: DOCS + 'cve-2026-43499-ghostlock.md',
      repo: 'https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499',
      result: 'stack reclaim → arbitrary R/W → patch cred + כיבוי SELinux (עוקף kCFI/KPTI/KASLR)',
      req: ['CONFIG_FUTEX_PI=y', 'offsets/פורט לפי מכשיר', 'הסתברותי; כשל ⇒ reboot'],
      note: 'הטווח הפגיע: Linux 2.6.39–7.1. תוקן ב-6.1.175, 6.6.140, 6.12.86, 6.18.27, 7.0.4. ה-root הפומבי הראשון לאנדרואיד 17.'
    },
    {
      id: 'dirtyfrag', name: 'DirtyFrag / DFRoot', cve: 'CVE-2026-43284',
      channel: 'app',
      tag: 'page-cache write · XFRM/ESP', category: 'kernel', registry: 'modern',
      docs: DOCS + 'dirtyfrag.md',
      repo: 'https://github.com/mitschud/DirtyFrag',
      result: 'page-cache write (AES-CBC ESP) → libc++ / crash_dump64 → dfroot.ko → SELinux permissive → ksud late-load',
      req: ['מנהל SU עם libksud.so (ב-Samsung: diabl0w/KernelSU)', 'מודול KMI תואם / פורט', 'temp root — reboot מנקה'],
      note: '8 מודולי KMI מובנים: android12-5.10, android13-5.10, android13-5.15, android14-5.15, android14-6.1, android15-6.6, android16-6.12, android17-6.18. אין תיקון צד-משתמש; ה-exploit בודק בזמן ריצה.'
    },
    {
      id: 'dirtywrap', name: 'DirtyWrap / DWRoot', cve: 'CVE-2026-145930',
      channel: 'adb',
      tag: 'page-cache write · kTLS', category: 'kernel', registry: 'modern',
      docs: DOCS + 'dirtywrap.md',
      repo: 'https://github.com/HoneyWhiteCloud/DirtyWrap-Android',
      result: 'שלב 0: netd root shell על 127.0.0.1:45678; שלב 1: crash_dump64 → dfroot.ko → SELinux permissive → ksud',
      req: ['CONFIG_TLS (מודול tls נטען)', 'adb shell / uid 2000', 'log buffer לא במצב Off'],
      note: 'נבדק בפועל על OnePlus CPH2653 (A16, 6.6.144) ו-OPPO PKB110 (A17, 6.6.118). שאר ה-KMI-genids נבנו והוטמעו אך לא נבדקו על חומרה.'
    },
    {
      id: 'rebirthroot', name: 'RebirthRoot', cve: 'CVE-2026-143204', shizuku: true,
      channel: 'adb',
      tag: 'UAR · TCP OOO queue UAF', category: 'kernel', registry: 'modern',
      docs: DOCS + 'rebirthroot.md',
      repo: 'https://github.com/xplicit-dev/RebirthRoot',
      result: 'Stage A: KASLR+cred leak; Stage B: rb-tree/fclone → caps + SELinux permissive → ptrace ל-ueventd → shell 127.0.0.1:14444 → libksud.so late-load',
      req: ['Shizuku פעיל (uid 2000)', 'build/offsets מותאמים (אומת רק Nothing Phone 2)', 'temp root; כשל ⇒ reboot'],
      note: 'v1.1; אומת על Nothing Phone 2 (Android 16 / Nothing OS 4.1, build B4.1-261014-1615, קרנל 5.10.252). תוקן upstream ב-commit 8cc3aef0cb19.'
    },
    {
      id: 'cve-2026-98260', name: 'CVE-2026-98260', cve: 'CVE-2026-98260',
      channel: 'adb',
      tag: 'POSIX CPU timer UAF', category: 'kernel', registry: 'modern',
      docs: DOCS + 'cve-2026-98260.md',
      repo: 'https://github.com/Dream-Rainy/CVE-2026-98260',
      result: 'tracefs leak → order-1 slab reclaim → rb_erase() zero-write ל-cred/selinux_state → uid 0 או forged cred + ksud late-load',
      req: ['build/offsets מדויקים', 'tracefs קריא / הרשאת shell', 'אין להרוג תהליך parked — reboot בלבד'],
      note: 'תוקן upstream d9ae467e617c, ראשון ב-6.12.112. פורטים מאומתים: Xiaomi 17 (6.12.69), iQOO Z9 Turbo (6.1.145), Honor MagicPad3 Pro (6.12.38) ועוד.'
    },
    {
      id: 'cve-2026-99491', name: 'CVE-2026-99491 (+ CVE-2026-98499)', cve: 'CVE-2026-99491',
      channel: 'adb',
      tag: 'wacom HID sibling UAF', category: 'kernel', registry: 'modern',
      docs: DOCS + 'cve-2026-99491.md',
      repo: 'https://github.com/Yunnijian/CVE-2026-99491',
      result: 'UAF ב-shared->touch_input דרך /dev/uhid (shell domain) → skb spray → input_event 8-byte writes → finit_module(allow_shell=1) → ksud late-load',
      req: ['build/offsets מדויקים', 'גישה ל-/dev/uhid (uid 2000 shell)', 'מנהל SU עם libksud.so'],
      note: 'תוקן upstream ef32877368a7 (backport 6.12: 1178927ffa54), לא נוכח ב-build-ים המכוונים. אומת על OnePlus 16 PYB110 (6.18.21, ~1.9s), iQOO 15 (6.12.58), Redmi K70 (5.15.178).'
    },
    {
      id: 'cve-2026-64560', name: 'CVE-2026-64560', cve: 'CVE-2026-64560',
      channel: 'adb',
      tag: 'POSIX CPU timer — non-leader exec race', category: 'kernel', registry: 'modern',
      docs: DOCS + 'cve-2026-64560.md',
      repo: 'https://github.com/villager1314/CVE-2026-64560-Analysis',
      result: 'de_thread()→switch_leader(): leader ישן עם sighand==NULL; posix_cpu_timer_del() משחרר k_itimer שעדיין מקושר ב-rbtree → UAF',
      req: ['פורט מלא לפי build (ה-PoC הציבורי הוא trigger בלבד)', 'temp root — reboot מנקה', 'נדרש CONFIG_MODULE_SIG_FORCE כבוי בשרשראות המלאות'],
      note: 'הוצג ב-5.7; תוקן mainline 920f893f735e (2026-07-29): 5.10.262, 5.15.213, 6.1.180, 6.6.147, 6.12.100, 6.18.41, 7.1.5, 7.2-rc3.'
    },
    {
      id: 'cve-2026-43049-ffwheel', name: 'FFWheel', cve: 'CVE-2026-43049',
      channel: 'adb',
      tag: 'HID / hidpp_probe UAF דרך /dev/uhid', category: 'kernel', registry: 'modern',
      docs: DOCS + 'cve-2026-43049-ffwheel.md',
      repo: 'https://github.com/JingMatrix/pixel-ksu-root',
      result: 'sibling כוזב ב-/dev/uhid → UAF ב-hdev → KASLR + linear-map leak → fake pipe_buffer → patch cred + selinux_state → finit_module',
      req: ['GKI / Pixel עם offsets ל-build', 'גישה ל-/dev/uhid מה-shell', 'RECIPE=ffwheel + TARGET מתאים'],
      note: 'תוקן upstream f7a4c78bfeb3; backports ב-ACK 20130e92480a / 0e9b1ff406b1 (Bulletin 2026-09). מאומת על חומרה. באותו ריפו גם GhostLock (ברירת מחדל), Joyride (CVE-2026-93189, מועמד) ו-BadEpoll (CVE-2026-46242).'
    },
    {
      id: 'sesame', name: 'Sesame', cve: 'CVE-2026-43499 + CVE-2026-98260',
      channel: 'app',
      tag: 'כלי-על: GhostLock + InfinityCore Timer + מחולל פרופילים', category: 'kernel', registry: 'modern',
      docs: DOCS + 'sesame.md',
      repo: 'https://github.com/Haoyu-UT/sesame-root',
      result: 'בוחר בין GhostLock ל-InfinityCore Timer לפי הקרנל; מחולל פרופיל מה-kernel image; 77 פרופילים מובנים ל-38 דגמים',
      req: ['קרנל 5.10 / 5.15 / 6.1 / 6.6 / 6.12', 'מנהל KernelSU-family (Samsung: diabl0w/KernelSU)', 'פרופיל לפי build — לא להעביר בין קרנלים'],
      note: 'שיעורי הצלחה מדודים: select_stack 10/10 (14.7s), tcp_zerocopy 8/10, sigreturn 7/10 (5.6s). עקיפות OPPO SecureGuard, MediaTek MKP, Samsung KDP; vivo/iQOO ניסיוני; 5.4 = פרופילים ניסיוניים בלבד.'
    },
    {
      id: 'shark-en', name: 'Shark-en', cve: 'CVE-2026-99491 + CVE-2026-98260',
      channel: 'adb',
      tag: 'כלי-על: 99491 (WACOM) + 98260 (runner/Timer)', category: 'kernel', registry: 'modern',
      docs: DOCS + 'shark-en.md',
      repo: 'https://github.com/kpgc10kai/Shark-en',
      result: 'one-tap: Stellar/Shizuku → אקספלויט → LKM של המנהל הנבחר (late-load)',
      req: ['OnePlus / OPPO / realme', 'התאמה לפי uname -r מלא', 'אחד מ-7 מנהלי SU נתמכים'],
      note: '2.6.4 · GPL-3.0. פרופילים לא stable: CPH2841 (6.12.69) reboot אקראי; V2502W (6.12.81) 25/28 ריצות. בקשות התקן חדשות סגורות (עדכונים רק ל-OnePlus 12/13/15/16 ו-Find X9 Ultra).'
    },
    {
      id: 'oplus-multi-root', name: 'Oplus Multi Root', cve: 'CVE-2026-99491 + CVE-2026-98260',
      channel: 'adb',
      tag: 'כלי-על עם ADB אלחוטי מובנה', category: 'kernel', registry: 'modern',
      docs: DOCS + 'oplus-multi-root.md',
      repo: 'https://github.com/touchscale/Oplus-Multi-Root',
      result: 'מריץ 99491 או 98260 כ-shell (Shizuku או ADB אלחוטי פנימי) וטוען LKM של המנהל',
      req: ['OPPO / OnePlus / realme', 'פרופיל לפי uname -r מלא', 'מנהל SU מותקן מראש'],
      note: 'com.littlecodesauce.oplusroot · 2.52-multi. אחרי reboot עובר אוטומטית למסלול ה-CVE האחר הזמין; לוגים ב-Download/OplusRootLogs/. הפצה דרך mirrors — להשוות SHA-256.'
    },
    {
      id: 'unisoc-su', name: 'unisoc-su', cve: 'CVE-2025-31710',
      channel: 'app',
      tag: 'ממשק יצרן לא מאובטח', category: 'chipset', registry: 'chipset',
      docs: DOCS + 'unisoc-su.md',
      repo: 'https://github.com/Skorpion96/unisoc-su',
      result: 'com.sprd.engineermode → socket cmd_skt של cmd_services (רץ כ-root) → הרצת פקודות',
      req: ["צ'יפסט Unisoc / Spreadtrum", 'עד Android 13 (מאנדרואיד 14 SELinux חוסם)', 'SELinux נשאר Enforcing'],
      note: 'מאנדרואיד 14 הוסר sharedUserId ולכן המימוש חסום. יש מסלול אופליין ללא adb/Shizuku.'
    },
    {
      id: 'mtk-su', name: 'mtk-su', cve: '',
      channel: 'app',
      tag: 'אקספלויט דרייבר MediaTek (2019)', category: 'chipset', registry: 'chipset',
      docs: DOCS + 'mtk-su.md',
      repo: 'https://github.com/pikpikcu/mtk-su',
      result: 'בינארי יחיד (arm/arm64) שמנצל חולשה בעיצוב התוכנה של MediaTek להעלאת shell ל-root זמני',
      req: ["צ'יפסט MediaTek (MT67xx, MT816x, MT817x, MT8183, MT6580)", 'קרנל/FW לא מתוקן (בעיקר 2019 ומטה)', 'adb או טרמינל; קרנל לא מוקשח'],
      note: 'מתוקן ב-FW חדשים; רלוונטי בעיקר למכשירים ישנים. דגלים: -c, -v, -s, -Z.'
    },
    {
      id: 'mitv4-utgard-lpe', name: 'MiTV4 / Amlogic Utgard LPE', cve: '',
      channel: 'adb',
      tag: 'GPU DMA write · Mali-400', category: 'chipset', registry: 'chipset',
      docs: DOCS + 'mitv4-utgard-lpe.md',
      repo: 'https://github.com/Yeuoly/mitv4-utgard-lpe',
      result: 'mali_mem_validation_check() == return OK → MALI_IOC_MEM_BIND לכל כתובת → GPU DMA → sys_call_table → kallsyms_lookup_name → memcpy → SELinux permissive → core_pattern',
      req: ['Xiaomi MiTV4 (Amlogic S905L2) / Mali-400 Utgard', 'Linux 3.14.29, Android 6', 'משנה /system (מתקין su)'],
      note: 'ללא CVE; מאומת על MiTV4-ANSM0 (xmen), build 21.11.13.2897. Prior art: lr-m/RIPMaliUtgard.'
    }
  ];

  var PORTS = [
    /* ===== GhostLock (14) ===== */
    { name: 'mobilehackinglab/ghostlock-a17', url: 'https://github.com/mobilehackinglab/ghostlock-a17', channel: 'adb', family: 'ghostlock', mfr: ['samsung'], models: ['galaxy a17', 'sm-a175f', 'a175f'], branches: ['6.12'], android: [16], verified: true, specific: true, note: 'Galaxy A17 (SM-A175F) · Android 16 · 6.12 (buildים 6.12.23 / 6.12.38) · מאומת על מכשיר.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'BuSung-dev/Root-My-Galaxy', url: 'https://github.com/BuSung-dev/Root-My-Galaxy', channel: 'app', family: 'ghostlock', mfr: ['samsung'], models: ['galaxy'], specific: false, note: 'מגוון Samsung Galaxy — אפליקציית התקנה חד-לחיצה + KernelSU.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'BuSung-dev/CVE-2026-43499-S25U', url: 'https://github.com/BuSung-dev/CVE-2026-43499-S25U', channel: 'adb', family: 'ghostlock', mfr: ['samsung'], models: ['galaxy s25 ultra', 's25 ultra', 's25u'], verified: false, specific: true, note: 'Galaxy S25 Ultra — פורט.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'JoinChang/ghostlock-oneplus', url: 'https://github.com/JoinChang/ghostlock-oneplus', channel: 'adb', family: 'ghostlock', mfr: ['oneplus', 'xiaomi', 'oppo'], models: [], specific: false, note: 'OnePlus / Xiaomi / OPPO — פורט.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'alltechdev/ghostlock-cve-2026-43499-4.19-k40', url: 'https://github.com/alltechdev/ghostlock-cve-2026-43499-4.19-k40', channel: 'adb', family: 'ghostlock', mfr: ['xiaomi'], models: ['redmi k40', 'k40'], branches: ['4.19'], specific: true, note: 'Redmi K40 — Snapdragon 870, קרנל 4.19, LD_PRELOAD.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'R0rt1z2/GhostLock', url: 'https://github.com/R0rt1z2/GhostLock', channel: 'adb', family: 'ghostlock', mfr: ['amazon', 'tcl'], models: ['fire tv 4k max', 'fire tv', 'tcl'], specific: true, note: 'Amazon Fire TV 4K Max / TCL — temp root.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'k-o-n-t-o-r/ghostlock-sabrina', url: 'https://github.com/k-o-n-t-o-r/ghostlock-sabrina', channel: 'adb', family: 'ghostlock', mfr: ['google'], models: ['chromecast', 'sabrina', 'chromecast hd'], specific: true, note: 'Chromecast (sabrina) — פורט.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'anVzdGFtb25/GhostLock-Honor90-REA-AN00', url: 'https://github.com/anVzdGFtb25/GhostLock-Honor90-REA-AN00', channel: 'adb', family: 'ghostlock', mfr: ['honor'], models: ['honor 90', 'rea-an00'], specific: true, note: 'Honor 90 (REA-AN00) · MagicOS 9 · KernelSU LKM loader.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'zxsos/root-my-s23', url: 'https://github.com/zxsos/root-my-s23', channel: 'adb', family: 'ghostlock', mfr: ['samsung'], models: ['galaxy s23', 'sm-s9110', 's9110'], specific: true, note: 'Galaxy S23 (SM-S9110) — boot-time re-arm.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'tw0m8/oppo-jailbreak', url: 'https://github.com/tw0m8/oppo-jailbreak', channel: 'adb', family: 'ghostlock', mfr: ['oppo'], models: ['find x8s', 'pkt110'], specific: true, note: 'OPPO Find X8s (PKT110) — פורט.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'xiaohj233/ghostlock-x200-root', url: 'https://github.com/xiaohj233/ghostlock-x200-root', channel: 'adb', family: 'ghostlock', mfr: ['vivo'], models: ['vivo x200', 'x200', 'pd2415'], specific: true, note: 'vivo X200 (PD2415) — פורט.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'alex193a/Root-My-Pixel', shizuku: true, url: 'https://github.com/alex193a/Root-My-Pixel', channel: 'adb', family: 'ghostlock', mfr: ['google'], models: ['pixel 6', 'pixel 7', 'pixel 8', 'pixel 9', 'pixel 10', 'pixel 11', 'pixel'], specific: true, note: 'Pixel 6–11 — GhostLock עם Shizuku.', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'F-19-F/IonStackQuest3', url: 'https://github.com/F-19-F/IonStackQuest3', channel: 'adb', family: 'ghostlock', mfr: ['meta'], models: ['quest 3', 'quest 3s'], specific: true, note: 'Meta Quest 3 — פורט (מופיע ב-TOOLS.md גם כפורט timer chain של 98260).', docs: DOCS + 'cve-2026-43499-ghostlock.md' },
    { name: 'kuuky29/UniRoot', url: 'https://github.com/kuuky29/UniRoot', channel: 'app', family: 'ghostlock', mfr: ['samsung'], models: ['galaxy'], specific: false, note: 'Samsung Galaxy — DirtyFrag + GhostLock.', docs: DOCS + 'dirtyfrag.md' },

    /* ===== DirtyFrag / DirtyWrap / LSPrivilege (12) ===== */
    { name: 'YuKongA/ghostlock-app (LSPrivilege)', url: 'https://github.com/YuKongA/ghostlock-app', channel: 'app', family: 'dirty', mfr: ['*'], models: [], specific: false, note: 'GhostLock + DirtyWrap backend (ניסיוני) · פרופילים מ-OTA/boot.img · ~3.6k★.', docs: DOCS + 'dirtywrap.md' },
    { name: 'mitschud/DirtyFrag', url: 'https://github.com/mitschud/DirtyFrag', channel: 'app', family: 'dirty', mfr: ['*'], models: [], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, verified: true, note: 'אפליקציה Samsung-first · v1.19 · 8 מודולי KMI · אינטגרציית KernelSU (ב-Samsung נדרש diabl0w/KernelSU).', docs: DOCS + 'dirtyfrag.md' },
    { name: 'diabl0w/DFRoot', url: 'https://github.com/diabl0w/DFRoot', channel: 'app', family: 'dirty', mfr: ['*'], models: [], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'upstream של DirtyFrag · manager-agnostic · Start on Boot · auto soft reboot.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'polygraphene/DFReroot', url: 'https://github.com/polygraphene/DFReroot', channel: 'adb', family: 'dirty', mfr: ['samsung'], models: ['galaxy s26', 's26', 'one ui 8.5'], specific: true, note: 'שלב שני קבוע מעל DirtyFrag · Galaxy S26 / One UI 8.5 · דורש temp-root ראשוני.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'combeng6th/DirtyInit', url: 'https://github.com/combeng6th/DirtyInit', channel: 'adb', family: 'dirty', mfr: ['samsung'], models: ['galaxy'], specific: false, note: 'unix socket מה-namespace של init · ADB relay נדרש · נבדק מ-Galaxy Note 20 Ultra ועד S26 Ultra.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'LSPosed/LSPromise', url: 'https://github.com/LSPosed/LSPromise', channel: 'app', family: 'dirty', mfr: ['google'], models: ['pixel 10'], android: [17], specific: true, note: 'CVE-2026-49881 (Telecom) + DirtyFrag → Pixel 10 Android 17 initial release · לא עובד ב-Pixel 6a / חלק מקרנלי 6.1.xxx-android14.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'HoneyWhiteCloud/DirtyWrap-Android', url: 'https://github.com/HoneyWhiteCloud/DirtyWrap-Android', channel: 'adb', family: 'dirty', mfr: ['*'], models: [], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, verified: true, note: 'בינארי יחיד dw_netd_root_full · נבדק על OnePlus CPH2653 (A16, 6.6.144) ו-OPPO PKB110 (A17, 6.6.118); שאר ה-KMI-genids לא נבדקו על חומרה.', docs: DOCS + 'dirtywrap.md' },
    { name: 'VoidInTheShell/DWRoot', url: 'https://github.com/VoidInTheShell/DWRoot', channel: 'app', family: 'dirty', mfr: ['*'], models: ['oppo pkb110', 'pkb110'], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'אפליקציה + CLI (PowerShell) + GUI (.NET 9) · בוחר DirtyWrap / DirtyFrag אוטומטית · נבדק על OPPO PKB110 (A17, 6.6.118) · SukiSU Nova / KernelSU.', docs: DOCS + 'dirtywrap.md' },
    { name: 'snothin/GhostSam', url: 'https://github.com/snothin/GhostSam', channel: 'adb', family: 'dirty', mfr: ['samsung'], models: ['galaxy s22', 'galaxy s26', 'z fold8', 'fold8'], specific: true, note: 'GhostLock + DirtyFrag · Galaxy S22/S26/Z Fold8 · ADB.', docs: DOCS + 'dirtywrap.md' },
    { name: 'DONGDERS/DirtyFalg-vr', url: 'https://github.com/DONGDERS/DirtyFalg-vr', channel: 'adb', family: 'dirty', mfr: ['vivo'], models: ['vivo', 'iqoo'], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'vivo / iQOO · vr.ko · tracepoint disarm · 8 LKMs.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'shangu2003/SamsungRootKit', url: 'https://github.com/shangu2003/SamsungRootKit', channel: 'app', family: 'dirty', mfr: ['samsung'], models: ['galaxy'], specific: false, note: 'DirtyFrag + GhostLock + DFReroot · ארגז כלים אופליין ל-Samsung.', docs: DOCS + 'dirtyfrag.md' },
    { name: 'RemiPelloux/GalaxyCrash', url: 'https://github.com/RemiPelloux/GalaxyCrash', channel: 'app', family: 'dirty', mfr: ['samsung'], models: ['galaxy'], specific: false, note: 'fork של DirtyFrag מותאם ל-Samsung Galaxy.', docs: DOCS + 'dirtyfrag.md' },

    /* ===== CVE-2026-98260 (16) ===== */
    { name: 'YuKongA/CVE-2026-98260', url: 'https://github.com/YuKongA/CVE-2026-98260', channel: 'adb', family: 'c98260', mfr: ['*'], models: [], branches: ['6.1', '6.6', '6.12'], exact: ['6.1.138', '6.6.118', '6.12.69'], specific: false, note: '4 builds: 6.1.138 / 6.6.118 / 6.12.69 (×2) · CLI + extractor (Rust) להוספת kernel profile.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'Dream-Rainy/CVE-2026-98260', url: 'https://github.com/Dream-Rainy/CVE-2026-98260', channel: 'adb', family: 'c98260', mfr: ['xiaomi'], models: ['xiaomi 17', 'pudding'], branches: ['6.12'], exact: ['6.12.69'], android: [16], verified: true, specific: true, note: 'Xiaomi 17 (pudding, 6.12.69) · מאומת על חומרה · root shell או forged cred + ksud late-load.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'woshigenm/CVE-2026-98260', url: 'https://github.com/woshigenm/CVE-2026-98260', channel: 'adb', family: 'c98260', mfr: ['honor'], models: ['magicpad3 pro', 'magicpad 3 pro', 'ylp-w00'], branches: ['6.12'], exact: ['6.12.38'], specific: true, note: 'Honor MagicPad3 Pro (YLP-W00, 6.12.38) · PoC / EXP + KernelSU.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'okk30721-cell/cve-2026-98260-ksu', shizuku: true, url: 'https://github.com/okk30721-cell/cve-2026-98260-ksu', channel: 'adb', family: 'c98260', mfr: ['vivo'], models: ['iqoo z9 turbo', 'z9 turbo', 'v2352a'], branches: ['6.1'], exact: ['6.1.145'], android: [16], verified: true, specific: true, note: 'iQOO Z9 Turbo (V2352A, 6.1.145) · אפליקציה + Shizuku · נבדק על המכשיר.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'kpgc10kai/Shark', url: 'https://github.com/kpgc10kai/Shark', channel: 'adb', family: 'c98260', mfr: ['oneplus', 'oppo', 'realme', 'xiaomi'], models: [], branches: ['6.1', '6.6', '6.12', '6.18'], specific: false, note: 'OnePlus / OPPO / realme / Xiaomi · one-tap · 7 מנהלי SU · הרבה builds.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'MocLG/Time-My-Galaxy', url: 'https://github.com/MocLG/Time-My-Galaxy', channel: 'app', family: 'c98260', mfr: ['samsung'], models: ['galaxy'], branches: ['5.10', '5.15', '6.1', '6.6', '6.12'], specific: false, note: 'Samsung per-build (לפי ro.build.version.incremental) · DirtyFrag fallback.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'yoro1836/SamTimer', shizuku: true, url: 'https://github.com/yoro1836/SamTimer', channel: 'adb', family: 'c98260', mfr: ['samsung'], models: ['galaxy', 'sm-s921n'], branches: ['6.1'], exact: ['6.1.162'], specific: false, note: "Samsung (למשל SM-S921N 6.1.162) · Shizuku → KernelSU-Next · safe-boot module disabler.", docs: DOCS + 'cve-2026-98260.md' },
    { name: 'NanoTurtle1145/root-my-s24', url: 'https://github.com/NanoTurtle1145/root-my-s24', channel: 'app', family: 'c98260', mfr: ['samsung'], models: ['galaxy s24', 's24 ultra', 'z flip6', 'fold6'], specific: true, note: 'Galaxy S24 / S24 Ultra / Z Flip6 / Fold6 (CN) · GhostLock + 98260.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'starriv/CVE-2026-98260-Xiaomi-17-Pro-Max', url: 'https://github.com/starriv/CVE-2026-98260-Xiaomi-17-Pro-Max', channel: 'adb', family: 'c98260', mfr: ['xiaomi'], models: ['xiaomi 17 pro max', '17 pro max', 'popsicle'], branches: ['6.12'], specific: true, note: 'Xiaomi 17 Pro Max (popsicle, 6.12.69) · HyperOS 4.0.4–4.0.6.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'ChaYeWuu/prague-CVE-2026-98260-OS4.0', url: 'https://github.com/ChaYeWuu/prague-CVE-2026-98260-OS4.0', channel: 'adb', family: 'c98260', mfr: ['xiaomi'], models: ['redmi k90 max', 'k90 max', 'prague'], specific: true, note: 'REDMI K90 Max (prague) · OS 4.0.5.0.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'AzirX1337/CVE-2026-98260-OnePlus16-PYB110-Jailbreak', url: 'https://github.com/AzirX1337/CVE-2026-98260-OnePlus16-PYB110-Jailbreak', channel: 'adb', family: 'c98260', mfr: ['oneplus'], models: ['oneplus 16', 'pyb110'], branches: ['6.18'], exact: ['6.18.21'], specific: true, note: 'OnePlus 16 (PYB110, 6.18.21) · KernelSU / FinaSU.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'feiman55/CVE-2026-98260-GhostKey', shizuku: true, url: 'https://github.com/feiman55/CVE-2026-98260-GhostKey', channel: 'adb', family: 'c98260', mfr: ['samsung'], models: ['galaxy'], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'Samsung — exact uname -r profiles · Shizuku + NDK app.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'aoxzh/cve-2026-98260-tb710fu', url: 'https://github.com/aoxzh/cve-2026-98260-tb710fu', channel: 'adb', family: 'c98260', mfr: ['lenovo'], models: ['tab pro gt', 'tb710fu'], branches: ['6.1'], exact: ['6.1.128'], specific: true, note: 'Lenovo Tab Pro GT (TB710FU, 6.1.128).', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'armyja/tb320fc-temp-root', url: 'https://github.com/armyja/tb320fc-temp-root', channel: 'adb', family: 'c98260', mfr: ['lenovo'], models: ['legion y700', 'y700', 'tb320fc'], branches: ['5.10'], exact: ['5.10.209'], specific: true, note: 'Lenovo Legion Y700 (TB320FC, 5.10.209) · temp root.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'kailashrs/infinitylock-app', shizuku: true, url: 'https://github.com/kailashrs/infinitylock-app', channel: 'adb', family: 'c98260', mfr: ['vivo'], models: ['x200 ultra', 'v2454a', 'vivo x200 ultra'], specific: true, note: 'vivo X200 Ultra (V2454A) · Shizuku launcher.', docs: DOCS + 'cve-2026-98260.md' },
    { name: 'mlsplays/ROOTBEER-Lantern', url: 'https://github.com/mlsplays/ROOTBEER-Lantern', channel: 'adb', family: 'c98260', mfr: ['meta'], models: ['quest 3', 'quest 3s'], specific: true, note: 'Meta Quest 3 / 3S · פורט של ה-timer chain.', docs: DOCS + 'cve-2026-98260.md' },

    /* ===== CVE-2026-99491 (4) ===== */
    { name: 'Yunnijian/CVE-2026-99491', url: 'https://github.com/Yunnijian/CVE-2026-99491', channel: 'adb', family: 'c99491', mfr: ['oneplus', 'vivo'], models: ['oneplus 16', 'pyb110', 'iqoo 15', 'pd2505'], branches: ['6.18', '6.12'], exact: ['6.18.21', '6.12.58'], verified: true, specific: true, note: 'OnePlus 16 (PYB110, 6.18.21) — מאומת, ~1.9s · iQOO 15 (PD2505, 6.12.58) · בינארי k61821w.', docs: DOCS + 'cve-2026-99491.md' },
    { name: 'woshigenm/CVE-2026-99491', url: 'https://github.com/woshigenm/CVE-2026-99491', channel: 'adb', family: 'c99491', mfr: ['xiaomi'], models: ['redmi k70', 'k70', 'vermeer'], branches: ['5.15'], exact: ['5.15.178'], specific: true, note: 'Redmi K70 (vermeer, 5.15.178) — הפורט המקורי.', docs: DOCS + 'cve-2026-99491.md' },
    { name: 'aapplle/uhidroot', shizuku: true, url: 'https://github.com/aapplle/uhidroot', channel: 'adb', family: 'c99491', mfr: ['oppo', 'oneplus', 'realme'], models: [], branches: ['6.6', '6.12', '6.18'], specific: false, note: 'OPPO / OnePlus / realme · 35 builds על 13 דגמים · כיול boot.img אופליין · Shizuku · דורש rmmod oplus_secure_guard_new.', docs: DOCS + 'cve-2026-99491.md' },
    { name: 'jonrazta89/1Root-S26', shizuku: true, url: 'https://github.com/jonrazta89/1Root-S26', channel: 'adb', family: 'c99491', mfr: ['samsung'], models: ['galaxy s26', 'galaxy s25', 'galaxy s24', 'galaxy s23', 'galaxy a', 'sm-'], branches: ['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'Samsung Galaxy S26 / S25 / S24 / S23 / A-series / tablets · 98260 + 99491 · Shizuku + OneSU · חלק מהפרופילים unverified.', docs: DOCS + 'cve-2026-99491.md' },

    /* ===== CVE-2026-64560 (10) ===== */
    { name: 'villager1314/CVE-2026-64560-Analysis', url: 'https://github.com/villager1314/CVE-2026-64560-Analysis', channel: 'none', family: 'c64560', mfr: ['*'], models: [], specific: false, nonRoot: true, note: 'PoC trigger + ניתוח · לא exploit מלא (אין RIP control) · כלי אימות בלבד.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'NebuSec/CyberMeowfia — Android-CVE-2026-64560', url: 'https://github.com/NebuSec/CyberMeowfia/tree/main/security-research/Ndays/Android-CVE-2026-64560', channel: 'none', family: 'c64560', mfr: ['*'], models: [], specific: false, nonRoot: true, note: 'N-day פתוח של NebuSec ל-Linux/Android · מחקר.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'Feng1586/CVE-2026-64560-public', url: 'https://github.com/Feng1586/CVE-2026-64560-public', channel: 'adb', family: 'c64560', mfr: ['xiaomi'], models: ['xiaomi 18 pro', '18 pro', 'm610bb'], branches: ['6.18'], exact: ['6.18.21'], android: [17], specific: true, note: 'Xiaomi 18 Pro (M610BB, Android 17, 6.18.21) · שרשרת staged מחקרית, לא one-click.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'feiguang-ai/plz110-6.12.69-cve-2026-64560-ksu', url: 'https://github.com/feiguang-ai/plz110-6.12.69-cve-2026-64560-ksu', channel: 'adb', family: 'c64560', mfr: ['oneplus'], models: ['oneplus 15t', '15t', 'plz110'], branches: ['6.12'], exact: ['6.12.69'], specific: true, note: 'OnePlus 15T (PLZ110, 6.12.69) · temp root + KernelSU per-boot.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'qingle009/opace6-cve-2026-64560', url: 'https://github.com/qingle009/opace6-cve-2026-64560', channel: 'adb', family: 'c64560', mfr: ['oneplus'], models: ['oneplus ace 6', 'ace 6'], specific: true, verified: true, note: 'OnePlus Ace 6 · פורט מאומת (כולל תיקון לכתובת bootidParent).', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'quyicheng03-boop/xiaomi15-dada-cve-2026-64560', url: 'https://github.com/quyicheng03-boop/xiaomi15-dada-cve-2026-64560', channel: 'adb', family: 'c64560', mfr: ['xiaomi'], models: ['xiaomi 15', 'dada'], specific: true, note: 'Xiaomi 15 (dada) · build OS 4.0.0.8.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'a23bc/op13-cve-2026-64560', url: 'https://github.com/a23bc/op13-cve-2026-64560', channel: 'adb', family: 'c64560', mfr: ['oneplus'], models: ['oneplus 13', 'op13'], specific: true, note: 'OnePlus 13 · פורט.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'Become-ILLUSORY/cve-2026-64560-a16', url: 'https://github.com/Become-ILLUSORY/cve-2026-64560-a16', channel: 'adb', family: 'c64560', mfr: ['realme'], models: ['rmx5010'], android: [16], specific: true, note: 'realme RMX5010 (Android 16, SM8750) · כלי Go.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'youssefnoser/opd2415-6.6.118-cve-2026-64560-ksu', url: 'https://github.com/youssefnoser/opd2415-6.6.118-cve-2026-64560-ksu', channel: 'adb', family: 'c64560', mfr: ['oneplus'], models: ['oneplus pad 3', 'pad 3', 'opd2415'], branches: ['6.6'], exact: ['6.6.118'], specific: true, note: 'OnePlus Pad 3 (OPD2415, 6.6.118) · ניסיוני — המרוץ עלול להקפיא/לפוצץ.', docs: DOCS + 'cve-2026-64560.md' },
    { name: 'totsiaw/cve-2026-64560-rmx6699', url: 'https://github.com/totsiaw/cve-2026-64560-rmx6699', channel: 'adb', family: 'c64560', mfr: ['realme'], models: ['rmx6699'], branches: ['6.6'], exact: ['6.6.118'], android: [17], specific: true, note: 'realme RMX6699 (Android 17, 6.6.118) · פורט.', docs: DOCS + 'cve-2026-64560.md' },

    /* ===== Adreno CVE-2025-21479 (6) ===== */
    { name: 'zhuowei/cheese', url: 'https://github.com/zhuowei/cheese', channel: 'adb', family: 'adreno', mfr: ['meta'], models: ['quest 3', 'quest 3s'], specific: true, note: 'Meta Quest 3 / 3S · Adreno · PoC מקורי (עד אוגוסט 2025).', docs: DOCS + 'research-and-limited.md' },
    { name: 'Qingizi7/cve-2025-21479_iqooneo8', url: 'https://github.com/Qingizi7/cve-2025-21479_iqooneo8', channel: 'adb', family: 'adreno', mfr: ['vivo'], models: ['iqoo neo8', 'neo8'], branches: ['5.10'], exact: ['5.10.198'], specific: true, verified: true, note: 'iQOO Neo8 (SM8475, 5.10.198) · arbitrary physical R/W → root shell.', docs: DOCS + 'research-and-limited.md' },
    { name: 'longg66/cve-2025-21479_iqooneo7speed', url: 'https://github.com/longg66/cve-2025-21479_iqooneo7speed', channel: 'adb', family: 'adreno', mfr: ['vivo'], models: ['iqoo neo7', 'neo7', 'neo7 竞速版'], specific: true, note: 'iQOO Neo7 竞速版 — פורט Adreno.', docs: DOCS + 'research-and-limited.md' },
    { name: 'xjoker/lenovo_y700_tb320fc_on_CVE-2025-21479', url: 'https://github.com/xjoker/lenovo_y700_tb320fc_on_CVE-2025-21479', channel: 'adb', family: 'adreno', mfr: ['lenovo'], models: ['legion y700', 'y700', 'tb320fc'], specific: true, note: 'Lenovo Legion Y700 (TB320FC) — פורט Adreno.', docs: DOCS + 'research-and-limited.md' },
    { name: 'dametria/revvl7pro5g-root', url: 'https://github.com/dametria/revvl7pro5g-root', channel: 'adb', family: 'adreno', mfr: ['tmobile'], models: ['revvl 7 pro 5g', 'revvl 7 pro', 'revvl'], specific: true, note: 'T-Mobile REVVL 7 Pro 5G (SM6450) — פורט Adreno.', docs: DOCS + 'research-and-limited.md' },
    { name: 'CamsShaft/SELinux-Permissive-Only-CVE-2025-21479', url: 'https://github.com/CamsShaft/SELinux-Permissive-Only-CVE-2025-21479', channel: 'none', family: 'adreno', mfr: ['samsung'], models: [], specific: false, note: 'Samsung Snapdragon — גרסת SELinux-permissive של Adreno.', docs: DOCS + 'research-and-limited.md' },

    /* ===== Mali Utgard (2) ===== */
    { name: 'Yeuoly/mitv4-utgard-lpe', url: 'https://github.com/Yeuoly/mitv4-utgard-lpe', channel: 'adb', family: 'utgard', mfr: ['xiaomi'], models: ['mitv4', 'mitv 4', 'mitv4-ansm0', 'ansm0', 'xmen', 'mi tv 4'], branches: ['3.14'], exact: ['3.14.29'], android: [6], verified: true, specific: true, note: 'Xiaomi MiTV4 (xmen, Amlogic S905L2, Android 6.0.1, Linux 3.14.29) · מאומת · מתקין su ב-/system.', docs: DOCS + 'mitv4-utgard-lpe.md' },
    { name: 'lr-m/RIPMaliUtgard', url: 'https://github.com/lr-m/RIPMaliUtgard', channel: 'none', family: 'utgard', mfr: ['*'], models: [], specific: false, nonRoot: true, chipset: ['amlogic'], note: 'Prior art למחקר Mali Utgard (r6p2+, פברואר 2026) · מחקר, ללא CVE.', docs: DOCS + 'research-and-limited.md' },

    /* ===== UAR / CVE-2026-143204 (2) ===== */
    { name: 'xplicit-dev/RebirthRoot', shizuku: true, url: 'https://github.com/xplicit-dev/RebirthRoot', channel: 'adb', family: 'uar', mfr: ['nothing'], models: ['nothing phone 2', 'phone 2', 'pong', 'a065'], branches: ['5.10'], exact: ['5.10.252'], android: [16], verified: true, specific: true, note: 'Nothing Phone 2 (Pong, Android 16 / Nothing OS 4.1, 5.10.252) · UAR · דורש Shizuku · v1.1.', docs: DOCS + 'rebirthroot.md' },
    { name: 'xplicit-dev/CVE-2026-143204-UAR-Android', url: 'https://github.com/xplicit-dev/CVE-2026-143204-UAR-Android', channel: 'none', family: 'uar', mfr: ['*'], models: [], specific: false, nonRoot: true, note: 'תבנית פורטינג — kernel_params.h עם אפסים; לא רצה כמות שהיא.', docs: DOCS + 'rebirthroot.md' },

    /* ===== FFWheel / כלי-על ומאגדים (6) ===== */
    { name: 'JingMatrix/pixel-ksu-root', url: 'https://github.com/JingMatrix/pixel-ksu-root', channel: 'adb', family: 'ffwheel', mfr: ['google'], models: ['pixel'], specific: true, note: 'Pixel · recipe ffwheel (CVE-2026-43049) לצד GhostLock (ברירת מחדל), Joyride (CVE-2026-93189) ו-BadEpoll (CVE-2026-46242) · build-specific.', docs: DOCS + 'cve-2026-43049-ffwheel.md' },
    { name: 'Haoyu-UT/sesame-root', url: 'https://github.com/Haoyu-UT/sesame-root', channel: 'app', family: 'super', mfr: ['*'], models: [], branches: ['5.10', '5.15', '6.1', '6.6', '6.12'], specific: false, note: 'Sesame · GhostLock + InfinityCore Timer + מחולל פרופילים · 77 פרופילים ל-38 דגמים · Samsung דורש diabl0w/KernelSU.', docs: DOCS + 'sesame.md' },
    { name: 'kpgc10kai/Shark-en', url: 'https://github.com/kpgc10kai/Shark-en', channel: 'adb', family: 'super', mfr: ['oneplus', 'oppo', 'realme'], models: [], branches: ['5.15', '6.1', '6.6', '6.12', '6.18'], specific: false, note: 'Shark-en 2.6.4 · 99491 (WACOM) + 98260 (runner/Timer) · 7 מנהלי SU · פרופיל לפי uname -r מלא · CPH2841 / V2502W לא stable.', docs: DOCS + 'shark-en.md' },
    { name: 'touchscale/Oplus-Multi-Root', url: 'https://github.com/touchscale/Oplus-Multi-Root', channel: 'adb', family: 'super', mfr: ['oneplus', 'oppo', 'realme'], models: [], specific: false, note: 'Oplus Multi Root 2.52-multi · 99491 + 98260 · Shizuku או ADB אלחוטי מובנה · ייצוא לוגים.', docs: DOCS + 'oplus-multi-root.md' },
    { name: 'MVN123123123123123/chillets-laboratory', url: 'https://github.com/MVN123123123123123/chillets-laboratory', channel: 'adb', family: 'super', shizuku: true, mfr: ['samsung'], models: ['galaxy'], specific: false, note: "Chillet's Laboratory · TimerRoot fork (98260) · פרופילים מ-uname -r + page size · שרשרת Samsung DEFEX/KDP · auto-root ב-boot.", docs: DOCS + 'cve-2026-98260.md' },
    { name: 'qq2070006042-create/yuehong-privilege-assistant', url: 'https://github.com/qq2070006042-create/yuehong-privilege-assistant', channel: 'app', family: 'super', mfr: ['*'], models: [], specific: false, note: 'yuehong-privilege-assistant 1.7.4 (roro.stellar.yuehong) · מאגד: Stellar / DirtyFrag-vr / GhostLock / GhostKey (98260) / UHIDRoot (99491) / vivo wired.', docs: DOCS + 'cve-2026-98260.md' }
  ];

  root.FINDER_DATA = {
    REPO: REPO, DOCS: DOCS,
    MFR_LABEL: MFR_LABEL, CHIPSET_LABEL: CHIPSET_LABEL, KMI_HINT: KMI_HINT,
    STATUS: STATUS, CHANNEL: CHANNEL, FAMILY: FAMILY, EXPLOITS: EXPLOITS, PORTS: PORTS
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.FINDER_DATA;
})(typeof window !== 'undefined' ? window : globalThis);
