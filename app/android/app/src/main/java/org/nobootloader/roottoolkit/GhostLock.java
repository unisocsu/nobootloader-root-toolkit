package org.nobootloader.roottoolkit;

import android.content.Context;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * GhostLock (CVE-2026-43499) read-only triage and optional APK hand-off.
 *
 * GhostLock is a per-build kernel exploit: the offsets must come from the exact
 * boot image/kernel of the device, and a wrong port can panic the kernel or
 * bootloop the device. This class never executes an exploit. The default build
 * bundles no payload; an opt-in build may bundle the checksum-pinned community
 * Android 11 fork APK and the BakaSU KernelSU-family manager APK, which the
 * activity can hand to Android's package installer after explicit user
 * confirmation. The canonical LSPrivilege app is only opened when already
 * installed. Installing the manager alone grants no root.
 */
final class GhostLock {

    static final String CVE = "CVE-2026-43499";

    /** Canonical upstream app (formerly YuKongA/ghostlock-app). */
    static final String APP_PACKAGE = "org.lsposed.lsprivilege";
    static final String APP_REPO_URL = "https://github.com/LSPosed/LSPrivilege";
    static final String APP_RELEASES_URL =
            "https://github.com/LSPosed/LSPrivilege/releases/latest";

    /**
     * Community Android 11 fork (minSdk 30, arm64-v8a only). It is unverified
     * by this project and is bundled only by the opt-in Gradle build. These
     * values must match the APK asset and the Gradle fetch task.
     */
    static final String FORK_PACKAGE = "com.ghostlock.app";
    static final String FORK_VERSION = "1.2";
    static final String FORK_TAG = "v1.2-android11";
    static final String FORK_REPO_URL =
            "https://github.com/markyogi585-bot/ghostlock-app";
    static final String FORK_RELEASE_URL =
            "https://github.com/markyogi585-bot/ghostlock-app/releases/tag/v1.2-android11";
    static final String FORK_COMMIT =
            "9da68bb938af158d8b3f1a67ba7b3445267e748d";
    static final String FORK_ASSET_NAME = "ghostlock-fork.apk";
    static final String FORK_SHA256 =
            "a7659bcfda4a88bcefe59330f42aa8cd5b28e3ebcb0154d82a1cd928a7d0e88e";

    static final String EXPLOIT_REPO_URL =
            "https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499";
    static final String DOC_URL =
            "https://github.com/unisocsu/nobootloader-root-toolkit/blob/main/docs/cve-2026-43499-ghostlock.md";

    /**
     * Read-only diagnostics plus the documented follow-up commands.
     *
     * The app never copies a su binary into /data/local/tmp: that directory is
     * owned by shell:shell (mode 0771) and SELinux blocks untrusted_app from
     * writing shell_data_file. /data is also mounted nosuid, so a setuid bit
     * on a file there would not elevate privileges. The only working su on the
     * temporary-root path is the client that the exploit itself installs
     * (NebuSec's preload writes it to this exact path together with a daemon
     * socket), so the commands below only document its use.
     */
    static String DIAGNOSTIC_COMMANDS() {
        return DIAGNOSTIC_COMMANDS(null);
    }

    static String DIAGNOSTIC_COMMANDS(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append("adb shell uname -r\n");
        sb.append("adb shell getprop ro.build.version.security_patch\n");
        sb.append("adb shell getprop ro.product.device\n");
        sb.append("adb shell getprop ro.board.platform\n");
        sb.append("adb shell getprop ro.hardware\n");
        sb.append("adb shell \"zcat /proc/config.gz | grep CONFIG_FUTEX_PI\"\n");
        sb.append("adb shell ls -l /dev/ashmem");
        File staged = externalModuleFile(context);
        if (staged != null) {
            String path = staged.getAbsolutePath();
            sb.append("\n\n# טעינת מודול KernelSU חיצוני (אחרי השגת root זמני):\n");
            sb.append("adb shell cp ").append(path).append(" /data/local/tmp/kernelsu.ko\n");
            sb.append("adb shell insmod /data/local/tmp/kernelsu.ko");
        }
        sb.append("\n\n# אחרי שה-exploit מדווח ROOTED — קליינט ה-su שהוא עצמו התקין:\n");
        sb.append("adb shell /data/local/tmp/su -c \"id\"\n");
        sb.append("adb shell /data/local/tmp/su");
        return sb.toString();
    }

    private static final Pattern VERSION =
            Pattern.compile("(\\d+)\\.(\\d+)(?:\\.(\\d+))?");

    private static final String UNKNOWN_FIXES =
            "6.1.175, 6.6.140, 6.12.86, 6.18.27, 7.0.4";

    private GhostLock() {
    }

    public static boolean isExternalModuleStaged() {
        return isExternalModuleStaged(null);
    }

    public static boolean isExternalModuleStaged(Context context) {
        return externalModuleFile(context) != null;
    }

    static File externalModuleFile(Context context) {
        try {
            File legacy = new File(
                    android.os.Environment.getExternalStorageDirectory(), "kernelsu.ko");
            if (legacy.exists() && legacy.isFile() && legacy.length() > 0) {
                return legacy;
            }
        } catch (Exception ignored) {
            // Fall through to app-scoped external storage on Android 11+.
        }
        if (context != null) {
            try {
                File dir = context.getExternalFilesDir(null);
                if (dir != null) {
                    File scoped = new File(dir, "kernelsu.ko");
                    if (scoped.exists() && scoped.isFile() && scoped.length() > 0) {
                        return scoped;
                    }
                }
            } catch (Exception ignored) {
                // External app storage unavailable.
            }
        }
        return null;
    }

    static final class KernelVerdict {
        /** Matches the Finder tokens: likely, patched, unknown, na. */
        final String status;
        final String reason;
        final String branch;

        KernelVerdict(String status, String reason, String branch) {
            this.status = status;
            this.reason = reason;
            this.branch = branch;
        }
    }

    static final class FutexState {
        /** enabled, disabled, or unknown. */
        final String status;
        final String detail;

        FutexState(String status, String detail) {
            this.status = status;
            this.detail = detail;
        }
    }

    static String kernel() {
        String version = System.getProperty("os.version");
        return version == null || version.trim().isEmpty() ? "unknown" : version.trim();
    }

    /**
     * Mirrors matchGhostLock() in docs/finder-engine.js, using only the
     * documented vulnerable range and fixed releases.
     */
    static KernelVerdict checkKernel(String raw) {
        String version = raw == null ? "" : raw.trim();
        if (version.isEmpty() || "unknown".equalsIgnoreCase(version)) {
            return new KernelVerdict("unknown",
                    "גרסת הקרנל לא זמינה. יש להזין/לבדוק uname -r מול גרסאות התיקון: "
                            + UNKNOWN_FIXES + ".", "unknown");
        }
        Matcher matcher = VERSION.matcher(version);
        if (!matcher.find()) {
            return new KernelVerdict("unknown",
                    "לא זוהתה גרסת major.minor.patch בתוך: " + version
                            + ". יש לבדוק uname -r מול גרסאות התיקון: " + UNKNOWN_FIXES + ".",
                    "unknown");
        }
        int major;
        int minor;
        int patch;
        try {
            major = Integer.parseInt(matcher.group(1));
            minor = Integer.parseInt(matcher.group(2));
            patch = matcher.group(3) == null ? 0 : Integer.parseInt(matcher.group(3));
        } catch (NumberFormatException exc) {
            return new KernelVerdict("unknown",
                    "גרסת הקרנל לא ניתנת לפענוח: " + version + ".", "unknown");
        }
        String branch = major + "." + minor;
        if (compare(major, minor, patch, 2, 6, 39) < 0) {
            return new KernelVerdict("na",
                    "הקרנל " + version + " ישן מ-2.6.39 — מחוץ לטווח הפגיע של "
                            + "CVE-2026-43499.", branch);
        }
        int fixPatch = fixedPatch(branch);
        if (fixPatch >= 0) {
            if (compare(major, minor, patch, major, minor, fixPatch) >= 0) {
                return new KernelVerdict("patched",
                        "הקרנל " + version + " ≥ " + branch + "." + fixPatch
                                + " — תוקן בענף " + branch + " (CVE-2026-43499). אם ה-build "
                                + "שלך לא מכיל את ה-backport, ה-exploit יראה בזמן ריצה.",
                        branch);
            }
            return new KernelVerdict("likely",
                    "הקרנל " + version + " לפני התיקון " + branch + "." + fixPatch
                            + " בענף " + branch + " — פגיע אם CONFIG_FUTEX_PI=y. נדרש "
                            + "פורט/offsets ל-build המדויק (או בנייה מהמקור של NebuSec). "
                            + "הטווח הפגיע: 2.6.39–7.1.", branch);
        }
        if (major > 7 || (major == 7 && minor >= 1)) {
            return new KernelVerdict("patched",
                    "התיקון נכנס ב-7.0.4 ולכן קיים ב-7.1+, לכאורה מתוקן "
                            + "(טווח המחקר המקורי: 2.6.39–7.1).", branch);
        }
        return new KernelVerdict("unknown",
                "אין גרסה מתוקנת מתועדת לענף " + branch + " (התיקונים המתועדים: "
                        + UNKNOWN_FIXES + "). הטווח הפגיע הוא 2.6.39–7.1; אם "
                        + "CONFIG_FUTEX_PI=y, ייתכן שהקרנל פגיע — דרוש פורט/offsets "
                        + "ל-build המדויק.", branch);
    }

    private static int fixedPatch(String branch) {
        if ("6.1".equals(branch)) return 175;
        if ("6.6".equals(branch)) return 140;
        if ("6.12".equals(branch)) return 86;
        if ("6.18".equals(branch)) return 27;
        if ("7.0".equals(branch)) return 4;
        return -1;
    }

    private static int compare(int aMajor, int aMinor, int aPatch,
                               int bMajor, int bMinor, int bPatch) {
        if (aMajor != bMajor) return aMajor < bMajor ? -1 : 1;
        if (aMinor != bMinor) return aMinor < bMinor ? -1 : 1;
        if (aPatch != bPatch) return aPatch < bPatch ? -1 : 1;
        return 0;
    }

    /**
     * Best-effort Exynos evidence. An empty result is "no signal", not proof
     * that the SoC is something else: Android 11 exposes no Build.SOC_* fields
     * and some kernels hide the board names.
     */
    static String exynosEvidence() {
        StringBuilder evidence = new StringBuilder();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            String socManufacturer = lower(Build.SOC_MANUFACTURER);
            String socModel = lower(Build.SOC_MODEL);
            if (socManufacturer.contains("samsung") || socManufacturer.contains("exynos")
                    || socModel.contains("exynos")) {
                appendEvidence(evidence, "SOC_MANUFACTURER=" + Build.SOC_MANUFACTURER
                        + " SOC_MODEL=" + Build.SOC_MODEL);
            }
        }
        String hardware = lower(Build.HARDWARE) + " " + lower(Build.BOARD);
        if (hardware.contains("exynos") || hardware.contains("s5e")) {
            appendEvidence(evidence, "hardware=" + Build.HARDWARE
                    + " board=" + Build.BOARD);
        }
        String[] props = {"ro.board.platform", "ro.hardware",
                "ro.soc.manufacturer", "ro.soc.model"};
        for (String prop : props) {
            String value = systemProperty(prop);
            String lower = lower(value);
            if (lower.contains("exynos") || lower.startsWith("s5e")
                    || (prop.startsWith("ro.soc.") && lower.contains("samsung"))) {
                appendEvidence(evidence, prop + "=" + value);
            }
        }
        if (lower(readText("/proc/cpuinfo")).contains("exynos")) {
            appendEvidence(evidence, "/proc/cpuinfo מזכיר Exynos");
        }
        return evidence.toString();
    }

    private static void appendEvidence(StringBuilder evidence, String value) {
        if (value == null || value.trim().isEmpty()) {
            return;
        }
        if (evidence.length() > 0) {
            evidence.append(" · ");
        }
        evidence.append(value);
    }

    /**
     * Reads CONFIG_FUTEX_PI from /proc/config.gz when the kernel exposes it and
     * SELinux allows the read. Missing or unreadable config is reported as
     * unknown instead of being guessed.
     */
    static FutexState futexPi() {
        File config = new File("/proc/config.gz");
        if (!config.exists()) {
            return new FutexState("unknown",
                    "לא ידוע — /proc/config.gz לא קיים (קרנל ללא IKCONFIG_PROC); "
                            + "דרוש אימות מקוד/מקור הקרנל.");
        }
        if (!config.canRead()) {
            return new FutexState("unknown",
                    "לא ידוע — /proc/config.gz חסום לקריאה (כנראה SELinux); "
                            + "דרוש אימות מקוד/מקור הקרנל.");
        }
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(
                    new GZIPInputStream(new FileInputStream(config)), "UTF-8"));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("CONFIG_FUTEX_PI=")) {
                    String value = line.substring("CONFIG_FUTEX_PI=".length()).trim();
                    if ("y".equals(value)) {
                        return new FutexState("enabled",
                                "CONFIG_FUTEX_PI=y (מתוך /proc/config.gz)");
                    }
                    return new FutexState("disabled",
                            "CONFIG_FUTEX_PI=" + value + " (מתוך /proc/config.gz)");
                }
                if (line.contains("CONFIG_FUTEX_PI is not set")) {
                    return new FutexState("disabled",
                            "CONFIG_FUTEX_PI כבוי (מתוך /proc/config.gz)");
                }
            }
            return new FutexState("unknown",
                    "לא ידוע — CONFIG_FUTEX_PI לא הופיע ב-/proc/config.gz; "
                            + "דרוש אימות מקוד/מקור הקרנל.");
        } catch (Exception exc) {
            return new FutexState("unknown",
                    "לא ידוע — קריאת /proc/config.gz נכשלה (" + exc.getClass().getSimpleName()
                            + "); דרוש אימות מקוד/מקור הקרנל.");
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                    // Nothing useful to do if closing a read-only stream fails.
                }
            }
        }
    }

    static boolean isUpstreamAppInstalled(Context context) {
        return isPackageInstalled(context, APP_PACKAGE);
    }

    static boolean isForkInstalled(Context context) {
        return isPackageInstalled(context, FORK_PACKAGE);
    }

    private static boolean isPackageInstalled(Context context, String packageName) {
        try {
            context.getPackageManager().getPackageInfo(packageName, 0);
            return true;
        } catch (Exception exc) {
            return false;
        }
    }

    static String portNote() {
        return portNote(exynosEvidence());
    }

    private static String portNote(String exynosEvidence) {
        StringBuilder note = new StringBuilder();
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            note.append("אפליקציית LSPrivilege הרשמית (")
                    .append(APP_PACKAGE)
                    .append(") דורשת Android 12+ (minSdk 31), ולכן אינה מותקנת ב-Android 11. ")
                    .append("פורק קהילתי GhostLock Android 11 (")
                    .append(FORK_PACKAGE)
                    .append(", minSdk 30, arm64-v8a) אינו מאומת על ידינו; ברשימת ההתקנים "
                            + "הנתמכים שלו אין Exynos, Samsung/Galaxy או פרופיל Android 11 "
                            + "(הפרופילים המובנים מיועדים לקרנלי Android 13–16). ");
            if (!exynosEvidence.isEmpty()) {
                note.append("בתיעוד אין פורט Exynos מאומת ל-Android 11 או לטבלט Galaxy. ");
            }
        }
        note.append("כל פורט חייב להתאים ל-build המדויק (offsets מתוך boot.img/קרנל של אותו "
                + "build); פורט של מכשיר אחר עלול לגרום ל-kernel panic או bootloop. "
                + "בדקו ב-Finder אילו פורטים מתועדים לדגם שלכם.");
        return note.toString();
    }

    static String forkWarning() {
        return "האפליקציה המצורפת: GhostLock " + FORK_VERSION
                + " (Android 11 fork) מהמאגר " + FORK_REPO_URL
                + " (commit " + FORK_COMMIT + "), חבילה " + FORK_PACKAGE
                + ", minSdk 30, arm64-v8a, רישיון Apache-2.0.\n"
                + "ה-APK נבדק לפי SHA-256 בעת הבנייה: " + FORK_SHA256 + ".\n\n"
                + "אזהרה: זהו פורק קהילתי שלא נבדק על ידינו (מאגר עם commit יחיד, "
                + "חתימה עצמית). הוא משתמש בהרשאת Shizuku ובודק חבילות של משפחת "
                + "KernelSU; לפי הפרופיל ייתכן שיידרש Shizuku או מנהל KernelSU-family תואם. "
                + "ברשימת ההתקנים הנתמכים שלו אין Exynos, Samsung/Galaxy או פרופיל "
                + "Android 11; הפרופילים המובנים מיועדים לקרנלי Android 13–16. "
                + "התאמה ל-build שלכם אינה ידועה, ופורט/פרופיל שגוי עלול לגרום ל-kernel "
                + "panic או bootloop.\n\n"
                + "להפעלת late-load נדרש גם ksud מתוך מנהל ממשפחת KernelSU. ב-build "
                + "האופציונלי אפשר לצרף את BakaSU " + KernelSuManager.VERSION_NAME
                + " (" + KernelSuManager.PACKAGE + "); התקנת המנהל לבדה אינה מעניקה root — "
                + "היא רק מספקת את ksud, והניצול חייב להצליח עם פרופיל תואם ל-build.\n\n"
                + "הכפתור רק מעביר את ה-APK למתקין של אנדרואיד; צריך לאשר במסך המערכת. "
                + "האפליקציה לא תופעל ולא תריץ ניצול אוטומטית.";
    }

    static String probe(Context context) {
        StringBuilder text = new StringBuilder();
        String kernel = kernel();
        KernelVerdict verdict = checkKernel(kernel);
        String exynos = exynosEvidence();
        FutexState futex = futexPi();
        boolean appInstalled = isUpstreamAppInstalled(context);
        boolean forkInstalled = isForkInstalled(context);
        boolean forkBundled = ApkInstaller.isBundled(context, FORK_ASSET_NAME);
        boolean managerInstalled = KernelSuManager.isInstalled(context);
        boolean managerBundled = ApkInstaller.isBundled(context, KernelSuManager.ASSET_NAME);
        File externalModule = externalModuleFile(context);
        String manager = RootDetector.manager();

        text.append("=== GhostLock (CVE-2026-43499) — בדיקת התאמה ===\n");
        text.append("מכשיר: ").append(Build.MANUFACTURER).append(" ").append(Build.MODEL)
                .append(" (").append(Build.DEVICE).append(")\n");
        text.append("Android: ").append(Build.VERSION.RELEASE)
                .append(" (SDK ").append(Build.VERSION.SDK_INT).append(")\n");
        text.append("קרנל: ").append(kernel).append("\n");
        text.append("ענף קרנל: ").append(verdict.branch).append("\n");
        text.append("ABI: ").append(Device.primaryAbi()).append("\n");
        text.append("Exynos: ").append(exynos.isEmpty()
                ? "לא זוהה סימן (אינו שולל Exynos)" : "זוהה סימן (" + exynos + ")").append("\n");
        text.append("CONFIG_FUTEX_PI: ").append(futex.detail).append("\n");
        text.append("ashmem: ").append(new File("/dev/ashmem").exists()
                ? "קיים" : "לא נמצא").append(" (מידע נלווה; אינו אישור תאימות)\n");
        text.append("root קיים: ").append(manager.isEmpty()
                ? "לא זוהה" : "כן (" + manager + ")").append("\n");
        text.append("אפליקציית LSPrivilege (").append(APP_PACKAGE).append("): ")
                .append(appInstalled ? "מותקנת" : "לא מותקנת").append("\n");
        text.append("פורק GhostLock Android 11 (").append(FORK_PACKAGE).append("): ")
                .append(forkInstalled ? "מותקן (לא מאומת)"
                        : (forkBundled ? "לא מותקן; ה-APK מצורף ל-build"
                                : "לא מותקן; ה-APK אינו מצורף ל-build זה")).append("\n");
        text.append("BakaSU — מנהל KernelSU-family (").append(KernelSuManager.PACKAGE).append("): ")
                .append(managerInstalled ? "מותקן"
                        : (managerBundled ? "לא מותקן; ה-APK מצורף ל-build"
                                : "לא מותקן; ה-APK אינו מצורף ל-build זה")).append("\n");
        if (externalModule != null) {
            text.append("מודול חיצוני מוכן: ").append(externalModule.getAbsolutePath()).append("\n");
        }
        if (managerInstalled) {
            text.append("הערה: התקנת מנהל KernelSU-family לבדה אינה מעניקה root; נדרשים ")
                    .append("ניצול ופרופיל/ksud תואמים.\n");
        }
        text.append("\nסטטוס קרנל [").append(verdict.status).append("]: ")
                .append(verdict.reason).append("\n");
        text.append("\nפורט ואפליקציה: ").append(portNote(exynos)).append("\n");
        text.append("\nמסקנה: ").append(conclusion(verdict, futex)).append("\n");
        return text.toString();
    }

    private static String conclusion(KernelVerdict verdict, FutexState futex) {
        if ("patched".equals(verdict.status)) {
            return "הקרנל נראה מתוקן — אין טעם להריץ GhostLock.";
        }
        if ("na".equals(verdict.status)) {
            return "הקרנל מחוץ לטווח הפגיע — GhostLock לא רלוונטי.";
        }
        if ("disabled".equals(futex.status)) {
            return "CONFIG_FUTEX_PI כבוי — המכשיר אינו פגיע ל-GhostLock.";
        }
        if (!"enabled".equals(futex.status)) {
            return "אין די מידע כדי לקבוע פגיעוּת (CONFIG_FUTEX_PI או הקרנל אינם ודאיים). "
                    + "אין להריץ שום payload.";
        }
        if ("likely".equals(verdict.status) || "unknown".equals(verdict.status)) {
            return "התנאי CONFIG_FUTEX_PI=y מתקיים והקרנל אינו ברשימת המתוקנים המתועדת, "
                    + "אבל זה לא מספיק: דרוש פורט/offsets ל-build המדויק. אין להריץ "
                    + "בינארי של מכשיר אחר (סכנת kernel panic/bootloop).";
        }
        return "אין להסיק תאימות מהבדיקה הזו; דרוש פורט/offsets ל-build המדויק.";
    }

    static String guide() {
        return "מדריך GhostLock (CVE-2026-43499)\n\n"
                + "נדרש ADB (USB או אלחוטי): כדי להריץ את הניצול צריך adb פעיל. "
                + "אין root בלחיצה אחת: ה-companion לא מריץ ניצול, וה-su מותקן ל-mount "
                + "namespace של adbd, כך שבלי adbd אין root זמני. גם אחרי הצלחה ה-root נעלם "
                + "ב-reboot (ולא זמין לאפליקציות אחרות).\n\n"
                + "1. בדקו התאמה: לחצו \"בדיקת התאמה מלאה\" כאן, ואז \"חיפוש פורט ב-Finder\". "
                + "הזינו דגם מדויק, Android, uname -r ו-SPL.\n\n"
                + "2. אל תעבירו payload בין מכשירים: offsets חייבים להתאים ל-build המדויק. "
                + "פורט שגוי עלול לגרום ל-kernel panic או bootloop. פורטים מתועדים קיימים "
                + "למכשירים כמו Galaxy A17/A55/S26/Fold6 ועוד; אין בתיעוד פורט Exynos מאומת "
                + "ל-Android 11 או לטבלט Galaxy.\n\n"
                + "3. אם נמצא פורט/פרופיל ל-build שלכם:\n"
                + "   • חלק מהפורטים דורשים Shizuku או מנהל KernelSU-family תואם (למשל "
                + "late-load של ksud). התקינו רק כלי/מנהל שתואם לפורט ולמכשיר.\n"
                + "   • אפליקציית LSPrivilege הרשמית (org.lsposed.lsprivilege) דורשת Android 12+ "
                + "(minSdk 31) ופרופיל מתאים; ב-Android 11 היא לא תותקן. פורק קהילתי "
                + "GhostLock Android 11 (com.ghostlock.app) נארז רק ב-build אופציונלי והוא "
                + "לא נבדק על ידינו: arm64-v8a בלבד, משתמש בהרשאת Shizuku ובודק חבילות "
                + "של משפחת KernelSU, אין ברשימת התקנים Exynos, Samsung/Galaxy "
                + "או פרופיל Android 11, ופורט שגוי עלול לגרום ל-kernel panic או bootloop. "
                + "\"התקנת פורק Android 11\" מעבירה את ה-APK למתקין של אנדרואיד וצריך לאשר "
                + "במסך המערכת; ההפעלה ידנית בלבד.\n"
                + "   • אם אין מנהל KernelSU-family מותקן: ה-build האופציונלי יכול לכלול את "
                + "BakaSU " + KernelSuManager.VERSION_NAME + " (" + KernelSuManager.PACKAGE
                + ", arm64-v8a, Android 8.0+, GPL-3.0), וכפתור \"התקנת BakaSU\" מעביר גם "
                + "אותו למתקין של אנדרואיד. התקנת המנהל לבדה אינה מעניקה root; היא מספקת את "
                + "libksud.so/ksud שאותו פורק יריץ כ-late-load רק לאחר שהניצול מצליח עם "
                + "פרופיל תואם. ל-libksud.so של BakaSU יש KMI של GKI מ-android12-5.10 עד "
                + "android17-6.18, בלי KMI ל-Android 11 (5.4) או לקרנלי 4.14/4.19.\n"
                + "   • אם האפליקציה הרשמית מותקנת, \"פתיחת GhostLock App\" פותחת אותה. אחרת "
                + "אפשר לפתוח את דף ההורדות מהסעיף.\n"
                + "   • מסלול ADB upstream של NebuSec בונה preload.so ל-target מתוך CyberMeowfia "
                + "וטוען אותו ב-LD_PRELOAD; הפקודות והמגבלות מתועדות ב-"
                + "docs/cve-2026-43499-ghostlock.md. הוא אינו נבנה כאן ואינו מובטח לכל מכשיר.\n\n"
                + "4. אחרי הרצה מוצלחת: root זמני בלבד, ונעלם ב-reboot. הפורק נארז לבקשתכם "
                + "ואינו מאומת; בדקו את המקור והפרופיל לפני הרצה, ואל תתקינו אפליקציות "
                + "נוספות לא מאומתות.\n\n"
                + "5. פקודות אבחון ADB בקריאה בלבד זמינות בכפתור \"העתקת פקודות ADB\".";
    }

    private static String systemProperty(String name) {
        Shell.Result result;
        try {
            result = Shell.run(new String[]{"getprop", name}, 3);
        } catch (RuntimeException exc) {
            return "";
        }
        if (!result.succeeded()) {
            return "";
        }
        return result.output.trim();
    }

    private static String readText(String path) {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(path));
            StringBuilder text = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                text.append(line).append('\n');
            }
            return text.toString();
        } catch (Exception ignored) {
            return "";
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                    // Already closed.
                }
            }
        }
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }
}
