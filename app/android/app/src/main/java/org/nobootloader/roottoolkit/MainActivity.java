package org.nobootloader.roottoolkit;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.InputStream;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Device companion and MTK-SU / Unisoc-SU / GhostLock front-end.
 *
 * Shows public build information, exports it as JSON, hands it to the
 * repository's Finder, and lists the documented tools. The diagnostics stay
 * read-only and never request root. The MTK-SU section can raise the current
 * shell to uid 0 on compatible MediaTek devices, and the Unisoc-SU section
 * drives the EngineerMode reverse shell and the cmd_services root client on
 * compatible Unisoc devices — both only when the user presses a button.
 * GhostLock is not a portable payload: its section performs read-only
 * build/kernel triage, can open the canonical upstream app when installed, and
 * can hand opt-in bundled APKs (the community Android 11 fork and the BakaSU
 * KernelSU-family manager) to Android's package installer after explicit user
 * confirmation. It never runs the exploit itself, and installing the manager
 * alone grants no root.
 */
public final class MainActivity extends Activity {

    private static final String FINDER_BASE =
            "https://unisocsu.github.io/nobootloader-root-toolkit/finder.html";
    private static final String SITE_URL =
            "https://unisocsu.github.io/nobootloader-root-toolkit/";
    private static final String REPO_URL =
            "https://github.com/unisocsu/nobootloader-root-toolkit";
    private static final String[] QUICK_COMMANDS = {"id", "getprop", "uname -r"};
    private static final int RETRY_NONE = 0;
    private static final int RETRY_FORK = 1;
    private static final int RETRY_KERNELSU = 2;

    private String reportJson = "{}";
    private String finderUrl = FINDER_BASE;
    private final List<Tool> tools = new ArrayList<>();
    private LinearLayout toolList;
    private TextView toolCount;
    private CheckBox showPc;
    private TextView rootSource;
    private TextView rootStatus;
    private TextView rootOutput;
    private EditText rootCommand;
    private Button rootCheckButton;
    private Button rootRunButton;
    private boolean rootBusy;
    private UnisocShell unisocShell;
    private TextView unisocSource;
    private TextView unisocStatus;
    private TextView unisocOutput;
    private EditText unisocCommand;
    private Button unisocCheckButton;
    private Button unisocConnectButton;
    private Button unisocRunButton;
    private Button unisocRootButton;
    private boolean unisocBusy;
    private TextView ghostLockSource;
    private TextView ghostLockStatus;
    private TextView ghostLockOutput;
    private Button ghostLockCheckButton;
    private Button ghostLockOpenButton;
    private Button ghostLockForkInstallButton;
    private Button ghostLockForkOpenButton;
    private Button ghostLockKernelSuInstallButton;
    private Button ghostLockKernelSuOpenButton;
    private Button ghostLockExternalModuleButton;
    private boolean ghostLockBusy;
    private int ghostLockRetryInstall = RETRY_NONE;

    private static final int REQUEST_CHOOSE_KO = 1003;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        tools.addAll(ToolCatalog.load(this));
        Collections.sort(tools, new Comparator<Tool>() {
            @Override
            public int compare(Tool left, Tool right) {
                int leftRank = left.rank();
                int rightRank = right.rank();
                if (leftRank != rightRank) {
                    return leftRank < rightRank ? -1 : 1;
                }
                return left.name.compareToIgnoreCase(right.name);
            }
        });

        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("ערכת כלי Root – מלווה למכשיר");
        title.setTextSize(24);
        layout.addView(title);

        TextView info = new TextView(this);
        info.setText(buildSummary());
        info.setTextSize(16);
        info.setPadding(0, pad, 0, pad);
        layout.addView(info);

        addRootSection(layout, pad);
        addUnisocSection(layout, pad);
        addGhostLockSection(layout, pad);

        TextView catalogTitle = new TextView(this);
        catalogTitle.setText("קטלוג הכלים במכשיר");
        catalogTitle.setTextSize(20);
        layout.addView(catalogTitle);

        toolCount = new TextView(this);
        toolCount.setTextSize(14);
        toolCount.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(toolCount);

        TextView catalogHint = new TextView(this);
        catalogHint.setText("הקטלוג תיאורי בלבד ואינו מכיל קוד ניצול או בינאריים. "
                + "הסעיפים MTK-SU ו-Unisoc-SU שלמעלה מורידים את הרכיבים המוצמדים "
                + "מהמקור רק כשאתם מבקשים, ו-build אופציונלי של GhostLock נושא APK של "
                + "פורק Android 11 לא מאומת ו-APK של מנהל BakaSU (משפחת KernelSU; "
                + "התקנת המנהל לבדה אינה מעניקה root). את כל כלי אחר אשרו ב-Finder לפני הרצה.");
        catalogHint.setTextSize(13);
        catalogHint.setPadding(0, 0, 0, pad / 2);
        layout.addView(catalogHint);

        showPc = new CheckBox(this);
        showPc.setText("הצג גם כלים שדורשים מחשב");
        showPc.setOnCheckedChangeListener((buttonView, isChecked) -> renderTools());
        layout.addView(showPc);

        toolList = new LinearLayout(this);
        toolList.setOrientation(LinearLayout.VERTICAL);
        layout.addView(toolList);

        Button share = new Button(this);
        share.setText("שיתוף דוח JSON");
        share.setOnClickListener(v -> shareReport());
        layout.addView(share);

        Button finder = new Button(this);
        finder.setText("פתיחה ב-Finder");
        finder.setOnClickListener(v -> openFinder());
        layout.addView(finder);

        Button copy = new Button(this);
        copy.setAllCaps(false);
        copy.setText("העתקת קישור ל-Finder");
        copy.setOnClickListener(v -> copyFinderLink());
        layout.addView(copy);

        Button about = new Button(this);
        about.setAllCaps(false);
        about.setText("אודות");
        about.setOnClickListener(v -> showAbout());
        layout.addView(about);

        scroll.addView(layout);
        setContentView(scroll);

        renderTools();
        reportJson = buildReportJson();
        finderUrl = buildFinderUrl();
        refreshRootSource();
        updateUnisocRootButton();
        refreshGhostLockSource();
    }

    private void renderTools() {
        if (toolList == null) {
            return;
        }
        toolList.removeAllViews();
        int shown = 0;
        for (Tool tool : tools) {
            if (!showPc.isChecked() && !tool.isOnDevice()) {
                continue;
            }
            Button button = new Button(this);
            button.setAllCaps(false);
            button.setText(tool.buttonLabel());
            button.setOnClickListener(v -> showTool(tool));
            toolList.addView(button, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT));
            shown++;
        }
        if (shown == 0) {
            TextView empty = new TextView(this);
            empty.setText("אין כלים שתואמים לסינון הנוכחי.");
            toolList.addView(empty);
        }
        updateToolCount();
    }

    private void updateToolCount() {
        if (toolCount == null) {
            return;
        }
        int full = ToolCatalog.count(tools, "yes");
        int partial = ToolCatalog.count(tools, "partial");
        int pc = ToolCatalog.count(tools, "no");
        toolCount.setText(full + " רצים במלואם במכשיר  ·  " + partial + " חלקית  ·  "
                + pc + " בעזרת מחשב  ·  " + tools.size() + " כלים מתועדים");
    }

    private void showTool(Tool tool) {
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        content.setPadding(pad, pad, pad, 0);

        TextView channel = new TextView(this);
        channel.setText("ערוץ: " + tool.channelLabel());
        channel.setTextSize(13);
        content.addView(channel);

        TextView body = new TextView(this);
        body.setText(tool.describe());
        body.setTextSize(15);
        body.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        final AlertDialog[] holder = new AlertDialog[1];
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, pad / 2, 0, 0);
        addDialogButton(row, "מאגר המקור", v -> openUrl(tool.repoUrl));
        addDialogButton(row, "תיעוד", v -> openUrl(tool.docsUrl));
        if (!tool.packageName.isEmpty() && isInstalled(tool.packageName)) {
            addDialogButton(row, "פתיחת האפליקציה", v -> openPackage(tool.packageName));
        }
        addDialogButton(row, "סגירה", v -> {
            if (holder[0] != null) {
                holder[0].dismiss();
            }
        });
        content.addView(row);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(tool.name)
                .setView(content)
                .create();
        holder[0] = dialog;
        dialog.show();
    }

    private Button addDialogButton(LinearLayout row, String label, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(label);
        button.setOnClickListener(listener);
        row.addView(button, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        return button;
    }

    private void addPresetButtons(LinearLayout layout, final EditText target, int pad) {
        TextView label = new TextView(this);
        label.setText("פקודות מהירות (מילוי שדה הפקודה):");
        label.setTextSize(13);
        label.setPadding(0, pad / 2, 0, 0);
        layout.addView(label);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        for (final String preset : QUICK_COMMANDS) {
            Button button = new Button(this);
            button.setAllCaps(false);
            button.setText(preset);
            button.setOnClickListener(v -> {
                target.setText(preset);
                target.setSelection(target.getText().length());
                Toast.makeText(this, "הפקודה מולאה: " + preset, Toast.LENGTH_SHORT).show();
            });
            row.addView(button, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        }
        layout.addView(row);
    }

    private void copyOutput(TextView outputView) {
        if (outputView == null) {
            return;
        }
        String text = outputView.getText() == null ? "" : outputView.getText().toString();
        if (text.trim().isEmpty()) {
            Toast.makeText(this, "אין פלט להעתקה", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            return;
        }
        clipboard.setPrimaryClip(ClipData.newPlainText("פלט ערכת כלי Root", text));
        Toast.makeText(this, "הפלט הועתק ללוח.", Toast.LENGTH_SHORT).show();
    }

    private void clearOutput(TextView outputView) {
        if (outputView == null) {
            return;
        }
        outputView.setText("");
        Toast.makeText(this, "הפלט נוקה.", Toast.LENGTH_SHORT).show();
    }

    private void addOutputButtons(LinearLayout layout, final TextView outputView) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row, "העתקת פלט", v -> copyOutput(outputView));
        addDialogButton(row, "ניקוי פלט", v -> clearOutput(outputView));
        layout.addView(row);
    }

    private void addRootSection(LinearLayout layout, int pad) {
        TextView title = new TextView(this);
        title.setText("גישת root (MTK-SU)");
        title.setTextSize(20);
        title.setPadding(0, pad, 0, pad / 2);
        layout.addView(title);

        TextView hint = new TextView(this);
        hint.setText("root זמני למכשירי MediaTek עם Android 9 ומטה. האפליקציה מאמתת את "
                + "ארכיון mtk-su r20 המוצמד לפי SHA-256 ומריצה אותו רק בלחיצה על כפתור. "
                + "ה-root נמשך עד סיום התהליך ונעלם ב-reboot; לא מותקן מנהל SU.");
        hint.setTextSize(13);
        layout.addView(hint);

        rootSource = new TextView(this);
        rootSource.setTextSize(13);
        rootSource.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(rootSource);

        rootStatus = new TextView(this);
        rootStatus.setTextSize(14);
        rootStatus.setText("לחצו על 'בדיקת תאימות' כדי לבדוק את המכשיר.");
        rootStatus.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(rootStatus);

        rootCheckButton = new Button(this);
        rootCheckButton.setAllCaps(false);
        rootCheckButton.setText("בדיקת תאימות");
        rootCheckButton.setOnClickListener(v -> refreshRootStatus());
        layout.addView(rootCheckButton);

        rootCommand = new EditText(this);
        rootCommand.setSingleLine(true);
        rootCommand.setText("id");
        rootCommand.setHint("פקודה להרצה כ-root");
        layout.addView(rootCommand);

        addPresetButtons(layout, rootCommand, pad);

        rootRunButton = new Button(this);
        rootRunButton.setAllCaps(false);
        rootRunButton.setText("הרצה כ-root");
        rootRunButton.setOnClickListener(v -> runAsRoot());
        layout.addView(rootRunButton);

        rootOutput = new TextView(this);
        rootOutput.setTextSize(12);
        rootOutput.setTypeface(Typeface.MONOSPACE);
        rootOutput.setTextIsSelectable(true);
        addOutputButtons(layout, rootOutput);
        layout.addView(rootOutput);
    }

    private void refreshRootSource() {
        if (rootSource == null) {
            return;
        }
        StringBuilder text = new StringBuilder("מקור mtk-su: ");
        if (MtkSuProvider.isBundled(this)) {
            text.append("מוצמד בתוך ה-APK, עובד גם בלי אינטרנט");
        } else {
            text.append("יורד לפי דרישה מהאינטרנט ומאומת ב-SHA-256 (נדרש חיבור)");
        }
        if (MtkSuProvider.isPrepared(this)) {
            text.append(" · mtk-su כבר חולץ במכשיר");
        }
        rootSource.setText(text.toString());
    }

    private void setRootBusy(final boolean busy) {
        rootBusy = busy;
        if (rootCheckButton != null) {
            rootCheckButton.setEnabled(!busy);
        }
        if (rootRunButton != null) {
            rootRunButton.setEnabled(!busy);
        }
    }

    private void refreshRootStatus() {
        if (rootBusy) {
            return;
        }
        setRootBusy(true);
        rootStatus.setText("בודק את המכשיר...");
        new Thread(() -> {
            String text;
            try {
                StringBuilder builder = new StringBuilder();
                String manager = RootDetector.manager();
                if (manager.isEmpty()) {
                    builder.append("root קיים: לא זוהה");
                } else {
                    String identity = RootDetector.rootIdentity();
                    builder.append("root קיים: ").append(manager);
                    builder.append("\n").append(identity.isEmpty()
                            ? "הבינארי su לא ענה ל-su -c id." : identity);
                }
                String compatibility = MtkSuRunner.compatibility();
                builder.append("\nMTK-SU: ").append(compatibility.isEmpty()
                        ? "נראה תואם; ייתכן ש-root זמני יעבוד" : compatibility);
                text = builder.toString();
            } catch (RuntimeException exc) {
                text = "הבדיקה נכשלה: " + exc;
            }
            final String result = text;
            runOnUiThread(() -> {
                rootStatus.setText(result);
                refreshRootSource();
                setRootBusy(false);
            });
        }).start();
    }

    private void runAsRoot() {
        if (rootBusy) {
            return;
        }
        final String command = rootCommand.getText().toString();
        setRootBusy(true);
        rootOutput.setText("עובד...");
        new Thread(() -> {
            String text;
            try {
                MtkSuRunner.Outcome outcome = MtkSuRunner.run(this, command);
                text = (outcome.rooted ? "[מעטפת root] " : "[אין root] ")
                        + "\n" + outcome.output;
            } catch (RuntimeException exc) {
                text = "[שגיאה] " + exc;
            }
            final String result = text;
            runOnUiThread(() -> {
                rootOutput.setText(result);
                refreshRootSource();
                setRootBusy(false);
            });
        }).start();
    }

    private void addUnisocSection(LinearLayout layout, int pad) {
        TextView title = new TextView(this);
        title.setText("גישת root (Unisoc-SU)");
        title.setTextSize(20);
        title.setPadding(0, pad, 0, pad / 2);
        layout.addView(title);

        TextView hint = new TextView(this);
        hint.setText("מכשירי Unisoc/Spreadtrum עד Android 13. שלבי EngineerMode נשארים "
                + "ידניים: בגרסאות חדשות או נעולות יריצו את ה-Enabler הרשמי (או את שני "
                + "ה-setprop המועתקים) דרך adb/Shizuku, ואז ישתמשו בקודי החייגן: "
                + ltr("*#*#983#*#*") + " ל-EMode Keypad, " + ltr("*983*673636#")
                + " להפעלת EMode, ו-" + ltr("*#*#83781#*#*") + " ל-EngineerMode. אפשר גם "
                + "לפתוח את EngineerMode מהכפתור או מפקודת ה-am start המועתקת, להפעיל את "
                + "ה-reverse shell מתוך מסך ה-Adb shell, ואז להשתמש בכפתורים כאן. "
                + "האפליקציה מתחברת ל-127.0.0.1:1234 כמשתמש המערכת, מריצה את "
                + "unisoc-su.sh המוצמד (מאומת ב-SHA-256) ומעבירה פקודות ללקוח ה-root של "
                + "cmd_services. ה-root זמני, SELinux נשאר enforcing, ושום בינארי או "
                + "סקריפט לא נארז ב-APK.");
        hint.setTextSize(13);
        layout.addView(hint);

        unisocSource = new TextView(this);
        unisocSource.setTextSize(13);
        unisocSource.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(unisocSource);

        unisocStatus = new TextView(this);
        unisocStatus.setTextSize(14);
        unisocStatus.setText("לחצו על 'בדיקת תאימות' כדי לבדוק את המכשיר.");
        unisocStatus.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(unisocStatus);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        unisocCheckButton = addDialogButton(row1, "בדיקת תאימות", v -> checkUnisoc());
        addDialogButton(row1, "פתיחת EngineerMode", v -> openEngineerMode());
        layout.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row2, "חיוג קוד EngineerMode", v -> dialCode(UnisocSuRunner.ENGINEERMODE_CODE));
        addDialogButton(row2, "העתקת am start (ADB)", v -> copyText("פקודת am start ל-ADB",
                UnisocSuRunner.ADB_AM_START_COMMAND));
        layout.addView(row2);

        LinearLayout row3 = new LinearLayout(this);
        row3.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row3, "העתקת am start (shell)", v -> copyText("פקודת am start ל-shell",
                UnisocSuRunner.AM_START_COMMAND));
        addDialogButton(row3, "העתקת פקודת מאזין", v -> copyText("פקודת המאזין של EngineerMode",
                UnisocSuRunner.LISTENER_COMMAND));
        layout.addView(row3);

        LinearLayout row4 = new LinearLayout(this);
        row4.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row4, "העתקת פקודת setprop", v -> copyText("setprop ל-cmd_services",
                UnisocSuRunner.SETPROP_COMMAND));
        addDialogButton(row4, "העתקת מאזין toybox", v -> copyText("מאזין toybox של EngineerMode",
                UnisocSuRunner.TOYBOX_LISTENER_COMMAND));
        layout.addView(row4);

        LinearLayout row4b = new LinearLayout(this);
        row4b.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row4b, "חיוג קוד EMode Keypad", v -> dialCode(UnisocSuRunner.EMODE_KEYPAD_CODE));
        addDialogButton(row4b, "חיוג קוד הפעלת EMode", v -> dialCode(UnisocSuRunner.EMODE_ENABLE_CODE));
        layout.addView(row4b);

        LinearLayout row4c = new LinearLayout(this);
        row4c.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row4c, "העתקת setprop emode.enable", v -> copyText("setprop ל-ADB/Shizuku (emode.enable)",
                UnisocSuRunner.EMODE_ENABLE_PROP));
        addDialogButton(row4c, "העתקת setprop snd.level.pwd", v -> copyText("setprop ל-ADB/Shizuku (snd.level.pwd)",
                UnisocSuRunner.EMODE_UNLOCK_PROP));
        layout.addView(row4c);

        unisocCommand = new EditText(this);
        unisocCommand.setSingleLine(true);
        unisocCommand.setText("id");
        unisocCommand.setHint("פקודה ל-system shell או ללקוח ה-root של cmd_skt");
        layout.addView(unisocCommand);

        addPresetButtons(layout, unisocCommand, pad);

        LinearLayout row5 = new LinearLayout(this);
        row5.setOrientation(LinearLayout.HORIZONTAL);
        unisocRunButton = addDialogButton(row5, "הרצת פקודה", v -> runUnisocCommand());
        unisocConnectButton = addDialogButton(row5, "התחברות ל-shell", v -> connectUnisoc());
        layout.addView(row5);

        LinearLayout row6 = new LinearLayout(this);
        row6.setOrientation(LinearLayout.HORIZONTAL);
        unisocRootButton = new Button(this);
        unisocRootButton.setAllCaps(false);
        unisocRootButton.setText("כניסה ל-root shell (unisoc-su.sh)");
        unisocRootButton.setOnClickListener(v -> toggleUnisocRoot());
        row6.addView(unisocRootButton, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        addDialogButton(row6, "ניתוק", v -> disconnectUnisoc());
        layout.addView(row6);

        unisocOutput = new TextView(this);
        unisocOutput.setTextSize(12);
        unisocOutput.setTypeface(Typeface.MONOSPACE);
        unisocOutput.setTextIsSelectable(true);
        addOutputButtons(layout, unisocOutput);
        layout.addView(unisocOutput);
    }

    private UnisocShell ensureUnisocShell() {
        if (unisocShell == null) {
            unisocShell = new UnisocShell();
        }
        return unisocShell;
    }

    private void updateUnisocRootButton() {
        if (unisocRootButton == null) {
            return;
        }
        boolean root = unisocShell != null && unisocShell.isRootMode();
        unisocRootButton.setText(root
                ? "יציאה מ-root shell" : "כניסה ל-root shell (unisoc-su.sh)");
        refreshUnisocSource();
    }

    private void refreshUnisocSource() {
        if (unisocSource == null) {
            return;
        }
        String shortCommit = UnisocSuRunner.SCRIPT_COMMIT.substring(0, 8);
        StringBuilder text = new StringBuilder("מקור unisoc-su.sh: ");
        if (UnisocSuRunner.isScriptLoaded()) {
            text.append("נטען לזיכרון ומאומת ב-SHA-256 (commit ").append(shortCommit).append(")");
        } else {
            text.append("יורד לפי דרישה מהאינטרנט, מוצמד ל-commit ").append(shortCommit)
                    .append(" ומאומת ב-SHA-256 (נדרש חיבור)");
        }
        text.append(" · מצב: ");
        boolean root = unisocShell != null && unisocShell.isRootMode();
        boolean connected = unisocShell != null && unisocShell.isConnected();
        if (root) {
            text.append("root shell פעיל");
        } else if (connected) {
            text.append("system shell מחובר");
        } else {
            text.append("לא מחובר");
        }
        unisocSource.setText(text.toString());
    }

    private void setUnisocBusy(final boolean busy) {
        unisocBusy = busy;
        if (unisocCheckButton != null) {
            unisocCheckButton.setEnabled(!busy);
        }
        if (unisocConnectButton != null) {
            unisocConnectButton.setEnabled(!busy);
        }
        if (unisocRunButton != null) {
            unisocRunButton.setEnabled(!busy);
        }
        if (unisocRootButton != null) {
            unisocRootButton.setEnabled(!busy);
        }
    }

    private void finishUnisoc(final String text) {
        runOnUiThread(() -> {
            if (unisocOutput != null) {
                unisocOutput.setText(text);
            }
            updateUnisocRootButton();
            setUnisocBusy(false);
        });
    }

    private void showUnisocOutput(final String text) {
        runOnUiThread(() -> {
            if (unisocOutput != null) {
                unisocOutput.setText(text);
            }
        });
    }

    private void checkUnisoc() {
        if (unisocBusy) {
            return;
        }
        final UnisocShell shell = ensureUnisocShell();
        setUnisocBusy(true);
        unisocStatus.setText("בודק את המכשיר...");
        new Thread(() -> {
            String result;
            try {
                StringBuilder text = new StringBuilder(UnisocSuRunner.compatibility(this));
                if (!shell.isConnected()) {
                    UnisocShell.Result probe = shell.connect(UnisocShell.DEFAULT_PORT, 6000);
                    text.append("\nמאזין reverse ב-127.0.0.1:").append(UnisocShell.DEFAULT_PORT)
                            .append(": ");
                    text.append(probe.ok ? "מחובר\n" : "לא זמין\n");
                    text.append(probe.output.trim());
                } else if (shell.isRootMode()) {
                    text.append("\nמאזין reverse: מחובר, לקוח ה-root של cmd_skt פעיל.");
                } else {
                    UnisocShell.Result probe = shell.command(
                            "id -Z; whoami; getprop init.svc.cmd_services", 8000);
                    text.append("\nמאזין reverse: מחובר\n").append(probe.output.trim());
                }
                result = text.toString();
            } catch (RuntimeException exc) {
                result = "הבדיקה נכשלה: " + exc;
            }
            final String finalResult = result;
            runOnUiThread(() -> {
                if (unisocStatus != null) {
                    unisocStatus.setText(finalResult);
                }
                updateUnisocRootButton();
                setUnisocBusy(false);
            });
        }).start();
    }

    private void connectUnisoc() {
        if (unisocBusy) {
            return;
        }
        final UnisocShell shell = ensureUnisocShell();
        setUnisocBusy(true);
        showUnisocOutput("מתחבר ל-127.0.0.1:" + UnisocShell.DEFAULT_PORT + "...");
        new Thread(() -> {
            String text;
            try {
                UnisocShell.Result result = shell.connect(UnisocShell.DEFAULT_PORT, 6000);
                text = (result.ok ? "[system shell] " : "[לא מחובר] ")
                        + "\n" + result.output.trim();
            } catch (RuntimeException exc) {
                text = "[שגיאה] " + exc;
            }
            finishUnisoc(text);
        }).start();
    }

    private void runUnisocCommand() {
        if (unisocBusy) {
            return;
        }
        final UnisocShell shell = ensureUnisocShell();
        final String command = unisocCommand.getText().toString().trim();
        if (command.isEmpty()) {
            Toast.makeText(this, "הזינו פקודה קודם", Toast.LENGTH_SHORT).show();
            return;
        }
        setUnisocBusy(true);
        showUnisocOutput("מריץ...");
        new Thread(() -> {
            String text;
            try {
                if (!shell.isConnected()) {
                    UnisocShell.Result connected = shell.connect(UnisocShell.DEFAULT_PORT, 6000);
                    if (!connected.ok) {
                        finishUnisoc("[לא מחובר] " + connected.output.trim());
                        return;
                    }
                }
                boolean root = shell.isRootMode();
                UnisocShell.Result result = root
                        ? shell.rootCommand(command, 15000)
                        : shell.command(command, 15000);
                text = (root ? "[לקוח root של cmd_skt] " : "[system shell] ")
                        + (result.ok ? "" : "(נכשל) ") + "\n" + result.output.trim();
            } catch (RuntimeException exc) {
                text = "[שגיאה] " + exc;
            }
            finishUnisoc(text);
        }).start();
    }

    private void toggleUnisocRoot() {
        if (unisocBusy) {
            return;
        }
        final UnisocShell shell = ensureUnisocShell();
        final boolean leaving = shell.isRootMode();
        setUnisocBusy(true);
        showUnisocOutput(leaving ? "יוצא מ-root shell..." : "מכין את unisoc-su.sh...");
        new Thread(() -> {
            String text = "";
            try {
                if (leaving) {
                    UnisocShell.Result result = shell.exitRoot(10000);
                    finishUnisoc((result.ok ? "" : "(נכשל) ") + result.output.trim());
                    return;
                }
                if (!shell.isConnected()) {
                    UnisocShell.Result connected = shell.connect(UnisocShell.DEFAULT_PORT, 6000);
                    if (!connected.ok) {
                        finishUnisoc("[לא מחובר] " + connected.output.trim());
                        return;
                    }
                }
                UnisocSuRunner.Script script = UnisocSuRunner.loadScript();
                if (script.error != null) {
                    finishUnisoc("[לא זמין] " + script.error);
                    return;
                }
                UnisocShell.Result result = shell.enterRoot(script.text, 20000);
                text = (result.ok ? "[לקוח root של cmd_skt] unisoc-su.sh הופעל\n" : "[נכשל] ")
                        + result.output.trim();
            } catch (RuntimeException exc) {
                text = "[שגיאה] " + exc;
            }
            finishUnisoc(text);
        }).start();
    }

    private void disconnectUnisoc() {
        if (unisocBusy) {
            Toast.makeText(this, "פעולה אחרת רצה כרגע; המתינו שתסתיים.", Toast.LENGTH_SHORT).show();
            return;
        }
        final UnisocShell shell = unisocShell;
        if (shell == null) {
            showUnisocOutput("אין חיבור פתוח.");
            return;
        }
        setUnisocBusy(true);
        new Thread(() -> {
            try {
                shell.close();
                finishUnisoc("נותק מ-127.0.0.1:" + UnisocShell.DEFAULT_PORT + ".");
            } catch (RuntimeException exc) {
                finishUnisoc("[שגיאה] " + exc);
            }
        }).start();
    }

    private void addGhostLockSection(LinearLayout layout, int pad) {
        TextView title = new TextView(this);
        title.setText("GhostLock (CVE-2026-43499)");
        title.setTextSize(20);
        title.setPadding(0, pad, 0, pad / 2);
        layout.addView(title);

        TextView hint = new TextView(this);
        hint.setText("נדרש ADB (USB או אלחוטי): אין root בלחיצה אחת, וה-root הזמני נעלם ב-reboot. "
                + "בדיקת התאמה בקריאה בלבד, פתיחת LSPrivilege רשמי מותקן (Android 12+), "
                + "ואפשרות להתקין APK מצורף של פורק קהילתי Android 11 (לא מאומת, arm64-v8a, "
                + "ללא פרופיל Exynos/Android 11) ו-APK של מנהל BakaSU (משפחת KernelSU; "
                + "התקנת המנהל לבדה אינה מעניקה root). אין כפתור הרצת ניצול ואין הרצה "
                + "אוטומטית: פורט/offsets שגויים עלולים לגרום ל-kernel panic או bootloop.");
        hint.setTextSize(13);
        layout.addView(hint);

        ghostLockSource = new TextView(this);
        ghostLockSource.setTextSize(13);
        ghostLockSource.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(ghostLockSource);

        ghostLockStatus = new TextView(this);
        ghostLockStatus.setTextSize(14);
        ghostLockStatus.setText("לחצו על 'בדיקת התאמה מלאה' כדי לבדוק את המכשיר.");
        ghostLockStatus.setPadding(0, pad / 2, 0, pad / 2);
        layout.addView(ghostLockStatus);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        ghostLockCheckButton = addDialogButton(row1, "בדיקת התאמה מלאה",
                v -> checkGhostLock());
        ghostLockOpenButton = addDialogButton(row1, "פתיחת GhostLock App",
                v -> openGhostLockApp());
        layout.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        ghostLockForkInstallButton = addDialogButton(row2, "התקנת פורק Android 11",
                v -> installGhostLockFork());
        ghostLockForkOpenButton = addDialogButton(row2, "פתיחת פורק Android 11",
                v -> openGhostLockFork());
        layout.addView(row2);

        LinearLayout row2b = new LinearLayout(this);
        row2b.setOrientation(LinearLayout.HORIZONTAL);
        ghostLockKernelSuInstallButton = addDialogButton(row2b, "התקנת BakaSU",
                v -> installKernelSuManager());
        ghostLockKernelSuOpenButton = addDialogButton(row2b, "פתיחת BakaSU",
                v -> openKernelSuManager());
        layout.addView(row2b);

        LinearLayout row2c = new LinearLayout(this);
        row2c.setOrientation(LinearLayout.HORIZONTAL);
        ghostLockExternalModuleButton = addDialogButton(row2c, "בחירת מודול kernelsu.ko חיצוני",
                v -> chooseExternalModule());
        layout.addView(row2c);

        LinearLayout row3 = new LinearLayout(this);
        row3.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row3, "מדריך הרצה", v -> showGhostLockGuide());
        addDialogButton(row3, "העתקת פקודות ADB",
                v -> copyText("פקודות אבחון GhostLock ל-ADB", GhostLock.DIAGNOSTIC_COMMANDS(this)));
        layout.addView(row3);

        LinearLayout row4 = new LinearLayout(this);
        row4.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row4, "חיפוש פורט ב-Finder", v -> openUrl(finderUrl));
        addDialogButton(row4, "דף ההורדות", v -> openUrl(GhostLock.APP_RELEASES_URL));
        layout.addView(row4);

        ghostLockOutput = new TextView(this);
        ghostLockOutput.setTextSize(12);
        ghostLockOutput.setTypeface(Typeface.MONOSPACE);
        ghostLockOutput.setTextIsSelectable(true);
        addOutputButtons(layout, ghostLockOutput);
        layout.addView(ghostLockOutput);
    }

    private void refreshGhostLockSource() {
        if (ghostLockSource == null) {
            return;
        }
        boolean upstream = isInstalled(GhostLock.APP_PACKAGE);
        boolean forkInstalled = isInstalled(GhostLock.FORK_PACKAGE);
        boolean forkBundled = ApkInstaller.isBundled(this, GhostLock.FORK_ASSET_NAME);
        boolean managerInstalled = KernelSuManager.isInstalled(this);
        boolean managerBundled = ApkInstaller.isBundled(this, KernelSuManager.ASSET_NAME);

        StringBuilder text = new StringBuilder();
        text.append("מנוע GhostLock: בדיקת התאמה בקריאה בלבד · LSPrivilege (")
                .append(ltr(GhostLock.APP_PACKAGE)).append("): ")
                .append(upstream ? "מותקן" : "לא מותקן")
                .append(" · פורק Android 11 (").append(ltr(GhostLock.FORK_PACKAGE)).append("): ")
                .append(forkInstalled ? "מותקן" : "לא מותקן")
                .append(" · ").append(forkBundled ? "APK הפורק מצורף ל-build" : "APK הפורק אינו מצורף")
                .append(" (לא מאומת; התקנה רק בלחיצה ובאישור אנדרואיד, ללא הרצה אוטומטית)")
                .append(" · BakaSU (").append(ltr(KernelSuManager.PACKAGE)).append("): ")
                .append(managerInstalled ? "מותקן" : "לא מותקן")
                .append(" · ").append(managerBundled ? "APK BakaSU מצורף ל-build"
                        : "APK BakaSU אינו מצורף");

        if (GhostLock.isExternalModuleStaged() || GhostLock.isExternalModuleStaged(this)) {
            java.io.File staged = GhostLock.externalModuleFile(this);
            text.append(" · מודול kernelsu.ko חיצוני מוכן")
                    .append(staged != null ? " (" + staged.getAbsolutePath() + ")" : " ב-storage");
        }
        ghostLockSource.setText(text.toString());
    }

    private void setGhostLockBusy(final boolean busy) {
        ghostLockBusy = busy;
        if (ghostLockCheckButton != null) {
            ghostLockCheckButton.setEnabled(!busy);
        }
        if (ghostLockOpenButton != null) {
            ghostLockOpenButton.setEnabled(!busy);
        }
        if (ghostLockForkInstallButton != null) {
            ghostLockForkInstallButton.setEnabled(!busy);
        }
        if (ghostLockForkOpenButton != null) {
            ghostLockForkOpenButton.setEnabled(!busy);
        }
        if (ghostLockKernelSuInstallButton != null) {
            ghostLockKernelSuInstallButton.setEnabled(!busy);
        }
        if (ghostLockKernelSuOpenButton != null) {
            ghostLockKernelSuOpenButton.setEnabled(!busy);
        }
        if (ghostLockExternalModuleButton != null) {
            ghostLockExternalModuleButton.setEnabled(!busy);
        }
    }

    private void checkGhostLock() {
        if (ghostLockBusy) {
            return;
        }
        setGhostLockBusy(true);
        ghostLockStatus.setText("בודק את המכשיר...");
        if (ghostLockOutput != null) {
            ghostLockOutput.setText("בודק...");
        }
        new Thread(() -> {
            String text;
            String summary;
            try {
                text = GhostLock.probe(this);
                GhostLock.KernelVerdict verdict = GhostLock.checkKernel(GhostLock.kernel());
                summary = "סטטוס קרנל [" + verdict.status + "]: " + verdict.reason;
            } catch (RuntimeException exc) {
                text = "[שגיאה] " + exc;
                summary = "הבדיקה נכשלה.";
            }
            final String finalText = text;
            final String finalSummary = summary;
            runOnUiThread(() -> {
                if (ghostLockOutput != null) {
                    ghostLockOutput.setText(finalText);
                }
                if (ghostLockStatus != null) {
                    ghostLockStatus.setText(finalSummary);
                }
                refreshGhostLockSource();
                setGhostLockBusy(false);
            });
        }).start();
    }

    private void openGhostLockApp() {
        if (isInstalled(GhostLock.APP_PACKAGE)) {
            openPackage(GhostLock.APP_PACKAGE);
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("GhostLock App לא מותקן")
                .setMessage("לא נמצאה האפליקציה הרשמית " + ltr(GhostLock.APP_PACKAGE)
                        + " (LSPrivilege).\n\nהיא דורשת Android 12+ (minSdk 31) ופרופיל "
                        + "תואם ל-build, ולכן ב-Android 11 היא לא תותקן. לכך יש כפתור נפרד "
                        + "להתקנת פורק קהילתי Android 11 (לא מאומת), או לפתוח את דף ההורדות. "
                        + "אף אפליקציה אינה מופעלת אוטומטית.")
                .setPositiveButton("דף ההורדות",
                        (dialog, which) -> openUrl(GhostLock.APP_RELEASES_URL))
                .setNegativeButton("סגירה", null)
                .show();
    }

    private void installGhostLockFork() {
        if (ghostLockBusy) {
            return;
        }
        if (!ApkInstaller.isBundled(this, GhostLock.FORK_ASSET_NAME)) {
            new AlertDialog.Builder(this)
                    .setTitle("APK הפורק אינו מצורף")
                    .setMessage("ה-build הזה אינו כולל את APK של פורק GhostLock Android 11. "
                            + "אפשר לבנות עם -PbundleGhostLockFork=true או לפתוח את דף "
                            + "המהדורה של הפורק. הפורק אינו מאומת ועלול לגרום ל-kernel "
                            + "panic או bootloop.")
                    .setPositiveButton("דף הפורק",
                            (dialog, which) -> openUrl(GhostLock.FORK_RELEASE_URL))
                    .setNeutralButton("מאגר המקור",
                            (dialog, which) -> openUrl(GhostLock.FORK_REPO_URL))
                    .setNegativeButton("סגירה", null)
                    .show();
            return;
        }
        if (Build.VERSION.SDK_INT < 30) {
            ghostLockStatus.setText("הפורק דורש Android 11+ (minSdk 30); המכשיר מריץ API "
                    + Build.VERSION.SDK_INT + ".");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("התקנת פורק GhostLock Android 11 (לא מאומת)")
                .setMessage(GhostLock.forkWarning())
                .setPositiveButton("המשך להתקנה",
                        (dialog, which) -> continueGhostLockForkInstall())
                .setNegativeButton("ביטול", null)
                .show();
    }

    private void continueGhostLockForkInstall() {
        if (ghostLockBusy) {
            return;
        }
        if (!ApkInstaller.canInstall(this)) {
            ghostLockRetryInstall = RETRY_FORK;
            new AlertDialog.Builder(this)
                    .setTitle("נדרש אישור להתקנת APK")
                    .setMessage("כדי להתקין את ה-APK המצורף, אנדרואיד דורשת לאשר לאפליקציה הזו "
                            + "\"התקנת אפליקציות לא מוכרות\". ייפתח מסך ההגדרות; אחרי האישור "
                            + "נחזור לכאן וההעברה למתקין תתחיל אוטומטית (עדיין תידרשו לאשר "
                            + "במסך המערכת).")
                    .setPositiveButton("פתיחת ההגדרות", (dialog, which) -> {
                        ghostLockStatus.setText("פותח את הגדרות התקנת אפליקציות לא מוכרות...");
                        ApkInstaller.openInstallPermissionSettings(this);
                    })
                    .setNegativeButton("ביטול", (dialog, which) -> ghostLockRetryInstall = RETRY_NONE)
                    .show();
            return;
        }
        startGhostLockForkInstall();
    }

    private void startGhostLockForkInstall() {
        if (ghostLockBusy) {
            return;
        }
        setGhostLockBusy(true);
        ghostLockStatus.setText("מעביר את ה-APK המצורף למתקין של אנדרואיד...");
        new Thread(() -> {
            final String error = ApkInstaller.installBundledFork(this);
            runOnUiThread(() -> {
                setGhostLockBusy(false);
                if (error != null) {
                    if (ghostLockStatus != null) {
                        ghostLockStatus.setText(error);
                    }
                    Toast.makeText(this, error, Toast.LENGTH_LONG).show();
                } else if (ghostLockStatus != null) {
                    ghostLockStatus.setText("ה-APK המצורף הועבר למתקין של אנדרואיד. "
                            + "אשרו את ההתקנה במסך המערכת.");
                }
                refreshGhostLockSource();
            });
        }).start();
    }

    private void openGhostLockFork() {
        if (isInstalled(GhostLock.FORK_PACKAGE)) {
            openPackage(GhostLock.FORK_PACKAGE);
            return;
        }
        String message = "פורק GhostLock Android 11 (" + ltr(GhostLock.FORK_PACKAGE)
                + ") אינו מותקן. זהו פורק קהילתי לא מאומת; הוא אינו מופעל אוטומטית "
                + "ואין להריץ בו פרופיל שאינו תואם ל-build המדויק.";
        if (ApkInstaller.isBundled(this, GhostLock.FORK_ASSET_NAME)) {
            new AlertDialog.Builder(this)
                    .setTitle("הפורק לא מותקן")
                    .setMessage(message
                            + "\n\nאפשר להתחיל בהתקנת ה-APK המצורף (נדרש אישור במסך המערכת).")
                    .setPositiveButton("התקנת ה-APK המצורף",
                            (dialog, which) -> installGhostLockFork())
                    .setNegativeButton("סגירה", null)
                    .show();
        } else {
            new AlertDialog.Builder(this)
                    .setTitle("הפורק לא מותקן")
                    .setMessage(message
                            + "\n\nה-APK אינו מצורף ל-build הזה; אפשר לפתוח את דף המהדורה.")
                    .setPositiveButton("דף הפורק",
                            (dialog, which) -> openUrl(GhostLock.FORK_RELEASE_URL))
                    .setNegativeButton("סגירה", null)
                    .show();
        }
    }

    private void installKernelSuManager() {
        if (ghostLockBusy) {
            return;
        }
        if (!ApkInstaller.isBundled(this, KernelSuManager.ASSET_NAME)) {
            new AlertDialog.Builder(this)
                    .setTitle("APK של BakaSU אינו מצורף")
                    .setMessage("ה-build הזה אינו כולל את APK של BakaSU "
                            + KernelSuManager.VERSION_NAME + " (מנהל ממשפחת KernelSU). "
                            + "אפשר לבנות עם -PbundleKernelSuManager=true או לפתוח את "
                            + "דף המהדורה של BakaSU. התקנת המנהל לבדה אינה מעניקה root.")
                    .setPositiveButton("דף BakaSU",
                            (dialog, which) -> openUrl(KernelSuManager.RELEASE_URL))
                    .setNeutralButton("מאגר המקור",
                            (dialog, which) -> openUrl(KernelSuManager.REPO_URL))
                    .setNegativeButton("סגירה", null)
                    .show();
            return;
        }
        if (Build.VERSION.SDK_INT < KernelSuManager.MIN_SDK) {
            ghostLockStatus.setText("BakaSU דורש Android 8.0+ (minSdk "
                    + KernelSuManager.MIN_SDK + "); המכשיר מריץ API "
                    + Build.VERSION.SDK_INT + ".");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("התקנת BakaSU (מנהל KernelSU)")
                .setMessage(KernelSuManager.installWarning())
                .setPositiveButton("המשך להתקנה",
                        (dialog, which) -> continueKernelSuManagerInstall())
                .setNegativeButton("ביטול", null)
                .show();
    }

    private void continueKernelSuManagerInstall() {
        if (ghostLockBusy) {
            return;
        }
        if (!ApkInstaller.canInstall(this)) {
            ghostLockRetryInstall = RETRY_KERNELSU;
            new AlertDialog.Builder(this)
                    .setTitle("נדרש אישור להתקנת APK")
                    .setMessage("כדי להתקין את ה-APK של BakaSU, אנדרואיד דורשת לאשר לאפליקציה "
                            + "הזו \"התקנת אפליקציות לא מוכרות\". ייפתח מסך ההגדרות; אחרי "
                            + "האישור נחזור לכאן וההעברה למתקין תתחיל אוטומטית (עדיין "
                            + "תידרשו לאשר במסך המערכת).")
                    .setPositiveButton("פתיחת ההגדרות", (dialog, which) -> {
                        ghostLockStatus.setText("פותח את הגדרות התקנת אפליקציות לא מוכרות...");
                        ApkInstaller.openInstallPermissionSettings(this);
                    })
                    .setNegativeButton("ביטול", (dialog, which) -> ghostLockRetryInstall = RETRY_NONE)
                    .show();
            return;
        }
        startKernelSuManagerInstall();
    }

    private void startKernelSuManagerInstall() {
        if (ghostLockBusy) {
            return;
        }
        setGhostLockBusy(true);
        ghostLockStatus.setText("מעביר את ה-APK של BakaSU למתקין של אנדרואיד...");
        new Thread(() -> {
            final String error = ApkInstaller.installBundledKernelSuManager(this);
            runOnUiThread(() -> {
                setGhostLockBusy(false);
                if (error != null) {
                    if (ghostLockStatus != null) {
                        ghostLockStatus.setText(error);
                    }
                    Toast.makeText(this, error, Toast.LENGTH_LONG).show();
                } else if (ghostLockStatus != null) {
                    ghostLockStatus.setText("ה-APK של BakaSU הועבר למתקין של אנדרואיד. "
                            + "אשרו את ההתקנה במסך המערכת.");
                }
                refreshGhostLockSource();
            });
        }).start();
    }

    private void openKernelSuManager() {
        if (KernelSuManager.isInstalled(this)) {
            openPackage(KernelSuManager.PACKAGE);
            return;
        }
        String message = "BakaSU (" + ltr(KernelSuManager.PACKAGE) + ") אינו מותקן. זהו "
                + "מנהל ממשפחת KernelSU שפורק GhostLock יכול להשתמש ב-libksud.so שלו; "
                + "התקנתו לבדה אינה מעניקה root ואינה מבטיחה תאימות למכשיר.";
        if (ApkInstaller.isBundled(this, KernelSuManager.ASSET_NAME)) {
            new AlertDialog.Builder(this)
                    .setTitle("BakaSU לא מותקן")
                    .setMessage(message
                            + "\n\nאפשר להתחיל בהתקנת ה-APK המצורף (נדרש אישור במסך המערכת).")
                    .setPositiveButton("התקנת BakaSU",
                            (dialog, which) -> installKernelSuManager())
                    .setNegativeButton("סגירה", null)
                    .show();
        } else {
            new AlertDialog.Builder(this)
                    .setTitle("BakaSU לא מותקן")
                    .setMessage(message
                            + "\n\nה-APK אינו מצורף ל-build הזה; אפשר לפתוח את דף המהדורה.")
                    .setPositiveButton("דף BakaSU",
                            (dialog, which) -> openUrl(KernelSuManager.RELEASE_URL))
                    .setNegativeButton("סגירה", null)
                    .show();
        }
    }

    private void chooseExternalModule() {
        if (ghostLockBusy) {
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("טעינת מודול kernelsu.ko חיצוני")
                .setMessage("מכיוון ש-BakaSU אינו תומך ב-Android 11 באופן מובנה, עליך "
                        + "לקמפל מודול kernelsu.ko שמתאים בדיוק לגרסת הקרנל "
                        + "וה-KMI של המכשיר שלך. בחירת קובץ כאן תעתיק אותו ל-"
                        + "/sdcard/kernelsu.ko כדי שפורק GhostLock או פקודות ה-ADB "
                        + "יוכלו לגשת אליו בקלות.\n\n"
                        + "אזהרה: טעינת מודול שלא תואם ב-100% לקרנל תגרום ל-kernel "
                        + "panic ולריסטארט מיידי.")
                .setPositiveButton("בחירת קובץ .ko", (dialog, which) -> {
                    Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                    intent.setType("*/*");
                    try {
                        startActivityForResult(intent, REQUEST_CHOOSE_KO);
                    } catch (Exception exc) {
                        Toast.makeText(this, "לא ניתן לפתוח את סייר הקבצים",
                                Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("ביטול", null)
                .show();
    }

    private void handleKoResult(Uri uri) {
        if (uri == null) {
            return;
        }
        setGhostLockBusy(true);
        ghostLockStatus.setText("מעתיק מודול חיצוני ל-storage...");
        new Thread(() -> {
            String error = null;
            java.io.File saved = null;
            java.io.File[] candidates = buildKoTargetCandidates();
            try {
                byte[] payload = readKoPayload(uri);
                if (payload.length < 4
                        || payload[0] != 0x7F
                        || payload[1] != 'E'
                        || payload[2] != 'L'
                        || payload[3] != 'F') {
                    error = "הקובץ שנבחר אינו מודול קרנל תקין (חסר header של ELF).";
                } else {
                    Exception lastFailure = null;
                    for (java.io.File target : candidates) {
                        if (target == null) {
                            continue;
                        }
                        try (java.io.FileOutputStream out = new java.io.FileOutputStream(target)) {
                            out.write(payload);
                            out.flush();
                            saved = target;
                            break;
                        } catch (Exception writeExc) {
                            lastFailure = writeExc;
                            if (target.exists()) {
                                target.delete();
                            }
                        }
                    }
                    if (saved == null) {
                        error = "כשל בהעתקת המודול: "
                                + (lastFailure != null ? lastFailure.getMessage() : "אין הרשאת כתיבה");
                    }
                }
            } catch (Exception exc) {
                error = "כשל בקריאת המודול: " + exc.getMessage();
            }
            final String finalError = error;
            final java.io.File finalSaved = saved;
            runOnUiThread(() -> {
                setGhostLockBusy(false);
                if (finalError != null) {
                    ghostLockStatus.setText(finalError);
                } else if (finalSaved != null) {
                    ghostLockStatus.setText("המודול הועתק בהצלחה אל "
                            + finalSaved.getAbsolutePath());
                }
                refreshGhostLockSource();
            });
        }).start();
    }

    private java.io.File[] buildKoTargetCandidates() {
        java.io.File legacy = new java.io.File(
                android.os.Environment.getExternalStorageDirectory(), "kernelsu.ko");
        java.io.File appDir = getExternalFilesDir(null);
        java.io.File scoped = appDir != null ? new java.io.File(appDir, "kernelsu.ko") : null;
        return new java.io.File[]{legacy, scoped};
    }

    private byte[] readKoPayload(Uri uri) throws java.io.IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) {
                throw new java.io.IOException("Input stream is null");
            }
            byte[] chunk = new byte[8192];
            int total = 0;
            int read;
            while ((read = in.read(chunk)) != -1) {
                total += read;
                if (total > 32 * 1024 * 1024) {
                    throw new java.io.IOException("הקובץ גדול מדי (מעל 32MB)");
                }
                buffer.write(chunk, 0, read);
            }
        }
        return buffer.toByteArray();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQUEST_CHOOSE_KO && resultCode == RESULT_OK && data != null) {
            handleKoResult(data.getData());
        } else {
            super.onActivityResult(requestCode, resultCode, data);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (ghostLockRetryInstall != RETRY_NONE) {
            int retry = ghostLockRetryInstall;
            ghostLockRetryInstall = RETRY_NONE;
            if (ApkInstaller.canInstall(this)) {
                // The full warning was already accepted before Settings opened,
                // so continue with the hand-off to the system installer.
                if (retry == RETRY_FORK) {
                    startGhostLockForkInstall();
                } else if (retry == RETRY_KERNELSU) {
                    startKernelSuManagerInstall();
                }
            } else if (ghostLockStatus != null) {
                ghostLockStatus.setText("ההתקנה לא החלה: עדיין לא אושרה התקנת אפליקציות "
                        + "לא מוכרות עבור האפליקציה.");
            }
        }
        String installResult = ApkInstaller.takeResult(this);
        if (installResult != null && ghostLockStatus != null) {
            ghostLockStatus.setText(installResult);
        }
        if (ghostLockSource != null) {
            refreshGhostLockSource();
        }
    }

    private void showGhostLockGuide() {
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        content.setPadding(pad, pad, pad, 0);

        TextView body = new TextView(this);
        body.setText(GhostLock.guide());
        body.setTextSize(15);
        body.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        final AlertDialog[] holder = new AlertDialog[1];
        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setPadding(0, pad / 2, 0, 0);
        addDialogButton(row1, "תיעוד GhostLock", v -> openUrl(GhostLock.DOC_URL));
        addDialogButton(row1, "העתקת פקודות ADB",
                v -> copyText("פקודות אבחון GhostLock ל-ADB", GhostLock.DIAGNOSTIC_COMMANDS(this)));
        content.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row2, "סגירה", v -> {
            if (holder[0] != null) {
                holder[0].dismiss();
            }
        });
        content.addView(row2);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("מדריך GhostLock")
                .setView(content)
                .create();
        holder[0] = dialog;
        dialog.show();
    }

    private void openEngineerMode() {
        Intent explicit = new Intent(Intent.ACTION_MAIN);
        explicit.addCategory(Intent.CATEGORY_DEFAULT);
        explicit.setComponent(new ComponentName(UnisocSuRunner.ENGINEERMODE_PACKAGE,
                UnisocSuRunner.ENGINEERMODE_ACTIVITY));
        try {
            startActivity(explicit);
            return;
        } catch (ActivityNotFoundException | SecurityException exc) {
            // Hidden or blocked activity on this build; try the launcher intent below.
        }
        Intent launch = getPackageManager()
                .getLaunchIntentForPackage(UnisocSuRunner.ENGINEERMODE_PACKAGE);
        if (launch != null) {
            try {
                startActivity(launch);
                return;
            } catch (RuntimeException exc) {
                // Fall through to the manual alternatives.
            }
        }
        Toast.makeText(this, "לא ניתן לפתוח את EngineerMode ישירות; חייגו את הקוד או הריצו "
                + "את פקודת am start שהועתקה דרך ADB", Toast.LENGTH_LONG).show();
    }

    private void dialCode(String code) {
        try {
            startActivity(new Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", code, null)));
        } catch (RuntimeException exc) {
            Toast.makeText(this, "אין חייגן זמין", Toast.LENGTH_SHORT).show();
        }
    }

    private void copyText(String label, String text) {
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            return;
        }
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text));
        Toast.makeText(this, "הועתק: " + text, Toast.LENGTH_SHORT).show();
    }

    @Override
    protected void onDestroy() {
        if (unisocShell != null) {
            unisocShell.close();
        }
        super.onDestroy();
    }

    private void openUrl(String url) {
        if (url == null || url.trim().isEmpty()) {
            return;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (RuntimeException exc) {
            Toast.makeText(this, "אין דפדפן זמין", Toast.LENGTH_SHORT).show();
        }
    }

    private boolean isInstalled(String packageName) {
        return getPackageManager().getLaunchIntentForPackage(packageName) != null;
    }

    private void openPackage(String packageName) {
        Intent launch = getPackageManager().getLaunchIntentForPackage(packageName);
        if (launch == null) {
            Toast.makeText(this, "האפליקציה לא מותקנת", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            startActivity(launch);
        } catch (RuntimeException exc) {
            Toast.makeText(this, "לא ניתן לפתוח את האפליקציה", Toast.LENGTH_SHORT).show();
        }
    }

    private String buildSummary() {
        StringBuilder text = new StringBuilder();
        text.append("אבחון מכשיר (קריאה בלבד)\n\n");
        text.append("יצרן: ").append(Build.MANUFACTURER).append('\n');
        text.append("דגם: ").append(Build.MODEL).append('\n');
        text.append("מכשיר: ").append(Build.DEVICE).append('\n');
        text.append("מוצר: ").append(Build.PRODUCT).append('\n');
        text.append("אנדרואיד: ").append(Build.VERSION.RELEASE).append('\n');
        text.append("SDK: ").append(Build.VERSION.SDK_INT).append('\n');
        text.append("טלאי אבטחה: ").append(displayOrUnknown(securityPatch())).append('\n');
        String soc = socLabel();
        if (!soc.isEmpty()) {
            text.append("SoC: ").append(soc).append('\n');
        }
        text.append("קרנל: ").append(kernelVersion()).append('\n');
        text.append("ABI: ").append(Device.primaryAbi()).append('\n');
        text.append("מזהה build: ").append(Build.ID).append("\n\n");
        text.append("האבחון הזה בקריאה בלבד ולעולם אינו מבקש root. סעיף MTK-SU "
                + "למטה יכול לבקש root זמני במכשירי MediaTek תואמים, וסעיף Unisoc-SU "
                + "מפעיל את ה-reverse shell של EngineerMode ואת לקוח ה-root של "
                + "cmd_services במכשירי Unisoc תואמים — שניהם רק בלחיצת כפתור. "
                + "סעיף GhostLock הוא בדיקת התאמה בקריאה בלבד, פתיחת LSPrivilege מותקנת, "
                + "ואפשרות להעביר APK מצורף של פורק קהילתי לא מאומת או של מנהל BakaSU "
                + "למתקין אנדרואיד לאחר אישור המשתמש; הוא אינו מריץ ניצול.");
        return text.toString();
    }

    private static String displayOrUnknown(String value) {
        return value == null || value.isEmpty() || "unknown".equals(value) ? "לא ידוע" : value;
    }

    private static String ltr(String value) {
        return "\u200E" + value + "\u200E";
    }

    private static String kernelVersion() {
        String version = System.getProperty("os.version");
        return version == null || version.isEmpty() ? "unknown" : version;
    }

    /** Build.VERSION.SECURITY_PATCH exists only from API 23. */
    private static String securityPatch() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return "unknown";
        }
        String patch = Build.VERSION.SECURITY_PATCH;
        return patch == null || patch.isEmpty() ? "unknown" : patch;
    }

    /** Build.SOC_MANUFACTURER / SOC_MODEL exist only from API 31. */
    private static String socLabel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return "";
        }
        String manufacturer = Build.SOC_MANUFACTURER == null ? "" : Build.SOC_MANUFACTURER;
        String model = Build.SOC_MODEL == null ? "" : Build.SOC_MODEL;
        return (manufacturer + " " + model).trim();
    }

    private static String chipsetKey() {
        String soc = Build.VERSION.SDK_INT < Build.VERSION_CODES.S
                ? "" : String.valueOf(Build.SOC_MANUFACTURER).toLowerCase(Locale.ROOT);
        if (soc.contains("qualcomm")) return "snapdragon";
        if (soc.contains("mediatek")) return "mediatek";
        if (soc.contains("google")) return "tensor";
        if (soc.contains("samsung")) return "exynos";
        if (soc.contains("unisoc") || soc.contains("spreadtrum")) return "unisoc";
        if (soc.contains("amlogic")) return "amlogic";
        if (soc.contains("hisilicon")) return "kirin";
        return "";
    }

    private static String manufacturerKey() {
        String manufacturer = Build.MANUFACTURER == null
                ? "" : Build.MANUFACTURER.toLowerCase(Locale.ROOT);
        if (manufacturer.contains("samsung")) return "samsung";
        if (manufacturer.contains("google")) return "google";
        if (manufacturer.contains("xiaomi") || manufacturer.contains("redmi")
                || manufacturer.contains("poco")) return "xiaomi";
        if (manufacturer.contains("oneplus")) return "oneplus";
        if (manufacturer.contains("oppo")) return "oppo";
        if (manufacturer.contains("realme")) return "realme";
        if (manufacturer.contains("vivo") || manufacturer.contains("iqoo")) return "vivo";
        if (manufacturer.contains("honor")) return "honor";
        if (manufacturer.contains("nothing")) return "nothing";
        if (manufacturer.contains("lenovo")) return "lenovo";
        if (manufacturer.contains("motorola")) return "motorola";
        if (manufacturer.contains("sony")) return "sony";
        if (manufacturer.contains("amazon")) return "amazon";
        if (manufacturer.contains("tcl")) return "tcl";
        if (manufacturer.contains("meta")) return "meta";
        return "";
    }

    private String buildReportJson() {
        JSONObject device = new JSONObject();
        JSONObject android = new JSONObject();
        JSONObject kernel = new JSONObject();
        JSONObject report = new JSONObject();
        try {
            device.put("manufacturer_raw", Build.MANUFACTURER);
            device.put("manufacturer", manufacturerKey());
            device.put("brand", Build.BRAND);
            device.put("model", Build.MODEL);
            device.put("device", Build.DEVICE);
            device.put("product", Build.PRODUCT);
            device.put("board", Build.BOARD);
            device.put("chipset", chipsetKey());
            device.put("abi", Device.primaryAbi());
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                device.put("soc_manufacturer", Build.SOC_MANUFACTURER == null ? "" : Build.SOC_MANUFACTURER);
                device.put("soc_model", Build.SOC_MODEL == null ? "" : Build.SOC_MODEL);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP && Build.SUPPORTED_ABIS != null) {
                JSONArray abis = new JSONArray();
                for (String abi : Build.SUPPORTED_ABIS) {
                    abis.put(abi);
                }
                device.put("abis", abis);
            }
            String release = Build.VERSION.RELEASE == null ? "" : Build.VERSION.RELEASE;
            int dot = release.indexOf('.');
            android.put("release", release);
            android.put("major", dot > 0 ? release.substring(0, dot) : release);
            android.put("sdk", Build.VERSION.SDK_INT);
            android.put("security_patch", securityPatch());
            android.put("build_id", Build.ID);
            android.put("fingerprint", Build.FINGERPRINT);
            kernel.put("raw", kernelVersion());
            report.put("schema", 1);
            report.put("read_only", true);
            report.put("source", "android-companion");
            report.put("device", device);
            report.put("android", android);
            report.put("kernel", kernel);
        } catch (JSONException ignored) {
            return "{}";
        }
        return report.toString();
    }

    private String buildFinderUrl() {
        Uri.Builder builder = Uri.parse(FINDER_BASE).buildUpon();
        addParam(builder, "mfr", manufacturerKey());
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String device = Build.DEVICE == null ? "" : Build.DEVICE.trim();
        if (!device.isEmpty() && !model.toLowerCase(Locale.ROOT).contains(device.toLowerCase(Locale.ROOT))) {
            model = (model + " " + device).trim();
        }
        addParam(builder, "model", model);
        String release = Build.VERSION.RELEASE == null ? "" : Build.VERSION.RELEASE;
        int dot = release.indexOf('.');
        addParam(builder, "android", dot > 0 ? release.substring(0, dot) : release);
        addParam(builder, "kernel", kernelVersion());
        addParam(builder, "chipset", chipsetKey());
        addParam(builder, "spl", securityPatch());
        return builder.build().toString();
    }

    private static void addParam(Uri.Builder builder, String key, String value) {
        if (value != null && !value.trim().isEmpty() && !"unknown".equals(value)) {
            builder.appendQueryParameter(key, value);
        }
    }

    private void showAbout() {
        String version = "";
        try {
            version = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
            // The version is optional in the About text.
        }
        StringBuilder text = new StringBuilder();
        text.append("ערכת כלי Root");
        if (version != null && !version.isEmpty()) {
            text.append(" ").append(version);
        }
        text.append("\n\n");
        text.append("מלווה אנדרואיד לבדיקת מכשירי Android שבבעלותכם: אבחון build בקריאה "
                + "בלבד, קטלוג 14 כלים מתועדים ומנוע התאמה באתר, ושני מסלולי root זמניים — "
                + "MTK-SU למכשירי MediaTek עם Android 9 ומטה, ו-Unisoc-SU למכשירי "
                + "Unisoc/Spreadtrum עד Android 13 (דרך EngineerMode ו-cmd_services). "
                + "סעיף GhostLock (CVE-2026-43499) הוא בדיקת התאמה בקריאה בלבד ופתיחת "
                + "אפליקציית LSPrivilege הרשמית אם היא מותקנת; אין בו קוד ניצול ואין פורט "
                + "Exynos מאומת ל-Android 11. build אופציונלי יכול לכלול גם את מנהל BakaSU "
                + "(משפחת KernelSU); התקנת המנהל לבדה אינה מעניקה root.\n\n");
        text.append("למי זה מיועד: למחקר אבטחה, לימוד ובדיקה על מכשירים בבעלותכם בלבד. "
                + "אין להשתמש בכלי על מכשיר שאינו שלכם. root במסלולים אלה זמני, אינו "
                + "מותקן כמנהל SU ואינו שורד reboot.\n\n");
        text.append("אתר הפרויקט: ").append(SITE_URL).append('\n');
        text.append("מאגר המקור: ").append(REPO_URL).append('\n');
        text.append("מנוע ההתאמה: ").append(FINDER_BASE);

        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        content.setPadding(pad, pad, pad, 0);

        TextView body = new TextView(this);
        body.setText(text.toString());
        body.setTextSize(15);
        body.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        final AlertDialog[] holder = new AlertDialog[1];
        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.setPadding(0, pad / 2, 0, 0);
        addDialogButton(row1, "מאגר המקור", v -> openUrl(REPO_URL));
        addDialogButton(row1, "אתר הפרויקט", v -> openUrl(SITE_URL));
        content.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        addDialogButton(row2, "מנוע ההתאמה (Finder)", v -> openUrl(FINDER_BASE));
        addDialogButton(row2, "סגירה", v -> {
            if (holder[0] != null) {
                holder[0].dismiss();
            }
        });
        content.addView(row2);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("אודות")
                .setView(content)
                .create();
        holder[0] = dialog;
        dialog.show();
    }

    private void shareReport() {
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "דוח אבחון של ערכת כלי Root");
        intent.putExtra(Intent.EXTRA_TEXT, reportJson);
        try {
            startActivity(Intent.createChooser(intent, "שיתוף דוח"));
        } catch (RuntimeException exc) {
            Toast.makeText(this, "אין אפליקציה זמינה לשיתוף", Toast.LENGTH_SHORT).show();
        }
    }

    private void openFinder() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(finderUrl)));
        } catch (RuntimeException exc) {
            Toast.makeText(this, "אין דפדפן זמין", Toast.LENGTH_SHORT).show();
        }
    }

    private void copyFinderLink() {
        ClipboardManager clipboard =
                (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            return;
        }
        clipboard.setPrimaryClip(ClipData.newPlainText("קישור Finder", finderUrl));
        Toast.makeText(this, "קישור Finder הועתק", Toast.LENGTH_SHORT).show();
    }
}
