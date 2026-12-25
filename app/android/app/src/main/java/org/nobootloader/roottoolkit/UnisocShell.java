package org.nobootloader.roottoolkit;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Client for the EngineerMode reverse shell (127.0.0.1:1234) and the
 * cmd_services root client that runs inside it.
 *
 * The listener is started manually from EngineerMode's Adb shell activity
 * (upstream: {@code nc -s 127.0.0.1 -p 1234 -L sh -l}), which leaves a system
 * shell (uid 1000, SELinux domain sprd_engineermode_app) on the loopback port.
 * This class connects to it as a plain TCP socket, so no terminal app or nc
 * binary is needed on the app side.
 *
 * Once connected, {@link #enterRoot} uploads the upstream unisoc-su.sh script,
 * runs it, and switches to the line protocol of the cli-pie client that the
 * script starts from com.sammy.systools: every command line is answered with
 * "Server response:" followed by the output and the next
 * "Enter command (type 'exit' to quit):" prompt.
 */
final class UnisocShell {

    static final int DEFAULT_PORT = 1234;
    static final String EXPECTED_DOMAIN = "u:r:sprd_engineermode_app";

    private static final String ROOT_PROMPT = "Enter command (type 'exit' to quit):";
    private static final String SERVER_RESPONSE = "Server response:";
    /** cli-pie reads commands with fgets(buffer, 256), so a longer line would split. */
    static final int MAX_ROOT_COMMAND_BYTES = 250;

    static final class Result {
        final boolean ok;
        final String output;

        Result(boolean ok, String output) {
            this.ok = ok;
            this.output = output == null ? "" : output;
        }
    }

    private final Object rxLock = new Object();
    private final StringBuilder rx = new StringBuilder();
    private boolean eof;
    private Socket socket;
    private OutputStream out;
    private boolean rootMode;
    private int markerSeq;

    synchronized boolean isConnected() {
        return socket != null && socket.isConnected() && !socket.isClosed();
    }

    synchronized boolean isRootMode() {
        return rootMode;
    }

    /** Connects to the reverse shell and checks that it is the EngineerMode system shell. */
    synchronized Result connect(int port, int timeoutMs) {
        closeLocked();
        Socket candidate = new Socket();
        try {
            candidate.connect(new InetSocketAddress("127.0.0.1", port), timeoutMs);
            candidate.setTcpNoDelay(true);
        } catch (Exception exc) {
            try {
                candidate.close();
            } catch (Exception ignored) {
                // Nothing to clean up beyond the failed candidate.
            }
            return new Result(false, "לא ניתן להתחבר ל-127.0.0.1:" + port + " ("
                    + exc.getMessage() + ").\nהפעילו קודם את ה-reverse shell במסך "
                    + "ה-Adb shell של EngineerMode; פקודת המאזין אפשר להעתיק למעלה.");
        }
        synchronized (rxLock) {
            rx.setLength(0);
            eof = false;
        }
        socket = candidate;
        try {
            out = candidate.getOutputStream();
        } catch (Exception exc) {
            closeLocked();
            return new Result(false, "לא ניתן לפתוח את זרם ה-socket: " + exc);
        }
        startReader(candidate);

        Result check = commandLocked("id -Z; whoami", Math.max(timeoutMs, 5000));
        if (check.ok && check.output.contains(EXPECTED_DOMAIN)) {
            return new Result(true, check.output);
        }
        closeLocked();
        return new Result(false, "127.0.0.1:" + port + " ענה, אבל לא כ-system shell של "
                + "EngineerMode (נדרש תחום SELinux " + EXPECTED_DOMAIN + "):\n"
                + trimNewlines(check.output));
    }

    /** Runs one command in the system shell. */
    synchronized Result command(String command, int timeoutMs) {
        if (!isConnected()) {
            return new Result(false, "לא מחובר ל-system shell של EngineerMode.");
        }
        if (rootMode) {
            return new Result(false, "לקוח ה-root של cmd_skt פעיל; הפקודות עוברות "
                    + "דרך פרוטוקול ה-root או שיש לצאת ממנו קודם.");
        }
        return commandLocked(command, timeoutMs);
    }

    private Result commandLocked(String command, int timeoutMs) {
        int id = ++markerSeq;
        String endToken = "__RT_END_" + id + "__";
        drainLocked();
        String line = "sh -c " + shellQuote(command) + " 2>&1; echo __RT_RC_$?__; echo "
                + endToken + "\n";
        try {
            out.write(line.getBytes("UTF-8"));
            out.flush();
        } catch (Exception exc) {
            return new Result(false, "הכתיבה ל-system shell נכשלה: " + exc);
        }
        String text = awaitTokenLocked(endToken, timeoutMs);
        if (text == null) {
            String partial = trimNewlines(drainLocked());
            return new Result(false, "פג הזמן לאחר " + (timeoutMs / 1000)
                    + " שניות בהמתנה ל-system shell."
                    + (partial.isEmpty() ? "" : "\n" + partial));
        }
        String normalized = text.replace("\r\n", "\n");
        int rcStart = normalized.lastIndexOf("__RT_RC_");
        boolean ok = false;
        String output = normalized;
        if (rcStart >= 0) {
            int rcEnd = normalized.indexOf("__", rcStart + 8);
            if (rcEnd > rcStart) {
                ok = "0".equals(normalized.substring(rcStart + 8, rcEnd));
                output = normalized.substring(0, rcStart);
            }
        }
        return new Result(ok, trimNewlines(output));
    }

    /**
     * Uploads unisoc-su.sh to /sdcard/unisoc-su.sh, runs it and switches to
     * the cli-pie root protocol once its prompt appears.
     */
    synchronized Result enterRoot(String scriptText, int timeoutMs) {
        if (!isConnected()) {
            return new Result(false, "לא מחובר ל-system shell של EngineerMode.");
        }
        if (rootMode) {
            return new Result(false, "לקוח ה-root של cmd_skt כבר פעיל.");
        }
        if (scriptText == null || scriptText.isEmpty()) {
            return new Result(false, "אין טקסט סקריפט להרצה.");
        }
        Result downloadDir = commandLocked("mkdir -p /sdcard/Download", 6000);
        if (!downloadDir.ok) {
            return new Result(false, "לא ניתן להכין את /sdcard/Download (cli-pie כותב "
                    + "ל-/sdcard/Download/result):\n" + downloadDir.output);
        }

        String token = "__RT_SCRIPT_EOF_" + System.currentTimeMillis() + "__";
        while (scriptText.contains(token)) {
            token = token + "X";
        }
        String body = scriptText.endsWith("\n") ? scriptText : scriptText + "\n";
        String payload = "cat > /sdcard/unisoc-su.sh <<'" + token + "'\n" + body + token + "\n";
        drainLocked();
        try {
            out.write(payload.getBytes("UTF-8"));
            out.flush();
        } catch (Exception exc) {
            return new Result(false, "העלאת unisoc-su.sh נכשלה: " + exc);
        }

        Result size = commandLocked("wc -c < /sdcard/unisoc-su.sh", 8000);
        int expected;
        try {
            expected = body.getBytes("UTF-8").length;
        } catch (Exception exc) {
            expected = body.length();
        }
        int actual = firstInteger(size.output);
        if (!size.ok || actual != expected) {
            return new Result(false, "אי-התאמה בגודל הסקריפט שהועלה (צפוי " + expected
                    + " בייט, התקבל " + (actual < 0 ? "?" : String.valueOf(actual)) + "):\n"
                    + size.output);
        }

        drainLocked();
        try {
            out.write("sh /sdcard/unisoc-su.sh\n".getBytes("UTF-8"));
            out.flush();
        } catch (Exception exc) {
            return new Result(false, "הפעלת unisoc-su.sh נכשלה: " + exc);
        }

        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (rxLock) {
            while (true) {
                String text = rx.toString();
                if (text.contains(ROOT_PROMPT)) {
                    rootMode = true;
                    rx.setLength(0);
                    return new Result(true, trimNewlines(text));
                }
                if (text.contains("must be run as the system user")
                        || text.contains("library path not found")) {
                    rx.setLength(0);
                    return new Result(false, trimNewlines(text));
                }
                if (eof || socket == null || socket.isClosed()) {
                    rx.setLength(0);
                    return new Result(false, "החיבור נסגר בזמן הפעלת cli-pie.\n"
                            + trimNewlines(text));
                }
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    rx.setLength(0);
                    return new Result(false, "פג הזמן בהמתנה להנחיה של cli-pie.\n"
                            + trimNewlines(text));
                }
                try {
                    rxLock.wait(remaining);
                } catch (InterruptedException exc) {
                    Thread.currentThread().interrupt();
                    return new Result(false, "ההרצה הופסקה בזמן הפעלת cli-pie.");
                }
            }
        }
    }

    /** Sends one command line to the cli-pie client and returns the server response. */
    synchronized Result rootCommand(String command, int timeoutMs) {
        if (!isConnected()) {
            return new Result(false, "לא מחובר ל-system shell של EngineerMode.");
        }
        if (!rootMode) {
            return new Result(false, "לקוח ה-root של cmd_skt אינו פעיל; לחצו קודם "
                    + "על 'כניסה ל-root shell'.");
        }
        String cmd = command == null ? "" : command.trim();
        if (cmd.isEmpty()) {
            return new Result(false, "הזינו פקודה קודם.");
        }
        int bytes;
        try {
            bytes = cmd.getBytes("UTF-8").length;
        } catch (Exception exc) {
            bytes = cmd.length();
        }
        if (bytes > MAX_ROOT_COMMAND_BYTES) {
            return new Result(false, "cli-pie קורא שורה אחת של עד 255 בייט עם fgets; "
                    + "הפקודה הזו באורך " + bytes + " בייט. קצרו אותה.");
        }
        if ("exit".equals(cmd)) {
            return exitRoot(timeoutMs);
        }
        drainLocked();
        try {
            out.write((cmd + "\n").getBytes("UTF-8"));
            out.flush();
        } catch (Exception exc) {
            return new Result(false, "הכתיבה ל-cli-pie נכשלה: " + exc);
        }

        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (rxLock) {
            while (true) {
                String raw = rx.toString();
                int responseStart = raw.indexOf(SERVER_RESPONSE);
                if (responseStart >= 0) {
                    int promptIndex = raw.indexOf(ROOT_PROMPT,
                            responseStart + SERVER_RESPONSE.length());
                    if (promptIndex >= 0) {
                        String output = raw.substring(
                                responseStart + SERVER_RESPONSE.length(), promptIndex);
                        int cut = promptIndex + ROOT_PROMPT.length();
                        while (cut < raw.length()
                                && (raw.charAt(cut) == '\n' || raw.charAt(cut) == '\r')) {
                            cut++;
                        }
                        rx.delete(0, cut);
                        return new Result(true, trimNewlines(output));
                    }
                }
                if (raw.contains("Exiting client.")) {
                    rootMode = false;
                    rx.setLength(0);
                    return new Result(true, "cli-pie יצא.");
                }
                if (eof || socket == null || socket.isClosed()) {
                    rootMode = false;
                    rx.setLength(0);
                    return new Result(false, "החיבור נסגר על ידי cli-pie.\n" + trimNewlines(raw));
                }
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    rx.setLength(0);
                    return new Result(false, "פג הזמן לאחר " + (timeoutMs / 1000)
                            + " שניות בהמתנה ל-cli-pie.\n" + trimNewlines(raw));
                }
                try {
                    rxLock.wait(remaining);
                } catch (InterruptedException exc) {
                    Thread.currentThread().interrupt();
                    return new Result(false, "ההרצה הופסקה בזמן ההמתנה ל-cli-pie.");
                }
            }
        }
    }

    /** Sends exit to cli-pie and resynchronises on the outer system shell. */
    synchronized Result exitRoot(int timeoutMs) {
        if (!isConnected()) {
            rootMode = false;
            return new Result(false, "לא מחובר ל-system shell של EngineerMode.");
        }
        if (!rootMode) {
            return new Result(false, "לקוח ה-root של cmd_skt אינו פעיל.");
        }
        drainLocked();
        try {
            out.write("exit\n".getBytes("UTF-8"));
            out.flush();
        } catch (Exception exc) {
            rootMode = false;
            return new Result(false, "הכתיבה ל-cli-pie נכשלה: " + exc);
        }
        long deadline = System.currentTimeMillis() + Math.min(timeoutMs, 5000);
        boolean sawExit = awaitTextLocked("Exiting client.", deadline);
        rootMode = false;
        Result sync = commandLocked("echo ready", Math.max(timeoutMs, 4000));
        if (!sawExit && !sync.ok) {
            return new Result(false, "cli-pie לא אישר יציאה; ייתכן שה-shell נעלם.\n"
                    + sync.output);
        }
        return new Result(true, "יצאנו מ-cli-pie; חזרנו ל-system shell.");
    }

    synchronized void close() {
        closeLocked();
    }

    private void closeLocked() {
        rootMode = false;
        Socket current = socket;
        socket = null;
        out = null;
        if (current != null) {
            try {
                current.close();
            } catch (Exception ignored) {
                // Closing a dead socket is best effort.
            }
        }
        synchronized (rxLock) {
            rx.setLength(0);
            eof = false;
            rxLock.notifyAll();
        }
    }

    private void startReader(final Socket candidate) {
        final InputStream in;
        try {
            in = candidate.getInputStream();
        } catch (Exception exc) {
            return;
        }
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    InputStreamReader reader = new InputStreamReader(in, "UTF-8");
                    char[] buffer = new char[1024];
                    int read;
                    while ((read = reader.read(buffer)) > 0) {
                        synchronized (rxLock) {
                            if (socket == candidate) {
                                rx.append(buffer, 0, read);
                            }
                            rxLock.notifyAll();
                        }
                    }
                } catch (Exception ignored) {
                    // Socket closed or stream broken; the waiter sees EOF below.
                } finally {
                    synchronized (rxLock) {
                        if (socket == candidate) {
                            eof = true;
                        }
                        rxLock.notifyAll();
                    }
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
    }

    private String awaitTokenLocked(String token, int timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (rxLock) {
            while (true) {
                int index = rx.indexOf(token);
                if (index >= 0) {
                    String before = rx.substring(0, index);
                    int cut = index + token.length();
                    while (cut < rx.length()
                            && (rx.charAt(cut) == '\n' || rx.charAt(cut) == '\r')) {
                        cut++;
                    }
                    rx.delete(0, cut);
                    return before;
                }
                if (eof || socket == null || socket.isClosed()) {
                    return null;
                }
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    return null;
                }
                try {
                    rxLock.wait(remaining);
                } catch (InterruptedException exc) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
    }

    private boolean awaitTextLocked(String needle, long deadline) {
        synchronized (rxLock) {
            while (true) {
                if (rx.indexOf(needle) >= 0) {
                    return true;
                }
                if (eof || socket == null || socket.isClosed()) {
                    return false;
                }
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) {
                    return false;
                }
                try {
                    rxLock.wait(remaining);
                } catch (InterruptedException exc) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
    }

    private String drainLocked() {
        synchronized (rxLock) {
            String text = rx.toString();
            rx.setLength(0);
            return text;
        }
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String trimNewlines(String value) {
        String text = value == null ? "" : value.replace("\r\n", "\n");
        while (text.startsWith("\n")) {
            text = text.substring(1);
        }
        while (text.endsWith("\n") || text.endsWith("\r")) {
            text = text.substring(0, text.length() - 1);
        }
        return text;
    }

    private static int firstInteger(String text) {
        if (text == null) {
            return -1;
        }
        int start = -1;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                if (start < 0) {
                    start = i;
                }
            } else if (start >= 0) {
                try {
                    return Integer.parseInt(text.substring(start, i));
                } catch (NumberFormatException ignored) {
                    return -1;
                }
            }
        }
        if (start >= 0) {
            try {
                return Integer.parseInt(text.substring(start));
            } catch (NumberFormatException ignored) {
                return -1;
            }
        }
        return -1;
    }
}
