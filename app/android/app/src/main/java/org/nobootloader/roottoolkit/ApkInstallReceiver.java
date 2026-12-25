package org.nobootloader.roottoolkit;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;

/**
 * Receives Android package-installer status callbacks for the opt-in bundled
 * APK assets (the GhostLock fork and the BakaSU manager). When the system
 * requests user confirmation it opens that installer intent; otherwise it
 * records the final success/failure text for the activity.
 */
public final class ApkInstallReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        int status = intent.getIntExtra(
                PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm;
            try {
                confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            } catch (RuntimeException exc) {
                ApkInstaller.recordResult(context, PackageInstaller.STATUS_FAILURE,
                        "Could not read confirmation Intent: " + exc.getClass().getSimpleName());
                return;
            }
            if (confirm == null) {
                ApkInstaller.recordResult(context, PackageInstaller.STATUS_FAILURE,
                        "PackageInstaller did not return a confirmation Intent.");
                return;
            }
            confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            try {
                context.startActivity(confirm);
            } catch (RuntimeException exc) {
                ApkInstaller.recordResult(context, PackageInstaller.STATUS_FAILURE,
                        "Could not open installer UI: " + exc.getClass().getSimpleName());
            }
            return;
        }
        String message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        ApkInstaller.recordResult(context, status, message);
    }
}
