package com.rootcve.cve98260;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

/**
 * Keeps the process alive and owns the PARTIAL_WAKE_LOCK while a job is
 * running.  The job thread itself stays in the Activity (moving the whole
 * runChain into a Service would change too much behaviour); a foreground
 * service is enough to stop Android from freezing/killing the process while
 * the screen is off.
 */
public final class JobService extends Service {
    private static final String CHANNEL_ID = "magic_jobs";
    private static final int NOTIFICATION_ID = 0x4d52;
    private static final String ACTION_START = "com.rootcve.cve98260.action.JOB_START";

    private PowerManager.WakeLock wakeLock;

    static void start(Context context) {
        Intent intent = new Intent(context, JobService.class);
        intent.setAction(ACTION_START);
        context.startForegroundService(intent);
    }

    static void stop(Context context) {
        context.stopService(new Intent(context, JobService.class));
    }

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            createNotificationChannel();
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "magicroot:job");
                wakeLock.setReferenceCounted(false);
            }
        } catch (Throwable ignored) {
            // FGS/wake-lock is an optimization; the job state machine remains
            // authoritative if the platform rejects the notification channel.
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // Must be called promptly: Android kills the process if a service
        // started with startForegroundService() does not post its notification.
        // A failure here must not take down the job thread that is already
        // running in the same process; degrade to a normal background job.
        try {
            startForegroundCompat();
        } catch (Throwable t) {
            stopSelf();
            return START_NOT_STICKY;
        }
        // A short-lived job may already have finished (and called stopService)
        // before this start request was delivered.  Do not leave an orphan
        // foreground service/notification behind in that case.
        if (!JobState.isActive()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (wakeLock != null && !wakeLock.isHeld()) {
            // Safety timeout only; the normal path releases it on job end.
            wakeLock.acquire(8L * 60 * 60 * 1000);
        }
        return START_NOT_STICKY;
    }

    private void startForegroundCompat() {
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle("CVE-2026-98260")
                .setContentText("后台任务运行中")
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE);
        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        builder.setContentIntent(contentIntent);
        Notification notification = builder.build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void createNotificationChannel() {
        NotificationManager nm = (NotificationManager)
                getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null)
            return;
        NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                "CVE-2026-98260 后台任务", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("提权、部署或清理任务运行期间的保活通知");
        channel.setShowBadge(false);
        channel.setSound(null, null);
        nm.createNotificationChannel(channel);
    }

    @Override
    public void onDestroy() {
        if (wakeLock != null && wakeLock.isHeld())
            wakeLock.release();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
