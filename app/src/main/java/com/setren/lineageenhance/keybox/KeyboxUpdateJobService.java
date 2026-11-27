package com.setren.lineageenhance.keybox;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

/** Periodic background JobService that refreshes Keybox when enabled. */
public final class KeyboxUpdateJobService extends JobService {
    public static final int JOB_ID = 0x53455401;

    public static void syncSchedule(Context context) {
        Context appContext = context.getApplicationContext();
        JobScheduler scheduler = (JobScheduler) appContext.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return;

        KeyboxConfig config = new KeyboxConfig(appContext);
        if (!config.isAutoEnabled()) {
            scheduler.cancel(JOB_ID);
            return;
        }

        long intervalMs = config.getIntervalHours() * 3600_000L;
        JobInfo job = new JobInfo.Builder(
                JOB_ID,
                new ComponentName(appContext, KeyboxUpdateJobService.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(intervalMs)
                .setPersisted(true)
                .build();
        scheduler.schedule(job);
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    new KeyboxUpdater().runUpdate(getApplicationContext());
                } finally {
                    jobFinished(params, false);
                }
            }
        }, "KeyboxUpdateJob");
        worker.start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
