package com.setren.lineageenhance.keybox;

import android.content.Context;
import android.content.SharedPreferences;

/** Private SharedPreferences wrapper for Keybox auto-update configuration. */
public final class KeyboxConfig {
    private static final String PREFS_NAME = "keybox";

    private static final String KEY_AUTO_ENABLED = "auto_enabled";
    private static final String KEY_INTERVAL_HOURS = "interval_hours";
    private static final String KEY_SOURCE_MODE = "source_mode";
    private static final String KEY_CUSTOM_URL = "custom_url";
    private static final String KEY_GITHUB_PROXY = "github_proxy";
    private static final String KEY_CUSTOM_TARGET_PATHS = "custom_target_paths";
    private static final String KEY_ALLOW_AOSP_ROOT = "allow_aosp_root";
    private static final String KEY_CHECK_CRL = "check_crl";
    private static final String KEY_LAST_STATUS = "last_status";
    private static final String KEY_LAST_UPDATE_MS = "last_update_ms";

    public static final int DEFAULT_INTERVAL_HOURS = 24;
    public static final int MIN_INTERVAL_HOURS = 1;
    public static final int MAX_INTERVAL_HOURS = 720;

    private final SharedPreferences prefs;

    public KeyboxConfig(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public boolean isAutoEnabled() {
        return prefs.getBoolean(KEY_AUTO_ENABLED, false);
    }

    public void setAutoEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_AUTO_ENABLED, enabled).apply();
    }

    public int getIntervalHours() {
        return clampInterval(prefs.getInt(KEY_INTERVAL_HOURS, DEFAULT_INTERVAL_HOURS));
    }

    public void setIntervalHours(int hours) {
        prefs.edit().putInt(KEY_INTERVAL_HOURS, clampInterval(hours)).apply();
    }

    public static int clampInterval(int hours) {
        if (hours < MIN_INTERVAL_HOURS) return MIN_INTERVAL_HOURS;
        if (hours > MAX_INTERVAL_HOURS) return MAX_INTERVAL_HOURS;
        return hours;
    }

    public String getSourceMode() {
        return prefs.getString(KEY_SOURCE_MODE, KeyboxSource.MODE_AUTO);
    }

    public void setSourceMode(String mode) {
        prefs.edit().putString(KEY_SOURCE_MODE, mode == null ? KeyboxSource.MODE_AUTO : mode).apply();
    }

    public String getCustomUrl() {
        return prefs.getString(KEY_CUSTOM_URL, "");
    }

    public void setCustomUrl(String url) {
        prefs.edit().putString(KEY_CUSTOM_URL, url == null ? "" : url.trim()).apply();
    }

    public String getGithubProxy() {
        return prefs.getString(KEY_GITHUB_PROXY, "");
    }

    public void setGithubProxy(String proxy) {
        prefs.edit().putString(KEY_GITHUB_PROXY, proxy == null ? "" : proxy.trim()).apply();
    }

    public String getCustomTargetPaths() {
        return prefs.getString(KEY_CUSTOM_TARGET_PATHS, "");
    }

    public void setCustomTargetPaths(String paths) {
        prefs.edit().putString(KEY_CUSTOM_TARGET_PATHS, paths == null ? "" : paths.trim()).apply();
    }

    public boolean isAllowAospRoot() {
        return prefs.getBoolean(KEY_ALLOW_AOSP_ROOT, false);
    }

    public void setAllowAospRoot(boolean allow) {
        prefs.edit().putBoolean(KEY_ALLOW_AOSP_ROOT, allow).apply();
    }

    public boolean isCheckCrl() {
        return prefs.getBoolean(KEY_CHECK_CRL, true);
    }

    public void setCheckCrl(boolean check) {
        prefs.edit().putBoolean(KEY_CHECK_CRL, check).apply();
    }

    public String getLastStatus() {
        return prefs.getString(KEY_LAST_STATUS, "");
    }

    public long getLastUpdateMs() {
        return prefs.getLong(KEY_LAST_UPDATE_MS, 0L);
    }

    public void recordStatus(String status, long timestampMs) {
        prefs.edit()
                .putString(KEY_LAST_STATUS, status == null ? "" : status)
                .putLong(KEY_LAST_UPDATE_MS, timestampMs)
                .apply();
    }
}
