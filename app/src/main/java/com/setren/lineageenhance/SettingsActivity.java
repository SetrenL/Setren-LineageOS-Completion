package com.setren.lineageenhance;

import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
import com.setren.lineageenhance.keybox.KeyboxConfig;
import com.setren.lineageenhance.keybox.KeyboxSource;
import com.setren.lineageenhance.keybox.KeyboxTargetResolver;
import com.setren.lineageenhance.keybox.KeyboxUpdateJobService;
import com.setren.lineageenhance.keybox.KeyboxUpdater;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import ax.nd.faceunlock.R;

/** Integration settings only; face templates remain in the recognizer's private storage. */
public final class SettingsActivity extends AppCompatActivity {
    private static final int MAX_IMPORT_BYTES = 1024 * 1024;

    private final ExecutorService keyboxExecutor = Executors.newSingleThreadExecutor();
    private KeyboxConfig keyboxConfig;
    private final ActivityResultLauncher<String[]> importKeyboxLauncher =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), this::handleImportedDocument);

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.activity_lineage_settings);

        keyboxConfig = new KeyboxConfig(this);
        setupKeyboxCard();

        ComponentName launcher = new ComponentName(this, getPackageName() + ".Launcher");
        PackageManager packages = getPackageManager();
        MaterialSwitch hideIcon = findViewById(R.id.hide_launcher_icon);
        hideIcon.setChecked(packages.getComponentEnabledSetting(launcher)
                == PackageManager.COMPONENT_ENABLED_STATE_DISABLED);
        hideIcon.setOnCheckedChangeListener((view, hidden) -> packages.setComponentEnabledSetting(
                launcher, hidden ? PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                        : PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP));
        findViewById(R.id.face_settings).setOnClickListener(v ->
                startActivity(new Intent(this, ax.nd.faceunlock.MainActivity.class)));
        findViewById(R.id.aod_system_settings).setOnClickListener(v -> {
            try {
                startActivity(new Intent("android.settings.AMBIENT_DISPLAY_SETTINGS"));
            } catch (ActivityNotFoundException unavailable) {
                startActivity(new Intent(Settings.ACTION_DISPLAY_SETTINGS));
            }
        });
        SharedPreferences preferences;
        try {
            // LSPosed API 93 shares only this file; never share face authentication preferences.
            ax.nd.faceunlock.FaceApplication app = ax.nd.faceunlock.FaceApplication.getApp();
            if (!app.areFeaturePreferencesShared()) throw new SecurityException("Module inactive");
            preferences = app.getFeaturePreferences();
        } catch (SecurityException unavailable) {
            ((TextView) findViewById(R.id.module_status)).setText(R.string.lineage_unavailable);
            findViewById(R.id.feature_recents).setEnabled(false);
            findViewById(R.id.feature_face).setEnabled(false);
            findViewById(R.id.feature_brightness).setEnabled(false);
            findViewById(R.id.feature_aod).setEnabled(false);
            findViewById(R.id.aod_duration).setEnabled(false);
            return;
        }
        bindSwitch(preferences, R.id.feature_recents, "recents");
        bindSwitch(preferences, R.id.feature_face, "face");
        bindSwitch(preferences, R.id.feature_brightness, "brightness");
        bindSwitch(preferences, R.id.feature_aod, "aod_timeout");
        updateDuration(preferences);
        findViewById(R.id.aod_duration).setOnClickListener(v -> editDuration(preferences));
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        keyboxExecutor.shutdownNow();
    }

    private void setupKeyboxCard() {
        MaterialSwitch autoSwitch = findViewById(R.id.keybox_auto_update);
        autoSwitch.setChecked(keyboxConfig.isAutoEnabled());
        autoSwitch.setOnCheckedChangeListener((view, enabled) -> {
            keyboxConfig.setAutoEnabled(enabled);
            KeyboxUpdateJobService.syncSchedule(this);
        });
        KeyboxUpdateJobService.syncSchedule(this);
        refreshKeyboxStatus();

        findViewById(R.id.keybox_update_now).setOnClickListener(v -> runKeyboxUpdate());
        findViewById(R.id.keybox_inspect).setOnClickListener(v -> runKeyboxInspect());
        findViewById(R.id.keybox_import_local).setOnClickListener(v ->
                importKeyboxLauncher.launch(new String[]{"text/xml", "application/xml", "*/*"}));
        findViewById(R.id.keybox_generate_local).setOnClickListener(v -> confirmGenerateSelfSigned());
        findViewById(R.id.keybox_settings).setOnClickListener(v -> showKeyboxSettingsDialog());
    }

    private void setKeyboxButtonsEnabled(boolean enabled) {
        findViewById(R.id.keybox_update_now).setEnabled(enabled);
        findViewById(R.id.keybox_inspect).setEnabled(enabled);
        findViewById(R.id.keybox_import_local).setEnabled(enabled);
        findViewById(R.id.keybox_generate_local).setEnabled(enabled);
        findViewById(R.id.keybox_settings).setEnabled(enabled);
    }

    private void refreshKeyboxStatus() {
        TextView statusView = findViewById(R.id.keybox_status);
        String last = keyboxConfig.getLastStatus();
        long ts = keyboxConfig.getLastUpdateMs();
        if (last == null || last.trim().isEmpty()) {
            statusView.setText(R.string.lineage_keybox_summary_default);
        } else if (ts > 0L) {
            String timeText = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
                    .format(new Date(ts));
            statusView.setText(getString(R.string.lineage_keybox_status_with_time, last, timeText));
        } else {
            statusView.setText(last);
        }
    }

    private void runKeyboxUpdate() {
        setKeyboxButtonsEnabled(false);
        ((TextView) findViewById(R.id.keybox_status)).setText(R.string.lineage_keybox_updating);
        keyboxExecutor.execute(() -> {
            KeyboxUpdater.UpdateOutcome outcome = new KeyboxUpdater().runUpdate(getApplicationContext());
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                setKeyboxButtonsEnabled(true);
                refreshKeyboxStatus();
                showInfoDialog(getString(R.string.lineage_keybox), outcome.message);
            });
        });
    }

    private void runKeyboxInspect() {
        setKeyboxButtonsEnabled(false);
        ((TextView) findViewById(R.id.keybox_status)).setText(R.string.lineage_keybox_inspecting);
        keyboxExecutor.execute(() -> {
            String report = new KeyboxUpdater().inspectInstalled(getApplicationContext());
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                setKeyboxButtonsEnabled(true);
                refreshKeyboxStatus();
                showInfoDialog(getString(R.string.lineage_keybox_inspect), report);
            });
        });
    }

    private void confirmGenerateSelfSigned() {
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.lineage_keybox_generate_confirm_title)
                .setMessage(R.string.lineage_keybox_generate_confirm_msg)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok, (d, w) -> runGenerateSelfSigned())
                .show();
    }

    private void runGenerateSelfSigned() {
        setKeyboxButtonsEnabled(false);
        ((TextView) findViewById(R.id.keybox_status)).setText(R.string.lineage_keybox_generating);
        keyboxExecutor.execute(() -> {
            KeyboxUpdater.UpdateOutcome outcome =
                    new KeyboxUpdater().generateSelfSigned(getApplicationContext());
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                setKeyboxButtonsEnabled(true);
                refreshKeyboxStatus();
                showInfoDialog(getString(R.string.lineage_keybox_generate_confirm_title), outcome.message);
            });
        });
    }

    private void handleImportedDocument(Uri uri) {
        if (uri == null) return;
        setKeyboxButtonsEnabled(false);
        ((TextView) findViewById(R.id.keybox_status)).setText(R.string.lineage_keybox_updating);
        keyboxExecutor.execute(() -> {
            String content;
            try {
                content = readUriUtf8(uri);
            } catch (IOException e) {
                String err = getString(R.string.lineage_keybox_import_read_error, e.getMessage());
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    setKeyboxButtonsEnabled(true);
                    refreshKeyboxStatus();
                    showInfoDialog(getString(R.string.lineage_keybox_import_local), err);
                });
                return;
            }
            KeyboxUpdater.UpdateOutcome outcome =
                    new KeyboxUpdater().importLocal(getApplicationContext(), content);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                setKeyboxButtonsEnabled(true);
                refreshKeyboxStatus();
                showInfoDialog(getString(R.string.lineage_keybox_import_local), outcome.message);
            });
        });
    }

    private String readUriUtf8(Uri uri) throws IOException {
        InputStream is = getContentResolver().openInputStream(uri);
        if (is == null) {
            throw new IOException("无法打开文件流");
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while ((n = is.read(buf)) != -1) {
                total += n;
                if (total > MAX_IMPORT_BYTES) {
                    throw new IOException("文件超过 1 MB 限制");
                }
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            is.close();
        }
    }

    private void showInfoDialog(String title, String message) {
        if (isFinishing() || isDestroyed()) return;
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private void showKeyboxSettingsDialog() {
        float density = getResources().getDisplayMetrics().density;
        int pad = Math.round(20 * density);
        int gap = Math.round(12 * density);

        ScrollView scroll = new ScrollView(this);
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad / 2, pad, pad / 2);
        scroll.addView(container);

        TextView sourceLabel = new TextView(this);
        sourceLabel.setText(R.string.lineage_keybox_source_label);
        container.addView(sourceLabel);

        final String[] modeValues = new String[]{
                KeyboxSource.MODE_AUTO,
                KeyboxSource.YURIKEY.getId(),
                KeyboxSource.TRICKY_ADDON.getId(),
                KeyboxSource.INTEGRITYBOX.getId(),
                KeyboxSource.MODE_CUSTOM
        };
        final int[] modeLabels = new int[]{
                R.string.lineage_keybox_source_auto,
                R.string.lineage_keybox_source_yurikey,
                R.string.lineage_keybox_source_tricky_addon,
                R.string.lineage_keybox_source_integritybox,
                R.string.lineage_keybox_source_custom
        };

        RadioGroup sourceGroup = new RadioGroup(this);
        String currentMode = keyboxConfig.getSourceMode();
        for (int i = 0; i < modeValues.length; i++) {
            RadioButton rb = new RadioButton(this);
            rb.setId(View.generateViewId());
            rb.setText(modeLabels[i]);
            rb.setTag(modeValues[i]);
            sourceGroup.addView(rb);
            if (modeValues[i].equals(currentMode)) {
                sourceGroup.check(rb.getId());
            }
        }
        if (sourceGroup.getCheckedRadioButtonId() == -1 && sourceGroup.getChildCount() > 0) {
            sourceGroup.check(sourceGroup.getChildAt(0).getId());
        }
        container.addView(sourceGroup);

        TextInputLayout customUrlLayout = createInputField(
                getString(R.string.lineage_keybox_custom_url_hint),
                keyboxConfig.getCustomUrl(),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI,
                true);
        addWithTopMargin(container, customUrlLayout, gap);

        TextInputLayout proxyLayout = createInputField(
                getString(R.string.lineage_keybox_proxy_hint),
                keyboxConfig.getGithubProxy(),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI,
                true);
        addWithTopMargin(container, proxyLayout, gap);

        TextInputLayout targetPathsLayout = createInputField(
                getString(R.string.lineage_keybox_target_paths_hint),
                keyboxConfig.getCustomTargetPaths(),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE,
                false);
        addWithTopMargin(container, targetPathsLayout, gap);

        TextInputLayout intervalLayout = createInputField(
                getString(R.string.lineage_keybox_interval_hint),
                Integer.toString(keyboxConfig.getIntervalHours()),
                InputType.TYPE_CLASS_NUMBER,
                true);
        addWithTopMargin(container, intervalLayout, gap);

        MaterialSwitch crlSwitch = new MaterialSwitch(this);
        crlSwitch.setText(R.string.lineage_keybox_check_crl);
        crlSwitch.setChecked(keyboxConfig.isCheckCrl());
        addWithTopMargin(container, crlSwitch, gap);

        MaterialSwitch aospSwitch = new MaterialSwitch(this);
        aospSwitch.setText(R.string.lineage_keybox_allow_aosp);
        aospSwitch.setChecked(keyboxConfig.isAllowAospRoot());
        addWithTopMargin(container, aospSwitch, gap / 2);

        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.lineage_keybox_settings)
                .setView(scroll)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok, null)
                .create();

        dialog.setOnShowListener(ignored -> dialog.getButton(DialogInterface.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    intervalLayout.setError(null);
                    targetPathsLayout.setError(null);

                    String intervalText = getInputText(intervalLayout);
                    int hours;
                    try {
                        hours = Integer.parseInt(intervalText.trim());
                    } catch (NumberFormatException e) {
                        intervalLayout.setError(getString(R.string.lineage_keybox_interval_invalid));
                        return;
                    }
                    if (hours < KeyboxConfig.MIN_INTERVAL_HOURS || hours > KeyboxConfig.MAX_INTERVAL_HOURS) {
                        intervalLayout.setError(getString(R.string.lineage_keybox_interval_invalid));
                        return;
                    }

                    String rawTargets = getInputText(targetPathsLayout).trim();
                    if (!rawTargets.isEmpty()) {
                        String[] tokens = rawTargets.split("[\\r\\n,;]+");
                        boolean allSafe = true;
                        int count = 0;
                        for (int i = 0; i < tokens.length; i++) {
                            String tok = tokens[i].trim();
                            if (tok.isEmpty()) continue;
                            count++;
                            if (!KeyboxTargetResolver.isSafeTargetPath(tok)) {
                                allSafe = false;
                                break;
                            }
                        }
                        if (count == 0 || !allSafe) {
                            targetPathsLayout.setError(getString(R.string.lineage_keybox_target_paths_invalid));
                            return;
                        }
                    }

                    int checkedId = sourceGroup.getCheckedRadioButtonId();
                    View checkedRadio = sourceGroup.findViewById(checkedId);
                    String selectedMode = checkedRadio != null && checkedRadio.getTag() != null
                            ? checkedRadio.getTag().toString()
                            : KeyboxSource.MODE_AUTO;

                    keyboxConfig.setSourceMode(selectedMode);
                    keyboxConfig.setCustomUrl(getInputText(customUrlLayout));
                    keyboxConfig.setGithubProxy(getInputText(proxyLayout));
                    keyboxConfig.setCustomTargetPaths(rawTargets);
                    keyboxConfig.setIntervalHours(hours);
                    keyboxConfig.setCheckCrl(crlSwitch.isChecked());
                    keyboxConfig.setAllowAospRoot(aospSwitch.isChecked());

                    KeyboxUpdateJobService.syncSchedule(this);
                    dialog.dismiss();
                }));
        dialog.show();
    }

    private TextInputLayout createInputField(String hint, String initialValue, int inputType, boolean singleLine) {
        TextInputLayout layout = new TextInputLayout(this);
        layout.setHint(hint);
        TextInputEditText edit = new TextInputEditText(layout.getContext());
        edit.setInputType(inputType);
        edit.setSingleLine(singleLine);
        if (initialValue != null) {
            edit.setText(initialValue);
        }
        layout.addView(edit);
        return layout;
    }

    private static String getInputText(TextInputLayout layout) {
        return layout.getEditText() != null && layout.getEditText().getText() != null
                ? layout.getEditText().getText().toString()
                : "";
    }

    private static void addWithTopMargin(LinearLayout parent, View child, int topMarginPx) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topMarginPx;
        parent.addView(child, lp);
    }

    private void updateDuration(SharedPreferences prefs) {
        long seconds = prefs.getLong("aod_seconds", 15L);
        ((TextView) findViewById(R.id.aod_duration)).setText(seconds == 0
                ? getString(R.string.lineage_aod_unlimited)
                : getString(R.string.lineage_aod_duration, seconds));
    }

    private void editDuration(SharedPreferences prefs) {
        TextInputLayout field = new TextInputLayout(this);
        field.setHint(getString(R.string.lineage_aod_input));
        int padding = Math.round(24 * getResources().getDisplayMetrics().density);
        field.setPadding(padding, padding / 2, padding, 0);
        TextInputEditText input = new TextInputEditText(field.getContext());
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setSingleLine(true);
        input.setText(Long.toString(prefs.getLong("aod_seconds", 15L)));
        field.addView(input);
        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.lineage_aod).setView(field)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok, null).create();
        dialog.setOnShowListener(ignored -> dialog.getButton(DialogInterface.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    try {
                        long seconds = AodSession.parseSeconds(input.getText().toString());
                        prefs.edit().putLong("aod_seconds", seconds).apply();
                        updateDuration(prefs);
                        dialog.dismiss();
                    } catch (IllegalArgumentException invalid) {
                        field.setError(getString(R.string.lineage_aod_invalid));
                    }
                }));
        dialog.show();
        input.requestFocus();
        input.selectAll();
    }

    private void bindSwitch(SharedPreferences prefs, int id, String key) {
        MaterialSwitch toggle = findViewById(id);
        toggle.setChecked(prefs.getBoolean(key, false));
        toggle.setOnCheckedChangeListener((view, enabled) -> prefs.edit().putBoolean(key, enabled).apply());
    }
}
