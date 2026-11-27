package com.setren.lineageenhance.keybox;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/** Coordinates Keybox download, decoding, CRL/X.509 validation, inspection, and root installation. */
public final class KeyboxUpdater {
    public static final String GOOGLE_CRL_URL = "https://android.googleapis.com/attestation/status";
    private static final int TIMEOUT_MS = 12000;
    private static final int MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024;

    private final RootFileStore fileStore;

    public KeyboxUpdater() {
        this(new RootFileStore());
    }

    public KeyboxUpdater(RootFileStore fileStore) {
        this.fileStore = fileStore;
    }

    public static final class UpdateOutcome {
        public final boolean success;
        public final String message;
        public final String sourceUsed;
        public final List<String> writtenPaths;
        public final KeyboxValidator.Result validationResult;

        UpdateOutcome(boolean success, String message, String sourceUsed,
                      List<String> writtenPaths, KeyboxValidator.Result validationResult) {
            this.success = success;
            this.message = message;
            this.sourceUsed = sourceUsed;
            this.writtenPaths = writtenPaths == null
                    ? Collections.<String>emptyList()
                    : Collections.unmodifiableList(writtenPaths);
            this.validationResult = validationResult;
        }
    }

    public UpdateOutcome runUpdate(Context context) {
        KeyboxConfig config = new KeyboxConfig(context);
        long now = System.currentTimeMillis();

        if (!fileStore.isRootAvailable()) {
            String msg = "未获取到 Root 权限，请在 KernelSU/Magisk 中为本应用授权";
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "", null, null);
        }

        List<KeyboxSource> candidates = KeyboxSource.resolveCandidates(
                config.getSourceMode(), config.getCustomUrl());
        if (candidates.isEmpty()) {
            String msg = "未配置有效更新源，请在设置中选择内置源或填写自定义 URL";
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "", null, null);
        }

        Set<String> revokedSerials = null;
        if (config.isCheckCrl()) {
            try {
                byte[] crlBytes = downloadBytes(GOOGLE_CRL_URL);
                revokedSerials = KeyboxValidator.parseRevokedSerials(
                        new String(crlBytes, StandardCharsets.UTF_8));
            } catch (IOException e) {
                String msg = "无法获取 Google 吊销列表 (CRL)，已中止更新以防写入失效证书: " + e.getMessage();
                config.recordStatus(msg, now);
                return new UpdateOutcome(false, msg, "", null, null);
            }
        }

        KeyboxValidator.Policy policy = new KeyboxValidator.Policy(
                config.isAllowAospRoot(), false, config.isCheckCrl());

        List<String> failureReasons = new ArrayList<String>();
        for (int i = 0; i < candidates.size(); i++) {
            KeyboxSource source = candidates.get(i);
            String effectiveUrl = KeyboxDecoder.applyProxy(source.getUrl(), config.getGithubProxy());
            try {
                byte[] raw = downloadBytes(effectiveUrl);
                String xml = KeyboxDecoder.decode(raw, source.getFormat());
                KeyboxValidator.Result validation = KeyboxValidator.validate(xml, policy, revokedSerials);
                if (!validation.accepted) {
                    failureReasons.add(source.getDisplayName() + ": " + validation.rejectReason);
                    continue;
                }
                List<String> targets = KeyboxTargetResolver.resolveActiveTargets(
                        config.getCustomTargetPaths(), fileStore);
                for (int t = 0; t < targets.size(); t++) {
                    fileStore.writeKeyboxAtomically(targets.get(t), xml);
                }
                boolean reloaded = fileStore.reloadOhMyKeymintIfPresent();
                String msg = "更新成功（来源: " + source.getDisplayName() + "）\n"
                        + validation.summary + "\n已写入: " + joinPaths(targets)
                        + (reloaded ? "\n已触发 OhMyKeymint 热重载" : "");
                config.recordStatus(msg, now);
                return new UpdateOutcome(true, msg, source.getDisplayName(), targets, validation);
            } catch (Exception e) {
                failureReasons.add(source.getDisplayName() + ": " + safeError(e));
            }
        }

        String msg = "所有更新源均未通过校验（未覆盖现有 Keybox）：\n• " + joinLines(failureReasons);
        config.recordStatus(msg, now);
        return new UpdateOutcome(false, msg, "", null, null);
    }

    public UpdateOutcome importLocal(Context context, String rawContent) {
        KeyboxConfig config = new KeyboxConfig(context);
        long now = System.currentTimeMillis();

        if (!fileStore.isRootAvailable()) {
            String msg = "未获取到 Root 权限，请在 KernelSU/Magisk 中为本应用授权";
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "", null, null);
        }

        Set<String> revokedSerials = null;
        if (config.isCheckCrl()) {
            try {
                byte[] crlBytes = downloadBytes(GOOGLE_CRL_URL);
                revokedSerials = KeyboxValidator.parseRevokedSerials(
                        new String(crlBytes, StandardCharsets.UTF_8));
            } catch (IOException e) {
                String msg = "无法获取 Google 吊销列表 (CRL)，已中止导入以防写入失效证书: " + e.getMessage();
                config.recordStatus(msg, now);
                return new UpdateOutcome(false, msg, "", null, null);
            }
        }

        try {
            String xml = KeyboxDecoder.decode(
                    rawContent == null ? new byte[0] : rawContent.getBytes(StandardCharsets.UTF_8),
                    KeyboxSource.Format.PLAIN_XML);
            KeyboxValidator.Policy policy = new KeyboxValidator.Policy(
                    config.isAllowAospRoot(), false, config.isCheckCrl());
            KeyboxValidator.Result validation = KeyboxValidator.validate(xml, policy, revokedSerials);
            if (!validation.accepted) {
                String msg = "本地导入未通过校验（未写入）：\n" + validation.summary;
                config.recordStatus(msg, now);
                return new UpdateOutcome(false, msg, "本地导入", null, validation);
            }
            List<String> targets = KeyboxTargetResolver.resolveActiveTargets(
                    config.getCustomTargetPaths(), fileStore);
            for (int t = 0; t < targets.size(); t++) {
                fileStore.writeKeyboxAtomically(targets.get(t), xml);
            }
            boolean reloaded = fileStore.reloadOhMyKeymintIfPresent();
            String msg = "本地导入成功\n" + validation.summary + "\n已写入: " + joinPaths(targets)
                    + (reloaded ? "\n已触发 OhMyKeymint 热重载" : "");
            config.recordStatus(msg, now);
            return new UpdateOutcome(true, msg, "本地导入", targets, validation);
        } catch (Exception e) {
            String msg = "本地导入失败: " + safeError(e);
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "本地导入", null, null);
        }
    }

    public UpdateOutcome generateSelfSigned(Context context) {
        KeyboxConfig config = new KeyboxConfig(context);
        long now = System.currentTimeMillis();

        if (!fileStore.isRootAvailable()) {
            String msg = "未获取到 Root 权限，请在 KernelSU/Magisk 中为本应用授权";
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "", null, null);
        }

        try {
            String xml = KeyboxGenerator.generate();
            KeyboxValidator.Result validation = KeyboxValidator.validate(
                    xml, new KeyboxValidator.Policy(true, true, false), null);
            if (!validation.accepted) {
                String msg = "本地生成自签证书未通过自检: " + validation.summary;
                config.recordStatus(msg, now);
                return new UpdateOutcome(false, msg, "本地自签", null, validation);
            }
            List<String> targets = KeyboxTargetResolver.resolveActiveTargets(
                    config.getCustomTargetPaths(), fileStore);
            for (int t = 0; t < targets.size(); t++) {
                fileStore.writeKeyboxAtomically(targets.get(t), xml);
            }
            boolean reloaded = fileStore.reloadOhMyKeymintIfPresent();
            String msg = "本地自签 Keybox 生成并写入成功（仅用于消除过期/算法链差异，非 Google 硬件根）\n"
                    + validation.summary + "\n已写入: " + joinPaths(targets)
                    + (reloaded ? "\n已触发 OhMyKeymint 热重载" : "");
            config.recordStatus(msg, now);
            return new UpdateOutcome(true, msg, "本地自签", targets, validation);
        } catch (Exception e) {
            String msg = "本地生成自签 Keybox 失败: " + safeError(e);
            config.recordStatus(msg, now);
            return new UpdateOutcome(false, msg, "本地自签", null, null);
        }
    }

    public String inspectInstalled(Context context) {
        if (!fileStore.isRootAvailable()) {
            return "未获取到 Root 权限，请在 KernelSU/Magisk 中为本应用授权";
        }

        KeyboxConfig config = new KeyboxConfig(context);
        List<String> targets;
        try {
            targets = KeyboxTargetResolver.resolveActiveTargets(
                    config.getCustomTargetPaths(), fileStore);
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }

        Set<String> revokedSerials = null;
        String crlNote;
        if (config.isCheckCrl()) {
            try {
                byte[] crlBytes = downloadBytes(GOOGLE_CRL_URL);
                revokedSerials = KeyboxValidator.parseRevokedSerials(
                        new String(crlBytes, StandardCharsets.UTF_8));
                crlNote = "Google CRL: 在线（已加载 " + revokedSerials.size() + " 条吊销记录）";
            } catch (IOException e) {
                crlNote = "Google CRL: 离线（" + e.getMessage() + "，仅检查本地结构与有效期）";
            }
        } else {
            crlNote = "Google CRL: 已关闭检查";
        }

        KeyboxValidator.Policy policy = new KeyboxValidator.Policy(
                config.isAllowAospRoot(), false, revokedSerials != null);

        StringBuilder report = new StringBuilder();
        report.append(crlNote);
        for (int i = 0; i < targets.size(); i++) {
            String path = targets.get(i);
            report.append("\n\n目标路径: ").append(path);
            if (!fileStore.pathExists(path)) {
                report.append("\n状态: 文件不存在");
                continue;
            }
            String content = fileStore.readTextFile(path);
            if (content == null) {
                report.append("\n状态: 无法读取文件内容");
                continue;
            }
            KeyboxValidator.Result result = KeyboxValidator.validate(content, policy, revokedSerials);
            report.append("\n状态: ").append(result.summary);
        }
        return report.toString();
    }

    private static byte[] downloadBytes(String urlStr) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setConnectTimeout(TIMEOUT_MS);
        conn.setReadTimeout(TIMEOUT_MS);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("User-Agent", "LineageEnhance/1.0");
        try {
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                throw new IOException("HTTP " + code);
            }
            InputStream is = conn.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = is.read(buf)) != -1) {
                total += n;
                if (total > MAX_DOWNLOAD_BYTES) {
                    throw new IOException("响应体超过大小限制");
                }
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            conn.disconnect();
        }
    }

    private static String joinPaths(List<String> paths) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < paths.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(paths.get(i));
        }
        return sb.toString();
    }

    private static String joinLines(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append("\n• ");
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static String safeError(Exception e) {
        String msg = e.getMessage();
        return msg == null || msg.trim().isEmpty() ? e.getClass().getSimpleName() : msg.trim();
    }
}
