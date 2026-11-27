package com.setren.lineageenhance.keybox;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Resolves and validates Keybox installation paths for TrickyStore and OhMyKeymint. */
public final class KeyboxTargetResolver {
    public static final String TRICKY_STORE_DIR = "/data/adb/tricky_store";
    public static final String TRICKY_STORE_MODULE_DIR = "/data/adb/modules/tricky_store";
    public static final String TRICKY_STORE_KEYBOX = "/data/adb/tricky_store/keybox.xml";

    public static final String OMK_MISC_DIR = "/data/misc/keystore/omk";
    public static final String OMK_MISC_CONFIG = "/data/misc/keystore/omk/config.toml";
    public static final String OMK_MISC_KEYBOX = "/data/misc/keystore/omk/keybox.xml";

    public static final String OMK_ADB_DIR = "/data/adb/omk";
    public static final String OMK_ADB_CONFIG = "/data/adb/omk/config.toml";
    public static final String OMK_ADB_KEYBOX = "/data/adb/omk/keybox.xml";

    private static final Pattern TOML_KEYBOX_PATTERN = Pattern.compile(
            "^\\s*(?:keybox|keybox_path)\\s*=\\s*(?:\"([^\"]+)\"|'([^']+)')\\s*(?:#.*)?$"
    );

    private KeyboxTargetResolver() {}

    public interface Probe {
        boolean pathExists(String path);
        String readTextFile(String path);
    }

    public static boolean isSafeTargetPath(String path) {
        if (path == null) return false;
        String trimmed = path.trim();
        if (trimmed.isEmpty() || !trimmed.startsWith("/") || trimmed.endsWith("/") || !trimmed.endsWith(".xml")) {
            return false;
        }
        if (trimmed.contains("..")) return false;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (Character.isWhitespace(c)) return false;
            switch (c) {
                case '\'':
                case '"':
                case '$':
                case '`':
                case ';':
                case '&':
                case '|':
                case '<':
                case '>':
                case '(':
                case ')':
                case '\\':
                    return false;
                default:
                    break;
            }
        }
        return true;
    }

    public static String parseOmkKeyboxPath(String toml, String configDir) {
        if (toml == null || toml.trim().isEmpty()) {
            return null;
        }
        String[] lines = toml.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            Matcher m = TOML_KEYBOX_PATTERN.matcher(line);
            if (m.matches()) {
                String value = m.group(1) != null ? m.group(1) : m.group(2);
                if (value == null) continue;
                value = value.trim();
                if (!value.startsWith("/") && configDir != null && !configDir.trim().isEmpty()) {
                    String base = configDir.trim();
                    while (base.endsWith("/") && base.length() > 1) {
                        base = base.substring(0, base.length() - 1);
                    }
                    value = base + "/" + value;
                }
                if (isSafeTargetPath(value)) {
                    return value;
                }
            }
        }
        return null;
    }

    public static List<String> parseCustomPaths(String raw) {
        Set<String> unique = new LinkedHashSet<String>();
        if (raw != null && !raw.trim().isEmpty()) {
            String[] parts = raw.split("[\\r\\n,;]+");
            for (int i = 0; i < parts.length; i++) {
                String candidate = parts[i].trim();
                if (isSafeTargetPath(candidate)) {
                    unique.add(candidate);
                }
            }
        }
        return new ArrayList<String>(unique);
    }

    public static List<String> resolveActiveTargets(String customPathsSetting, Probe probe) {
        if (customPathsSetting != null && !customPathsSetting.trim().isEmpty()) {
            List<String> custom = parseCustomPaths(customPathsSetting);
            if (custom.isEmpty()) {
                throw new IllegalArgumentException("自定义目标路径格式无效（须为绝对 .xml 路径）");
            }
            return custom;
        }

        Set<String> targets = new LinkedHashSet<String>();
        if (probe != null) {
            if (probe.pathExists(TRICKY_STORE_DIR) || probe.pathExists(TRICKY_STORE_MODULE_DIR)) {
                targets.add(TRICKY_STORE_KEYBOX);
            }
            addOmkTarget(probe, OMK_MISC_CONFIG, OMK_MISC_DIR, OMK_MISC_KEYBOX, targets);
            boolean hasMiscOmk = probe.pathExists(OMK_MISC_CONFIG) || probe.pathExists(OMK_MISC_DIR);
            if (probe.pathExists(OMK_ADB_CONFIG) || !hasMiscOmk) {
                addOmkTarget(probe, OMK_ADB_CONFIG, OMK_ADB_DIR, OMK_ADB_KEYBOX, targets);
            }
        }
        if (targets.isEmpty()) {
            targets.add(TRICKY_STORE_KEYBOX);
        }
        return new ArrayList<String>(targets);
    }

    private static void addOmkTarget(Probe probe, String configPath, String dirPath,
                                     String defaultKeybox, Set<String> out) {
        if (probe.pathExists(configPath)) {
            String parsed = parseOmkKeyboxPath(probe.readTextFile(configPath), dirPath);
            out.add(parsed != null ? parsed : defaultKeybox);
        } else if (probe.pathExists(dirPath)) {
            out.add(defaultKeybox);
        }
    }
}
