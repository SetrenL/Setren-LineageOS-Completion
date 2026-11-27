package com.setren.lineageenhance.keybox;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Built-in and custom Keybox update sources. */
public final class KeyboxSource {
    public static final String MODE_AUTO = "auto";
    public static final String MODE_CUSTOM = "custom";

    public enum Format {
        PLAIN_XML,
        BASE64,
        HEX_THEN_BASE64,
        TEN_BASE64_HEX_ROT13
    }

    public static final KeyboxSource YURIKEY = new KeyboxSource(
            "yurikey",
            "Yurikey",
            "https://raw.githubusercontent.com/Yurii0307/yurikey/main/key",
            Format.BASE64
    );

    public static final KeyboxSource TRICKY_ADDON = new KeyboxSource(
            "tricky_addon",
            "Tricky Addon",
            "https://raw.githubusercontent.com/KOWX712/Tricky-Addon-Update-Target-List/keybox/.extra",
            Format.HEX_THEN_BASE64
    );

    public static final KeyboxSource INTEGRITYBOX = new KeyboxSource(
            "integritybox",
            "IntegrityBox",
            "https://raw.githubusercontent.com/MeowDump/MeowDump/refs/heads/main/NullVoid/OptimusPrime",
            Format.TEN_BASE64_HEX_ROT13
    );

    private final String id;
    private final String displayName;
    private final String url;
    private final Format format;

    public KeyboxSource(String id, String displayName, String url, Format format) {
        this.id = id;
        this.displayName = displayName;
        this.url = url;
        this.format = format;
    }

    public String getId() {
        return id;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getUrl() {
        return url;
    }

    public Format getFormat() {
        return format;
    }

    public static List<KeyboxSource> builtInSources() {
        List<KeyboxSource> list = new ArrayList<KeyboxSource>(3);
        list.add(YURIKEY);
        list.add(TRICKY_ADDON);
        list.add(INTEGRITYBOX);
        return Collections.unmodifiableList(list);
    }

    public static KeyboxSource findBuiltInById(String id) {
        if (YURIKEY.id.equals(id)) return YURIKEY;
        if (TRICKY_ADDON.id.equals(id)) return TRICKY_ADDON;
        if (INTEGRITYBOX.id.equals(id)) return INTEGRITYBOX;
        return null;
    }

    public static List<KeyboxSource> resolveCandidates(String mode, String customUrl) {
        List<KeyboxSource> result = new ArrayList<KeyboxSource>();
        String trimmedCustom = customUrl == null ? "" : customUrl.trim();
        if (MODE_CUSTOM.equals(mode)) {
            if (!trimmedCustom.isEmpty()) {
                result.add(new KeyboxSource(MODE_CUSTOM, "自定义源", trimmedCustom, Format.PLAIN_XML));
            }
            return result;
        }
        if (MODE_AUTO.equals(mode) || mode == null || mode.trim().isEmpty()) {
            if (!trimmedCustom.isEmpty()) {
                result.add(new KeyboxSource(MODE_CUSTOM, "自定义源", trimmedCustom, Format.PLAIN_XML));
            }
            result.add(YURIKEY);
            result.add(TRICKY_ADDON);
            result.add(INTEGRITYBOX);
            return result;
        }
        KeyboxSource builtIn = findBuiltInById(mode);
        if (builtIn != null) {
            result.add(builtIn);
        }
        return result;
    }
}
