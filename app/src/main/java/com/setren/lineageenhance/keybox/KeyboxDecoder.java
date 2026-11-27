package com.setren.lineageenhance.keybox;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Decodes raw Keybox payloads from built-in or custom remote sources. */
public final class KeyboxDecoder {
    private static final String RAW_GITHUB_PREFIX = "https://raw.githubusercontent.com/";

    private KeyboxDecoder() {}

    public static String applyProxy(String url, String githubProxy) {
        if (url == null) return "";
        String trimmedUrl = url.trim();
        if (githubProxy == null) return trimmedUrl;
        String proxy = githubProxy.trim();
        if (proxy.isEmpty()) return trimmedUrl;
        if (trimmedUrl.startsWith(RAW_GITHUB_PREFIX)) {
            if (!proxy.endsWith("/")) {
                proxy = proxy + "/";
            }
            return proxy + trimmedUrl;
        }
        return trimmedUrl;
    }

    public static String decode(byte[] raw, KeyboxSource.Format format) {
        if (raw == null || raw.length == 0) {
            throw new IllegalArgumentException("Empty Keybox payload");
        }
        if (format == null) {
            format = KeyboxSource.Format.PLAIN_XML;
        }
        byte[] decodedBytes;
        switch (format) {
            case PLAIN_XML:
                decodedBytes = decodePlainOrSingleBase64(raw);
                break;
            case BASE64:
                decodedBytes = decodeBase64Stripped(raw);
                break;
            case HEX_THEN_BASE64:
                decodedBytes = decodeBase64Stripped(decodeHex(stripWhitespace(raw)));
                break;
            case TEN_BASE64_HEX_ROT13:
                byte[] current = raw;
                for (int i = 0; i < 10; i++) {
                    current = decodeBase64Stripped(current);
                }
                decodedBytes = rot13(decodeHex(stripWhitespace(current)));
                break;
            default:
                throw new IllegalArgumentException("Unsupported format: " + format);
        }
        String text = new String(decodedBytes, StandardCharsets.UTF_8);
        if (text.trim().isEmpty()) {
            throw new IllegalArgumentException("Decoded Keybox is empty");
        }
        return text;
    }

    private static byte[] decodePlainOrSingleBase64(byte[] raw) {
        String asText = new String(raw, StandardCharsets.UTF_8).trim();
        if (asText.isEmpty()) {
            throw new IllegalArgumentException("Empty Keybox payload");
        }
        if (asText.startsWith("<")) {
            return raw;
        }
        try {
            byte[] candidate = decodeBase64Stripped(raw);
            String candidateText = new String(candidate, StandardCharsets.UTF_8);
            if (candidateText.contains("<AndroidAttestation>")) {
                return candidate;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to returning raw text so XML validation reports the exact error.
        }
        return raw;
    }

    private static byte[] decodeBase64Stripped(byte[] input) {
        byte[] clean = stripWhitespace(input);
        if (clean.length == 0) {
            throw new IllegalArgumentException("Empty Base64 input");
        }
        return Base64.getDecoder().decode(clean);
    }

    static byte[] stripWhitespace(byte[] input) {
        byte[] out = new byte[input.length];
        int len = 0;
        for (int i = 0; i < input.length; i++) {
            byte b = input[i];
            if (b != ' ' && b != '\n' && b != '\r' && b != '\t') {
                out[len++] = b;
            }
        }
        byte[] trimmed = new byte[len];
        System.arraycopy(out, 0, trimmed, 0, len);
        return trimmed;
    }

    static byte[] decodeHex(byte[] hexBytes) {
        if ((hexBytes.length & 1) != 0) {
            throw new IllegalArgumentException("Odd-length hex payload");
        }
        byte[] out = new byte[hexBytes.length / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit((char) (hexBytes[i * 2] & 0xFF), 16);
            int lo = Character.digit((char) (hexBytes[i * 2 + 1] & 0xFF), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    static byte[] rot13(byte[] input) {
        byte[] out = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            int b = input[i] & 0xFF;
            if (b >= 'a' && b <= 'z') {
                out[i] = (byte) ('a' + (b - 'a' + 13) % 26);
            } else if (b >= 'A' && b <= 'Z') {
                out[i] = (byte) ('A' + (b - 'A' + 13) % 26);
            } else {
                out[i] = input[i];
            }
        }
        return out;
    }
}
