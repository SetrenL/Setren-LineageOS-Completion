package com.setren.lineageenhance.keybox;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class KeyboxDecoderTest {
    private static final String SAMPLE_XML =
            "<?xml version=\"1.0\"?><AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes></AndroidAttestation>";

    @Test
    public void decodesPlainAndSingleBase64Fallback() {
        assertEquals(SAMPLE_XML, KeyboxDecoder.decode(
                SAMPLE_XML.getBytes(StandardCharsets.UTF_8), KeyboxSource.Format.PLAIN_XML));

        byte[] b64 = Base64.getEncoder().encode(SAMPLE_XML.getBytes(StandardCharsets.UTF_8));
        assertEquals(SAMPLE_XML, KeyboxDecoder.decode(b64, KeyboxSource.Format.PLAIN_XML));
    }

    @Test
    public void decodesBase64WithWhitespace() {
        String encoded = Base64.getEncoder().encodeToString(SAMPLE_XML.getBytes(StandardCharsets.UTF_8));
        String withWs = "  " + encoded.substring(0, 12) + "\r\n " + encoded.substring(12) + " \n";
        assertEquals(SAMPLE_XML, KeyboxDecoder.decode(
                withWs.getBytes(StandardCharsets.UTF_8), KeyboxSource.Format.BASE64));
    }

    @Test
    public void decodesHexThenBase64() {
        byte[] b64 = Base64.getEncoder().encode(SAMPLE_XML.getBytes(StandardCharsets.UTF_8));
        String hex = toHex(b64);
        assertEquals(SAMPLE_XML, KeyboxDecoder.decode(
                hex.getBytes(StandardCharsets.UTF_8), KeyboxSource.Format.HEX_THEN_BASE64));
    }

    @Test
    public void decodesTenLayerBase64HexRot13() {
        byte[] rot = KeyboxDecoder.rot13(SAMPLE_XML.getBytes(StandardCharsets.UTF_8));
        byte[] current = toHex(rot).getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < 10; i++) {
            current = Base64.getEncoder().encode(current);
        }
        assertEquals(SAMPLE_XML, KeyboxDecoder.decode(
                current, KeyboxSource.Format.TEN_BASE64_HEX_ROT13));
    }

    @Test
    public void rejectsInvalidPayloads() {
        assertThrows(IllegalArgumentException.class,
                () -> KeyboxDecoder.decode(new byte[0], KeyboxSource.Format.BASE64));
        assertThrows(IllegalArgumentException.class,
                () -> KeyboxDecoder.decode("not-hex!".getBytes(StandardCharsets.UTF_8),
                        KeyboxSource.Format.HEX_THEN_BASE64));
        assertThrows(IllegalArgumentException.class,
                () -> KeyboxDecoder.decode("abc".getBytes(StandardCharsets.UTF_8),
                        KeyboxSource.Format.HEX_THEN_BASE64));
    }

    @Test
    public void appliesProxyOnlyToRawGithubUrls() {
        assertEquals(
                "https://gh-proxy.com/https://raw.githubusercontent.com/a/b/c",
                KeyboxDecoder.applyProxy("https://raw.githubusercontent.com/a/b/c", "https://gh-proxy.com"));
        assertEquals(
                "https://example.com/keybox.xml",
                KeyboxDecoder.applyProxy("https://example.com/keybox.xml", "https://gh-proxy.com/"));
        assertEquals(
                "https://raw.githubusercontent.com/a/b/c",
                KeyboxDecoder.applyProxy("https://raw.githubusercontent.com/a/b/c", ""));
    }

    @Test
    public void resolvesSourceOrder() {
        List<KeyboxSource> autoWithCustom = KeyboxSource.resolveCandidates(
                KeyboxSource.MODE_AUTO, "https://example.com/kb.xml");
        assertEquals(4, autoWithCustom.size());
        assertEquals(KeyboxSource.MODE_CUSTOM, autoWithCustom.get(0).getId());
        assertEquals("yurikey", autoWithCustom.get(1).getId());
        assertEquals("tricky_addon", autoWithCustom.get(2).getId());
        assertEquals("integritybox", autoWithCustom.get(3).getId());

        List<KeyboxSource> onlyAddon = KeyboxSource.resolveCandidates("tricky_addon", "https://ignored");
        assertEquals(1, onlyAddon.size());
        assertTrue(onlyAddon.get(0) == KeyboxSource.TRICKY_ADDON);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (int i = 0; i < bytes.length; i++) {
            sb.append(String.format("%02x", bytes[i] & 0xFF));
        }
        return sb.toString();
    }
}
