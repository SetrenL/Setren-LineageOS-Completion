package com.setren.lineageenhance.keybox;

import org.junit.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class KeyboxTargetResolverTest {
    @Test
    public void parsesOhMyKeymintConfigPaths() {
        String toml = "# comment\nkeybox = \"custom_kb.xml\" # inline comment\n";
        assertEquals("/data/misc/keystore/omk/custom_kb.xml",
                KeyboxTargetResolver.parseOmkKeyboxPath(toml, "/data/misc/keystore/omk"));

        String absToml = "keybox_path = '/data/adb/tricky_store/keybox.xml'\n";
        assertEquals("/data/adb/tricky_store/keybox.xml",
                KeyboxTargetResolver.parseOmkKeyboxPath(absToml, "/data/misc/keystore/omk"));

        assertNull(KeyboxTargetResolver.parseOmkKeyboxPath("# keybox = \"ignored.xml\"", "/data/misc/keystore/omk"));
    }

    @Test
    public void validatesSafeTargetPaths() {
        assertTrue(KeyboxTargetResolver.isSafeTargetPath("/data/adb/tricky_store/keybox.xml"));
        assertTrue(KeyboxTargetResolver.isSafeTargetPath("/data/misc/keystore/omk/keybox.xml"));

        assertFalse(KeyboxTargetResolver.isSafeTargetPath(""));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("relative/keybox.xml"));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("/data/adb/tricky_store/"));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("/data/adb/tricky_store/not_xml.txt"));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("/data/adb/../keybox.xml"));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("/data/adb/keybox.xml;rm -rf /"));
        assertFalse(KeyboxTargetResolver.isSafeTargetPath("/data/adb/keybox$(id).xml"));
    }

    @Test
    public void autoResolvesTrickyStoreAndOhMyKeymintTargets() {
        Map<String, String> files = new HashMap<String, String>();
        files.put(KeyboxTargetResolver.TRICKY_STORE_DIR, "");
        files.put(KeyboxTargetResolver.OMK_MISC_CONFIG, "keybox = \"my_keybox.xml\"\n");
        files.put(KeyboxTargetResolver.OMK_ADB_DIR, "");

        KeyboxTargetResolver.Probe probe = new KeyboxTargetResolver.Probe() {
            @Override
            public boolean pathExists(String path) {
                return files.containsKey(path);
            }

            @Override
            public String readTextFile(String path) {
                return files.get(path);
            }
        };

        List<String> resolved = KeyboxTargetResolver.resolveActiveTargets("", probe);
        assertEquals(Arrays.asList(
                "/data/adb/tricky_store/keybox.xml",
                "/data/misc/keystore/omk/my_keybox.xml"), resolved);

        List<String> custom = KeyboxTargetResolver.resolveActiveTargets(
                "/data/adb/tricky_store/keybox.xml,\n/data/adb/omk/keybox.xml\n/data/adb/tricky_store/keybox.xml",
                probe);
        assertEquals(Arrays.asList(
                "/data/adb/tricky_store/keybox.xml",
                "/data/adb/omk/keybox.xml"), custom);

        assertThrows(IllegalArgumentException.class,
                () -> KeyboxTargetResolver.resolveActiveTargets("invalid/path.xml", probe));
    }
}
