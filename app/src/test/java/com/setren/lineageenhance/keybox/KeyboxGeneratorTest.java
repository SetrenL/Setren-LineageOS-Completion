package com.setren.lineageenhance.keybox;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class KeyboxGeneratorTest {
    @Test
    public void generatesValidSelfSignedEcAndRsaChain() throws Exception {
        String xml = KeyboxGenerator.generate();
        assertTrue(xml.contains("-----BEGIN EC PRIVATE KEY-----"));
        assertTrue(xml.contains("-----BEGIN RSA PRIVATE KEY-----"));
        assertFalse(xml.contains("-----BEGIN PRIVATE KEY-----"));

        KeyboxValidator.Result permissive = KeyboxValidator.validate(
                xml, new KeyboxValidator.Policy(true, true, false), null);
        assertTrue(permissive.accepted);
        assertTrue(permissive.hasEc);
        assertTrue(permissive.hasRsa);
        assertTrue(permissive.chainSignatureValid);
        assertFalse(permissive.expired);
        assertFalse(permissive.notYetValid);
        assertEquals(6, permissive.certCount);
        assertEquals(KeyboxValidator.TrustRoot.UNKNOWN, permissive.trustRoot);

        KeyboxValidator.Result strict = KeyboxValidator.validate(
                xml, KeyboxValidator.Policy.strict(), null);
        assertFalse(strict.accepted);
        assertEquals(KeyboxValidator.TrustRoot.UNKNOWN, strict.trustRoot);
    }
}
