package com.setren.lineageenhance.keybox;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class KeyboxValidatorTest {
    private static final Date TEST_NOW = utcDate("2026-06-01");
    private static final Date VALID_FROM = utcDate("2025-01-01");
    private static final Date VALID_TO = utcDate("2030-01-01");
    private static final Date EXPIRED_TO = utcDate("2026-01-08");

    @Test
    public void parsesGoogleCrlJsonRevokedAndSuspendedOnly() {
        String crl = "{\n"
                + "  \"entries\": {\n"
                + "    \"001001\": { \"status\": \"REVOKED\", \"reason\": \"KEY_COMPROMISE\" },\n"
                + "    \"0xABCDEF\": { \"status\": \"SUSPENDED\" },\n"
                + "    \"9999\": { \"status\": \"UNREVOKED\" },\n"
                + "    \"0000\": { \"status\": \"REVOKED\" }\n"
                + "  }\n"
                + "}";
        Set<String> revoked = KeyboxValidator.parseRevokedSerials(crl);
        assertTrue(revoked.contains("1001"));
        assertTrue(revoked.contains("abcdef"));
        assertTrue(revoked.contains("0"));
        assertFalse(revoked.contains("9999"));
        assertEquals(3, revoked.size());
    }

    @Test
    public void acceptsValidGoogleStyleChainAndRejectsRevokedExpiredTampered() throws Exception {
        KeyPair rootKp = genEcKeyPair();
        KeyPair leafKp = genEcKeyPair();

        // Root with Google hardware serialNumber DN marker
        byte[] rootDer = buildCert(
                BigInteger.valueOf(0x10L),
                "f92009e853b6b045",
                "f92009e853b6b045",
                VALID_FROM, VALID_TO,
                rootKp.getPublic(), rootKp.getPrivate(), true);
        byte[] leafDer = buildCert(
                BigInteger.valueOf(0x23c8095774L),
                "f92009e853b6b045",
                "LeafKey",
                VALID_FROM, VALID_TO,
                leafKp.getPublic(), rootKp.getPrivate(), false);

        String validXml = buildKeyboxXml("ecdsa", leafDer, rootDer);

        KeyboxValidator.Result ok = KeyboxValidator.validate(
                validXml, KeyboxValidator.Policy.strict(), null, TEST_NOW);
        assertTrue(ok.accepted);
        assertEquals(KeyboxValidator.TrustRoot.GOOGLE, ok.trustRoot);
        assertTrue(ok.hasEc);
        assertTrue(ok.chainSignatureValid);

        // CRL revocation check
        Set<String> revoked = KeyboxValidator.parseRevokedSerials(
                "{\"entries\":{\"23c8095774\":{\"status\":\"REVOKED\"}}}");
        KeyboxValidator.Result revRes = KeyboxValidator.validate(
                validXml, KeyboxValidator.Policy.strict(), revoked, TEST_NOW);
        assertFalse(revRes.accepted);
        assertTrue(revRes.revoked);

        // Expired intermediate/leaf rejection
        byte[] expiredLeaf = buildCert(
                BigInteger.valueOf(0x99L),
                "f92009e853b6b045",
                "ExpiredLeaf",
                VALID_FROM, EXPIRED_TO,
                leafKp.getPublic(), rootKp.getPrivate(), false);
        KeyboxValidator.Result expRes = KeyboxValidator.validate(
                buildKeyboxXml("ecdsa", expiredLeaf, rootDer),
                KeyboxValidator.Policy.strict(), null, TEST_NOW);
        assertFalse(expRes.accepted);
        assertTrue(expRes.expired);

        // Broken signature rejection (signed by wrong key)
        byte[] wrongSigLeaf = buildCert(
                BigInteger.valueOf(0x98L),
                "f92009e853b6b045",
                "WrongSigLeaf",
                VALID_FROM, VALID_TO,
                leafKp.getPublic(), leafKp.getPrivate(), false);
        KeyboxValidator.Result sigRes = KeyboxValidator.validate(
                buildKeyboxXml("ecdsa", wrongSigLeaf, rootDer),
                KeyboxValidator.Policy.strict(), null, TEST_NOW);
        assertFalse(sigRes.accepted);
        assertFalse(sigRes.chainSignatureValid);
    }

    @Test
    public void rejectsAospRootByDefaultUnlessAllowed() throws Exception {
        KeyPair rootKp = genEcKeyPair();
        KeyPair leafKp = genEcKeyPair();
        byte[] aospRoot = buildCert(
                BigInteger.valueOf(0xa205L),
                "Android Keystore Software Attestation Root",
                "Android Keystore Software Attestation Root",
                VALID_FROM, VALID_TO,
                rootKp.getPublic(), rootKp.getPrivate(), false);
        byte[] leaf = buildCert(
                BigInteger.valueOf(0x2001L),
                "Android Keystore Software Attestation Root",
                "DuckDetector",
                VALID_FROM, VALID_TO,
                leafKp.getPublic(), rootKp.getPrivate(), false);

        String xml = buildKeyboxXml("ecdsa", leaf, aospRoot);
        KeyboxValidator.Result strictRes = KeyboxValidator.validate(
                xml, KeyboxValidator.Policy.strict(), null, TEST_NOW);
        assertFalse(strictRes.accepted);
        assertEquals(KeyboxValidator.TrustRoot.AOSP, strictRes.trustRoot);

        KeyboxValidator.Result permissiveRes = KeyboxValidator.validate(
                xml, new KeyboxValidator.Policy(true, false, false), null, TEST_NOW);
        assertTrue(permissiveRes.accepted);
    }

    @Test
    public void handlesUtf8BomCrlfAndIndentedPem() throws Exception {
        KeyPair rootKp = genEcKeyPair();
        KeyPair leafKp = genEcKeyPair();

        byte[] rootDer = buildCert(
                BigInteger.valueOf(0x11L),
                "f92009e853b6b045",
                "f92009e853b6b045",
                VALID_FROM, VALID_TO,
                rootKp.getPublic(), rootKp.getPrivate(), true);
        byte[] leafDer = buildCert(
                BigInteger.valueOf(0x22L),
                "f92009e853b6b045",
                "IndentedLeaf",
                VALID_FROM, VALID_TO,
                leafKp.getPublic(), rootKp.getPrivate(), false);

        String indentedLeafPem = "\n        " + toPem(leafDer).replace("\n", "\n        ") + "\n      ";
        String indentedRootPem = "\n        " + toPem(rootDer).replace("\n", "\n        ") + "\n      ";
        String xml = "\uFEFF" + ("<?xml version=\"1.0\"?>\n"
                + "<AndroidAttestation>\n"
                + "  <NumberOfKeyboxes>1</NumberOfKeyboxes>\n"
                + "  <Keybox DeviceID=\"test\">\n"
                + "    <Key algorithm=\"ecdsa\">\n"
                + "      <PrivateKey format=\"pem\">-----BEGIN EC PRIVATE KEY-----\nTEST\n-----END EC PRIVATE KEY-----</PrivateKey>\n"
                + "      <CertificateChain>\n"
                + "        <NumberOfCertificates>2</NumberOfCertificates>\n"
                + "        <Certificate format=\"pem\">" + indentedLeafPem + "</Certificate>\n"
                + "        <Certificate format=\"pem\">" + indentedRootPem + "</Certificate>\n"
                + "      </CertificateChain>\n"
                + "    </Key>\n"
                + "  </Keybox>\n"
                + "</AndroidAttestation>").replace("\n", "\r\n");

        KeyboxValidator.Result res = KeyboxValidator.validate(
                xml, KeyboxValidator.Policy.strict(), null, TEST_NOW);
        assertTrue(res.accepted);
        assertEquals(KeyboxValidator.TrustRoot.GOOGLE, res.trustRoot);
        assertTrue(res.chainSignatureValid);
    }

    private static KeyPair genEcKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    private static String buildKeyboxXml(String alg, byte[] leafDer, byte[] rootDer) {
        return "<?xml version=\"1.0\"?>\n"
                + "<AndroidAttestation>\n"
                + "  <NumberOfKeyboxes>1</NumberOfKeyboxes>\n"
                + "  <Keybox DeviceID=\"test\">\n"
                + "    <Key algorithm=\"" + alg + "\">\n"
                + "      <PrivateKey format=\"pem\">-----BEGIN EC PRIVATE KEY-----\nTEST\n-----END EC PRIVATE KEY-----</PrivateKey>\n"
                + "      <CertificateChain>\n"
                + "        <NumberOfCertificates>2</NumberOfCertificates>\n"
                + "        <Certificate format=\"pem\">" + toPem(leafDer) + "</Certificate>\n"
                + "        <Certificate format=\"pem\">" + toPem(rootDer) + "</Certificate>\n"
                + "      </CertificateChain>\n"
                + "    </Key>\n"
                + "  </Keybox>\n"
                + "</AndroidAttestation>";
    }

    private static String toPem(byte[] der) {
        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                + "\n-----END CERTIFICATE-----";
    }

    private static Date utcDate(String ymd) {
        try {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
            return sdf.parse(ymd);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // Minimal X.509 v3 DER certificate builder (ECDSA-with-SHA256) for unit tests.
    private static byte[] buildCert(BigInteger serial, String issuerName, String subjectName,
                                    Date notBefore, Date notAfter, PublicKey subjectPub,
                                    PrivateKey signingPriv, boolean serialAttr) throws Exception {
        byte[] sigAlgId = derSeq(derOid(new int[]{1, 2, 840, 10045, 4, 3, 2})); // ecdsa-with-SHA256
        byte[] version = derTagExplicit(0, derInt(BigInteger.valueOf(2)));
        byte[] serialDer = derInt(serial);
        byte[] issuerDer = derName(issuerName, serialAttr);
        byte[] subjectDer = derName(subjectName, serialAttr);
        byte[] validityDer = derSeq(derUtcTime(notBefore), derUtcTime(notAfter));
        byte[] spkiDer = subjectPub.getEncoded();

        byte[] tbs = derSeq(version, serialDer, sigAlgId, issuerDer, validityDer, subjectDer, spkiDer);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(signingPriv);
        sig.update(tbs);
        byte[] sigBytes = sig.sign();

        return derSeq(tbs, sigAlgId, derBitString(sigBytes));
    }

    private static byte[] derName(String value, boolean useSerialNumberOid) {
        int[] oid = useSerialNumberOid ? new int[]{2, 5, 4, 5} : new int[]{2, 5, 4, 3};
        int strTag = useSerialNumberOid ? 0x13 : 0x0C; // PrintableString vs UTF8String
        byte[] attrVal = derTlv(strTag, value.getBytes(StandardCharsets.UTF_8));
        byte[] atv = derSeq(derOid(oid), attrVal);
        byte[] rdn = derTlv(0x31, atv);
        return derSeq(rdn);
    }

    private static byte[] derUtcTime(Date date) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTlv(0x17, sdf.format(date).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] derInt(BigInteger value) {
        return derTlv(0x02, value.toByteArray());
    }

    private static byte[] derBitString(byte[] content) {
        byte[] buf = new byte[content.length + 1];
        buf[0] = 0;
        System.arraycopy(content, 0, buf, 1, content.length);
        return derTlv(0x03, buf);
    }

    private static byte[] derTagExplicit(int tagNo, byte[] inner) {
        return derTlv(0xA0 | tagNo, inner);
    }

    private static byte[] derSeq(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < parts.length; i++) {
            out.write(parts[i], 0, parts[i].length);
        }
        return derTlv(0x30, out.toByteArray());
    }

    private static byte[] derOid(int[] arcs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int val = arcs[i];
            if (val == 0) {
                out.write(0);
                continue;
            }
            byte[] tmp = new byte[5];
            int idx = 0;
            while (val > 0) {
                tmp[idx++] = (byte) (val & 0x7F);
                val >>>= 7;
            }
            for (int j = idx - 1; j >= 0; j--) {
                out.write(j == 0 ? tmp[j] : (tmp[j] | 0x80));
            }
        }
        return derTlv(0x06, out.toByteArray());
    }

    private static byte[] derTlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else {
            int numBytes = 0;
            int tmp = len;
            while (tmp > 0) {
                numBytes++;
                tmp >>>= 8;
            }
            out.write(0x80 | numBytes);
            for (int i = numBytes - 1; i >= 0; i--) {
                out.write((len >>> (8 * i)) & 0xFF);
            }
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
}
