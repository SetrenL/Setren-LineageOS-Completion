package com.setren.lineageenhance.keybox;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/** Generates a local 3-level self-signed EC (P-256) + RSA (2048) Keybox XML. */
public final class KeyboxGenerator {
    private static final long ONE_DAY_MS = 24L * 60L * 60L * 1000L;
    private static final long TEN_YEARS_MS = 3650L * ONE_DAY_MS;
    private static final int[] OID_SHA256_WITH_RSA = new int[]{1, 2, 840, 113549, 1, 1, 11};
    private static final int[] OID_COMMON_NAME = new int[]{2, 5, 4, 3};
    private static final int[] OID_KEY_USAGE = new int[]{2, 5, 29, 15};
    private static final int[] OID_BASIC_CONSTRAINTS = new int[]{2, 5, 29, 19};
    private static final int[] OID_PRIME256V1 = new int[]{1, 2, 840, 10045, 3, 1, 7};

    private KeyboxGenerator() {}

    public static String generate() throws Exception {
        return generate(new Date());
    }

    public static String generate(Date now) throws Exception {
        if (now == null) {
            now = new Date();
        }
        Date notBefore = new Date(now.getTime() - ONE_DAY_MS);
        Date notAfter = new Date(now.getTime() + TEN_YEARS_MS);
        SecureRandom rng = new SecureRandom();

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, rng);

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"), rng);

        KeyPair rootKp = rsaGen.generateKeyPair();
        KeyPair interKp = rsaGen.generateKeyPair();
        KeyPair ecLeafKp = ecGen.generateKeyPair();
        KeyPair rsaLeafKp = rsaGen.generateKeyPair();

        String rootCn = "LineageEnhance Local Root CA";
        String interCn = "LineageEnhance Local Attestation Intermediate";
        String ecCn = "LineageEnhance Local EC Key";
        String rsaCn = "LineageEnhance Local RSA Key";

        byte[] rootDer = buildRsaSignedCert(
                randomSerial(rng), rootCn, rootCn, notBefore, notAfter,
                rootKp.getPublic(), rootKp.getPrivate(), true);
        byte[] interDer = buildRsaSignedCert(
                randomSerial(rng), rootCn, interCn, notBefore, notAfter,
                interKp.getPublic(), rootKp.getPrivate(), true);
        byte[] ecLeafDer = buildRsaSignedCert(
                randomSerial(rng), interCn, ecCn, notBefore, notAfter,
                ecLeafKp.getPublic(), interKp.getPrivate(), false);
        byte[] rsaLeafDer = buildRsaSignedCert(
                randomSerial(rng), interCn, rsaCn, notBefore, notAfter,
                rsaLeafKp.getPublic(), interKp.getPrivate(), false);

        String interPem = toPem("CERTIFICATE", interDer);
        String rootPem = toPem("CERTIFICATE", rootDer);

        String ecPrivPem = toPem("EC PRIVATE KEY", encodeEcSec1(
                (ECPrivateKey) ecLeafKp.getPrivate(), (ECPublicKey) ecLeafKp.getPublic()));
        String rsaPrivPem = toPem("RSA PRIVATE KEY", encodeRsaPkcs1(
                (RSAPrivateCrtKey) rsaLeafKp.getPrivate()));

        return "<?xml version=\"1.0\"?>\n"
                + "<AndroidAttestation>\n"
                + "  <NumberOfKeyboxes>1</NumberOfKeyboxes>\n"
                + "  <Keybox DeviceID=\"LineageEnhance-Local\">\n"
                + "    <Key algorithm=\"ecdsa\">\n"
                + "      <PrivateKey format=\"pem\">\n"
                + ecPrivPem + "\n"
                + "      </PrivateKey>\n"
                + "      <CertificateChain>\n"
                + "        <NumberOfCertificates>3</NumberOfCertificates>\n"
                + "        <Certificate format=\"pem\">\n"
                + toPem("CERTIFICATE", ecLeafDer) + "\n"
                + "        </Certificate>\n"
                + "        <Certificate format=\"pem\">\n"
                + interPem + "\n"
                + "        </Certificate>\n"
                + "        <Certificate format=\"pem\">\n"
                + rootPem + "\n"
                + "        </Certificate>\n"
                + "      </CertificateChain>\n"
                + "    </Key>\n"
                + "    <Key algorithm=\"rsa\">\n"
                + "      <PrivateKey format=\"pem\">\n"
                + rsaPrivPem + "\n"
                + "      </PrivateKey>\n"
                + "      <CertificateChain>\n"
                + "        <NumberOfCertificates>3</NumberOfCertificates>\n"
                + "        <Certificate format=\"pem\">\n"
                + toPem("CERTIFICATE", rsaLeafDer) + "\n"
                + "        </Certificate>\n"
                + "        <Certificate format=\"pem\">\n"
                + interPem + "\n"
                + "        </Certificate>\n"
                + "        <Certificate format=\"pem\">\n"
                + rootPem + "\n"
                + "        </Certificate>\n"
                + "      </CertificateChain>\n"
                + "    </Key>\n"
                + "  </Keybox>\n"
                + "</AndroidAttestation>\n";
    }

    private static byte[] encodeRsaPkcs1(RSAPrivateCrtKey key) {
        return derSeq(
                derInt(BigInteger.ZERO),
                derInt(key.getModulus()),
                derInt(key.getPublicExponent()),
                derInt(key.getPrivateExponent()),
                derInt(key.getPrimeP()),
                derInt(key.getPrimeQ()),
                derInt(key.getPrimeExponentP()),
                derInt(key.getPrimeExponentQ()),
                derInt(key.getCrtCoefficient())
        );
    }

    private static byte[] encodeEcSec1(ECPrivateKey priv, ECPublicKey pub) {
        byte[] sBytes = toFixedUnsignedBytes(priv.getS(), 32);
        ECPoint w = pub.getW();
        byte[] xBytes = toFixedUnsignedBytes(w.getAffineX(), 32);
        byte[] yBytes = toFixedUnsignedBytes(w.getAffineY(), 32);
        byte[] pubPoint = new byte[65];
        pubPoint[0] = 0x04;
        System.arraycopy(xBytes, 0, pubPoint, 1, 32);
        System.arraycopy(yBytes, 0, pubPoint, 33, 32);

        return derSeq(
                derInt(BigInteger.ONE),
                derOctetString(sBytes),
                derTagExplicit(0, derOid(OID_PRIME256V1)),
                derTagExplicit(1, derBitString(pubPoint))
        );
    }

    private static byte[] toFixedUnsignedBytes(BigInteger value, int len) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[len];
        if (raw.length == len) {
            return raw;
        }
        if (raw.length > len) {
            System.arraycopy(raw, raw.length - len, out, 0, len);
        } else {
            System.arraycopy(raw, 0, out, len - raw.length, raw.length);
        }
        return out;
    }

    private static BigInteger randomSerial(SecureRandom rng) {
        byte[] buf = new byte[8];
        rng.nextBytes(buf);
        buf[0] = (byte) ((buf[0] & 0x7F) | 0x01); // positive non-zero 63-bit serial
        return new BigInteger(1, buf);
    }

    private static String toPem(String type, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----";
    }

    private static byte[] buildRsaSignedCert(
            BigInteger serial,
            String issuerCn,
            String subjectCn,
            Date notBefore,
            Date notAfter,
            PublicKey subjectPub,
            PrivateKey signingPriv,
            boolean includeCrlSign) throws Exception {
        byte[] sigAlgId = derSeq(derOid(OID_SHA256_WITH_RSA), new byte[]{0x05, 0x00});
        byte[] version = derTagExplicit(0, derInt(BigInteger.valueOf(2)));
        byte[] serialDer = derInt(serial);
        byte[] issuerDer = derName(issuerCn);
        byte[] validityDer = derSeq(derTime(notBefore), derTime(notAfter));
        byte[] subjectDer = derName(subjectCn);
        byte[] spkiDer = subjectPub.getEncoded();

        byte[] basicConstraints = derSeq(
                derOid(OID_BASIC_CONSTRAINTS),
                derBooleanTrue(),
                derOctetString(derSeq(derBooleanTrue()))
        );
        byte[] keyUsageBits = includeCrlSign
                ? new byte[]{0x03, 0x02, 0x01, 0x06}  // keyCertSign | cRLSign
                : new byte[]{0x03, 0x02, 0x02, 0x04}; // keyCertSign
        byte[] keyUsage = derSeq(
                derOid(OID_KEY_USAGE),
                derBooleanTrue(),
                derOctetString(keyUsageBits)
        );
        byte[] extensions = derTagExplicit(3, derSeq(basicConstraints, keyUsage));

        byte[] tbs = derSeq(version, serialDer, sigAlgId, issuerDer, validityDer, subjectDer, spkiDer, extensions);
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(signingPriv);
        sig.update(tbs);
        byte[] sigBytes = sig.sign();

        return derSeq(tbs, sigAlgId, derBitString(sigBytes));
    }

    private static byte[] derName(String cn) {
        byte[] attrVal = derTlv(0x0C, cn.getBytes(StandardCharsets.UTF_8));
        byte[] atv = derSeq(derOid(OID_COMMON_NAME), attrVal);
        return derSeq(derTlv(0x31, atv));
    }

    private static byte[] derTime(Date date) {
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"), Locale.US);
        cal.setTime(date);
        int year = cal.get(Calendar.YEAR);
        if (year >= 2050) {
            SimpleDateFormat gen = new SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US);
            gen.setTimeZone(TimeZone.getTimeZone("UTC"));
            return derTlv(0x18, gen.format(date).getBytes(StandardCharsets.US_ASCII));
        }
        SimpleDateFormat utc = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        utc.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTlv(0x17, utc.format(date).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] derBooleanTrue() {
        return new byte[]{0x01, 0x01, (byte) 0xFF};
    }

    private static byte[] derOctetString(byte[] content) {
        return derTlv(0x04, content);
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
