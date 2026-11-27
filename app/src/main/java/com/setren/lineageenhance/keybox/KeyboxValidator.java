package com.setren.lineageenhance.keybox;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

/** Validates Keybox XML structure, X.509 certificate chains, validity, root trust, and Google CRL status. */
public final class KeyboxValidator {
    public enum TrustRoot {
        GOOGLE,
        AOSP,
        UNKNOWN
    }

    private static final Set<String> GOOGLE_ROOT_FINGERPRINTS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList(
                    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
                    "f22699252d6a6c30a0ef12a6b6b59df6e85cf96f7b9a24b3f74d9224b0498df8",
                    "d9f6f8a0d54328e98967c22575031e592174a87545660390f67948790f0a4f96",
                    "1c738f11e52e4f1e18cf820a65a44d773896e4df603e39cb0c1b4c3a440d4b76"
            ))
    );

    private static final String AOSP_ROOT_FINGERPRINT =
            "d5100c7942ef2e8310dc30ef82729680cf48d690735c3f68179a33c7c370f286";

    private KeyboxValidator() {}

    public static final class Policy {
        public final boolean allowAospRoot;
        public final boolean allowUnknownRoot;
        public final boolean checkCrl;

        public Policy(boolean allowAospRoot, boolean allowUnknownRoot, boolean checkCrl) {
            this.allowAospRoot = allowAospRoot;
            this.allowUnknownRoot = allowUnknownRoot;
            this.checkCrl = checkCrl;
        }

        public static Policy strict() {
            return new Policy(false, false, true);
        }
    }

    public static final class Result {
        public final boolean accepted;
        public final TrustRoot trustRoot;
        public final boolean hasEc;
        public final boolean hasRsa;
        public final int certCount;
        public final boolean chainSignatureValid;
        public final boolean expired;
        public final boolean notYetValid;
        public final boolean revoked;
        public final long earliestNotAfterMs;
        public final String rootFingerprint;
        public final String summary;
        public final String rejectReason;

        Result(boolean accepted, TrustRoot trustRoot, boolean hasEc, boolean hasRsa,
               int certCount, boolean chainSignatureValid, boolean expired, boolean notYetValid,
               boolean revoked, long earliestNotAfterMs, String rootFingerprint,
               String summary, String rejectReason) {
            this.accepted = accepted;
            this.trustRoot = trustRoot;
            this.hasEc = hasEc;
            this.hasRsa = hasRsa;
            this.certCount = certCount;
            this.chainSignatureValid = chainSignatureValid;
            this.expired = expired;
            this.notYetValid = notYetValid;
            this.revoked = revoked;
            this.earliestNotAfterMs = earliestNotAfterMs;
            this.rootFingerprint = rootFingerprint;
            this.summary = summary;
            this.rejectReason = rejectReason;
        }
    }

    public static Result validate(String xml, Policy policy, Set<String> revokedSerials) {
        return validate(xml, policy, revokedSerials, new Date());
    }

    public static Result validate(String xml, Policy policy, Set<String> revokedSerials, Date now) {
        if (policy == null) {
            policy = Policy.strict();
        }
        if (now == null) {
            now = new Date();
        }
        if (xml == null || xml.trim().isEmpty()) {
            return rejected("Keybox 内容为空");
        }

        Document doc;
        try {
            doc = parseXmlSafely(xml);
        } catch (Exception e) {
            return rejected("XML 解析失败: " + safeMessage(e));
        }

        Element rootEl = doc.getDocumentElement();
        if (rootEl == null || !"AndroidAttestation".equals(rootEl.getTagName())) {
            return rejected("缺少 <AndroidAttestation> 根节点");
        }

        NodeList keyNodes = rootEl.getElementsByTagName("Key");
        if (keyNodes.getLength() == 0) {
            return rejected("Keybox 中没有任何 <Key> 节点");
        }

        boolean hasEc = false;
        boolean hasRsa = false;
        boolean chainSignatureValid = true;
        boolean expired = false;
        boolean notYetValid = false;
        boolean revoked = false;
        int totalCerts = 0;
        long earliestNotAfterMs = Long.MAX_VALUE;
        TrustRoot overallTrust = null;
        String overallRootFp = "";

        CertificateFactory certFactory;
        try {
            certFactory = CertificateFactory.getInstance("X.509");
        } catch (Exception e) {
            return rejected("无法初始化 X.509 证书解析器: " + safeMessage(e));
        }

        int parsedKeyCount = 0;
        for (int i = 0; i < keyNodes.getLength(); i++) {
            Node node = keyNodes.item(i);
            if (!(node instanceof Element)) continue;
            Element keyEl = (Element) node;
            String alg = keyEl.getAttribute("algorithm").toLowerCase(Locale.US);
            if (alg.contains("ec")) hasEc = true;
            if (alg.contains("rsa")) hasRsa = true;

            String privKey = firstChildText(keyEl, "PrivateKey");
            if (privKey.trim().isEmpty()) {
                return rejected("存在空的 <PrivateKey> 节点");
            }

            Element chainEl = firstChildElement(keyEl, "CertificateChain");
            if (chainEl == null) {
                return rejected("<Key> 缺少 <CertificateChain>");
            }

            List<X509Certificate> chain = new ArrayList<X509Certificate>();
            NodeList certNodes = chainEl.getElementsByTagName("Certificate");
            for (int c = 0; c < certNodes.getLength(); c++) {
                Node certNode = certNodes.item(c);
                if (!(certNode instanceof Element)) continue;
                String pem = certNode.getTextContent();
                if (pem == null || pem.trim().isEmpty()) continue;
                try {
                    byte[] pemBytes = normalizePem(pem).getBytes(StandardCharsets.UTF_8);
                    X509Certificate cert = (X509Certificate) certFactory.generateCertificate(
                            new ByteArrayInputStream(pemBytes));
                    chain.add(cert);
                } catch (Exception e) {
                    return rejected("X.509 证书解析失败: " + safeMessage(e));
                }
            }

            if (chain.isEmpty()) {
                return rejected("证书链为空");
            }
            parsedKeyCount++;
            totalCerts += chain.size();

            for (int c = 0; c < chain.size(); c++) {
                X509Certificate cert = chain.get(c);
                try {
                    cert.checkValidity(now);
                } catch (CertificateExpiredException e) {
                    expired = true;
                } catch (CertificateNotYetValidException e) {
                    notYetValid = true;
                }
                if (cert.getNotAfter() != null && cert.getNotAfter().getTime() < earliestNotAfterMs) {
                    earliestNotAfterMs = cert.getNotAfter().getTime();
                }

                if (revokedSerials != null && !revokedSerials.isEmpty()) {
                    String serialHex = normalizeSerial(cert.getSerialNumber());
                    if (revokedSerials.contains(serialHex)) {
                        revoked = true;
                    }
                }

                try {
                    if (c + 1 < chain.size()) {
                        cert.verify(chain.get(c + 1).getPublicKey());
                    } else {
                        cert.verify(cert.getPublicKey());
                    }
                } catch (Exception e) {
                    chainSignatureValid = false;
                }
            }

            X509Certificate rootCert = chain.get(chain.size() - 1);
            String fp = sha256Hex(rootCert);
            TrustRoot rootClass = classifyRoot(rootCert, fp);
            if (overallTrust == null) {
                overallTrust = rootClass;
                overallRootFp = fp;
            } else if (overallTrust != rootClass) {
                if (rootClass == TrustRoot.UNKNOWN || overallTrust == TrustRoot.UNKNOWN) {
                    overallTrust = TrustRoot.UNKNOWN;
                } else if (rootClass == TrustRoot.AOSP || overallTrust == TrustRoot.AOSP) {
                    overallTrust = TrustRoot.AOSP;
                }
            }
        }

        if (parsedKeyCount == 0 || overallTrust == null) {
            return rejected("未找到有效的密钥和证书链");
        }

        String rejectReason = "";
        if (!chainSignatureValid) {
            rejectReason = "证书链签名校验失败";
        } else if (expired) {
            rejectReason = "证书链中存在已过期证书";
        } else if (notYetValid) {
            rejectReason = "证书尚未到生效时间";
        } else if (revoked) {
            rejectReason = "证书序列号已被 Google CRL 吊销";
        } else if (overallTrust == TrustRoot.AOSP && !policy.allowAospRoot) {
            rejectReason = "检测到 AOSP 测试根证书（非 Google 硬件根）";
        } else if (overallTrust == TrustRoot.UNKNOWN && !policy.allowUnknownRoot) {
            rejectReason = "未知根证书（非 Google 硬件根）";
        }

        boolean accepted = rejectReason.isEmpty();
        String algLabel = (hasEc && hasRsa) ? "EC+RSA" : (hasEc ? "EC" : (hasRsa ? "RSA" : "未知算法"));
        String expiryText = earliestNotAfterMs == Long.MAX_VALUE ? "未知" : formatDateUtc(earliestNotAfterMs);
        String rootLabel = rootLabel(overallTrust);
        String summary = rootLabel + " | " + algLabel + " | " + totalCerts + " 张证书 | 最早到期 " + expiryText;
        if (!accepted) {
            summary = summary + " | 未通过: " + rejectReason;
        }

        return new Result(
                accepted,
                overallTrust,
                hasEc,
                hasRsa,
                totalCerts,
                chainSignatureValid,
                expired,
                notYetValid,
                revoked,
                earliestNotAfterMs,
                overallRootFp,
                summary,
                rejectReason
        );
    }

    /** Parses Google's `/attestation/status` JSON and returns revoked/suspended normalized hex serials. */
    public static Set<String> parseRevokedSerials(String json) {
        Set<String> revoked = new HashSet<String>();
        if (json == null || json.trim().isEmpty()) {
            return revoked;
        }
        int entriesKey = findJsonKey(json, 0, "entries");
        if (entriesKey < 0) {
            return revoked;
        }
        int colon = skipWs(json, entriesKey);
        if (colon >= json.length() || json.charAt(colon) != ':') {
            return revoked;
        }
        int objStart = skipWs(json, colon + 1);
        if (objStart >= json.length() || json.charAt(objStart) != '{') {
            return revoked;
        }

        int pos = objStart + 1;
        int len = json.length();
        while (pos < len) {
            pos = skipWs(json, pos);
            if (pos >= len) break;
            char ch = json.charAt(pos);
            if (ch == '}') break;
            if (ch == ',') {
                pos++;
                continue;
            }
            if (ch != '"') {
                pos++;
                continue;
            }
            int[] keyBounds = readJsonString(json, pos);
            if (keyBounds == null) break;
            String serial = json.substring(pos + 1, keyBounds[0]);
            pos = skipWs(json, keyBounds[1]);
            if (pos >= len || json.charAt(pos) != ':') break;
            pos = skipWs(json, pos + 1);
            if (pos >= len) break;

            int valueEnd;
            if (json.charAt(pos) == '{') {
                valueEnd = skipBalanced(json, pos, '{', '}');
                if (valueEnd < 0) break;
                String entryBody = json.substring(pos, valueEnd);
                String status = extractStatusField(entryBody);
                if ("REVOKED".equalsIgnoreCase(status) || "SUSPENDED".equalsIgnoreCase(status)) {
                    String norm = normalizeSerialString(serial);
                    if (!norm.isEmpty()) {
                        revoked.add(norm);
                    }
                }
            } else {
                valueEnd = skipJsonValue(json, pos);
                if (valueEnd < 0) break;
            }
            pos = valueEnd;
        }
        return revoked;
    }

    static String normalizeSerial(BigInteger serial) {
        if (serial == null) return "";
        return normalizeSerialString(serial.toString(16));
    }

    static String normalizeSerialString(String hex) {
        if (hex == null) return "";
        String s = hex.trim().toLowerCase(Locale.US);
        if (s.startsWith("0x")) {
            s = s.substring(2);
        }
        int idx = 0;
        while (idx < s.length() - 1 && s.charAt(idx) == '0') {
            idx++;
        }
        return s.substring(idx);
    }

    private static TrustRoot classifyRoot(X509Certificate rootCert, String fp) {
        if (GOOGLE_ROOT_FINGERPRINTS.contains(fp)) {
            return TrustRoot.GOOGLE;
        }
        if (AOSP_ROOT_FINGERPRINT.equals(fp)) {
            return TrustRoot.AOSP;
        }
        String subject = "";
        String subjectDer = "";
        if (rootCert.getSubjectX500Principal() != null) {
            subject = rootCert.getSubjectX500Principal().getName();
            byte[] encoded = rootCert.getSubjectX500Principal().getEncoded();
            if (encoded != null) {
                subjectDer = new String(encoded, StandardCharsets.ISO_8859_1);
            }
        }
        String combined = (subject + " " + subjectDer).toLowerCase(Locale.US);
        if (combined.contains("software attestation")) {
            return TrustRoot.AOSP;
        }
        if (combined.contains("f92009e853b6b045") || combined.contains("e8fa196314d2fa18")) {
            return TrustRoot.GOOGLE;
        }
        return TrustRoot.UNKNOWN;
    }

    private static String rootLabel(TrustRoot trustRoot) {
        switch (trustRoot) {
            case GOOGLE:
                return "Google 硬件根";
            case AOSP:
                return "AOSP 软证书根";
            default:
                return "未知根证书";
        }
    }

    private static String formatDateUtc(long epochMs) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date(epochMs));
    }

    private static String sha256Hex(X509Certificate cert) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (int i = 0; i < digest.length; i++) {
                sb.append(String.format(Locale.US, "%02x", digest[i] & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static String normalizePem(String pem) {
        String[] lines = pem.split("\\r?\\n");
        StringBuilder sb = new StringBuilder();
        boolean hasHeader = false;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty()) continue;
            if (line.contains("BEGIN CERTIFICATE")) {
                hasHeader = true;
            }
            sb.append(line).append('\n');
        }
        String normalized = sb.toString();
        if (hasHeader) {
            return normalized;
        }
        return "-----BEGIN CERTIFICATE-----\n" + normalized + "-----END CERTIFICATE-----\n";
    }

    private static Document parseXmlSafely(String xml) throws Exception {
        String cleanXml = xml.trim();
        if (cleanXml.startsWith("\uFEFF")) {
            cleanXml = cleanXml.substring(1).trim();
        }
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        setFeatureQuietly(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
        setFeatureQuietly(factory, "http://xml.org/sax/features/external-general-entities", false);
        setFeatureQuietly(factory, "http://xml.org/sax/features/external-parameter-entities", false);
        setFeatureQuietly(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        try {
            factory.setXIncludeAware(false);
        } catch (UnsupportedOperationException ignored) {
            // Android's Harmony DocumentBuilderFactoryImpl throws UnsupportedOperationException here.
        }
        try {
            factory.setExpandEntityReferences(false);
        } catch (UnsupportedOperationException ignored) {
            // Ignore on Android parsers that do not support entity reference toggling.
        }
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(cleanXml)));
    }

    private static void setFeatureQuietly(DocumentBuilderFactory factory, String name, boolean value) {
        try {
            factory.setFeature(name, value);
        } catch (Exception ignored) {
            // Some Android XML parsers reject optional desktop Xerces flags.
        }
    }

    private static Element firstChildElement(Element parent, String tag) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child instanceof Element && tag.equals(((Element) child).getTagName())) {
                return (Element) child;
            }
        }
        return null;
    }

    private static String firstChildText(Element parent, String tag) {
        Element child = firstChildElement(parent, tag);
        return child == null || child.getTextContent() == null ? "" : child.getTextContent();
    }

    private static Result rejected(String reason) {
        return new Result(false, TrustRoot.UNKNOWN, false, false, 0, false, false, false, false,
                Long.MAX_VALUE, "", "未通过: " + reason, reason);
    }

    private static String safeMessage(Exception e) {
        String msg = e.getMessage();
        return msg == null || msg.trim().isEmpty() ? e.getClass().getSimpleName() : msg.trim();
    }

    private static int findJsonKey(String json, int from, String targetKey) {
        int i = from;
        int len = json.length();
        while (i < len) {
            char c = json.charAt(i);
            if (c == '"') {
                int[] bounds = readJsonString(json, i);
                if (bounds == null) return -1;
                String content = json.substring(i + 1, bounds[0]);
                int after = skipWs(json, bounds[1]);
                if (after < len && json.charAt(after) == ':' && targetKey.equals(content)) {
                    return bounds[1];
                }
                i = bounds[1];
            } else {
                i++;
            }
        }
        return -1;
    }

    private static String extractStatusField(String entryBody) {
        int keyEnd = findJsonKey(entryBody, 0, "status");
        if (keyEnd < 0) return "";
        int colon = skipWs(entryBody, keyEnd);
        if (colon >= entryBody.length() || entryBody.charAt(colon) != ':') return "";
        int valStart = skipWs(entryBody, colon + 1);
        if (valStart >= entryBody.length() || entryBody.charAt(valStart) != '"') return "";
        int[] bounds = readJsonString(entryBody, valStart);
        if (bounds == null) return "";
        return entryBody.substring(valStart + 1, bounds[0]);
    }

    private static int skipWs(String s, int i) {
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c != ' ' && c != '\n' && c != '\r' && c != '\t') break;
            i++;
        }
        return i;
    }

    /** Returns {contentEndIndex, indexAfterClosingQuote} or null if unterminated. */
    private static int[] readJsonString(String s, int quoteStart) {
        int i = quoteStart + 1;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '\\') {
                i += 2;
            } else if (c == '"') {
                return new int[]{i, i + 1};
            } else {
                i++;
            }
        }
        return null;
    }

    private static int skipBalanced(String s, int start, char open, char close) {
        int depth = 0;
        int i = start;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '"') {
                int[] bounds = readJsonString(s, i);
                if (bounds == null) return -1;
                i = bounds[1];
                continue;
            }
            if (c == open) {
                depth++;
            } else if (c == close) {
                depth--;
                if (depth == 0) return i + 1;
            }
            i++;
        }
        return -1;
    }

    private static int skipJsonValue(String s, int start) {
        if (start >= s.length()) return -1;
        char c = s.charAt(start);
        if (c == '"') {
            int[] bounds = readJsonString(s, start);
            return bounds == null ? -1 : bounds[1];
        }
        if (c == '{') return skipBalanced(s, start, '{', '}');
        if (c == '[') return skipBalanced(s, start, '[', ']');
        int i = start;
        while (i < s.length()) {
            char ch = s.charAt(i);
            if (ch == ',' || ch == '}' || ch == ']') return i;
            i++;
        }
        return i;
    }
}
