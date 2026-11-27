package com.setren.lineageenhance.keybox;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** Executes root-privileged file checks, reads, and atomic writes via su without /data/local/tmp. */
public class RootFileStore implements KeyboxTargetResolver.Probe {
    private static final long COMMAND_TIMEOUT_SECONDS = 15L;

    public boolean isRootAvailable() {
        try {
            ExecResult res = runSu("id -u", null);
            return res.exitCode == 0 && "0".equals(res.stdout.trim());
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    @Override
    public boolean pathExists(String path) {
        if (!isSafeProbePath(path)) return false;
        try {
            ExecResult res = runSu("[ -e '" + path + "' ]", null);
            return res.exitCode == 0;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    @Override
    public String readTextFile(String path) {
        if (!isSafeProbePath(path)) return null;
        try {
            ExecResult res = runSu("if [ -r '" + path + "' ]; then cat '" + path + "'; else exit 2; fi", null);
            return res.exitCode == 0 ? res.stdout : null;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return null;
        }
    }

    public boolean reloadOhMyKeymintIfPresent() {
        if (!pathExists("/data/adb/omk")) {
            return false;
        }
        try {
            ExecResult res = runSu("touch '/data/adb/omk/restart.keymint'", null);
            return res.exitCode == 0;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    public void writeKeyboxAtomically(String path, String xmlContent) throws IOException {
        if (!KeyboxTargetResolver.isSafeTargetPath(path)) {
            throw new IllegalArgumentException("不安全的目标路径: " + path);
        }
        if (xmlContent == null || xmlContent.trim().isEmpty()) {
            throw new IllegalArgumentException("Keybox 内容为空");
        }
        int lastSlash = path.lastIndexOf('/');
        String parent = lastSlash > 0 ? path.substring(0, lastSlash) : "/";
        String tmpPath = path + ".tmp";
        String bakPath = path + ".bak";

        String script = "set -e\n"
                + "mkdir -p '" + parent + "'\n"
                + "cat > '" + tmpPath + "'\n"
                + "if [ -f '" + path + "' ]; then\n"
                + "  cp -pf '" + path + "' '" + bakPath + "' 2>/dev/null || cp -f '" + path + "' '" + bakPath + "'\n"
                + "  chown \"$(stat -c '%u:%g' '" + path + "' 2>/dev/null)\" '" + tmpPath + "' 2>/dev/null || true\n"
                + "  chmod \"$(stat -c '%a' '" + path + "' 2>/dev/null)\" '" + tmpPath + "' 2>/dev/null || chmod 600 '" + tmpPath + "'\n"
                + "else\n"
                + "  chown \"$(stat -c '%u:%g' '" + parent + "' 2>/dev/null)\" '" + tmpPath + "' 2>/dev/null || true\n"
                + "  chmod 600 '" + tmpPath + "'\n"
                + "fi\n"
                + "mv -f '" + tmpPath + "' '" + path + "'\n"
                + "restorecon '" + path + "' 2>/dev/null || true\n";

        try {
            ExecResult res = runSu(script, xmlContent.getBytes(StandardCharsets.UTF_8));
            if (res.exitCode != 0) {
                String detail = res.stderr.trim().isEmpty() ? ("exit=" + res.exitCode) : res.stderr.trim();
                throw new IOException("写入 " + path + " 失败: " + detail);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("写入 " + path + " 被中断", e);
        }
    }

    private static boolean isSafeProbePath(String path) {
        if (path == null || path.trim().isEmpty() || !path.startsWith("/") || path.contains("..")) {
            return false;
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (Character.isWhitespace(c) || c == '\'' || c == '"' || c == '$' || c == '`'
                    || c == ';' || c == '&' || c == '|' || c == '<' || c == '>' || c == '(' || c == ')' || c == '\\') {
                return false;
            }
        }
        return true;
    }

    private ExecResult runSu(String command, byte[] stdinBytes) throws IOException, InterruptedException {
        Process process = new ProcessBuilder("su", "-c", command).start();
        if (stdinBytes != null) {
            OutputStream os = process.getOutputStream();
            os.write(stdinBytes);
            os.flush();
            os.close();
        } else {
            process.getOutputStream().close();
        }

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        Thread outReader = readStreamAsync(process.getInputStream(), outBuf);
        Thread errReader = readStreamAsync(process.getErrorStream(), errBuf);

        boolean finished = process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
            throw new IOException("su 命令执行超时");
        }
        outReader.join(2000L);
        errReader.join(2000L);
        return new ExecResult(
                process.exitValue(),
                new String(outBuf.toByteArray(), StandardCharsets.UTF_8),
                new String(errBuf.toByteArray(), StandardCharsets.UTF_8)
        );
    }

    private static Thread readStreamAsync(final InputStream is, final ByteArrayOutputStream out) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                byte[] buf = new byte[4096];
                int n;
                try {
                    while ((n = is.read(buf)) != -1) {
                        out.write(buf, 0, n);
                    }
                } catch (IOException ignored) {
                } finally {
                    try {
                        is.close();
                    } catch (IOException ignored) {
                    }
                }
            }
        }, "RootFileStore-IO");
        thread.start();
        return thread;
    }

    private static final class ExecResult {
        final int exitCode;
        final String stdout;
        final String stderr;

        ExecResult(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }
    }
}
