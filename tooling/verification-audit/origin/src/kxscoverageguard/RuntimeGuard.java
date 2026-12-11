package kxscoverageguard;

import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/** Development-only premain: reads raw resource bytes; does not load product classes. */
public final class RuntimeGuard {
    private RuntimeGuard() {}

    public static void premain(String options, Instrumentation instrumentation)
            throws IOException, NoSuchAlgorithmException {
        if (instrumentation == null || options == null) {
            throw new IllegalStateException("Guard arguments are absent.");
        }
        verify(options.split("\\|", -1));
    }

    private static void verify(String[] paths) throws IOException, NoSuchAlgorithmException {
        if (paths.length != 2 || paths[0].isBlank() || paths[1].isBlank()) {
            throw new IllegalStateException("Expected guard manifest and fresh receipt.");
        }
        Path receipt = Path.of(paths[1]);
        if (Files.exists(receipt)) {
            throw new IllegalStateException("Stale runtime receipt.");
        }
        List<String> records = Files.readAllLines(Path.of(paths[0]), StandardCharsets.UTF_8);
        if (records.size() != 350) {
            throw new IllegalStateException("Expected exact342+8 resource scope.");
        }
        Set<String> names = new HashSet<>();
        List<String> actual = new ArrayList<>();
        for (String record : records) {
            String[] fields = record.split("\t", -1);
            if (fields.length != 3 || !fields[0].matches("[A-Za-z0-9_$/]+\\.class")
                    || !fields[1].matches("[0-9a-f]{64}") || !names.add(fields[0])) {
                throw new IllegalStateException("Invalid or duplicate runtime resource.");
            }
            List<URL> urls = Collections.list(ClassLoader.getSystemResources(fields[0]));
            if (urls.size() != 1 || !urls.getFirst().toExternalForm().equals(fields[2])) {
                throw new IllegalStateException("Runtime resource is absent, duplicated or shadowed.");
            }
            byte[] bytes;
            try (InputStream stream = urls.getFirst().openStream()) {
                bytes = stream.readNBytes(4 * 1024 * 1024 + 1);
            }
            if (bytes.length == 0 || bytes.length > 4 * 1024 * 1024) {
                throw new IllegalStateException("Runtime class size is outside guard bounds.");
            }
            String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            if (!hash.equals(fields[1])) {
                throw new IllegalStateException("Actual runtime resource hash differs.");
            }
            actual.add(fields[0] + "\t" + hash + "\t" + urls.getFirst().toExternalForm());
        }
        Files.createDirectories(receipt.toAbsolutePath().getParent());
        Files.writeString(receipt, String.join("\n", actual) + "\n", StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        if (args.length != 2) { throw new IllegalArgumentException("Expected runtime manifest and fresh control directory."); }
        Path work = Path.of(args[1]);
        if (Files.exists(work)) {
            try (var contents = Files.list(work)) {
                if (contents.findAny().isPresent()) { throw new IllegalStateException("Fresh control directory required."); }
            }
        }
        Files.createDirectories(work);
        verify(new String[] {args[0], work.resolve("positive.tsv").toString()});
        List<String> changed = new ArrayList<>(Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8));
        String[] first = changed.getFirst().split("\t", -1);
        first[1] = "0".repeat(64);
        changed.set(0, String.join("\t", first));
        Path wrong = work.resolve("wrong-hash.tsv");
        Files.write(wrong, changed, StandardCharsets.UTF_8);
        boolean rejected = false;
        try { verify(new String[] {wrong.toString(), work.resolve("must-not-exist.tsv").toString()}); }
        catch (IllegalStateException expected) { rejected = expected.getMessage().equals("Actual runtime resource hash differs."); }
        if (!rejected || Files.exists(work.resolve("must-not-exist.tsv"))) {
            throw new IllegalStateException("Wrong actual runtime hash was accepted.");
        }
        System.out.println("{\"completed\":true,\"allPassed\":true,\"id\":\"SC003\",\"resources\":350}");
    }
}
