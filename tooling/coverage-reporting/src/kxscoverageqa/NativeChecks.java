package kxscoverageqa;

import com.intellij.rt.coverage.util.ProjectDataLoader;
import java.io.File;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import kotlinxmlsigner.verification.coverage.CoverageIdentity;
import kotlinxmlsigner.verification.coverage.CheckedCoverageEngineKt;
import org.jacoco.core.tools.ExecFileLoader;
import org.w3c.dom.Element;

/** Native engine controls; bytecode codecs remain the approved engine APIs. */
public final class NativeChecks {
    private NativeChecks() {}

    @FunctionalInterface
    private interface Operation { void run() throws Exception; }

    private static String hash(Path path) throws IOException, NoSuchAlgorithmException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
    }

    private static Map<String, String> read(Path path) throws IOException {
        Map<String, String> values = new HashMap<>();
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            int at = line.indexOf('=');
            if (at <= 0 || at == line.length() - 1 || values.putIfAbsent(line.substring(0, at), line.substring(at + 1)) != null) {
                throw new IllegalStateException("Malformed or duplicate record.");
            }
        }
        return values;
    }

    private static Path write(Path work, String name, Map<String, String> values) throws IOException {
        Path target = work.resolve(name);
        List<String> keys = new ArrayList<>(values.keySet());
        keys.sort(String::compareTo);
        List<String> lines = keys.stream().map(key -> key + "=" + values.get(key)).toList();
        Files.write(target, lines, StandardCharsets.UTF_8);
        return target;
    }

    private static void load(String engine, File file) throws IOException {
        if (engine.equals("INTELLIJ")) {
            if (CheckedCoverageEngineKt.checkedCoverageEngine(() -> ProjectDataLoader.load(file)).getClasses().isEmpty()) {
                throw new IllegalStateException("Native IntelliJ data has no classes.");
            }
        } else if (engine.equals("JACOCO")) {
            ExecFileLoader loader = new ExecFileLoader();
            loader.load(file);
            if (loader.getExecutionDataStore().getContents().isEmpty()) {
                throw new IllegalStateException("Native JaCoCo data has no classes.");
            }
        } else {
            throw new IllegalStateException("Unknown native engine.");
        }
    }

    private static void validate(String engine, Path identity, List<File> receipts) throws IOException {
        CoverageIdentity value = new CoverageIdentity(identity.toFile());
        for (File binary : value.verifyReceipts(receipts)) { load(engine, binary); }
    }

    private static void reject(List<String> results, String id, Operation operation) throws Exception {
        boolean rejected = false;
        try { operation.run(); } catch (IllegalStateException | IOException expected) { rejected = true; }
        if (!rejected) { throw new IllegalStateException("Control was accepted: " + id); }
        results.add(id);
    }

    private static Map<String, String> changed(Map<String, String> values, String key, String value) {
        Map<String, String> result = new HashMap<>(values);
        result.put(key, value);
        return result;
    }

    private static void counters(Path path) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        Element root = factory.newDocumentBuilder().parse(path.toFile()).getDocumentElement();
        Map<String, Integer> counts = new HashMap<>();
        for (var child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element element && element.getTagName().equals("counter")) {
                String type = element.getAttribute("type");
                if (type.equals("LINE") || type.equals("BRANCH")) {
                    if (counts.putIfAbsent(type, 1) != null) { throw new IllegalStateException("Duplicate native counter."); }
                    long missed = Long.parseLong(element.getAttribute("missed"));
                    long covered = Long.parseLong(element.getAttribute("covered"));
                    if (missed < 0 || covered < 0 || Math.addExact(missed, covered) == 0) {
                        throw new IllegalStateException("Empty native counter.");
                    }
                }
            }
        }
        if (counts.size() != 2) { throw new IllegalStateException("Required native counters absent."); }
    }

    private static void corruptVendor(Path source, Path destination, String selected) throws IOException {
        try (ZipFile input = new ZipFile(source.toFile());
                ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(destination))) {
            var entries = input.entries();
            boolean found = false;
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                output.putNextEntry(new ZipEntry(entry.getName()));
                if (!entry.isDirectory()) {
                    byte[] bytes;
                    try (var stream = input.getInputStream(entry)) { bytes = stream.readAllBytes(); }
                    if (entry.getName().equals(selected)) { bytes[0] ^= 1; found = true; }
                    output.write(bytes);
                }
                output.closeEntry();
            }
            if (!found) { throw new IllegalStateException("Selected vendor class absent."); }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 7) { throw new IllegalArgumentException("Expected engine, two identities, two receipts, native XML, fresh work directory."); }
        String engine = args[0];
        Path core = Path.of(args[1]);
        Path vendor = Path.of(args[2]);
        File receipt = new File(args[3]);
        File vendorReceipt = new File(args[4]);
        Path xml = Path.of(args[5]);
        Path work = Path.of(args[6]);
        if (Files.exists(work)) { throw new IllegalStateException("Controls require a fresh work directory."); }
        Files.createDirectories(work);
        validate(engine, core, List.of(receipt));
        validate(engine, vendor, List.of(vendorReceipt));
        counters(xml);
        Map<String, String> identity = read(core);
        Map<String, String> record = read(receipt.toPath());
        List<String> controls = new ArrayList<>();
        reject(controls, "missing-identity", () -> new CoverageIdentity(work.resolve("missing.identity").toFile()));
        reject(controls, "wrong-owned-module-scope", () -> new CoverageIdentity(write(work, "scope.identity", changed(identity, "kind", "evidence")).toFile()));
        Path duplicate = work.resolve("duplicate.identity");
        Files.writeString(duplicate, Files.readString(core) + "kind=core\n", StandardCharsets.UTF_8);
        reject(controls, "duplicate-identity-key", () -> new CoverageIdentity(duplicate.toFile()));
        reject(controls, "duplicate-receipt", () -> validate(engine, core, List.of(receipt, receipt)));
        reject(controls, "wrong-identity-binding", () -> validate(engine, core, List.of(write(work, "binding.receipt", changed(record, "identity", "0".repeat(64))).toFile())));
        Path empty = work.resolve("empty.bin"); Files.write(empty, new byte[0]);
        Map<String, String> emptyRecord = changed(changed(record, "data", empty.toString()), "dataSha256", hash(empty));
        reject(controls, "empty-data", () -> validate(engine, core, List.of(write(work, "empty.receipt", emptyRecord).toFile())));
        reject(controls, "wrong-data-hash", () -> validate(engine, core, List.of(write(work, "hash.receipt", changed(record, "dataSha256", "0".repeat(64))).toFile())));
        reject(controls, "missing-data", () -> validate(engine, core, List.of(write(work, "missing.receipt", changed(record, "data", work.resolve("absent.bin").toString())).toFile())));
        Path warning = work.resolve("warning.log"); Files.writeString(warning, "nativeExit=0\nWARNING: synthetic negative control\n", StandardCharsets.UTF_8);
        Map<String, String> warningRecord = changed(changed(record, "log", warning.toString()), "logSha256", hash(warning));
        reject(controls, "warning-with-native-success", () -> validate(engine, core, List.of(write(work, "warning.receipt", warningRecord).toFile())));
        Path corrupt = work.resolve("corrupt.bin"); Files.write(corrupt, new byte[] {1, 2, 3, 4});
        Map<String, String> corruptRecord = changed(changed(record, "data", corrupt.toString()), "dataSha256", hash(corrupt));
        ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        PrintStream originalErr = System.err;
        try (PrintStream capture = new PrintStream(diagnostics, true, StandardCharsets.UTF_8)) {
            System.setOut(capture); System.setErr(capture);
            reject(controls, "corrupt-native-data", () -> validate(engine, core, List.of(write(work, "corrupt.receipt", corruptRecord).toFile())));
        } finally {
            System.setOut(originalOut); System.setErr(originalErr);
            Files.write(work.resolve("corrupt-native-expected-diagnostic.log"), diagnostics.toByteArray());
        }
        for (String kind : List.of("class", "source")) {
            String selected = identity.keySet().stream().filter(key -> key.startsWith(kind + ".")).sorted().findFirst().orElseThrow();
            reject(controls, "wrong-" + kind + "-bytes", () -> new CoverageIdentity(write(work, kind + ".identity", changed(identity, selected, "0".repeat(64))).toFile()));
        }
        Map<String, String> vendorValues = read(vendor);
        String selected = vendorValues.keySet().stream().filter(key -> key.startsWith("class.")).sorted().findFirst().orElseThrow().substring(6);
        Path jar = work.resolve("mutated.jar"); corruptVendor(Path.of(vendorValues.get("vendorJar")), jar, selected);
        Map<String, String> vendorChanged = changed(changed(vendorValues, "vendorJar", jar.toString()), "vendorJarSha256", hash(jar));
        reject(controls, "wrong-vendor-class-payload", () -> new CoverageIdentity(write(work, "vendor.identity", vendorChanged).toFile()));
        reject(controls, "missing-xml", () -> counters(work.resolve("missing.xml")));
        Path duplicateXml = work.resolve("duplicate.xml");
        Files.writeString(duplicateXml, "<report><counter type='LINE' missed='1' covered='1'/><counter type='LINE' missed='1' covered='1'/><counter type='BRANCH' missed='1' covered='1'/></report>", StandardCharsets.UTF_8);
        reject(controls, "duplicate-native-counter", () -> counters(duplicateXml));
        Path emptyXml = work.resolve("empty.xml");
        Files.writeString(emptyXml, "<report><counter type='LINE' missed='0' covered='0'/><counter type='BRANCH' missed='1' covered='1'/></report>", StandardCharsets.UTF_8);
        reject(controls, "empty-native-counter", () -> counters(emptyXml));
        if (controls.size() != 16 || controls.stream().distinct().count() != 16) { throw new IllegalStateException("Control set differs."); }
        System.out.println("{\"completed\":true,\"allPassed\":true,\"engine\":\"" + engine + "\",\"matrix\":\"coverage-native-integrity-both-v1\",\"count\":16}");
    }
}
