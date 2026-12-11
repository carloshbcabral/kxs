package kxscoverageqa;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;

/** Produces expected JAR URLs using standard File.toURI().toURL(); no class loading. */
public final class RuntimeResourceManifest {
    private RuntimeResourceManifest() {}

    public static void main(String[] args) throws IOException {
        if (args.length != 2) throw new IllegalArgumentException("Expected input TSV and fresh manifest.");
        Path output = Path.of(args[1]);
        if (Files.exists(output)) throw new IllegalStateException("Preserve prior resource manifest.");
        var input = Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8);
        if (input.size() != 350) throw new IllegalStateException("Expected exact342+8 resource scope.");
        var seen = new HashSet<String>();
        var lines = new ArrayList<String>();
        for (String line : input) {
            String[] fields = line.split("\t", -1);
            if (fields.length != 3 || !fields[0].matches("[A-Za-z0-9_$/]+\\.class")
                    || !fields[1].matches("[0-9a-f]{64}") || !seen.add(fields[0])
                    || !new File(fields[2]).isFile()) {
                throw new IllegalStateException("Invalid or duplicate JAR-resource input.");
            }
            lines.add(fields[0] + "\t" + fields[1] + "\tjar:"
                    + new File(fields[2]).toURI().toURL().toExternalForm() + "!/" + fields[0]);
        }
        Files.write(output, lines, StandardCharsets.UTF_8);
    }
}
