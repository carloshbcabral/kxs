import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeElement;
import java.lang.classfile.FieldModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.NewObjectInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.DynamicConstantDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/** Read-only development auditor. No product API or application class loading. */
public final class ResolverClosureAudit {
    private static final int MAX_FILES = 10_000;
    private static final long MAX_FILE_BYTES = 16L * 1024 * 1024;
    private static final long MAX_TOTAL_BYTES = 256L * 1024 * 1024;
    private static final int MAX_METHODS = 100_000;
    private static final int MAX_EDGES = 1_000_000;
    private static final int MAX_CONSTANT_DEPTH = 32;
    private static final String FIXTURE_SHA256 =
            "bcd222f0e383132106730a91cb0966b0454cacf72ec6cae5eaf2b3edd1c34d15";
    private final Map<String, ClassModel> classes = new TreeMap<>();
    private final Map<Member, MethodModel> methods = new TreeMap<>();
    private final Map<Member, FieldModel> fields = new TreeMap<>();
    private final Map<String, String> observedHashes = new TreeMap<>();
    private final Map<Member, Rule> externalMethods = new TreeMap<>();
    private final Map<Member, Rule> externalFields = new TreeMap<>();
    private final Map<String, String> externalTypes = new TreeMap<>();
    private final Map<Checkpoint, String> checkpoints = new HashMap<>();
    private final Map<Member, Rule> bootstraps = new TreeMap<>();
    private final Set<Member> reached = new TreeSet<>();
    private final Set<String> initialized = new HashSet<>();
    private final Set<String> failures = new TreeSet<>();
    private final ArrayDeque<Member> pending = new ArrayDeque<>();
    private final List<String> output = new ArrayList<>();
    private int edgeCount;

    private ResolverClosureAudit() {}

    public static void main(String[] args) throws IOException {
        if (args.length != 8 || !(args[0].equals("inventory") || args[0].equals("audit"))) {
            throw new IllegalArgumentException(
                    "Usage: ResolverClosureAudit inventory|audit classes sources fixture manifest"
                            + " policy seeds output");
        }
        ResolverClosureAudit audit = new ResolverClosureAudit();
        Path destination = Path.of(args[7]).toAbsolutePath().normalize();
        int exit = 2;
        try {
            audit.record("FORMAT", "resolver-closure-audit-v1", "base64-utf8-tsv");
            audit.record("BOUNDARY", "post-snapshot-owned-uri-resolution",
                    "static absence of application resource/resolver/reflection capabilities;"
                            + " not an operating-system I/O measurement");
            audit.record("INPUT", "java.runtime.version", System.getProperty("java.runtime.version"));
            audit.record("INPUT", "java.vendor", System.getProperty("java.vendor"));
            audit.loadArtifacts(Path.of(args[1]), Path.of(args[2]), Path.of(args[3]));
            if (args[0].equals("inventory")) {
                audit.inventory();
                audit.record("RESULT", "INVENTORY_ONLY", "No capability approval");
                exit = 0;
            } else {
                audit.verifyManifest(Path.of(args[4]));
                audit.loadPolicy(Path.of(args[5]));
                audit.loadSeeds(Path.of(args[6]));
                audit.close();
                audit.record("COUNTS", Integer.toString(audit.reached.size()),
                        Integer.toString(audit.edgeCount), Integer.toString(audit.failures.size()));
                for (String failure : audit.failures) audit.record("FAILURE", failure);
                boolean passed = audit.failures.isEmpty();
                audit.record("RESULT", passed ? "PASS" : "FAIL",
                        passed ? "Static capability closure only; checkpoint contract required"
                                : "Closure incomplete or an unapproved capability is reachable");
                exit = passed ? 0 : 1;
            }
        } catch (IOException | IllegalArgumentException | IllegalStateException exception) {
            audit.record("RESULT", "ERROR", exception.getClass().getName(), exception.getMessage());
        }
        Files.write(destination, audit.output, StandardCharsets.UTF_8);
        System.exit(exit);
    }

    private void loadArtifacts(Path classRoot, Path sourceRoot, Path fixture) throws IOException {
        for (Path path : files(classRoot, ".class")) {
            byte[] bytes = readBounded(path);
            observedHashes.put("CLASS/" + relative(classRoot, path), sha256(bytes));
            ClassModel model = ClassFile.of().parse(bytes);
            String owner = model.thisClass().asInternalName();
            if (classes.putIfAbsent(owner, model) != null) {
                throw new IllegalArgumentException("Duplicate class: " + owner);
            }
            if (model.minorVersion() == ClassFile.PREVIEW_MINOR_VERSION) {
                throw new IllegalArgumentException("Preview bytecode is outside this audit");
            }
            for (MethodModel method : model.methods()) {
                Member member = new Member(owner, method.methodName().stringValue(),
                        method.methodType().stringValue());
                if (methods.putIfAbsent(member, method) != null) {
                    throw new IllegalArgumentException("Duplicate method: " + member);
                }
                if (methods.size() > MAX_METHODS) throw new IllegalArgumentException("Method cap");
            }
            for (FieldModel field : model.fields()) {
                Member member = new Member(owner, field.fieldName().stringValue(),
                        field.fieldType().stringValue());
                if (fields.putIfAbsent(member, field) != null) {
                    throw new IllegalArgumentException("Duplicate field: " + member);
                }
            }
        }
        if (classes.isEmpty()) throw new IllegalArgumentException("No compiled classes");
        for (Path path : files(sourceRoot, "SOURCE")) {
            observedHashes.put("SOURCE/" + relative(sourceRoot, path), sha256(readBounded(path)));
        }
        if (observedHashes.keySet().stream().noneMatch(key -> key.startsWith("SOURCE/"))) {
            throw new IllegalArgumentException("No source files");
        }
        String fixtureHash = sha256(readBounded(fixture));
        if (!fixtureHash.equals(FIXTURE_SHA256)) {
            throw new IllegalArgumentException("Frozen R70 fixture hash mismatch");
        }
        observedHashes.put("FIXTURE/fixtures-v1.json", fixtureHash);
        observedHashes.forEach((key, value) -> record("HASH", key, value));
    }

    private static List<Path> files(Path suppliedRoot, String suffix) throws IOException {
        Path root = suppliedRoot.toAbsolutePath().normalize();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Missing input directory");
        }
        List<Path> result = new ArrayList<>();
        long total = 0;
        try (Stream<Path> paths = Files.walk(root)) {
            var iterator = paths.iterator();
            while (iterator.hasNext()) {
                Path path = iterator.next();
                if (Files.isSymbolicLink(path)) throw new IllegalArgumentException("Symbolic link");
                if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                        && (path.getFileName().toString().endsWith(suffix)
                                || suffix.equals("SOURCE")
                                        && (path.getFileName().toString().endsWith(".kt")
                                                || path.getFileName().toString().endsWith(".java")))) {
                    result.add(path);
                    total = Math.addExact(total, Files.size(path));
                    if (result.size() > MAX_FILES || total > MAX_TOTAL_BYTES) {
                        throw new IllegalArgumentException("Artifact inventory cap exceeded");
                    }
                }
            }
        }
        result.sort(Path::compareTo);
        return List.copyOf(result);
    }

    private static String relative(Path root, Path file) {
        return root.toAbsolutePath().normalize().relativize(file.toAbsolutePath().normalize())
                .toString().replace('\\', '/');
    }

    private static byte[] readBounded(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                || Files.size(path) > MAX_FILE_BYTES) {
            throw new IllegalArgumentException("Missing, linked, or oversized input");
        }
        byte[] value = Files.readAllBytes(path);
        if (value.length > MAX_FILE_BYTES) throw new IllegalArgumentException("Input grew past cap");
        return value;
    }

    private static String sha256(byte[] value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private void verifyManifest(Path path) throws IOException {
        Map<String, String> expected = new TreeMap<>();
        for (List<String> row : rows(path)) {
            requireSize(row, 3);
            if (!row.getFirst().equals("HASH") || !row.get(2).matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("Invalid manifest row");
            }
            if (expected.putIfAbsent(row.get(1), row.get(2)) != null) {
                throw new IllegalArgumentException("Duplicate manifest identity");
            }
        }
        if (!expected.equals(observedHashes)) {
            throw new IllegalArgumentException("Manifest does not exactly bind source/classes/fixture");
        }
        record("VERIFIED", "manifest", sha256(readBounded(path)));
    }

    private void loadPolicy(Path path) throws IOException {
        for (List<String> row : rows(path)) {
            switch (row.getFirst()) {
                case "METHOD", "FIELD", "BOOTSTRAP" -> {
                    requireSize(row, 6);
                    Member member = new Member(row.get(1), row.get(2), row.get(3));
                    if (classes.containsKey(member.owner())
                            || (forbidden(member)
                                    && !(row.getFirst().equals("BOOTSTRAP")
                                            && knownBootstrap(member)))) {
                        throw new IllegalArgumentException("Invalid external capability rule: " + member);
                    }
                    String mode = row.get(4);
                    if (!Set.of("PURE", "DATA_CALLBACKS").contains(mode)) {
                        throw new IllegalArgumentException("Unknown leaf contract");
                    }
                    requireReason(row.get(5));
                    Map<Member, Rule> target = switch (row.getFirst()) {
                        case "METHOD" -> externalMethods;
                        case "FIELD" -> externalFields;
                        default -> bootstraps;
                    };
                    if (target.putIfAbsent(member, new Rule(mode, row.get(5))) != null) {
                        throw new IllegalArgumentException("Duplicate policy rule");
                    }
                }
                case "TYPE" -> {
                    requireSize(row, 3);
                    requireReason(row.get(2));
                    if (classes.containsKey(row.get(1)) || forbiddenOwner(row.get(1))
                            || externalTypes.putIfAbsent(row.get(1), row.get(2)) != null) {
                        throw new IllegalArgumentException("Invalid external type rule");
                    }
                }
                case "CHECKPOINT" -> {
                    requireSize(row, 9);
                    Member caller = new Member(row.get(1), row.get(2), row.get(3));
                    int index = Integer.parseInt(row.get(4));
                    Member target = new Member(row.get(5), row.get(6), row.get(7));
                    if (!target.equals(new Member("kotlin/jvm/functions/Function0", "invoke",
                            "()Ljava/lang/Object;")) || !methods.containsKey(caller) || index < 0) {
                        throw new IllegalArgumentException("Invalid checkpoint callsite rule");
                    }
                    requireReason(row.get(8));
                    if (checkpoints.putIfAbsent(new Checkpoint(caller, target, index), row.get(8)) != null) {
                        throw new IllegalArgumentException("Duplicate checkpoint rule");
                    }
                }
                default -> throw new IllegalArgumentException("Unknown policy record");
            }
        }
        record("VERIFIED", "policy", sha256(readBounded(path)));
    }

    private static void requireReason(String value) {
        if (value.isBlank()) throw new IllegalArgumentException("Empty policy justification");
    }

    private void loadSeeds(Path path) throws IOException {
        int count = 0;
        for (List<String> row : rows(path)) {
            requireSize(row, 4);
            if (!row.getFirst().equals("SEED")) throw new IllegalArgumentException("Invalid seed");
            Member seed = new Member(row.get(1), row.get(2), row.get(3));
            if (!methods.containsKey(seed)) throw new IllegalArgumentException("Missing seed: " + seed);
            enqueue(seed);
            initialize(seed.owner(), seed, "entry-active-use");
            record("SEED", seed.owner(), seed.name(), seed.descriptor());
            count++;
        }
        if (count == 0) throw new IllegalArgumentException("No seeds");
        record("VERIFIED", "seeds", sha256(readBounded(path)));
    }

    private void inventory() {
        for (Map.Entry<Member, MethodModel> entry : methods.entrySet()) {
            Member member = entry.getKey();
            record("METHOD", member.owner(), member.name(), member.descriptor(),
                    Integer.toString(entry.getValue().flags().flagsMask()));
            if (entry.getValue().code().isPresent()) {
                int index = 0;
                for (CodeElement element : entry.getValue().code().orElseThrow()) {
                    if (element instanceof InvokeInstruction invoke) {
                        record("INVOKE", member.toString(), Integer.toString(index),
                                invoke.opcode().name(), invoke.owner().asInternalName(),
                                invoke.name().stringValue(), invoke.type().stringValue());
                    } else if (element instanceof FieldInstruction field) {
                        record("FIELD", member.toString(), Integer.toString(index),
                                field.opcode().name(), field.owner().asInternalName(),
                                field.name().stringValue(), field.type().stringValue());
                    } else if (element instanceof InvokeDynamicInstruction dynamic) {
                        record("INVOKEDYNAMIC", member.toString(), Integer.toString(index),
                                dynamic.name().stringValue(), dynamic.type().stringValue(),
                                dynamic.bootstrapMethod().toString());
                    }
                    index++;
                }
            }
        }
    }

    private void close() {
        while (!pending.isEmpty()) {
            Member caller = pending.removeFirst();
            MethodModel method = methods.get(caller);
            record("REACHABLE", caller.owner(), caller.name(), caller.descriptor());
            if (method == null || method.code().isEmpty()) {
                fail(caller, "Own reachable method has no inspectable code");
                continue;
            }
            int index = 0;
            for (CodeElement element : method.code().orElseThrow()) {
                if (element instanceof InvokeInstruction invoke) {
                    Member target = new Member(invoke.owner().asInternalName(),
                            invoke.name().stringValue(), invoke.type().stringValue());
                    call(caller, target, invoke.opcode().name(), index,
                            invoke.opcode() == Opcode.INVOKEVIRTUAL
                                    || invoke.opcode() == Opcode.INVOKEINTERFACE);
                    if (invoke.opcode() == Opcode.INVOKESTATIC) {
                        initialize(target.owner(), caller, "invokestatic");
                    }
                } else if (element instanceof FieldInstruction field) {
                    field(caller, new Member(field.owner().asInternalName(),
                            field.name().stringValue(), field.type().stringValue()),
                            field.opcode(), index);
                } else if (element instanceof NewObjectInstruction allocation) {
                    type(caller, allocation.className().asInternalName(), "new", index);
                    initialize(allocation.className().asInternalName(), caller, "new");
                } else if (element instanceof InvokeDynamicInstruction dynamic) {
                    bootstrap(caller, dynamic.bootstrapMethod(), index, 0, false);
                    for (ConstantDesc argument : dynamic.bootstrapArgs()) {
                        constant(caller, argument, index, 1);
                    }
                } else if (element instanceof ConstantInstruction constant) {
                    constant(caller, constant.constantValue(), index, 0);
                }
                index++;
            }
        }
    }

    private void call(Member caller, Member target, String kind, int index, boolean virtual) {
        edge(caller, target, kind, index);
        if (forbidden(target)) {
            fail(caller, "Forbidden capability: " + target);
            return;
        }
        if (classes.containsKey(target.owner())) {
            Member resolved = lookupMethod(target, new HashSet<>());
            boolean concrete = false;
            if (resolved != null && methods.get(resolved).code().isPresent()) {
                enqueue(resolved);
                concrete = true;
            }
            if (virtual) {
                for (Member candidate : methods.keySet()) {
                    if (candidate.name().equals(target.name())
                            && candidate.descriptor().equals(target.descriptor())
                            && subtype(candidate.owner(), target.owner(), new HashSet<>())
                            && methods.get(candidate).code().isPresent()) {
                        edge(caller, candidate, "conservative-own-virtual-target", index);
                        enqueue(candidate);
                        concrete = true;
                    }
                }
            }
            if (!concrete && resolved == null) {
                Member inherited = externalSuperclassMethod(target, new HashSet<>());
                if (inherited != null) {
                    call(caller, inherited, "inherited-external-target", index, virtual);
                    concrete = true;
                }
            }
            if (!concrete) fail(caller, "Missing concrete own target: " + target);
            return;
        }
        String checkpoint = checkpoints.get(new Checkpoint(caller, target, index));
        if (checkpoint != null) {
            record("CONTROLLED_CHECKPOINT", caller.toString(), Integer.toString(index), checkpoint);
            return;
        }
        Rule rule = externalMethods.get(target);
        if (rule == null) {
            fail(caller, "Unreviewed external method: " + target);
        } else {
            record("TRUSTED_LEAF", target.toString(), rule.mode(), rule.reason());
            if (rule.mode().equals("DATA_CALLBACKS")) dataCallbacks(caller, index);
        }
    }

    private Member lookupMethod(Member member, Set<String> visiting) {
        if (!visiting.add(member.owner())) return null;
        if (methods.containsKey(member)) return member;
        ClassModel model = classes.get(member.owner());
        if (model == null) return null;
        if (model.superclass().isPresent()) {
            Member parent = lookupMethod(new Member(model.superclass().orElseThrow().asInternalName(),
                    member.name(), member.descriptor()), visiting);
            if (parent != null) return parent;
        }
        for (var implemented : model.interfaces()) {
            Member parent = lookupMethod(new Member(implemented.asInternalName(), member.name(),
                    member.descriptor()), visiting);
            if (parent != null) return parent;
        }
        return null;
    }

    private Member externalSuperclassMethod(Member member, Set<String> visiting) {
        if (!visiting.add(member.owner())) return null;
        ClassModel model = classes.get(member.owner());
        if (model == null || model.superclass().isEmpty()) return null;
        String owner = model.superclass().orElseThrow().asInternalName();
        Member parent = new Member(owner, member.name(), member.descriptor());
        if (!classes.containsKey(owner)) return parent;
        return externalSuperclassMethod(parent, visiting);
    }

    private boolean subtype(String owner, String ancestor, Set<String> visiting) {
        if (owner.equals(ancestor)) return true;
        if (!visiting.add(owner)) return false;
        ClassModel model = classes.get(owner);
        if (model == null) return false;
        if (model.superclass().isPresent()
                && subtype(model.superclass().orElseThrow().asInternalName(), ancestor, visiting)) {
            return true;
        }
        return model.interfaces().stream().anyMatch(item ->
                subtype(item.asInternalName(), ancestor, visiting));
    }

    private void dataCallbacks(Member caller, int index) {
        // Deliberate overapproximation: collections can invoke these on owned immutable data.
        // This is not permission for external implementations or arbitrary caller-supplied objects.
        for (Member candidate : methods.keySet()) {
            if ((candidate.name().equals("equals")
                            && candidate.descriptor().equals("(Ljava/lang/Object;)Z"))
                    || (candidate.name().equals("hashCode") && candidate.descriptor().equals("()I"))
                    || (candidate.name().equals("toString")
                            && candidate.descriptor().equals("()Ljava/lang/String;"))
                    || candidate.name().equals("compareTo")) {
                if (methods.get(candidate).code().isPresent()) {
                    edge(caller, candidate, "conservative-data-callback", index);
                    enqueue(candidate);
                }
            }
        }
    }

    private void field(Member caller, Member member, Opcode opcode, int index) {
        edge(caller, member, opcode.name(), index);
        if (forbidden(member)) {
            fail(caller, "Forbidden field capability: " + member);
            return;
        }
        if (classes.containsKey(member.owner())) {
            if (!fields.containsKey(member)) fail(caller, "Missing own field: " + member);
        } else {
            Rule rule = externalFields.get(member);
            if (rule == null) fail(caller, "Unreviewed external field: " + member);
            else record("TRUSTED_FIELD", member.toString(), rule.reason());
        }
        if (opcode == Opcode.GETSTATIC || opcode == Opcode.PUTSTATIC) {
            initialize(member.owner(), caller, opcode.name());
        }
    }

    private void initialize(String owner, Member caller, String kind) {
        if (!classes.containsKey(owner) || !initialized.add(owner)) return;
        ClassModel model = classes.get(owner);
        model.superclass().ifPresent(parent -> initialize(parent.asInternalName(), caller, kind));
        // Conservative: include own interfaces as well, including default-method initializers.
        model.interfaces().forEach(item -> initialize(item.asInternalName(), caller, kind));
        Member initializer = new Member(owner, "<clinit>", "()V");
        if (methods.containsKey(initializer)) {
            edge(caller, initializer, "own-class-initialization:" + kind, -1);
            enqueue(initializer);
        }
    }

    private void type(Member caller, String name, String kind, int index) {
        if (forbiddenOwner(name)) fail(caller, "Forbidden allocated/constant type: " + name);
        else if (!classes.containsKey(name) && !externalTypes.containsKey(name)) {
            fail(caller, "Unreviewed allocated/constant type: " + name);
        }
        record("TYPE_USE", caller.toString(), kind, Integer.toString(index), name);
    }

    private void constant(Member caller, ConstantDesc value, int index, int depth) {
        if (depth > MAX_CONSTANT_DEPTH) {
            fail(caller, "Constant descriptor recursion cap");
            return;
        }
        if (value instanceof DirectMethodHandleDesc handle) {
            Member target = new Member(internal(handle.owner()), handle.methodName(),
                    handle.lookupDescriptor());
            if (handle.refKind() >= 1 && handle.refKind() <= 4) {
                Opcode opcode = switch (handle.refKind()) {
                    case 1 -> Opcode.GETFIELD;
                    case 2 -> Opcode.GETSTATIC;
                    case 3 -> Opcode.PUTFIELD;
                    default -> Opcode.PUTSTATIC;
                };
                field(caller, target, opcode, index);
            } else {
                call(caller, target, "method-handle:" + handle.kind(), index,
                        handle.refKind() == 5 || handle.refKind() == 9);
                if (handle.refKind() == 6 || handle.refKind() == 8) {
                    initialize(target.owner(), caller, "method-handle-active-use");
                }
            }
        } else if (value instanceof DynamicConstantDesc<?> dynamic) {
            Member bootstrap = new Member(internal(dynamic.bootstrapMethod().owner()),
                    dynamic.bootstrapMethod().methodName(), dynamic.bootstrapMethod().lookupDescriptor());
            boolean validNullConstant = false;
            if (nullConstantBootstrap(bootstrap)) {
                validNullConstant = dynamic.bootstrapArgs().length == 0
                        && (dynamic.constantType().isClassOrInterface() || dynamic.constantType().isArray());
                if (!validNullConstant) {
                    fail(caller, "Rejected nullConstant shape: reference type and zero arguments required");
                }
            }
            bootstrap(caller, dynamic.bootstrapMethod(), index, depth + 1, validNullConstant);
            for (ConstantDesc argument : dynamic.bootstrapArgs()) {
                constant(caller, argument, index, depth + 1);
            }
        } else if (value instanceof ClassDesc descriptor) {
            if (descriptor.isClassOrInterface()) {
                type(caller, internal(descriptor), "class-constant", index);
            }
        } else if (!(value instanceof String || value instanceof Integer || value instanceof Long
                || value instanceof Float || value instanceof Double || value instanceof MethodTypeDesc)) {
            fail(caller, "Unknown constant descriptor: " + value.getClass().getName());
        }
    }

    private void bootstrap(Member caller, DirectMethodHandleDesc handle, int index, int depth,
            boolean validatedNullConstant) {
        if (depth > MAX_CONSTANT_DEPTH) {
            fail(caller, "Bootstrap recursion cap");
            return;
        }
        Member target = new Member(internal(handle.owner()), handle.methodName(),
                handle.lookupDescriptor());
        edge(caller, target, "bootstrap", index);
        if (classes.containsKey(target.owner())) {
            call(caller, target, "own-bootstrap", index, false);
            initialize(target.owner(), caller, "own-bootstrap");
        } else if (nullConstantBootstrap(target) && !validatedNullConstant) {
            fail(caller, "Rejected nullConstant bootstrap use: validated dynamic constant required");
        } else if (!knownBootstrap(target) || !bootstraps.containsKey(target)) {
            fail(caller, "Unreviewed bootstrap capability: " + target);
        } else {
            record("TRUSTED_BOOTSTRAP", target.toString(), bootstraps.get(target).reason());
            if (target.owner().equals("java/lang/invoke/StringConcatFactory")) {
                dataCallbacks(caller, index);
            }
        }
    }

    private static String internal(ClassDesc descriptor) {
        String value = descriptor.descriptorString();
        if (!descriptor.isClassOrInterface()) throw new IllegalArgumentException("Not a class type");
        return value.substring(1, value.length() - 1);
    }

    private static boolean forbiddenOwner(String owner) {
        return owner.startsWith("java/io/") || owner.startsWith("java/net/")
                || owner.startsWith("java/nio/file/") || owner.startsWith("java/nio/channels/")
                || owner.startsWith("java/lang/reflect/") || owner.startsWith("java/util/ServiceLoader")
                || owner.startsWith("javax/naming/") || owner.startsWith("javax/xml/")
                || owner.startsWith("org/xml/") || owner.startsWith("android/content/")
                || owner.startsWith("android/net/") || owner.startsWith("dalvik/system/")
                || owner.startsWith("sun/") || owner.startsWith("jdk/internal/")
                || owner.startsWith("kotlin/reflect/");
    }

    private static boolean knownBootstrap(Member member) {
        if (nullConstantBootstrap(member)) return true;
        if (member.owner().equals("java/lang/invoke/LambdaMetafactory")) {
            return member.name().equals("metafactory") && member.descriptor().equals(
                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                            + "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;"
                            + "Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                            + "Ljava/lang/invoke/CallSite;")
                    || member.name().equals("altMetafactory") && member.descriptor().equals(
                            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                                    + "Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)"
                                    + "Ljava/lang/invoke/CallSite;");
        }
        if (member.owner().equals("java/lang/invoke/StringConcatFactory")) {
            return member.name().equals("makeConcatWithConstants") && member.descriptor().equals(
                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                            + "Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)"
                            + "Ljava/lang/invoke/CallSite;")
                    || member.name().equals("makeConcat") && member.descriptor().equals(
                            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                                    + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;");
        }
        return false;
    }

    private static boolean nullConstantBootstrap(Member member) {
        return member.owner().equals("java/lang/invoke/ConstantBootstraps")
                && member.name().equals("nullConstant")
                && member.descriptor().equals("(Ljava/lang/invoke/MethodHandles$Lookup;"
                        + "Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;");
    }

    private static boolean forbidden(Member member) {
        if (forbiddenOwner(member.owner())) return true;
        if (member.owner().equals("java/lang/Class")
                || member.owner().contains("ClassLoader")
                || member.owner().equals("java/lang/Runtime")
                || member.owner().equals("java/lang/ProcessBuilder")
                || member.owner().startsWith("java/lang/invoke/")) return true;
        return member.owner().equals("java/lang/System")
                && !Set.of("identityHashCode", "arraycopy").contains(member.name());
    }

    private void enqueue(Member member) {
        if (reached.add(member)) pending.addLast(member);
    }

    private void edge(Member caller, Member target, String kind, int index) {
        if (++edgeCount > MAX_EDGES) throw new IllegalStateException("Edge cap exceeded");
        record("EDGE", caller.toString(), kind, Integer.toString(index), target.owner(),
                target.name(), target.descriptor());
    }

    private void fail(Member caller, String message) {
        failures.add(caller + " => " + message);
    }

    private void record(String tag, String... values) {
        StringBuilder line = new StringBuilder(tag);
        for (String value : values) {
            line.append('\t').append(Base64.getEncoder().encodeToString(
                    String.valueOf(value).getBytes(StandardCharsets.UTF_8)));
        }
        output.add(line.toString());
    }

    private static List<List<String>> rows(Path path) throws IOException {
        String text = new String(readBounded(path), StandardCharsets.UTF_8);
        List<List<String>> result = new ArrayList<>();
        for (String line : text.split("\\R")) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] pieces = line.split("\\t", -1);
            List<String> row = new ArrayList<>();
            row.add(pieces[0]);
            for (int i = 1; i < pieces.length; i++) {
                byte[] decoded = Base64.getDecoder().decode(pieces[i]);
                String value = new String(decoded, StandardCharsets.UTF_8);
                if (!Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8))
                        .equals(pieces[i])) {
                    throw new IllegalArgumentException("Noncanonical UTF-8/Base64 field");
                }
                row.add(value);
            }
            result.add(List.copyOf(row));
        }
        if (result.size() > MAX_FILES) throw new IllegalArgumentException("Configuration row cap");
        return List.copyOf(result);
    }

    private static void requireSize(List<String> row, int expected) {
        if (row.size() != expected) throw new IllegalArgumentException("Unexpected column count");
    }

    private record Rule(String mode, String reason) {}

    private record Checkpoint(Member caller, Member target, int index) {}

    private record Member(String owner, String name, String descriptor) implements Comparable<Member> {
        private Member {
            if (owner.isBlank() || name.isBlank() || descriptor.isBlank()) {
                throw new IllegalArgumentException("Blank member identity");
            }
        }

        @Override
        public int compareTo(Member other) {
            int result = owner.compareTo(other.owner);
            if (result == 0) result = name.compareTo(other.name);
            if (result == 0) result = descriptor.compareTo(other.descriptor);
            return result;
        }

        @Override
        public String toString() {
            return owner + "." + name + descriptor;
        }
    }
}
