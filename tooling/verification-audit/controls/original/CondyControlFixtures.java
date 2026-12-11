package auditcontrols;

import static java.lang.constant.ConstantDescs.CD_Class;
import static java.lang.constant.ConstantDescs.CD_Object;
import static java.lang.constant.ConstantDescs.CD_String;
import static java.lang.constant.ConstantDescs.CD_boolean;
import static java.lang.constant.ConstantDescs.CD_int;
import static java.lang.constant.DirectMethodHandleDesc.Kind.STATIC;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.constant.ClassDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.DynamicConstantDesc;
import java.lang.constant.MethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.nio.file.Files;
import java.nio.file.Path;

/** Private fixture emitter. Generated application classes are never loaded or invoked. */
public final class CondyControlFixtures {
    private static final ClassDesc BOOTSTRAPS = ClassDesc.of("java.lang.invoke.ConstantBootstraps");
    private static final ClassDesc LOOKUP = ClassDesc.of("java.lang.invoke.MethodHandles$Lookup");
    private static final ClassDesc METHOD_HANDLE = ClassDesc.of("java.lang.invoke.MethodHandle");
    private static final DirectMethodHandleDesc NULL_CONSTANT = MethodHandleDesc.ofMethod(
            STATIC, BOOTSTRAPS, "nullConstant", MethodTypeDesc.of(CD_Object, LOOKUP, CD_String, CD_Class));

    private CondyControlFixtures() {}

    public static void main(String[] args) throws IOException {
        if (args.length != 1) throw new IllegalArgumentException("Exactly one QA output root required");
        Path root = Path.of(args[0]).toAbsolutePath().normalize();
        Files.createDirectories(root.resolve("auditcontrols"));
        write(root, "CondyNull", DynamicConstantDesc.ofNamed(
                NULL_CONSTANT, "nullValue", CD_String), false);
        write(root, "CondyExtraArgument", DynamicConstantDesc.ofNamed(
                NULL_CONSTANT, "nullValue", CD_Object, "unexpected-extra-argument"), false);
        write(root, "CondyPrimitive", DynamicConstantDesc.ofNamed(
                NULL_CONSTANT, "nullValue", CD_int), false);
        DirectMethodHandleDesc wrongBootstrap = MethodHandleDesc.ofMethod(
                STATIC, BOOTSTRAPS, "primitiveClass", MethodTypeDesc.of(CD_Class, LOOKUP, CD_String, CD_Class));
        write(root, "CondyWrongBootstrap", DynamicConstantDesc.ofNamed(
                wrongBootstrap, "I", CD_Class), false);
        ClassDesc unsafeOwner = ClassDesc.of("auditcontrols.CondyUnsafeHandle");
        DirectMethodHandleDesc invokeBootstrap = MethodHandleDesc.ofMethod(
                STATIC, BOOTSTRAPS, "invoke", MethodTypeDesc.of(CD_Object, LOOKUP, CD_String,
                        CD_Class, METHOD_HANDLE, CD_Object.arrayType()));
        DirectMethodHandleDesc unsafeTarget = MethodHandleDesc.ofMethod(
                STATIC, unsafeOwner, "unsafe", MethodTypeDesc.of(CD_Object));
        write(root, "CondyUnsafeHandle", DynamicConstantDesc.ofNamed(
                invokeBootstrap, "unsafeValue", CD_Object, unsafeTarget), true);
    }

    private static void write(Path root, String name, DynamicConstantDesc<?> constant,
            boolean includeUnsafeHelper) throws IOException {
        ClassDesc owner = ClassDesc.of("auditcontrols." + name);
        ClassDesc result = constant.constantType().isPrimitive() ? CD_int : CD_Object;
        byte[] bytes = ClassFile.of().build(owner, builder -> {
            builder.withVersion(ClassFile.JAVA_27_VERSION, 0)
                    .withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_FINAL | ClassFile.ACC_SUPER)
                    .withMethodBody("resolve", MethodTypeDesc.of(result, CD_String),
                            ClassFile.ACC_PUBLIC | ClassFile.ACC_STATIC, code -> {
                                code.ldc(constant);
                                if (result.equals(CD_int)) code.ireturn();
                                else code.areturn();
                            });
            if (includeUnsafeHelper) {
                ClassDesc path = ClassDesc.of("java.nio.file.Path");
                ClassDesc options = ClassDesc.of("java.nio.file.LinkOption");
                builder.withMethodBody("unsafe", MethodTypeDesc.of(CD_Object),
                        ClassFile.ACC_PRIVATE | ClassFile.ACC_STATIC,
                        code -> code.aconst_null().iconst_0().anewarray(options)
                                .invokestatic(ClassDesc.of("java.nio.file.Files"), "exists",
                                        MethodTypeDesc.of(CD_boolean, path, options.arrayType()))
                                .pop().aconst_null().areturn());
            }
        });
        Files.write(root.resolve("auditcontrols").resolve(name + ".class"), bytes);
    }
}
