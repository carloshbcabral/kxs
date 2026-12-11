import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.Map;
import java.util.ServiceLoader;

public final class InstalledRuntimeIdentity {
  private InstalledRuntimeIdentity() {}

  private static void emit(String key, String value) {
    String encoded = Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    System.out.println(key + "\t" + encoded);
  }

  private static String requireString(Object value, String description) {
    if (value instanceof String text) {
      return text;
    }
    throw new IllegalStateException(description + " is not a String");
  }

  private static void emitOrigin(Class<?> type) throws java.io.IOException, NoSuchAlgorithmException {
    if (type.getProtectionDomain().getCodeSource() == null) {
      throw new IllegalStateException("No bound code source for " + type.getName());
    }
    emit("origin", type.getName() + "\t" + type.getProtectionDomain().getCodeSource().getLocation());
    URL resource = type.getResource("/" + type.getName().replace('.', '/') + ".class");
    if (resource == null) {
      throw new IllegalStateException("No actual class resource for " + type.getName());
    }
    emit("classResource", type.getName() + "\t" + resource);
    try (InputStream input = resource.openStream()) {
      String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
      emit("classSha256", type.getName() + "\t" + hash);
    }
  }

  public static void main(String[] args) throws ReflectiveOperationException, java.io.IOException, NoSuchAlgorithmException {
    if (args.length != 2) {
      throw new IllegalArgumentException("Expected embedded compiler and private Detekt versions");
    }
    Class<?> compilerClass = Class.forName("org.jetbrains.kotlin.config.KotlinCompilerVersion");
    String compiler = requireString(compilerClass.getField("VERSION").get(null), "Compiler version");
    Class<?> versions = Class.forName("dev.detekt.api.internal.VersionsKt");
    String generated = requireString(versions.getMethod("whichKotlin").invoke(null), "Generated compiler identity");
    String detekt = requireString(versions.getMethod("whichDetekt").invoke(null), "Private Detekt version");
    if (!compiler.equals(args[0]) || !generated.equals(args[0]) || !detekt.equals(args[1])) {
      throw new IllegalStateException("Actual compiler/generated/private version identity mismatch");
    }
    emit("compiler", compiler);
    emit("generatedCompiler", generated);
    emit("detekt", detekt);
    emitOrigin(compilerClass);
    emitOrigin(versions);
    emitOrigin(Class.forName("dev.detekt.detekt_api.BuildConfig"));
    emitOrigin(Class.forName("dev.detekt.cli.Main", false, InstalledRuntimeIdentity.class.getClassLoader()));
    emitOrigin(Class.forName("dev.detekt.core.settings.EnvironmentFacade", false, InstalledRuntimeIdentity.class.getClassLoader()));
    emitOrigin(Class.forName("org.apache.log4j.Level", false, InstalledRuntimeIdentity.class.getClassLoader()));
    emitOrigin(Class.forName("com.intellij.openapi.util.NlsSafe", false, InstalledRuntimeIdentity.class.getClassLoader()));
    emitOrigin(Class.forName("com.intellij.util.containers.ConcurrentIntObjectHashMap"));
    emitOrigin(Class.forName("com.intellij.concurrency.VarHandleWrapperImpl", false, InstalledRuntimeIdentity.class.getClassLoader()));
    Enumeration<URL> resources = InstalledRuntimeIdentity.class.getClassLoader().getResources("META-INF/compiler.version");
    int resourceCount = 0;
    while (resources.hasMoreElements()) {
      URL url = resources.nextElement();
      String value;
      try (InputStream input = url.openStream()) {
        value = new String(input.readAllBytes(), StandardCharsets.UTF_8).strip();
      }
      if (!value.equals(args[0])) {
        throw new IllegalStateException("Unexpected compiler.version resource at " + url);
      }
      emit("compilerResource", url + "\t" + value);
      resourceCount++;
    }
    if (resourceCount == 0) {
      throw new IllegalStateException("Missing actual compiler.version resource");
    }
    Class<?> service = Class.forName("dev.detekt.api.RuleSetProvider");
    ServiceLoader<?> providers = ServiceLoader.load(service);
    int providerCount = 0;
    for (Object provider : providers) {
      Object ruleSet = provider.getClass().getMethod("instance").invoke(provider);
      if (ruleSet == null) {
        throw new IllegalStateException("Null rule set for " + provider.getClass().getName());
      }
      emit("provider", provider.getClass().getName());
      emitOrigin(provider.getClass());
      emit("ruleSet", provider.getClass().getName() + "\t" + ruleSet.getClass().getName());
      Object rules = ruleSet.getClass().getMethod("getRules").invoke(ruleSet);
      if (!(rules instanceof Map<?, ?> map) || map.isEmpty()) {
        throw new IllegalStateException("No actual rules for " + provider.getClass().getName());
      }
      emit("ruleCount", provider.getClass().getName() + "\t" + map.size());
      emit("providerGroup", provider.getClass().getName() + "\t" + ruleSet.getClass().getMethod("getId").invoke(ruleSet));
      providerCount++;
    }
    emit("providerCount", Integer.toString(providerCount));
    emit("completed", "true");
  }
}
