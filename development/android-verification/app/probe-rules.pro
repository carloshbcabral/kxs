# The framework instantiates only this declared Instrumentation entry point.
# Product, codec and all other test classes may shrink, inline and rename normally.
-keep,allowoptimization class kotlinxmlsigner.ecengineandroid.EcdsaEngineInstrumentation {
    public <init>();
    public void onCreate(android.os.Bundle);
    public void onStart();
}
-keep,allowoptimization class kotlinxmlsigner.envelopingandroid.EnvelopingInstrumentation {
    public <init>();
    public void onCreate(android.os.Bundle);
    public void onStart();
}
-keep,allowoptimization class kotlinxmlsigner.detachedandroid.DetachedInstrumentation {
    public <init>();
    public void onCreate(android.os.Bundle);
    public void onStart();
}

-keep class kotlinxmlsigner.multireferenceandroid.MultiReferenceInstrumentation {
    public <init>();
    public void onCreate(android.os.Bundle);
    public void onStart();
}