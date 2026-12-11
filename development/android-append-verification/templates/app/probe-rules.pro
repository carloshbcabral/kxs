# Keep only the framework-created Instrumentation entry point.
-keep class kotlinxmlsigner.appendandroid.AppendInstrumentation {
    public <init>();
    public void onCreate(android.os.Bundle);
    public void onStart();
}
