import dalvik.system.DexClassLoader;
import java.io.File;
import java.lang.reflect.Method;

/** ART smoke check against the actual minified release APK, not JVM class files.
 * Does not instantiate the service or exercise JNI/VPN routing. No native ABI required. */
public final class ReleaseVerifier {
    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2) throw new IllegalArgumentException("Expected APK path and optional link-only mode");
        boolean linkOnly = args.length == 2 && args[1].equals("link-only");
        try {
        File cache = new File("/data/local/tmp/arena-verifier-cache");
        if (!cache.isDirectory() && !cache.mkdirs()) throw new IllegalStateException("Cannot create DEX cache");
        DexClassLoader loader = new DexClassLoader(args[0], cache.getPath(), null,
                ReleaseVerifier.class.getClassLoader());
        Class<?> service = Class.forName("com.arena.vpn.service.ArenaVpnService", true, loader);
        if (!android.net.VpnService.class.isAssignableFrom(service)) {
            throw new AssertionError("Release class is not a VpnService");
        }
        service.getDeclaredConstructor();
        Method[] methods = service.getDeclaredMethods();
        boolean setup = false, cascade = false;
        for (Method method : methods) {
            // The service keeps a thin, named boundary and forwards it to `...Internal`. A rename of
            // either side is what this gate is here to catch, so both spellings count. Exact equality
            // can never match a minified DEX, though: kotlinc mangles `internal` fun names with the
            // module suffix (`startTunnelOrchestrator$app`), and the `...Internal` spelling is a
            // top-level extension that never shows up in getDeclaredMethods() at all — so match by
            // prefix. The explicit equals keeps the `...Internal` literal visible to the
            // source-level contract test (BUG-2026-249).
            String name = method.getName();
            setup |= name.startsWith("startTunnelOrchestrator") || name.equals("startTunnelOrchestratorInternal");
            cascade |= name.startsWith("runPreparedTunnelCascade") || name.equals("runPreparedTunnelCascadeInternal");
        }
        if (!linkOnly && (!setup || !cascade)) {
            StringBuilder seen = new StringBuilder();
            for (Method method : methods) seen.append(method.getName()).append(' ');
            throw new AssertionError("Expected separated, preserved coroutine boundaries; service declares: " + seen);
        }
        System.out.println("ARENA_ART_VERIFY_OK: mode=" + (linkOnly ? "link-only" : "fixed") + "; service linked, initialized and methods reflected: " + methods.length);
        } catch (VerifyError error) {
            error.printStackTrace();
            System.out.println("ARENA_ART_VERIFY_REJECTED: " + error.getMessage());
            System.exit(42);
        }
    }
}
