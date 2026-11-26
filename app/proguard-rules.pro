# Preserve JNI entrypoints for Rust Aether Core bridge
-keep class com.arena.vpn.core.ArenaNative { *; }

# Preserve JNI entrypoints for isolated C11 Shroudly anti-DPI engine
-keep class com.arena.vpn.shroudly.ShroudlyNative { *; }

# Preserve JNI entrypoints registered by hev-socks5-tunnel's JNI_OnLoad
-keep class hev.htproxy.TProxyService { *; }

# Preserve metadata & generic signatures required by Kotlin 2.0 + kotlinx.serialization under R8 Full Mode
-keepattributes *Annotation*, InnerClasses, EnclosingMethod, Signature, RuntimeVisibleAnnotations
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Official R8 Full Mode rules for @Serializable data classes, synthetic constructors,
# $childSerializers, $cachedSerializer$delegate, and @Serializable enums!
-if @kotlinx.serialization.Serializable class **
-keepclassmembers class <1> {
    static <1>$Companion Companion;
}

-if @kotlinx.serialization.Serializable class ** {
    static **$* *;
}
-keepnames class <2>$$<3>

-if @kotlinx.serialization.Serializable class **
-keepclassmembers class <1>$* {
    kotlinx.serialization.KSerializer serializer(...);
}

-if @kotlinx.serialization.Serializable class **
-keep,includedescriptorclasses class <1> { *; }

-keep,includedescriptorclasses @kotlinx.serialization.Serializable class com.arena.vpn.** { *; }
-keep,includedescriptorclasses class com.arena.vpn.**$$serializer { *; }
-keepclassmembers class com.arena.vpn.model.** { *; }
-keepclassmembers enum com.arena.vpn.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# BUG-2026-083: ART rejected the optimized large suspend orchestrator with an
# undefined reference register before Android could instantiate the VPN service.
# Keep this critical lifecycle boundary AND its generated coroutine/lambda classes
# out of optimization/merging/inlining. Deliberately no allowoptimization modifier.
# The rest of the application remains minified/optimized. Revisit only with ART tests.
-keep class com.arena.vpn.service.ArenaVpnService { *; }
-keep class com.arena.vpn.service.ArenaVpnService$* { *; }
