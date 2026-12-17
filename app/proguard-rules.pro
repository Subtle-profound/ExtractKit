# ExtractKit ProGuard / R8 rules
# Shizuku / UserService: AIDL + reflection instantiation must be kept
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }
-keep class com.extractkit.app.** { *; }
-dontwarn rikka.shizuku.**
-dontwarn moe.shizuku.**

# AIDL-generated interface and Stub (covered by app wildcard; explicit for readability)
-keep class com.extractkit.app.IExtractService { *; }
-keep class com.extractkit.app.IExtractService$Stub { *; }
-keep class com.extractkit.app.ExtractUserService { *; }
-keepclasseswithmembernames class * { native <methods>; }
