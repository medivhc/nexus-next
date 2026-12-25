# Keep JNI shim class and native methods intact when reusing libnexus_android.so.
-keep class link.bewith.nexus.NexusCore { *; }
