# Keep JNI shim classes and native methods/callbacks intact when reusing libnexus_android.so.
-keep class link.bewith.nexus.NexusCore { *; }
-keep class link.bewith.nexus.NexusVpnService { *; }
