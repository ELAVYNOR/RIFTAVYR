# Quiver Java bridge

This component is a Java extension with its own build. The Python distribution and the dashboard do not load the extension. A working preview therefore tells you nothing about the state of this bridge.

## Source and compatibility

The entry point is `src/main/java/Extension.java`. The Gradle build targets Java 21 and declares the Montoya API as a compile-only dependency. Jackson is a runtime dependency. Check `build.gradle.kts` for the pinned versions when investigating a compatibility issue.

The extension creates a loopback listener. The process that hosts Java reads `QUIVER_BURP_BRIDGE_PORT` and defaults to 1338. The Python client resolves its address separately. Changing a value in a Python environment file cannot reconfigure an already running Java process.

## Review a connection issue

Record the host application version, Java version, extension build and a sanitized error. Distinguish a listener that did not start from a client that could not reach it. Keep the listener and recorded traffic private. Avoid attaching requests, cookies or session material to an issue.

Return to the [integration guide](../docs/integrations.md).
