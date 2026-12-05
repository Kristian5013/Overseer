// Overseer Android app — root build file.
//
// The C daemon (core/, tools/) is built separately (cc / make); this Gradle
// project is only the Kotlin/Compose UI that talks to overseerd over its
// JSON-lines socket. Versions are a coherent set for Gradle 9.x.
plugins {
    id("com.android.application") version "8.13.0" apply false
    id("org.jetbrains.kotlin.android") version "2.1.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.1.20" apply false
}