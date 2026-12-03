pluginManagement {
    val flutterSdkPath =
        run {
            val properties = java.util.Properties()
            val localProperties = file("local.properties")
            if (localProperties.isFile) {
                localProperties.inputStream().use { properties.load(it) }
            }
            val flutterSdkPath =
                properties.getProperty("flutter.sdk")
                    ?: System.getenv("FLUTTER_ROOT")?.takeIf { it.isNotBlank() }
            require(flutterSdkPath != null) {
                "flutter.sdk not set in local.properties and FLUTTER_ROOT is unset"
            }
            flutterSdkPath
        }

    includeBuild("$flutterSdkPath/packages/flutter_tools/gradle")

    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

plugins {
    id("dev.flutter.flutter-plugin-loader") version "1.0.0"
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.android") version "2.4.21" apply false
}

include(":app")
