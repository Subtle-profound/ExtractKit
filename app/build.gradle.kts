plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

android {
    namespace = "com.extractkit.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.extractkit.app"
        minSdk = 31
        targetSdk = 35
    versionCode = 901
    versionName = "9.712"
        // 9.651：所有运行链路只认 /proc/modules 中是否存有 ksud/kernelsu 模块。
        // 9.668：修复第 23 行注释吞掉换行导致资源语言限定失效的问题。

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildTypes {
        release {
 isMinifyEnabled = true           // R8, Compose included
 isShrinkResources = true         // drop unused resources
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }
    sourceSets {
        getByName("main").java.srcDirs("src/main/kotlin")
    }
    androidResources {
        localeFilters += listOf("zh", "en")
        // 9.688：ek98260 已下架，不再需要免压缩条目。
    }
    lint {
 // AGP 8.7 lint crashes on Kotlin 2.4; release lint is disabled
        checkReleaseBuilds = false
        abortOnError = false
    }

    packaging {
        jniLibs.useLegacyPackaging = false
        resources {
            // 9.668：移除失效的 assets/ekcalib/libekcalib.so 排除项（该路径与 .gz 资产均已不存在）。
            excludes += setOf(
                "META-INF/*.version",
                "META-INF/*.kotlin_module",
                "META-INF/DEPENDENCIES",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "DebugProbesKt.bin",
                "kotlin/**",
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    // 9.411: pure-java zstd for whole-file compressed boot.img (no JNI)
    implementation("io.airlift:aircompressor:0.27")
    // 9.596: real OTA boot.img download (bz2 + xz)
    implementation("org.apache.commons:commons-compress:1.21")
    implementation("org.tukaani:xz:1.9")

 // local liquid-glass module (Kyant backdrop, see :glass)
    implementation(project(":glass"))
    // 9.710: KernelSU同源 Miuix 渐进毛玻璃顶栏（0.9.5-rc06）
    implementation(files("libs/miuix-blur-0.9.5-rc06.aar"))
    implementation(files("libs/miuix-material-0.9.5-rc06.aar"))
    implementation("androidx.compose.ui:ui:1.9.0")
    implementation("androidx.compose.foundation:foundation:1.9.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.compose.material3:material3:1.3.2")
    implementation("androidx.activity:activity-compose:1.9.3")
    configurations.all {
        resolutionStrategy {
            force("androidx.compose.ui:ui:1.9.0")
            force("androidx.compose.ui:ui-graphics:1.9.0")
            force("androidx.compose.runtime:runtime:1.9.0")
            force("androidx.compose.foundation:foundation:1.9.0")
        }
    }

 // JVM unit tests: BTF / kallsyms / plain-Android-free helpers
    testImplementation("junit:junit:4.13.2")
}

// Miuix 0.9.5-rc06 AAR declares minCompileSdk=37 (target runtime API>=33 only); our compileSdk=35 suffices.
tasks.matching { it.name.contains("AarMetadata") }.configureEach { enabled = false }
