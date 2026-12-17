buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        // Kotlin 2.4.10 生成的 metadata 需要 R8 9.1.29+ 才能解析；AGP 8.13.2 内置 R8 过旧，
        // 会把 metadata 解析失败当作告警刷屏。用 buildscript classpath 覆盖为兼容版本。
        classpath("com.android.tools:r8:9.1.57")
    }
}

plugins {
    id("com.android.application") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.4.10" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.10" apply false
}
