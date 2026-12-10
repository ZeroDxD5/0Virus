import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

val localProps = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use { load(it) }
    }
}

fun readConfigValue(key: String, defaultValue: String): String {
    val fromGradleProp = project.findProperty(key)?.toString()?.takeIf { it.isNotBlank() }
    val fromLocalProp = localProps.getProperty(key)?.takeIf { it.isNotBlank() }
    val fromEnv = System.getenv(key)?.takeIf { it.isNotBlank() }
    return fromGradleProp ?: fromLocalProp ?: fromEnv ?: defaultValue
}

fun String.escapeBuildConfig(): String =
    replace("\\", "\\\\").replace("\"", "\\\"")

val appVersionName = readConfigValue("APP_VERSION_NAME", "1.0.0")
val appVersionCode = readConfigValue("APP_VERSION_CODE", "1").toIntOrNull() ?: 1
val appReleaseUrl = readConfigValue(
    "APP_RELEASE_URL",
    "https://api.github.com/repos/zerovirus-app/0virus-android/releases/latest"
)
val appUpdateToken = readConfigValue("APP_UPDATE_TOKEN", "")

android {
    namespace = "com.zerovirus.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.zerovirus.app"
        minSdk = 26
        targetSdk = 35
        versionCode = appVersionCode
        versionName = appVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        buildConfigField("String", "APP_VERSION_NAME", "\"${appVersionName.escapeBuildConfig()}\"")
        buildConfigField("int", "APP_VERSION_CODE", "$appVersionCode")
        buildConfigField("String", "APP_RELEASE_URL", "\"${appReleaseUrl.escapeBuildConfig()}\"")
        buildConfigField("String", "APP_UPDATE_TOKEN", "\"${appUpdateToken.escapeBuildConfig()}\"")
    }

    signingConfigs {
        create("zeroVirusDebugKey") {
            storeFile = file("debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("zeroVirusDebugKey")
            isDebuggable = true
        }
        release {
            // Firma compartida con debug.keystore en app/ para actualizar encima sin desinstalar
            signingConfig = signingConfigs.getByName("zeroVirusDebugKey")
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.navigation.compose)

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.ui.tooling)
}
