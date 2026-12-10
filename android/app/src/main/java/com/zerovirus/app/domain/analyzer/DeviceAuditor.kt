package com.zerovirus.app.domain.analyzer

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.data.local.ThreatSignatureDao
import com.zerovirus.app.data.local.ThreatSignatureType
import com.zerovirus.app.domain.model.DeviceAuditResult
import com.zerovirus.app.domain.model.DeviceSettingCheck
import com.zerovirus.app.domain.model.InstalledAppAudit
import com.zerovirus.app.domain.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.temporal.ChronoUnit

class DeviceAuditor(
    private val context: Context,
    private val threatSignatureDao: ThreatSignatureDao? = null
) {

    private val trustedInstallers = setOf(
        "com.android.vending", // Google Play Store
        "com.sec.android.app.samsungapps", // Galaxy Store
        "com.amazon.venezia", // Amazon Appstore
        "org.fdroid.fdroid"
    )

    suspend fun runAudit(): DeviceAuditResult = withContext(Dispatchers.IO) {
        val settingChecks = mutableListOf<DeviceSettingCheck>()
        var penalty = 0

        // 1. Versión de Android
        val apiLevel = Build.VERSION.SDK_INT
        val androidRelease = Build.VERSION.RELEASE ?: "Desconocida"
        val isOutdatedAndroid = apiLevel < Build.VERSION_CODES.R // < Android 11
        if (isOutdatedAndroid) penalty += 14
        settingChecks += DeviceSettingCheck(
            id = "android_version",
            title = "Versión de Android",
            currentValue = "Android $androidRelease (API $apiLevel)",
            isSecure = !isOutdatedAndroid,
            severity = if (isOutdatedAndroid) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
            recommendation = if (isOutdatedAndroid) {
                "Tu versión de Android ya no recibe parches activos en muchos equipos. Verificá actualizaciones del sistema."
            } else {
                "Versión moderna con controles reforzados de permisos y almacenamiento."
            },
            settingsAction = Settings.ACTION_DEVICE_INFO_SETTINGS
        )

        // 2. Parche de seguridad
        val securityPatch = Build.VERSION.SECURITY_PATCH ?: "Desconocido"
        val patchMonthsOld = calculateMonthsSincePatch(securityPatch)
        val patchSeverity = when {
            patchMonthsOld == null -> RiskLevel.PRECAUCION
            patchMonthsOld > 12 -> RiskLevel.PELIGROSO
            patchMonthsOld > 6 -> RiskLevel.PRECAUCION
            else -> RiskLevel.SEGURO
        }
        when (patchSeverity) {
            RiskLevel.PELIGROSO -> penalty += 18
            RiskLevel.PRECAUCION -> penalty += 8
            RiskLevel.SEGURO -> Unit
        }
        settingChecks += DeviceSettingCheck(
            id = "security_patch",
            title = "Parche de seguridad Android",
            currentValue = if (patchMonthsOld != null) {
                "$securityPatch (hace $patchMonthsOld meses)"
            } else {
                securityPatch
            },
            isSecure = patchSeverity == RiskLevel.SEGURO,
            severity = patchSeverity,
            recommendation = when (patchSeverity) {
                RiskLevel.SEGURO -> "El nivel de parche de seguridad está al día."
                RiskLevel.PRECAUCION -> "El parche tiene más de 6 meses. Revisá actualizaciones del sistema."
                RiskLevel.PELIGROSO -> "El parche de seguridad supera los 12 meses de antigüedad, dejando vulnerabilidades conocidas abiertas."
            },
            settingsAction = Settings.ACTION_SECURITY_SETTINGS
        )

        // 3. Opciones de desarrollador
        val devOptionsEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        }.getOrDefault(false)
        if (devOptionsEnabled) penalty += 8
        settingChecks += DeviceSettingCheck(
            id = "dev_options",
            title = "Opciones de desarrollador",
            currentValue = if (devOptionsEnabled) "Activadas" else "Desactivadas",
            isSecure = !devOptionsEnabled,
            severity = if (devOptionsEnabled) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
            recommendation = if (devOptionsEnabled) {
                "Si no estás desarrollando o depurando apps, desactivá las Opciones de desarrollador."
            } else {
                "Opciones avanzadas desactivadas correctamente."
            },
            settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
        )

        // 4. Depuración USB (ADB) e inalámbrica
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        val wifiAdbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, "adb_wifi_enabled", 0) == 1
        }.getOrDefault(false)
        val anyAdb = adbEnabled || wifiAdbEnabled
        if (anyAdb) penalty += 16
        settingChecks += DeviceSettingCheck(
            id = "adb_debugging",
            title = "Depuración USB / Inalámbrica (ADB)",
            currentValue = when {
                adbEnabled && wifiAdbEnabled -> "USB y Wi-Fi activos"
                adbEnabled -> "Depuración USB activa"
                wifiAdbEnabled -> "Depuración inalámbrica activa"
                else -> "Desactivada"
            },
            isSecure = !anyAdb,
            severity = if (anyAdb) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
            recommendation = if (anyAdb) {
                "Desactivá la depuración USB/Wi-Fi cuando no la uses para evitar acceso físico o por red ADB."
            } else {
                "Superficie ADB cerrada correctamente."
            },
            settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
        )

        // 5. Bloqueo de pantalla seguro
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isDeviceSecure = keyguardManager?.isDeviceSecure ?: false
        if (!isDeviceSecure) penalty += 22
        settingChecks += DeviceSettingCheck(
            id = "lockscreen",
            title = "Bloqueo de pantalla (PIN / Biometría)",
            currentValue = if (isDeviceSecure) "Protegido" else "Sin bloqueo seguro",
            isSecure = isDeviceSecure,
            severity = if (isDeviceSecure) RiskLevel.SEGURO else RiskLevel.PELIGROSO,
            recommendation = if (isDeviceSecure) {
                "El dispositivo requiere autenticación para desbloquearse y proteger el cifrado."
            } else {
                "Configurá urgentemente un PIN, patrón o huella digital en Ajustes de Seguridad."
            },
            settingsAction = Settings.ACTION_SECURITY_SETTINGS
        )

        // 6. Integridad de compilación del sistema (test-keys)
        val buildTags = Build.TAGS.orEmpty()
        val hasTestKeys = buildTags.contains("test-keys", ignoreCase = true)
        if (hasTestKeys) penalty += 15
        settingChecks += DeviceSettingCheck(
            id = "build_integrity",
            title = "Firma e integridad del sistema",
            currentValue = "${Build.TYPE} / ${buildTags.ifBlank { "sin tags" }}",
            isSecure = !hasTestKeys,
            severity = if (hasTestKeys) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
            recommendation = if (hasTestKeys) {
                "El sistema reporta claves de prueba (test-keys), típico de ROMs personalizadas o entornos modificados."
            } else {
                "Compilación firmada con release-keys estándar."
            }
        )

        // 7. Auditar aplicaciones instaladas y permisos sensibles
        val pm = context.packageManager
        val installedPackages = getInstalledPackagesCompat(pm)
        val packageSignatures = runCatching {
            threatSignatureDao?.getByType(ThreatSignatureType.PACKAGE_NAME.name)
        }.getOrNull().orEmpty().ifEmpty { KnownThreatsRepository.defaultPackageSignatures() }
        val auditedApps = mutableListOf<InstalledAppAudit>()
        var appsWithInstallPerm = 0

        for (pkgInfo in installedPackages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            if (pkgInfo.packageName == context.packageName) continue

            val isSystemPartition = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystemApp = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isPureSystemApp = isSystemPartition && !isUpdatedSystemApp

            val requested = pkgInfo.requestedPermissions.orEmpty()
            val grantFlags = pkgInfo.requestedPermissionsFlags

            // Evaluar permisos sensibles declarados y otorgados (o declarados si no hay runtime flag)
            val sensitiveMatches = requested.mapIndexedNotNull { index, perm ->
                val match = KnownThreatsRepository.matchPermission(perm) ?: return@mapIndexedNotNull null
                val isGranted = if (grantFlags != null && index < grantFlags.size) {
                    (grantFlags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                } else {
                    true
                }
                // Para permisos especiales (Accessibility / DeviceAdmin / Overlay / InstallPackages), suelen validarse aparte o declararse en manifest
                val isSpecialManifestPerm = perm.contains("BIND_") ||
                    perm.contains("SYSTEM_ALERT_WINDOW") ||
                    perm.contains("REQUEST_INSTALL_PACKAGES")
                if (isGranted || isSpecialManifestPerm) match else null
            }.distinctBy { it.permission }

            val matchedPkgSignature = KnownThreatsRepository.matchPackageSignature(pkgInfo.packageName, packageSignatures)

            if (sensitiveMatches.isEmpty() && matchedPkgSignature == null) continue

            val installer = getInstallerPackage(pm, pkgInfo.packageName)
            val isSideloaded = !isSystemPartition && (installer == null || installer !in trustedInstallers)

            val permSet = sensitiveMatches.map { it.permission }.toSet()
            if (!isSystemPartition && "android.permission.REQUEST_INSTALL_PACKAGES" in permSet) {
                appsWithInstallPerm++
            }

            // En apps de sistema puras solo reportamos si hay una combinación muy agresiva o firma de paquete riesgoso
            if (isPureSystemApp && sensitiveMatches.size < 4 && matchedPkgSignature == null) continue

            var appScore = sensitiveMatches.sumOf { KnownThreatsRepository.weightForPermission(it.permission) }
            val notes = mutableListOf<String>()

            if (matchedPkgSignature != null) {
                appScore = maxOf(appScore, 85)
                notes += "Firma local de paquete riesgoso (${matchedPkgSignature.familyName}): ${matchedPkgSignature.description}"
            }

            if (isSideloaded) {
                appScore += 18
                notes += "Instalada por fuera de tienda oficial (${installer ?: "origen desconocido / APK manual"})."
            }

            if ("android.permission.BIND_ACCESSIBILITY_SERVICE" in permSet &&
                ("android.permission.SYSTEM_ALERT_WINDOW" in permSet || "android.permission.READ_SMS" in permSet)
            ) {
                appScore += 25
                notes += "Combina Accesibilidad con superposición o lectura de SMS."
            }

            if ("android.permission.REQUEST_INSTALL_PACKAGES" in permSet && isSideloaded) {
                appScore += 15
                notes += "App externa con capacidad de instalar otros APKs."
            }

            val clampedAppScore = appScore.coerceIn(0, 100)
            val appRisk = when {
                clampedAppScore >= 45 -> RiskLevel.PELIGROSO
                clampedAppScore >= 20 -> RiskLevel.PRECAUCION
                else -> RiskLevel.SEGURO
            }

            if (appRisk != RiskLevel.SEGURO || isSideloaded || matchedPkgSignature != null) {
                val appLabel = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(pkgInfo.packageName)
                auditedApps += InstalledAppAudit(
                    appName = appLabel,
                    packageName = pkgInfo.packageName,
                    versionName = pkgInfo.versionName ?: "1.0",
                    isSystemApp = isSystemPartition,
                    installerPackage = installer,
                    sensitivePermissions = sensitiveMatches.sortedByDescending { it.severity.weight },
                    riskScore = clampedAppScore,
                    riskLevel = appRisk,
                    heuristicNotes = notes
                )
            }
        }

        val sortedFlagged = auditedApps.sortedByDescending { it.riskScore }
        val highRiskAppsCount = sortedFlagged.count { it.riskLevel == RiskLevel.PELIGROSO }
        val mediumRiskAppsCount = sortedFlagged.count { it.riskLevel == RiskLevel.PRECAUCION }

        // 8. Origen de instalación de APKs en el dispositivo
        val canInstallThisApp = pm.canRequestPackageInstalls()
        settingChecks += DeviceSettingCheck(
            id = "unknown_sources",
            title = "Origen de instalación de APKs",
            currentValue = "$appsWithInstallPerm apps de usuario con permiso de instalar APKs",
            isSecure = appsWithInstallPerm <= 1 && !canInstallThisApp,
            severity = if (appsWithInstallPerm >= 3) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
            recommendation = if (appsWithInstallPerm >= 3) {
                "Revisá en Ajustes qué apps (navegadores o mensajería) tienen permiso para instalar aplicaciones desconocidas y revocá las innecesarias."
            } else {
                "Cantidad acotada de apps habilitadas para instalar paquetes."
            },
            settingsAction = Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES
        )

        penalty += (highRiskAppsCount * 10).coerceAtMost(30)
        penalty += (mediumRiskAppsCount * 3).coerceAtMost(12)

        val finalSecurityScore = (100 - penalty).coerceIn(0, 100)
        val overallRisk = when {
            finalSecurityScore < 55 -> RiskLevel.PELIGROSO
            finalSecurityScore < 82 -> RiskLevel.PRECAUCION
            else -> RiskLevel.SEGURO
        }

        val recommendations = buildList {
            settingChecks.filter { !it.isSecure }.forEach { check ->
                add("${check.title}: ${check.recommendation}")
            }
            if (highRiskAppsCount > 0) {
                add("Revisá las $highRiskAppsCount aplicaciones marcadas en Alto Riesgo y revocá permisos de Accesibilidad, Superposición o SMS que no sean imprescindibles.")
            }
            if (isEmpty()) {
                add("Tu dispositivo presenta una configuración sólida. Mantené las actualizaciones del sistema al día y escaneá APKs antes de instalarlos.")
            }
        }

        DeviceAuditResult(
            securityScore = finalSecurityScore,
            riskLevel = overallRisk,
            androidVersion = androidRelease,
            apiLevel = apiLevel,
            securityPatch = securityPatch,
            deviceModel = "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL}",
            totalAppsScanned = installedPackages.size,
            flaggedAppsCount = sortedFlagged.size,
            settingChecks = settingChecks,
            flaggedApps = sortedFlagged,
            recommendedSteps = recommendations
        )
    }

    private fun getInstalledPackagesCompat(pm: PackageManager): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }
    }

    private fun getInstallerPackage(pm: PackageManager, packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()
    }

    private fun calculateMonthsSincePatch(patch: String): Long? {
        return runCatching {
            val patchDate = LocalDate.parse(patch.trim())
            val now = LocalDate.now()
            ChronoUnit.MONTHS.between(patchDate, now).coerceAtLeast(0)
        }.getOrNull()
    }
}
