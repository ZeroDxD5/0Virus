package com.zerovirus.app.domain.model

enum class RiskLevel(val label: String, val weight: Int) {
    SEGURO("Seguro", 0),
    PRECAUCION("Precaución", 1),
    PELIGROSO("Alto Riesgo", 2)
}

enum class ScanCategory(val label: String) {
    LINK("Enlace"),
    FILE_APK("Archivo / APK"),
    DEVICE_AUDIT("Diagnóstico")
}

enum class EngineFilter(val label: String) {
    ALL("Todos"),
    DETECTED("Detectados"),
    CLEAN("Limpios")
}

data class EngineVerdict(
    val engineName: String,
    val category: String,
    val isDetected: Boolean,
    val severity: RiskLevel,
    val verdictLabel: String,
    val detail: String
)

data class SecurityFinding(
    val title: String,
    val detail: String,
    val severity: RiskLevel,
    val recommendation: String = ""
)

data class SensitivePermissionMatch(
    val permission: String,
    val label: String,
    val description: String,
    val severity: RiskLevel
)

data class LinkAnalysisResult(
    val rawInput: String,
    val normalizedUrl: String,
    val scheme: String,
    val host: String,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<SecurityFinding>,
    val engineVerdicts: List<EngineVerdict> = emptyList(),
    val analyzedAtMillis: Long = System.currentTimeMillis()
) {
    val detectedEnginesCount: Int get() = engineVerdicts.count { it.isDetected }
    val totalEnginesCount: Int get() = engineVerdicts.size
}

data class FileScanResult(
    val fileName: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val detectedFormat: String,
    val isApk: Boolean,
    val packageName: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdk: Int? = null,
    val targetSdk: Int? = null,
    val certificateSha256: String? = null,
    val sensitivePermissions: List<SensitivePermissionMatch> = emptyList(),
    val dexCount: Int = 0,
    val nativeArchs: List<String> = emptyList(),
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<SecurityFinding>,
    val engineVerdicts: List<EngineVerdict> = emptyList(),
    val scanDurationMs: Long,
    val scannedAtMillis: Long = System.currentTimeMillis()
) {
    val detectedEnginesCount: Int get() = engineVerdicts.count { it.isDetected }
    val totalEnginesCount: Int get() = engineVerdicts.size
}

data class InstalledAppAudit(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val isSystemApp: Boolean,
    val installerPackage: String?,
    val sensitivePermissions: List<SensitivePermissionMatch>,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val heuristicNotes: List<String>
)

enum class AppAuditFilter(val label: String) {
    ALL("Todas"),
    HIGH_RISK("Alto riesgo"),
    MEDIUM_LOW_RISK("Riesgo medio / bajo"),
    SYSTEM("Sistema / Preinstaladas"),
    USER("Apps de usuario");

    fun matches(app: InstalledAppAudit): Boolean = when (this) {
        ALL -> true
        HIGH_RISK -> app.riskLevel == RiskLevel.PELIGROSO
        MEDIUM_LOW_RISK -> app.riskLevel == RiskLevel.PRECAUCION || app.riskLevel == RiskLevel.SEGURO
        SYSTEM -> app.isSystemApp
        USER -> !app.isSystemApp
    }
}

data class InstalledAppGroup(
    val id: String,
    val title: String,
    val severity: RiskLevel,
    val isSystemGroup: Boolean,
    val apps: List<InstalledAppAudit>
)

object AppAuditOrganizer {
    fun filterApps(apps: List<InstalledAppAudit>, filter: AppAuditFilter): List<InstalledAppAudit> =
        apps.filter { filter.matches(it) }

    fun countByFilter(apps: List<InstalledAppAudit>): Map<AppAuditFilter, Int> =
        AppAuditFilter.entries.associateWith { filter -> apps.count { filter.matches(it) } }

    fun groupApps(apps: List<InstalledAppAudit>): List<InstalledAppGroup> {
        val highUser = apps.filter { it.riskLevel == RiskLevel.PELIGROSO && !it.isSystemApp }
        val highSystem = apps.filter { it.riskLevel == RiskLevel.PELIGROSO && it.isSystemApp }
        val medLowUser = apps.filter { it.riskLevel != RiskLevel.PELIGROSO && !it.isSystemApp }
        val medLowSystem = apps.filter { it.riskLevel != RiskLevel.PELIGROSO && it.isSystemApp }

        return listOfNotNull(
            highUser.takeIf { it.isNotEmpty() }?.let {
                InstalledAppGroup(
                    id = "high_user",
                    title = "Alto riesgo · Apps de usuario",
                    severity = RiskLevel.PELIGROSO,
                    isSystemGroup = false,
                    apps = it
                )
            },
            highSystem.takeIf { it.isNotEmpty() }?.let {
                InstalledAppGroup(
                    id = "high_system",
                    title = "Alto riesgo · Sistema / Preinstaladas",
                    severity = RiskLevel.PELIGROSO,
                    isSystemGroup = true,
                    apps = it
                )
            },
            medLowUser.takeIf { it.isNotEmpty() }?.let {
                InstalledAppGroup(
                    id = "med_low_user",
                    title = "Riesgo medio / bajo · Apps de usuario",
                    severity = RiskLevel.PRECAUCION,
                    isSystemGroup = false,
                    apps = it
                )
            },
            medLowSystem.takeIf { it.isNotEmpty() }?.let {
                InstalledAppGroup(
                    id = "med_low_system",
                    title = "Riesgo medio / bajo · Sistema / Preinstaladas",
                    severity = RiskLevel.PRECAUCION,
                    isSystemGroup = true,
                    apps = it
                )
            }
        )
    }
}

data class DeviceSettingCheck(
    val id: String,
    val title: String,
    val currentValue: String,
    val isSecure: Boolean,
    val severity: RiskLevel,
    val recommendation: String,
    val settingsAction: String? = null
)

data class DeviceAuditResult(
    val securityScore: Int,
    val riskLevel: RiskLevel,
    val androidVersion: String,
    val apiLevel: Int,
    val securityPatch: String,
    val deviceModel: String,
    val totalAppsScanned: Int,
    val flaggedAppsCount: Int,
    val settingChecks: List<DeviceSettingCheck>,
    val flaggedApps: List<InstalledAppAudit>,
    val recommendedSteps: List<String>,
    val auditedAtMillis: Long = System.currentTimeMillis()
)
