package com.zerovirus.app.domain.model

enum class RiskLevel(val label: String, val weight: Int) {
    SEGURO("Seguro", 0),
    PRECAUCION("Precaución", 1),
    PELIGROSO("Alto Riesgo", 2)
}

enum class ScanCategory(val label: String) {
    LINK("Enlace"),
    FILE_APK("Archivo / APK"),
    DEVICE_AUDIT("Diagnóstico"),
    WIFI_NETWORK("Wi-Fi y Red")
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
    val activitiesCount: Int = 0,
    val servicesCount: Int = 0,
    val receiversCount: Int = 0,
    val signerSubject: String? = null,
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

enum class AppAuditSort(val label: String) {
    HIGHEST_RISK("Mayor riesgo"),
    MOST_PERMISSIONS("Más permisos"),
    ALPHABETICAL("Alfabético A-Z")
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

    fun filterAndSortApps(
        apps: List<InstalledAppAudit>,
        filter: AppAuditFilter,
        query: String = "",
        sort: AppAuditSort = AppAuditSort.HIGHEST_RISK
    ): List<InstalledAppAudit> {
        val cleanQuery = query.trim().lowercase()
        val filtered = apps.filter { app ->
            filter.matches(app) && (
                cleanQuery.isBlank() ||
                    app.appName.lowercase().contains(cleanQuery) ||
                    app.packageName.lowercase().contains(cleanQuery)
                )
        }
        return when (sort) {
            AppAuditSort.HIGHEST_RISK -> filtered.sortedWith(
                compareByDescending<InstalledAppAudit> { it.riskScore }
                    .thenByDescending { it.sensitivePermissions.size }
                    .thenBy { it.appName.lowercase() }
            )
            AppAuditSort.MOST_PERMISSIONS -> filtered.sortedWith(
                compareByDescending<InstalledAppAudit> { it.sensitivePermissions.size }
                    .thenByDescending { it.riskScore }
                    .thenBy { it.appName.lowercase() }
            )
            AppAuditSort.ALPHABETICAL -> filtered.sortedWith(
                compareBy<InstalledAppAudit> { it.appName.lowercase() }
                    .thenBy { it.packageName.lowercase() }
            )
        }
    }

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

enum class WifiBand(val label: String) {
    BAND_2_4_GHZ("2.4 GHz"),
    BAND_5_GHZ("5 GHz"),
    BAND_6_GHZ("6 GHz"),
    UNKNOWN("Desconocida")
}

enum class WifiSignalQuality(val label: String) {
    EXCELENTE("Excelente"),
    BUENA("Buena"),
    REGULAR("Regular"),
    DEBIL("Débil"),
    DESCONOCIDA("Sin señal")
}

enum class WifiSecurityType(val label: String, val isEncrypted: Boolean?, val severity: RiskLevel) {
    OPEN("Abierta (Sin cifrado)", false, RiskLevel.PELIGROSO),
    WEP("WEP (Cifrado roto/obsoleto)", true, RiskLevel.PELIGROSO),
    WPA_PSK("WPA / WPA2-PSK", true, RiskLevel.SEGURO),
    WPA3_SAE("WPA3-SAE", true, RiskLevel.SEGURO),
    ENTERPRISE("WPA2 / WPA3 Enterprise (802.1X)", true, RiskLevel.SEGURO),
    OWE("OWE (Enhanced Open)", true, RiskLevel.SEGURO),
    UNKNOWN("No determinado", null, RiskLevel.PRECAUCION)
}

enum class NetworkTransportType(val label: String) {
    WIFI("Wi-Fi"),
    CELLULAR("Datos móviles"),
    ETHERNET("Ethernet"),
    VPN("VPN"),
    OTHER("Otra red"),
    NONE("Sin conexión")
}

data class WifiPermissionStatus(
    val hasFineLocation: Boolean,
    val hasCoarseLocation: Boolean,
    val isLocationServiceEnabled: Boolean
) {
    val hasAnyLocationPermission: Boolean get() = hasFineLocation || hasCoarseLocation
    val canReadFullWifiDetails: Boolean get() = hasAnyLocationPermission && isLocationServiceEnabled
}

enum class WifiScanStatus {
    SUCCESS,
    EMPTY_OR_THROTTLED,
    MISSING_PERMISSION,
    LOCATION_DISABLED,
    WIFI_DISABLED
}

enum class ChannelTrafficLevel(val label: String, val severity: RiskLevel) {
    BAJO("Bajo", RiskLevel.SEGURO),
    MODERADO("Moderado", RiskLevel.PRECAUCION),
    ALTO("Alto", RiskLevel.PELIGROSO)
}

enum class WifiBandFilter(val label: String) {
    BAND_2_4("2.4 GHz"),
    BAND_5("5 GHz"),
    ALL("Todas")
}

data class VisibleWifiAp(
    val ssid: String?,
    val bssid: String?,
    val frequencyMhz: Int,
    val band: WifiBand,
    val channel: Int,
    val rssiDbm: Int,
    val isCurrentConnection: Boolean = false
)

data class ChannelCongestionInfo(
    val band: WifiBand,
    val channel: Int,
    val frequencyMhz: Int,
    val apCount: Int,
    val overlappingCount: Int,
    val strongestRssiDbm: Int?,
    val averageRssiDbm: Int?,
    val trafficLevel: ChannelTrafficLevel,
    val isCurrentChannel: Boolean,
    val interferenceScore: Double
)

data class ChannelRecommendation(
    val band: WifiBand,
    val recommendedChannel: Int,
    val currentChannel: Int?,
    val reason: String,
    val isCurrentOptimal: Boolean
)

data class WifiNetworkAuditResult(
    val isConnected: Boolean,
    val wifiEnabled: Boolean,
    val transportType: NetworkTransportType,
    val hasInternetValidation: Boolean,
    val isCaptivePortal: Boolean,
    val isVpnActive: Boolean,
    val ssid: String?,
    val bssid: String?,
    val frequencyMhz: Int?,
    val band: WifiBand,
    val channel: Int?,
    val rssiDbm: Int?,
    val signalPercent: Int?,
    val signalQuality: WifiSignalQuality,
    val linkSpeedMbps: Int?,
    val rxLinkSpeedMbps: Int?,
    val txLinkSpeedMbps: Int?,
    val wifiStandardLabel: String?,
    val localIpv4: String?,
    val localIpv6: String?,
    val gatewayIp: String?,
    val dnsServers: List<String>,
    val securityType: WifiSecurityType,
    val permissionStatus: WifiPermissionStatus,
    val wifiScanStatus: WifiScanStatus = WifiScanStatus.EMPTY_OR_THROTTLED,
    val visibleAps: List<VisibleWifiAp> = emptyList(),
    val channelCongestion: List<ChannelCongestionInfo> = emptyList(),
    val channelRecommendation: ChannelRecommendation? = null,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<SecurityFinding>,
    val recommendations: List<String>,
    val auditedAtMillis: Long = System.currentTimeMillis()
)

data class DnsProfile(
    val id: String,
    val name: String,
    val description: String,
    val primaryIp: String,
    val secondaryIp: String,
    val privateDnsHostname: String,
    val isCustom: Boolean = false
)

data class DnsLatencyResult(
    val profileId: String,
    val profileName: String,
    val targetTested: String,
    val isReachable: Boolean,
    val latencyMs: Long?,
    val methodLabel: String,
    val errorMessage: String? = null
)

data class GroupedPermissionSection(
    val title: String,
    val permissions: List<SensitivePermissionMatch>
)

object PermissionGrouper {
    private val systemControlPerms = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_DEVICE_ADMIN"
    )
    private val smsCallPerms = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.READ_PHONE_STATE"
    )

    fun groupPermissions(permissions: List<SensitivePermissionMatch>): List<GroupedPermissionSection> {
        if (permissions.isEmpty()) return emptyList()
        val control = permissions.filter { it.permission in systemControlPerms }
        val smsCall = permissions.filter { it.permission in smsCallPerms }
        val privacy = permissions.filter { it.permission !in systemControlPerms && it.permission !in smsCallPerms }

        return listOfNotNull(
            control.takeIf { it.isNotEmpty() }?.let {
                GroupedPermissionSection(
                    title = "Control de pantalla, accesibilidad e instalación",
                    permissions = it
                )
            },
            smsCall.takeIf { it.isNotEmpty() }?.let {
                GroupedPermissionSection(
                    title = "Mensajes SMS y llamadas",
                    permissions = it
                )
            },
            privacy.takeIf { it.isNotEmpty() }?.let {
                GroupedPermissionSection(
                    title = "Privacidad, notificaciones y ubicación",
                    permissions = it
                )
            }
        )
    }
}

data class FolderBatchScanState(
    val isScanning: Boolean = false,
    val folderName: String = "",
    val currentFileName: String = "",
    val scannedCount: Int = 0,
    val totalCount: Int = 0,
    val cleanCount: Int = 0,
    val suspiciousCount: Int = 0,
    val highRiskCount: Int = 0,
    val wasCancelled: Boolean = false,
    val errorMessage: String? = null,
    val results: List<FileScanResult> = emptyList()
)



