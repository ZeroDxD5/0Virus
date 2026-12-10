package com.zerovirus.app.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.zerovirus.app.BuildConfig
import com.zerovirus.app.ZeroVirusApp
import com.zerovirus.app.data.local.AllowlistMatcher
import com.zerovirus.app.data.local.DeviceHealthHistoryEntity
import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.data.local.ThreatSignatureType
import com.zerovirus.app.data.local.TrustedItemEntity
import com.zerovirus.app.data.local.TrustedItemType
import com.zerovirus.app.data.local.WifiNetworkEntity
import com.zerovirus.app.domain.analyzer.LinkAnalyzer
import com.zerovirus.app.domain.analyzer.WifiCalculations
import com.zerovirus.app.domain.model.DeviceAuditResult
import com.zerovirus.app.domain.model.DnsLatencyResult
import com.zerovirus.app.domain.model.DnsProfile
import com.zerovirus.app.domain.model.FileScanResult
import com.zerovirus.app.domain.model.FolderBatchScanState
import com.zerovirus.app.domain.model.LinkAnalysisResult
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.ScanCategory
import com.zerovirus.app.domain.model.WifiNetworkAuditResult
import com.zerovirus.app.updater.ReleaseInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data class UpToDate(val currentVersion: String, val release: ReleaseInfo) : UpdateUiState
    data class UpdateAvailable(val release: ReleaseInfo) : UpdateUiState
    data class Downloading(val release: ReleaseInfo, val bytesDownloaded: Long, val totalBytes: Long) : UpdateUiState
    data class ReadyToInstall(val release: ReleaseInfo, val apkFile: File) : UpdateUiState
    data class Error(val message: String) : UpdateUiState
}

data class FileScanProgress(
    val isScanning: Boolean = false,
    val bytesRead: Long = 0L,
    val totalBytes: Long = 0L
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as ZeroVirusApp
    private val dao = app.database.scanHistoryDao()
    private val wifiDao = app.database.wifiNetworkDao()
    private val trustedDao = app.database.trustedItemDao()
    private val signatureDao = app.database.threatSignatureDao()
    private val deviceHealthDao = app.database.deviceHealthHistoryDao()
    private var lastAutoRecordedSsid: String? = null
    private var folderScanJob: Job? = null

    val themeMode: StateFlow<ThemeMode> = app.themePreferences.themeMode

    private val _showWhatsNew = MutableStateFlow(
        app.themePreferences.shouldShowWhatsNew(BuildConfig.APP_VERSION_NAME)
    )
    val showWhatsNew: StateFlow<Boolean> = _showWhatsNew.asStateFlow()

    val history: StateFlow<List<ScanHistoryEntity>> = dao.observeAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val deviceHealthHistory: StateFlow<List<DeviceHealthHistoryEntity>> = deviceHealthDao.observeRecent()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val savedWifiNetworks: StateFlow<List<WifiNetworkEntity>> = wifiDao.observeAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val trustedItems: StateFlow<List<TrustedItemEntity>> = trustedDao.observeAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val threatSignatureCount: StateFlow<Int> = signatureDao.observeCount()
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5000),
            KnownThreatsRepository.defaultThreatSignatureEntities().size
        )

    private val _linkInput = MutableStateFlow("")
    val linkInput: StateFlow<String> = _linkInput.asStateFlow()

    private val _linkResult = MutableStateFlow<LinkAnalysisResult?>(null)
    val linkResult: StateFlow<LinkAnalysisResult?> = _linkResult.asStateFlow()

    private val _lastLinkHistoryRecord = MutableStateFlow<ScanHistoryEntity?>(null)
    val lastLinkHistoryRecord: StateFlow<ScanHistoryEntity?> = _lastLinkHistoryRecord.asStateFlow()

    private val _fileProgress = MutableStateFlow(FileScanProgress())
    val fileProgress: StateFlow<FileScanProgress> = _fileProgress.asStateFlow()

    private val _fileResult = MutableStateFlow<FileScanResult?>(null)
    val fileResult: StateFlow<FileScanResult?> = _fileResult.asStateFlow()

    private val _lastFileHistoryRecord = MutableStateFlow<ScanHistoryEntity?>(null)
    val lastFileHistoryRecord: StateFlow<ScanHistoryEntity?> = _lastFileHistoryRecord.asStateFlow()

    private val _fileError = MutableStateFlow<String?>(null)
    val fileError: StateFlow<String?> = _fileError.asStateFlow()

    private val _folderScanState = MutableStateFlow(FolderBatchScanState())
    val folderScanState: StateFlow<FolderBatchScanState> = _folderScanState.asStateFlow()

    private val _deviceAuditLoading = MutableStateFlow(false)
    val deviceAuditLoading: StateFlow<Boolean> = _deviceAuditLoading.asStateFlow()

    private val _deviceAuditResult = MutableStateFlow<DeviceAuditResult?>(null)
    val deviceAuditResult: StateFlow<DeviceAuditResult?> = _deviceAuditResult.asStateFlow()

    private val _lastAuditHistoryRecord = MutableStateFlow<ScanHistoryEntity?>(null)
    val lastAuditHistoryRecord: StateFlow<ScanHistoryEntity?> = _lastAuditHistoryRecord.asStateFlow()

    private val _wifiLoading = MutableStateFlow(false)
    val wifiLoading: StateFlow<Boolean> = _wifiLoading.asStateFlow()

    private val _wifiResult = MutableStateFlow<WifiNetworkAuditResult?>(null)
    val wifiResult: StateFlow<WifiNetworkAuditResult?> = _wifiResult.asStateFlow()

    private val _lastWifiHistoryRecord = MutableStateFlow<ScanHistoryEntity?>(null)
    val lastWifiHistoryRecord: StateFlow<ScanHistoryEntity?> = _lastWifiHistoryRecord.asStateFlow()

    private val _dnsTesting = MutableStateFlow(false)
    val dnsTesting: StateFlow<Boolean> = _dnsTesting.asStateFlow()

    private val _dnsResults = MutableStateFlow<List<DnsLatencyResult>>(emptyList())
    val dnsResults: StateFlow<List<DnsLatencyResult>> = _dnsResults.asStateFlow()

    private val _updateState = MutableStateFlow<UpdateUiState>(UpdateUiState.Idle)
    val updateState: StateFlow<UpdateUiState> = _updateState.asStateFlow()

    private val _exportTarget = MutableStateFlow<ScanHistoryEntity?>(null)
    val exportTarget: StateFlow<ScanHistoryEntity?> = _exportTarget.asStateFlow()

    init {
        viewModelScope.launch {
            runCatching {
                signatureDao.insertAll(KnownThreatsRepository.defaultThreatSignatureEntities())
            }
        }
    }

    fun setThemeMode(mode: ThemeMode) {
        app.themePreferences.setThemeMode(mode)
    }

    fun dismissWhatsNew() {
        app.themePreferences.markVersionSeen(BuildConfig.APP_VERSION_NAME)
        _showWhatsNew.value = false
    }

    fun updateLinkInput(value: String) {
        _linkInput.value = value
    }

    fun analyzeLink(rawText: String = _linkInput.value) {
        val cleaned = LinkAnalyzer.extractFirstUrl(rawText)
        _linkInput.value = cleaned

        viewModelScope.launch {
            val urlSignatures = runCatching {
                signatureDao.getByType(ThreatSignatureType.URL_PATTERN.name)
            }.getOrNull().orEmpty().ifEmpty { KnownThreatsRepository.defaultUrlSignatures() }

            val result = LinkAnalyzer.analyze(rawText, urlSignatures)
            _linkResult.value = result

            val details = buildString {
                appendLine("URL normalizada: ${result.normalizedUrl}")
                appendLine("Esquema: ${result.scheme} | Host: ${result.host}")
                appendLine("Detección por motores: ${result.detectedEnginesCount} / ${result.totalEnginesCount} motores detectaron amenazas")
                appendLine()
                appendLine("Desglose de motores locales:")
                result.engineVerdicts.forEach { verdict ->
                    val statusTag = if (verdict.isDetected) "[${verdict.verdictLabel}]" else "[Limpio]"
                    appendLine("• ${verdict.engineName}: $statusTag — ${verdict.detail}")
                }
                appendLine()
                appendLine("Resumen de hallazgos:")
                result.findings.forEach { finding ->
                    appendLine("• [${finding.severity.label}] ${finding.title}")
                    appendLine("  ${finding.detail}")
                    if (finding.recommendation.isNotBlank()) {
                        appendLine("  Sugerencia: ${finding.recommendation}")
                    }
                }
            }

            val entity = ScanHistoryEntity(
                category = ScanCategory.LINK.name,
                title = "Análisis de enlace: ${result.host}",
                target = result.normalizedUrl.ifBlank { result.rawInput },
                riskLevel = result.riskLevel.name,
                riskScore = result.riskScore,
                summary = "${result.detectedEnginesCount}/${result.totalEnginesCount} motores · ${result.findings.firstOrNull()?.title ?: result.riskLevel.label}",
                detailsText = details.trim(),
                timestampMillis = result.analyzedAtMillis
            )

            val insertedId = dao.insert(entity)
            _lastLinkHistoryRecord.value = entity.copy(id = insertedId)
        }
    }

    fun scanFile(uri: Uri) {
        if (_fileProgress.value.isScanning) return
        _fileError.value = null
        _fileProgress.value = FileScanProgress(isScanning = true, bytesRead = 0L, totalBytes = 0L)

        viewModelScope.launch {
            try {
                val result = app.fileApkScanner.scanUri(uri) { read, total ->
                    _fileProgress.value = FileScanProgress(
                        isScanning = true,
                        bytesRead = read,
                        totalBytes = total
                    )
                }
                _fileResult.value = result
                val historyRecord = buildFileHistoryEntity(result)
                val id = dao.insert(historyRecord)
                _lastFileHistoryRecord.value = historyRecord.copy(id = id)
            } catch (e: Exception) {
                _fileError.value = e.message ?: "Error al escanear el archivo seleccionado."
            } finally {
                _fileProgress.value = FileScanProgress(isScanning = false)
            }
        }
    }

    fun scanFolder(treeUri: Uri) {
        folderScanJob?.cancel()
        folderScanJob = viewModelScope.launch {
            _folderScanState.value = FolderBatchScanState(
                isScanning = true,
                folderName = "Explorando carpeta..."
            )
            try {
                val enumeration = app.fileApkScanner.enumerateFolderFiles(treeUri)
                if (enumeration.fileUris.isEmpty()) {
                    _folderScanState.value = FolderBatchScanState(
                        isScanning = false,
                        folderName = enumeration.folderName,
                        errorMessage = "No se encontraron archivos accesibles dentro de esta carpeta."
                    )
                    return@launch
                }

                _folderScanState.value = FolderBatchScanState(
                    isScanning = true,
                    folderName = enumeration.folderName,
                    totalCount = enumeration.fileUris.size
                )

                val collected = mutableListOf<FileScanResult>()
                var cleanCount = 0
                var suspiciousCount = 0
                var highRiskCount = 0

                for (fileUri in enumeration.fileUris) {
                    ensureActive()
                    val result = runCatching {
                        app.fileApkScanner.scanUri(fileUri)
                    }.getOrNull()

                    if (result != null) {
                        collected += result
                        when (result.riskLevel) {
                            RiskLevel.SEGURO -> cleanCount++
                            RiskLevel.PRECAUCION -> suspiciousCount++
                            RiskLevel.PELIGROSO -> highRiskCount++
                        }
                        val sortedResults = collected.sortedByDescending { it.riskScore }
                        _folderScanState.update {
                            it.copy(
                                currentFileName = result.fileName,
                                scannedCount = it.scannedCount + 1,
                                cleanCount = cleanCount,
                                suspiciousCount = suspiciousCount,
                                highRiskCount = highRiskCount,
                                results = sortedResults
                            )
                        }
                    } else {
                        _folderScanState.update {
                            it.copy(scannedCount = it.scannedCount + 1)
                        }
                    }
                }

                _folderScanState.update {
                    it.copy(
                        isScanning = false,
                        currentFileName = ""
                    )
                }

                if (collected.isNotEmpty()) {
                    val highestRisk = when {
                        highRiskCount > 0 -> RiskLevel.PELIGROSO
                        suspiciousCount > 0 -> RiskLevel.PRECAUCION
                        else -> RiskLevel.SEGURO
                    }
                    val maxScore = collected.maxOf { it.riskScore }
                    val details = buildString {
                        appendLine("Carpeta: ${enumeration.folderName}")
                        appendLine("Archivos analizados: ${collected.size} / ${enumeration.fileUris.size}")
                        appendLine("Limpios: $cleanCount | Sospechosos: $suspiciousCount | Alto riesgo: $highRiskCount")
                        appendLine()
                        collected.sortedByDescending { it.riskScore }.take(30).forEach { item ->
                            appendLine("• [${item.riskLevel.label}] ${item.fileName} (${item.detectedEnginesCount}/${item.totalEnginesCount} motores · SHA-256 ${item.sha256.take(12)}...)")
                        }
                    }
                    val batchEntity = ScanHistoryEntity(
                        category = ScanCategory.FILE_APK.name,
                        title = "Escaneo de carpeta: ${enumeration.folderName}",
                        target = "${collected.size} archivos revisados",
                        riskLevel = highestRisk.name,
                        riskScore = maxScore,
                        summary = "$cleanCount limpios · $suspiciousCount sospechosos · $highRiskCount alto riesgo",
                        detailsText = details.trim(),
                        timestampMillis = System.currentTimeMillis()
                    )
                    val id = dao.insert(batchEntity)
                    _lastFileHistoryRecord.value = batchEntity.copy(id = id)
                }
            } catch (_: CancellationException) {
                _folderScanState.update {
                    it.copy(
                        isScanning = false,
                        wasCancelled = true,
                        currentFileName = ""
                    )
                }
            } catch (e: Exception) {
                _folderScanState.update {
                    it.copy(
                        isScanning = false,
                        currentFileName = "",
                        errorMessage = e.message ?: "No se pudo completar el escaneo de la carpeta."
                    )
                }
            }
        }
    }

    fun cancelFolderScan() {
        folderScanJob?.cancel()
        folderScanJob = null
        _folderScanState.update {
            it.copy(
                isScanning = false,
                wasCancelled = true,
                currentFileName = ""
            )
        }
    }

    fun inspectBatchFileResult(result: FileScanResult) {
        _fileResult.value = result
        viewModelScope.launch {
            val entity = buildFileHistoryEntity(result)
            _lastFileHistoryRecord.value = entity
        }
    }

    private fun buildFileHistoryEntity(result: FileScanResult): ScanHistoryEntity {
        val details = buildString {
            appendLine("Archivo: ${result.fileName}")
            appendLine("Tamaño: ${formatBytes(result.fileSizeBytes)} | Duración: ${result.scanDurationMs} ms")
            appendLine("Formato detectado: ${result.detectedFormat}")
            appendLine("SHA-256: ${result.sha256}")
            appendLine("Detección por motores: ${result.detectedEnginesCount} / ${result.totalEnginesCount} motores detectaron amenazas")
            if (result.isApk) {
                appendLine("Paquete: ${result.packageName ?: "No legible"}")
                appendLine("Versión: ${result.versionName ?: "-"} (${result.versionCode ?: 0})")
                appendLine("SDK min/target: ${result.minSdk ?: "-"} / ${result.targetSdk ?: "-"}")
                appendLine("Componentes: ${result.activitiesCount} actividades · ${result.servicesCount} servicios · ${result.receiversCount} receptores")
                result.certificateSha256?.let { appendLine("Certificado APK: $it") }
                result.signerSubject?.let { appendLine("Firmante: $it") }
                if (result.sensitivePermissions.isNotEmpty()) {
                    appendLine("Permisos sensibles (${result.sensitivePermissions.size}):")
                    result.sensitivePermissions.forEach { perm ->
                        appendLine("  - ${perm.label} (${perm.permission})")
                    }
                }
            }
            appendLine()
            appendLine("Desglose de motores locales:")
            result.engineVerdicts.forEach { verdict ->
                val statusTag = if (verdict.isDetected) "[${verdict.verdictLabel}]" else "[Limpio]"
                appendLine("• ${verdict.engineName}: $statusTag — ${verdict.detail}")
            }
            appendLine()
            appendLine("Hallazgos:")
            result.findings.forEach { finding ->
                appendLine("• [${finding.severity.label}] ${finding.title}")
                appendLine("  ${finding.detail}")
            }
        }

        return ScanHistoryEntity(
            category = ScanCategory.FILE_APK.name,
            title = if (result.isApk) "Escaneo APK: ${result.fileName}" else "Escaneo archivo: ${result.fileName}",
            target = "${result.fileName} · SHA-256: ${result.sha256}",
            riskLevel = result.riskLevel.name,
            riskScore = result.riskScore,
            summary = "${result.detectedEnginesCount}/${result.totalEnginesCount} motores · ${formatBytes(result.fileSizeBytes)}",
            detailsText = details.trim(),
            timestampMillis = result.scannedAtMillis
        )
    }

    fun addToAllowlist(
        type: TrustedItemType,
        rawValue: String,
        displayLabel: String,
        note: String = ""
    ) {
        val normalized = AllowlistMatcher.normalizeValue(type, rawValue)
        if (normalized.isBlank()) return
        val key = AllowlistMatcher.buildKey(type, normalized)
        viewModelScope.launch {
            trustedDao.upsert(
                TrustedItemEntity(
                    key = key,
                    itemType = type.name,
                    value = normalized,
                    displayLabel = displayLabel.trim().ifBlank { normalized },
                    addedAtMillis = System.currentTimeMillis(),
                    note = note.trim()
                )
            )
        }
    }

    fun removeFromAllowlist(key: String) {
        viewModelScope.launch {
            trustedDao.deleteByKey(key)
        }
    }

    fun clearAllowlist() {
        viewModelScope.launch {
            trustedDao.clearAll()
        }
    }

    fun runDeviceAudit() {
        if (_deviceAuditLoading.value) return
        _deviceAuditLoading.value = true
        viewModelScope.launch {
            try {
                val result = app.deviceAuditor.runAudit()
                _deviceAuditResult.value = result

                val netAudit = runCatching {
                    app.wifiNetworkAuditor.inspectCurrentNetwork()
                }.getOrNull()
                val netLabel = when {
                    netAudit == null -> "Estado de red no disponible"
                    netAudit.transportType == NetworkTransportType.WIFI ->
                        "Wi-Fi (${netAudit.securityType.label})"
                    else -> "${netAudit.transportType.label} (${netAudit.riskLevel.label})"
                }
                val netRisk = netAudit?.riskLevel?.name ?: RiskLevel.PRECAUCION.name
                val highRiskApps = result.flaggedApps.count { it.riskLevel == RiskLevel.PELIGROSO }

                deviceHealthDao.insert(
                    DeviceHealthHistoryEntity(
                        timestampMillis = result.auditedAtMillis,
                        securityScore = result.securityScore,
                        highRiskAppsCount = highRiskApps,
                        flaggedAppsCount = result.flaggedAppsCount,
                        networkStatusLabel = netLabel,
                        networkRiskLevel = netRisk
                    )
                )
                deviceHealthDao.trimOld()

                val details = buildString {
                    appendLine("Equipo: ${result.deviceModel}")
                    appendLine("Android ${result.androidVersion} (API ${result.apiLevel}) | Parche: ${result.securityPatch}")
                    appendLine("Puntaje de seguridad: ${result.securityScore}/100")
                    appendLine("Red actual: $netLabel")
                    appendLine("Apps analizadas: ${result.totalAppsScanned} | Apps con alertas: ${result.flaggedAppsCount} (Alto riesgo: $highRiskApps)")
                    appendLine()
                    appendLine("Controles del sistema:")
                    result.settingChecks.forEach { check ->
                        appendLine("• ${check.title}: ${check.currentValue} [${check.severity.label}]")
                    }
                    if (result.flaggedApps.isNotEmpty()) {
                        appendLine()
                        appendLine("Apps con permisos sensibles destacadas:")
                        result.flaggedApps.take(12).forEach { appAudit ->
                            val perms = appAudit.sensitivePermissions.joinToString(", ") { it.label }
                            appendLine("• ${appAudit.appName} (${appAudit.packageName}) — Riesgo ${appAudit.riskScore}/100")
                            appendLine("  Permisos: $perms")
                        }
                    }
                    appendLine()
                    appendLine("Pasos recomendados:")
                    result.recommendedSteps.forEach { step ->
                        appendLine("- $step")
                    }
                }

                val riskScoreInverse = (100 - result.securityScore).coerceIn(0, 100)
                val entity = ScanHistoryEntity(
                    category = ScanCategory.DEVICE_AUDIT.name,
                    title = "Diagnóstico: ${result.deviceModel}",
                    target = "Puntaje ${result.securityScore}/100 · Android ${result.androidVersion}",
                    riskLevel = result.riskLevel.name,
                    riskScore = riskScoreInverse,
                    summary = "${result.flaggedAppsCount} apps con permisos sensibles · Parche ${result.securityPatch}",
                    detailsText = details.trim(),
                    timestampMillis = result.auditedAtMillis
                )
                val id = dao.insert(entity)
                _lastAuditHistoryRecord.value = entity.copy(id = id)
            } finally {
                _deviceAuditLoading.value = false
            }
        }
    }

    fun runWifiAudit(saveToHistory: Boolean = true) {
        if (_wifiLoading.value) return
        _wifiLoading.value = true
        viewModelScope.launch {
            try {
                val result = app.wifiNetworkAuditor.inspectCurrentNetwork()
                _wifiResult.value = result

                if (result.transportType == NetworkTransportType.WIFI && !result.ssid.isNullOrBlank()) {
                    val ssidKey = result.ssid.trim()
                    val existing = wifiDao.getBySsid(ssidKey)
                    val shouldIncrement = existing == null || saveToHistory || lastAutoRecordedSsid != ssidKey
                    val nextCount = when {
                        existing == null -> 1
                        shouldIncrement -> existing.connectionCount + 1
                        else -> existing.connectionCount
                    }
                    wifiDao.upsert(
                        WifiNetworkEntity(
                            ssid = ssidKey,
                            band = result.band.label,
                            channel = result.channel ?: existing?.channel,
                            securityType = result.securityType.label,
                            lastConnectedAtMillis = result.auditedAtMillis,
                            connectionCount = nextCount,
                            savedPassword = existing?.savedPassword.orEmpty(),
                            note = existing?.note.orEmpty()
                        )
                    )
                    lastAutoRecordedSsid = ssidKey
                }

                if (saveToHistory) {
                    val networkTitle = result.ssid ?: result.transportType.label
                    val details = buildString {
                        appendLine("Red: $networkTitle (${result.transportType.label})")
                        appendLine("Seguridad/Cifrado: ${result.securityType.label}")
                        if (result.frequencyMhz != null) {
                            appendLine(
                                "Banda: ${result.band.label} · ${result.frequencyMhz} MHz" +
                                    (result.channel?.let { " · Canal $it" } ?: "")
                            )
                        }
                        if (result.rssiDbm != null) {
                            appendLine("Señal: ${result.rssiDbm} dBm (${result.signalQuality.label})")
                        }
                        if (result.linkSpeedMbps != null) {
                            appendLine("Velocidad de enlace: ${result.linkSpeedMbps} Mbps")
                        }
                        appendLine("IPv4 local: ${result.localIpv4 ?: "No asignada"}")
                        result.localIpv6?.let { appendLine("IPv6 local: $it") }
                        appendLine("Puerta de enlace: ${result.gatewayIp ?: "No detectada"}")
                        appendLine(
                            "DNS: ${
                                if (result.dnsServers.isEmpty()) "No detectados"
                                else result.dnsServers.joinToString(", ")
                            }"
                        )
                        result.channelRecommendation?.let { rec ->
                            appendLine()
                            appendLine("Canal recomendado (${rec.band.label}): Canal ${rec.recommendedChannel}")
                            appendLine("Motivo: ${rec.reason}")
                        }
                        if (result.channelCongestion.isNotEmpty()) {
                            appendLine()
                            appendLine("Saturación por canal (${result.visibleAps.size} redes visibles):")
                            result.channelCongestion.forEach { ch ->
                                val sig = ch.strongestRssiDbm?.let { "$it dBm" } ?: "sin señal"
                                appendLine("• ${ch.band.label} Canal ${ch.channel}: ${ch.apCount} redes · Tráfico ${ch.trafficLevel.label} ($sig)")
                            }
                        }
                        appendLine()
                        appendLine("Auditoría rápida (${result.riskLevel.label} · ${result.riskScore}/100):")
                        result.findings.forEach { finding ->
                            appendLine("• [${finding.severity.label}] ${finding.title}")
                            appendLine("  ${finding.detail}")
                        }
                        if (result.recommendations.isNotEmpty()) {
                            appendLine()
                            appendLine("Recomendaciones:")
                            result.recommendations.forEach { rec -> appendLine("- $rec") }
                        }
                    }

                    val summaryParts = buildList {
                        add(result.securityType.label)
                        if (result.band != com.zerovirus.app.domain.model.WifiBand.UNKNOWN) {
                            add(result.band.label)
                        }
                        result.channel?.let { add("Canal $it") }
                        result.rssiDbm?.let { add("$it dBm (${result.signalQuality.label})") }
                    }

                    val entity = ScanHistoryEntity(
                        category = ScanCategory.WIFI_NETWORK.name,
                        title = "Red: $networkTitle",
                        target = result.localIpv4 ?: result.gatewayIp ?: result.transportType.label,
                        riskLevel = result.riskLevel.name,
                        riskScore = result.riskScore,
                        summary = summaryParts.joinToString(" · "),
                        detailsText = details.trim(),
                        timestampMillis = result.auditedAtMillis
                    )
                    val id = dao.insert(entity)
                    _lastWifiHistoryRecord.value = entity.copy(id = id)
                }
            } finally {
                _wifiLoading.value = false
            }
        }
    }

    fun saveOrUpdateWifiNetwork(
        ssid: String,
        band: String,
        channel: Int?,
        securityType: String,
        savedPassword: String,
        note: String
    ) {
        val cleanSsid = ssid.trim()
        if (cleanSsid.isEmpty()) return
        viewModelScope.launch {
            val existing = wifiDao.getBySsid(cleanSsid)
            if (existing != null) {
                wifiDao.upsert(
                    existing.copy(
                        band = band.ifBlank { existing.band },
                        channel = channel ?: existing.channel,
                        securityType = securityType.ifBlank { existing.securityType },
                        savedPassword = savedPassword,
                        note = note.trim()
                    )
                )
            } else {
                wifiDao.upsert(
                    WifiNetworkEntity(
                        ssid = cleanSsid,
                        band = band.ifBlank { "Desconocida" },
                        channel = channel,
                        securityType = securityType.ifBlank { "No determinado" },
                        lastConnectedAtMillis = System.currentTimeMillis(),
                        connectionCount = 1,
                        savedPassword = savedPassword,
                        note = note.trim()
                    )
                )
            }
        }
    }

    fun clearWifiCredentials(ssid: String) {
        viewModelScope.launch {
            wifiDao.updateCredentials(ssid = ssid, savedPassword = "", note = "")
        }
    }

    fun deleteWifiNetwork(ssid: String) {
        viewModelScope.launch {
            wifiDao.deleteBySsid(ssid)
        }
    }

    fun runDnsLatencyTest(customProfile: DnsProfile? = null) {
        if (_dnsTesting.value) return
        _dnsTesting.value = true
        viewModelScope.launch {
            try {
                val profiles = buildList {
                    addAll(WifiCalculations.DEFAULT_DNS_PROFILES)
                    if (customProfile != null && (
                        WifiCalculations.isValidIpAddress(customProfile.primaryIp) ||
                            WifiCalculations.isValidDnsHostname(customProfile.privateDnsHostname)
                        )
                    ) {
                        add(customProfile)
                    }
                }
                _dnsResults.value = app.wifiNetworkAuditor.measureDnsLatency(profiles)
            } finally {
                _dnsTesting.value = false
            }
        }
    }

    fun checkForUpdates() {
        _updateState.value = UpdateUiState.Checking
        viewModelScope.launch {
            try {
                val release = app.appUpdater.checkForUpdate()
                if (release.isUpdateAvailable) {
                    _updateState.value = UpdateUiState.UpdateAvailable(release)
                } else {
                    _updateState.value = UpdateUiState.UpToDate(
                        currentVersion = com.zerovirus.app.BuildConfig.APP_VERSION_NAME,
                        release = release
                    )
                }
            } catch (e: Exception) {
                _updateState.value = UpdateUiState.Error(
                    e.message ?: "No se pudo consultar la actualización."
                )
            }
        }
    }

    fun downloadAndInstallUpdate(release: ReleaseInfo) {
        _updateState.value = UpdateUiState.Downloading(release, 0L, release.apkSizeBytes)
        viewModelScope.launch {
            try {
                val apkFile = app.appUpdater.downloadApk(
                    downloadUrl = release.apkDownloadUrl,
                    expectedSize = release.apkSizeBytes
                ) { downloaded, total ->
                    _updateState.value = UpdateUiState.Downloading(release, downloaded, total)
                }
                _updateState.value = UpdateUiState.ReadyToInstall(release, apkFile)
                if (app.appUpdater.canRequestPackageInstalls()) {
                    app.appUpdater.launchApkInstaller(apkFile)
                }
            } catch (e: Exception) {
                _updateState.value = UpdateUiState.Error(
                    e.message ?: "Falló la descarga del APK."
                )
            }
        }
    }

    fun canInstallApkUpdates(): Boolean = app.appUpdater.canRequestPackageInstalls()
    fun openInstallUnknownAppsSettings() = app.appUpdater.openInstallUnknownAppsSettings()
    fun installDownloadedApk(file: File) = app.appUpdater.launchApkInstaller(file)

    fun openExportSheet(record: ScanHistoryEntity) {
        _exportTarget.value = record
    }

    fun closeExportSheet() {
        _exportTarget.value = null
    }

    fun deleteHistoryItem(id: Long) {
        viewModelScope.launch { dao.deleteById(id) }
    }

    fun clearHistory() {
        viewModelScope.launch { dao.clearAll() }
    }

    companion object {
        fun formatBytes(bytes: Long): String {
            if (bytes < 1024) return "$bytes B"
            val kb = bytes / 1024.0
            if (kb < 1024) return "%.1f KB".format(kb)
            val mb = kb / 1024.0
            if (mb < 1024) return "%.2f MB".format(mb)
            val gb = mb / 1024.0
            return "%.2f GB".format(gb)
        }
    }
}
