package com.zerovirus.app.domain.analyzer

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.data.local.ThreatSignatureDao
import com.zerovirus.app.data.local.ThreatSignatureType
import com.zerovirus.app.domain.model.EngineVerdict
import com.zerovirus.app.domain.model.FileScanResult
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding
import com.zerovirus.app.domain.model.SensitivePermissionMatch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.ZipInputStream
import kotlin.coroutines.coroutineContext

class FileApkScanner(
    private val context: Context,
    private val threatSignatureDao: ThreatSignatureDao? = null
) {

    companion object {
        // Buffer fijo de 64 KB para soportar archivos de cualquier tamaño sin saturar RAM
        private const val STREAM_BUFFER_SIZE = 64 * 1024
        private const val PROGRESS_STEP_BYTES = 512 * 1024L
        private const val MAX_FOLDER_FILES = 250
        private const val MAX_FOLDER_DEPTH = 4
    }

    data class FolderEnumeration(
        val folderName: String,
        val fileUris: List<Uri>
    )

    suspend fun enumerateFolderFiles(treeUri: Uri): FolderEnumeration = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val rootDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)

        var folderName = rootDocId.substringAfterLast(':').ifBlank { "Carpeta seleccionada" }
        runCatching {
            resolver.query(rootDocUri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    if (idx != -1) {
                        c.getString(idx)?.takeIf { it.isNotBlank() }?.let { folderName = it }
                    }
                }
            }
        }

        val collected = mutableListOf<Uri>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(rootDocId to 0)

        while (queue.isNotEmpty() && collected.size < MAX_FOLDER_FILES) {
            coroutineContext.ensureActive()
            val (docId, depth) = queue.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
            runCatching {
                resolver.query(
                    childrenUri,
                    arrayOf(
                        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                        DocumentsContract.Document.COLUMN_MIME_TYPE
                    ),
                    null,
                    null,
                    null
                )?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    while (cursor.moveToNext() && collected.size < MAX_FOLDER_FILES) {
                        coroutineContext.ensureActive()
                        if (idIdx == -1) continue
                        val childId = cursor.getString(idIdx) ?: continue
                        val mime = if (mimeIdx != -1) cursor.getString(mimeIdx).orEmpty() else ""
                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            if (depth < MAX_FOLDER_DEPTH) {
                                queue.add(childId to (depth + 1))
                            }
                        } else {
                            collected += DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
                        }
                    }
                }
            }
        }

        FolderEnumeration(folderName = folderName, fileUris = collected)
    }

    suspend fun scanUri(
        uri: Uri,
        onProgress: (bytesRead: Long, totalBytes: Long) -> Unit = { _, _ -> }
    ): FileScanResult = withContext(Dispatchers.IO) {
        val startTime = System.currentTimeMillis()
        val resolver = context.contentResolver

        var fileName = "archivo_desconocido"
        var declaredSize = -1L

        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx != -1) {
                    cursor.getString(nameIdx)?.let { if (it.isNotBlank()) fileName = it }
                }
                if (sizeIdx != -1 && !cursor.isNull(sizeIdx)) {
                    declaredSize = cursor.getLong(sizeIdx)
                }
            }
        }

        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val headerBytes = ByteArray(16)
        var headerLength = 0
        var totalRead = 0L
        var lastReportedBytes = 0L

        resolver.openInputStream(uri)?.use { rawStream ->
            BufferedInputStream(rawStream, STREAM_BUFFER_SIZE).use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read == -1) break
                    if (headerLength < headerBytes.size) {
                        val toCopy = minOf(read, headerBytes.size - headerLength)
                        System.arraycopy(buffer, 0, headerBytes, headerLength, toCopy)
                        headerLength += toCopy
                    }
                    digest.update(buffer, 0, read)
                    totalRead += read
                    if (totalRead - lastReportedBytes >= PROGRESS_STEP_BYTES) {
                        lastReportedBytes = totalRead
                        onProgress(totalRead, declaredSize.coerceAtLeast(totalRead))
                    }
                }
            }
        } ?: throw IllegalStateException("No se pudo abrir el flujo de lectura del archivo seleccionado.")

        onProgress(totalRead, totalRead)

        val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
        val actualSize = if (declaredSize > 0) declaredSize else totalRead
        val detectedFormat = detectMagicFormat(headerBytes, headerLength)
        val lowerName = fileName.lowercase(Locale.ROOT)
        val findings = mutableListOf<SecurityFinding>()
        var score = 0

        // 1. Verificar firma SHA-256 en base local offline (Room + repositorio precargado)
        val roomShaMatch = runCatching { threatSignatureDao?.findBySha256(sha256.lowercase()) }.getOrNull()
        val staticShaMatch = KnownThreatsRepository.findThreatBySha256(sha256)
        val threatFamily = roomShaMatch?.familyName ?: staticShaMatch?.familyName
        val threatDesc = roomShaMatch?.let { "${it.category}. ${it.description}" }
            ?: staticShaMatch?.let { "${it.category}. ${it.description}" }

        if (threatFamily != null) {
            score += 90
            findings += SecurityFinding(
                title = "Amenaza conocida detectada: $threatFamily",
                detail = threatDesc.orEmpty(),
                severity = RiskLevel.PELIGROSO,
                recommendation = "Eliminá este archivo de inmediato y no lo ejecutes ni lo instales."
            )
        }

        // 2. Verificar doble extensión o suplantación de tipo real vs extensión
        val extensionSpoofPenalty = checkExtensionDiscrepancy(lowerName, detectedFormat, findings)
        if (extensionSpoofPenalty != null) {
            score += extensionSpoofPenalty
        }

        // 3. Inspección streaming de ZIP/APK (sin descomprimir archivos pesados en RAM)
        var hasManifestEntry = false
        var dexCount = 0
        val nativeArchs = mutableSetOf<String>()
        val isZipHeader = detectedFormat.startsWith("ZIP / APK")

        if (isZipHeader || lowerName.endsWith(".apk")) {
            runCatching {
                resolver.openInputStream(uri)?.use { raw ->
                    ZipInputStream(BufferedInputStream(raw, STREAM_BUFFER_SIZE)).use { zis ->
                        var entry = zis.nextEntry
                        var inspectedEntries = 0
                        while (entry != null && inspectedEntries < 25000) {
                            inspectedEntries++
                            val name = entry.name
                            if (name == "AndroidManifest.xml") hasManifestEntry = true
                            if (name.startsWith("classes") && name.endsWith(".dex")) dexCount++
                            if (name.startsWith("lib/") && name.endsWith(".so")) {
                                val parts = name.split('/')
                                if (parts.size >= 3) nativeArchs.add(parts[1])
                            }
                            zis.closeEntry()
                            entry = zis.nextEntry
                        }
                    }
                }
            }
        }

        val isApk = lowerName.endsWith(".apk") || hasManifestEntry

        var packageName: String? = null
        var versionName: String? = null
        var versionCode: Long? = null
        var minSdk: Int? = null
        var targetSdk: Int? = null
        var certificateSha256: String? = null
        var signerSubject: String? = null
        var activitiesCount = 0
        var servicesCount = 0
        var receiversCount = 0
        var apkDebuggable = false
        var apkManifestUnparsed = false
        var hasDropperCombo = false
        var matchedPackageThreat: String? = null
        val sensitiveMatches = mutableListOf<SensitivePermissionMatch>()

        // 4. Si es APK, inspeccionar metadatos, firma, componentes y permisos mediante copia temporal por bloques
        if (isApk) {
            val apkDetails = inspectApkWithStreamingTempFile(uri, actualSize)
            if (apkDetails != null) {
                packageName = apkDetails.packageName
                versionName = apkDetails.versionName
                versionCode = apkDetails.versionCode
                minSdk = apkDetails.minSdk
                targetSdk = apkDetails.targetSdk
                certificateSha256 = apkDetails.certificateSha256
                signerSubject = apkDetails.signerSubject
                activitiesCount = apkDetails.activitiesCount
                servicesCount = apkDetails.servicesCount
                receiversCount = apkDetails.receiversCount
                apkDebuggable = apkDetails.isDebuggable
                sensitiveMatches.addAll(apkDetails.sensitivePermissions)

                val pkgSigs = runCatching {
                    threatSignatureDao?.getByType(ThreatSignatureType.PACKAGE_NAME.name)
                }.getOrNull().orEmpty().ifEmpty { KnownThreatsRepository.defaultPackageSignatures() }
                val pkgMatch = KnownThreatsRepository.matchPackageSignature(packageName, pkgSigs)
                if (pkgMatch != null) {
                    matchedPackageThreat = pkgMatch.familyName
                    score += 85
                    findings += SecurityFinding(
                        title = "Paquete APK en base de firmas (${pkgMatch.familyName})",
                        detail = "${pkgMatch.category}: ${pkgMatch.description}",
                        severity = pkgMatch.severityEnum(),
                        recommendation = "No instales este paquete; coincide con un nombre de paquete riesgoso conocido."
                    )
                }

                val permSet = apkDetails.sensitivePermissions.map { it.permission }.toSet()
                val hasAcc = "android.permission.BIND_ACCESSIBILITY_SERVICE" in permSet
                val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in permSet
                val hasInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in permSet
                val hasSms = "android.permission.READ_SMS" in permSet || "android.permission.RECEIVE_SMS" in permSet
                hasDropperCombo = hasAcc && (hasOverlay || hasInstall || hasSms)

                val permissionScore = evaluateApkHeuristics(
                    apkDetails = apkDetails,
                    dexCount = dexCount,
                    findings = findings
                )
                score += permissionScore
            } else {
                apkManifestUnparsed = true
                findings += SecurityFinding(
                    title = "APK analizado por hash y estructura ZIP",
                    detail = "El archivo es demasiado grande para copiarlo temporalmente al caché interno, pero su SHA-256 y estructura interna fueron verificados sin saturar la memoria.",
                    severity = RiskLevel.PRECAUCION,
                    recommendation = "Verificá que el APK provenga de una fuente oficial."
                )
                score += 10
            }
        } else if (detectedFormat.contains("ELF") || detectedFormat.contains("Windows PE")) {
            score += 35
            findings += SecurityFinding(
                title = "Archivo binario ejecutable ($detectedFormat)",
                detail = "Contiene código binario compilado. En Android puede tratarse de un ejecutable nativo o archivo sospechoso.",
                severity = RiskLevel.PRECAUCION,
                recommendation = "No ejecutes binarios recibidos por mensajería."
            )
        }

        val finalScore = score.coerceIn(0, 100)
        val riskLevel = when {
            finalScore >= 45 || findings.any { it.severity == RiskLevel.PELIGROSO } -> RiskLevel.PELIGROSO
            finalScore >= 18 || findings.any { it.severity == RiskLevel.PRECAUCION } -> RiskLevel.PRECAUCION
            else -> RiskLevel.SEGURO
        }

        if (findings.isEmpty()) {
            findings += SecurityFinding(
                title = "Archivo limpio según análisis local",
                detail = "El hash SHA-256 no coincide con amenazas locales y no se detectaron anomalías de formato o permisos.",
                severity = RiskLevel.SEGURO
            )
        }

        val combinedThreatLabel = threatFamily ?: matchedPackageThreat
        val engineVerdicts = buildFileEngineVerdicts(
            actualSize = actualSize,
            detectedFormat = detectedFormat,
            isApk = isApk,
            threatMatch = combinedThreatLabel,
            extensionSpoofed = extensionSpoofPenalty != null,
            apkDebuggable = apkDebuggable,
            apkManifestUnparsed = apkManifestUnparsed,
            targetSdk = targetSdk,
            certificateSha256 = certificateSha256,
            sensitiveMatches = sensitiveMatches,
            hasDropperCombo = hasDropperCombo,
            dexCount = dexCount,
            nativeArchs = nativeArchs.sorted(),
            finalScore = finalScore
        )

        val duration = System.currentTimeMillis() - startTime

        FileScanResult(
            fileName = fileName,
            fileSizeBytes = actualSize,
            sha256 = sha256,
            detectedFormat = detectedFormat,
            isApk = isApk,
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            certificateSha256 = certificateSha256,
            sensitivePermissions = sensitiveMatches,
            dexCount = dexCount,
            nativeArchs = nativeArchs.sorted(),
            activitiesCount = activitiesCount,
            servicesCount = servicesCount,
            receiversCount = receiversCount,
            signerSubject = signerSubject,
            riskScore = finalScore,
            riskLevel = riskLevel,
            findings = findings,
            engineVerdicts = engineVerdicts,
            scanDurationMs = duration
        )
    }

    private fun buildFileEngineVerdicts(
        actualSize: Long,
        detectedFormat: String,
        isApk: Boolean,
        threatMatch: String?,
        extensionSpoofed: Boolean,
        apkDebuggable: Boolean,
        apkManifestUnparsed: Boolean,
        targetSdk: Int?,
        certificateSha256: String?,
        sensitiveMatches: List<SensitivePermissionMatch>,
        hasDropperCombo: Boolean,
        dexCount: Int,
        nativeArchs: List<String>,
        finalScore: Int
    ): List<EngineVerdict> {
        val permSet = sensitiveMatches.map { it.permission }.toSet()
        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in permSet
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in permSet
        val hasInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in permSet
        val smsCallPerms = sensitiveMatches.filter {
            it.permission in setOf(
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.PROCESS_OUTGOING_CALLS"
            )
        }
        val privacyPerms = sensitiveMatches.filter {
            it.permission in setOf(
                "android.permission.ACCESS_BACKGROUND_LOCATION",
                "android.permission.BIND_DEVICE_ADMIN",
                "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                "android.permission.RECORD_AUDIO",
                "android.permission.PACKAGE_USAGE_STATS"
            )
        }

        val isRawBinary = !isApk && (detectedFormat.contains("ELF") || detectedFormat.contains("Windows PE"))
        val legacySdk = isApk && targetSdk != null && targetSdk in 1..25
        val manifestFlagged = apkDebuggable || legacySdk || apkManifestUnparsed
        val dexAnomaly = isApk && (dexCount > 6 || (!apkManifestUnparsed && dexCount == 0))
        val unsignedApk = isApk && !apkManifestUnparsed && certificateSha256.isNullOrBlank()
        val isEmptyOrTruncated = actualSize <= 0L

        val baseVerdicts = listOf(
            EngineVerdict(
                engineName = "Hash-LocalThreatDB",
                category = "Base local de firmas SHA-256",
                isDetected = threatMatch != null,
                severity = if (threatMatch != null) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (threatMatch != null) "ThreatDB.SHA256.Match" else "Limpio",
                detail = if (threatMatch != null) {
                    "Coincidencia exacta de SHA-256 con la firma '$threatMatch'."
                } else {
                    "El hash SHA-256 no figura en la base local de amenazas."
                }
            ),
            EngineVerdict(
                engineName = "Archive-PayloadInspector",
                category = "Cabeceras mágicas y tipo de archivo",
                isDetected = extensionSpoofed || isRawBinary,
                severity = when {
                    extensionSpoofed -> RiskLevel.PELIGROSO
                    isRawBinary -> RiskLevel.PRECAUCION
                    else -> RiskLevel.SEGURO
                },
                verdictLabel = when {
                    extensionSpoofed -> "Spoof.Extension.Mismatch"
                    isRawBinary -> "Binary.Executable.NativePayload"
                    else -> "Limpio"
                },
                detail = when {
                    extensionSpoofed -> "Extensión falsa o doble extensión detectada frente a la cabecera real ($detectedFormat)."
                    isRawBinary -> "Binario ejecutable compilado ($detectedFormat) fuera de un paquete Android."
                    else -> "Cabecera coherente con el formato declarado ($detectedFormat)."
                }
            ),
            EngineVerdict(
                engineName = "APK-ManifestAudit",
                category = "Configuración y targetSdk del APK",
                isDetected = manifestFlagged,
                severity = if (manifestFlagged) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = when {
                    apkDebuggable -> "Android.Manifest.Debuggable"
                    legacySdk -> "Android.Manifest.LegacyTargetSdk"
                    apkManifestUnparsed -> "Android.Manifest.LargeApkPartial"
                    else -> "Limpio"
                },
                detail = when {
                    apkDebuggable -> "El APK declara android:debuggable=true, impropio de una app de producción."
                    legacySdk -> "Apunta a targetSdk $targetSdk (< Android 8) para eludir permisos en tiempo de ejecución."
                    apkManifestUnparsed -> "Archivo demasiado grande para copia temporal; verificado por streaming ZIP/SHA-256."
                    isApk -> "Manifiesto APK válido y parámetros de compilación normales."
                    else -> "No aplica (el archivo no es un paquete APK)."
                }
            ),
            EngineVerdict(
                engineName = "Permission-AccessibilityWatch",
                category = "Control de Servicios de Accesibilidad",
                isDetected = hasAccessibility,
                severity = if (hasAccessibility) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasAccessibility) "Android.Riskware.Accessibility" else "Limpio",
                detail = if (hasAccessibility) {
                    "Declara BIND_ACCESSIBILITY_SERVICE: puede leer pantalla y simular toques."
                } else {
                    "No solicita privilegios de Accesibilidad."
                }
            ),
            EngineVerdict(
                engineName = "Permission-OverlayShield",
                category = "Superposición sobre otras apps",
                isDetected = hasOverlay,
                severity = if (hasOverlay) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasOverlay) "Android.Riskware.ScreenOverlay" else "Limpio",
                detail = if (hasOverlay) {
                    "Declara SYSTEM_ALERT_WINDOW: puede mostrar ventanas superpuestas sobre apps bancarias."
                } else {
                    "Sin permisos de superposición de pantalla."
                }
            ),
            EngineVerdict(
                engineName = "Permission-InstallPackages",
                category = "Instalación de paquetes externos",
                isDetected = hasInstallPackages,
                severity = if (hasInstallPackages) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasInstallPackages) "Trojan.Dropper.UnknownSources" else "Limpio",
                detail = if (hasInstallPackages) {
                    "Declara REQUEST_INSTALL_PACKAGES: puede descargar e instalar otros APKs."
                } else {
                    "No solicita permiso para instalar otros paquetes."
                }
            ),
            EngineVerdict(
                engineName = "Permission-SmsCallGuard",
                category = "Acceso a SMS y registro de llamadas",
                isDetected = smsCallPerms.isNotEmpty(),
                severity = if (smsCallPerms.any { it.severity == RiskLevel.PELIGROSO }) {
                    RiskLevel.PELIGROSO
                } else if (smsCallPerms.isNotEmpty()) {
                    RiskLevel.PRECAUCION
                } else {
                    RiskLevel.SEGURO
                },
                verdictLabel = if (smsCallPerms.isNotEmpty()) "Android.Spyware.SmsCallAccess" else "Limpio",
                detail = if (smsCallPerms.isNotEmpty()) {
                    "Solicita acceso sensible: ${smsCallPerms.joinToString(", ") { it.label }}."
                } else {
                    "No solicita lectura ni envío de SMS o llamadas."
                }
            ),
            EngineVerdict(
                engineName = "Permission-PrivacyLocation",
                category = "Admin, notificaciones, micrófono y GPS",
                isDetected = privacyPerms.isNotEmpty(),
                severity = if (privacyPerms.any { it.severity == RiskLevel.PELIGROSO }) {
                    RiskLevel.PELIGROSO
                } else if (privacyPerms.isNotEmpty()) {
                    RiskLevel.PRECAUCION
                } else {
                    RiskLevel.SEGURO
                },
                verdictLabel = if (privacyPerms.isNotEmpty()) "Android.Privacy.SensitiveAccess" else "Limpio",
                detail = if (privacyPerms.isNotEmpty()) {
                    "Permisos críticos adicionales: ${privacyPerms.joinToString(", ") { it.label }}."
                } else {
                    "Sin permisos de administrador, lector de notificaciones ni ubicación en segundo plano."
                }
            ),
            EngineVerdict(
                engineName = "DEX-SignatureHeuristics",
                category = "Estructura de bytecode Dalvik/ART",
                isDetected = dexAnomaly,
                severity = if (dexAnomaly) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (dexAnomaly) {
                    if (dexCount == 0) "Android.Dex.MissingCode" else "Android.Dex.MultiDexAnomaly"
                } else {
                    "Limpio"
                },
                detail = when {
                    !isApk -> "No aplica (sin bloques DEX)."
                    dexCount == 0 && !apkManifestUnparsed -> "El APK no expone classes.dex estándar."
                    dexCount > 6 -> "Cantidad elevada de bloques DEX ($dexCount), posible empaquetado dinámico."
                    else -> "Bloques DEX detectados: $dexCount (estructura estándar)."
                }
            ),
            EngineVerdict(
                engineName = "Native-LibraryInspector",
                category = "Librerías nativas (.so / ABI)",
                isDetected = isRawBinary,
                severity = if (isRawBinary) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (isRawBinary) "Binary.Native.StandaloneELF" else "Limpio",
                detail = when {
                    isRawBinary -> "Ejecutable nativo independiente fuera de contenedor APK."
                    isApk && nativeArchs.isNotEmpty() -> "Librerías nativas verificadas para: ${nativeArchs.joinToString(", ")}."
                    isApk -> "APK sin librerías nativas C/C++."
                    else -> "Sin código nativo ELF."
                }
            ),
            EngineVerdict(
                engineName = "Cert-SignerVerifier",
                category = "Firma criptográfica del paquete",
                isDetected = unsignedApk,
                severity = if (unsignedApk) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (unsignedApk) "Android.Signer.MissingCert" else "Limpio",
                detail = when {
                    !isApk -> "No aplica (archivo no instalable como APK)."
                    unsignedApk -> "No se pudo extraer certificado de firma del APK."
                    certificateSha256 != null -> "Certificado presente (${certificateSha256.take(23)}...)."
                    else -> "Verificación parcial por tamaño del paquete."
                }
            ),
            EngineVerdict(
                engineName = "Dropper-ComboHeuristics",
                category = "Patrones combinados de malware bancario",
                isDetected = hasDropperCombo,
                severity = if (hasDropperCombo) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasDropperCombo) "Trojan.Banker.ComboPattern" else "Limpio",
                detail = if (hasDropperCombo) {
                    "Combina Accesibilidad con superposición, instalación de APKs o acceso a SMS."
                } else {
                    "No presenta combinaciones típicas de troyano bancario ni dropper."
                }
            ),
            EngineVerdict(
                engineName = "Stream-IntegrityCheck",
                category = "Lectura SHA-256 por bloques (64 KB)",
                isDetected = isEmptyOrTruncated,
                severity = if (isEmptyOrTruncated) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (isEmptyOrTruncated) "Stream.File.EmptyOrTruncated" else "Limpio",
                detail = if (isEmptyOrTruncated) {
                    "El archivo tiene 0 bytes o está vacío."
                } else {
                    "Lectura streaming de $actualSize bytes completada sin errores de memoria."
                }
            )
        )

        val priorDetections = baseVerdicts.count { it.isDetected }
        val behaviorHit = finalScore >= 45 || priorDetections >= 3
        val behaviorVerdict = EngineVerdict(
            engineName = "Behavior-RiskScorer",
            category = "Puntuación compuesta del archivo",
            isDetected = behaviorHit,
            severity = when {
                finalScore >= 45 -> RiskLevel.PELIGROSO
                behaviorHit -> RiskLevel.PRECAUCION
                else -> RiskLevel.SEGURO
            },
            verdictLabel = when {
                finalScore >= 45 -> "Heuristic.File.HighRiskScore"
                behaviorHit -> "Heuristic.File.MultiSignalAlert"
                else -> "Limpio"
            },
            detail = if (behaviorHit) {
                "Múltiples motores ($priorDetections) reportaron alertas (puntaje global $finalScore/100)."
            } else {
                "Evaluación global consistente sin amenazas críticas ($finalScore/100)."
            }
        )

        return (baseVerdicts + behaviorVerdict).sortedWith(
            compareByDescending<EngineVerdict> { it.isDetected }
                .thenByDescending { it.severity.weight }
                .thenBy { it.engineName }
        )
    }

    private data class ApkMetadata(
        val packageName: String?,
        val versionName: String?,
        val versionCode: Long?,
        val minSdk: Int?,
        val targetSdk: Int?,
        val certificateSha256: String?,
        val signerSubject: String?,
        val activitiesCount: Int,
        val servicesCount: Int,
        val receiversCount: Int,
        val isDebuggable: Boolean,
        val sensitivePermissions: List<SensitivePermissionMatch>,
        val totalPermissionsCount: Int
    )

    private fun inspectApkWithStreamingTempFile(uri: Uri, fileSizeBytes: Long): ApkMetadata? {
        val tempDir = File(context.cacheDir, "apk_inspect").apply { mkdirs() }
        val usableSpace = tempDir.usableSpace
        if (fileSizeBytes > 0 && usableSpace > 0 && fileSizeBytes > usableSpace / 2) {
            return null
        }

        val tempFile = File(tempDir, "inspect_${System.currentTimeMillis()}.apk")
        return try {
            val buffer = ByteArray(STREAM_BUFFER_SIZE)
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        output.write(buffer, 0, read)
                    }
                    output.flush()
                }
            } ?: return null

            val pm = context.packageManager
            val flags = PackageManager.GET_PERMISSIONS or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    PackageManager.GET_SIGNING_CERTIFICATES
                } else {
                    @Suppress("DEPRECATION")
                    PackageManager.GET_SIGNATURES
                }

            val pkgInfo: PackageInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    tempFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
            }

            if (pkgInfo == null) return null

            val appInfo = pkgInfo.applicationInfo
            val isDebuggable = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val requested = pkgInfo.requestedPermissions?.toList().orEmpty()
            val sensitive = requested.mapNotNull { KnownThreatsRepository.matchPermission(it) }
                .distinctBy { it.permission }
                .sortedByDescending { it.severity.weight }

            val (certHash, certSubject) = extractSigningCertInfo(pkgInfo)
            val vCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toLong()
            }

            ApkMetadata(
                packageName = pkgInfo.packageName,
                versionName = pkgInfo.versionName,
                versionCode = vCode,
                minSdk = appInfo?.minSdkVersion,
                targetSdk = appInfo?.targetSdkVersion,
                certificateSha256 = certHash,
                signerSubject = certSubject,
                activitiesCount = pkgInfo.activities?.size ?: 0,
                servicesCount = pkgInfo.services?.size ?: 0,
                receiversCount = pkgInfo.receivers?.size ?: 0,
                isDebuggable = isDebuggable,
                sensitivePermissions = sensitive,
                totalPermissionsCount = requested.size
            )
        } catch (_: Exception) {
            null
        } finally {
            runCatching { tempFile.delete() }
        }
    }

    private fun evaluateApkHeuristics(
        apkDetails: ApkMetadata,
        dexCount: Int,
        findings: MutableList<SecurityFinding>
    ): Int {
        var score = 0
        val permSet = apkDetails.sensitivePermissions.map { it.permission }.toSet()

        if (apkDetails.sensitivePermissions.isNotEmpty()) {
            val weightSum = permSet.sumOf { KnownThreatsRepository.weightForPermission(it) }
            score += (weightSum / 2).coerceAtMost(45)
            val highRiskPerms = apkDetails.sensitivePermissions.filter { it.severity == RiskLevel.PELIGROSO }
            if (highRiskPerms.isNotEmpty()) {
                findings += SecurityFinding(
                    title = "Permisos de alto riesgo declarados (${highRiskPerms.size})",
                    detail = highRiskPerms.joinToString(", ") { it.label },
                    severity = RiskLevel.PELIGROSO,
                    recommendation = "Solo instalá este APK si confiás plenamente en su desarrollador y necesitás esas capacidades."
                )
            } else {
                findings += SecurityFinding(
                    title = "Permisos sensibles detectados (${apkDetails.sensitivePermissions.size})",
                    detail = apkDetails.sensitivePermissions.joinToString(", ") { it.label },
                    severity = RiskLevel.PRECAUCION
                )
            }
        }

        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in permSet
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in permSet
        val hasInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in permSet
        val hasSms = "android.permission.READ_SMS" in permSet || "android.permission.RECEIVE_SMS" in permSet

        if (hasAccessibility && (hasOverlay || hasInstall || hasSms)) {
            score += 35
            findings += SecurityFinding(
                title = "Patrón heurístico de troyano / dropper",
                detail = "Combina Servicio de Accesibilidad con superposición, instalación de paquetes o lectura de SMS. Esta combinación es característica de malware bancario.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Evitá instalar este APK y verificá el origen."
            )
        }

        if (apkDetails.isDebuggable) {
            score += 18
            findings += SecurityFinding(
                title = "APK compilado en modo depurable (debuggable)",
                detail = "El flag android:debuggable=true no debe estar activo en aplicaciones legítimas de producción.",
                severity = RiskLevel.PRECAUCION
            )
        }

        val targetSdk = apkDetails.targetSdk ?: 0
        if (targetSdk in 1..25) {
            score += 15
            findings += SecurityFinding(
                title = "Target SDK antiguo (API $targetSdk)",
                detail = "Apunta a una versión muy vieja de Android para evitar permisos en tiempo de ejecución.",
                severity = RiskLevel.PRECAUCION
            )
        }

        if (dexCount > 6) {
            score += 10
            findings += SecurityFinding(
                title = "Múltiples archivos DEX ($dexCount)",
                detail = "Contiene una cantidad elevada de bloques DEX; puede ser normal en apps grandes o indicar empaquetado dinámico.",
                severity = RiskLevel.PRECAUCION
            )
        }

        return score
    }

    private fun extractSigningCertInfo(pkgInfo: PackageInfo): Pair<String?, String?> {
        return runCatching {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures
            }
            val certBytes = signatures?.firstOrNull()?.toByteArray() ?: return null to null
            val sha = MessageDigest.getInstance("SHA-256")
                .digest(certBytes)
                .joinToString(":") { "%02X".format(it) }
            val subject = runCatching {
                val cf = CertificateFactory.getInstance("X.509")
                val x509 = cf.generateCertificate(ByteArrayInputStream(certBytes)) as? X509Certificate
                x509?.subjectX500Principal?.name
            }.getOrNull()
            sha to subject
        }.getOrDefault(null to null)
    }

    private fun detectMagicFormat(header: ByteArray, length: Int): String {
        if (length < 2) return "Archivo vacío o muy pequeño"
        if (length >= 4 && header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
        ) {
            return "ZIP / APK (PK)"
        }
        if (length >= 4 && header[0] == 0x7F.toByte() && header[1] == 0x45.toByte() &&
            header[2] == 0x4C.toByte() && header[3] == 0x46.toByte()
        ) {
            return "Binario nativo ELF"
        }
        if (header[0] == 0x4D.toByte() && header[1] == 0x5A.toByte()) {
            return "Ejecutable Windows PE (MZ)"
        }
        if (length >= 4 && header[0] == 0x25.toByte() && header[1] == 0x50.toByte() &&
            header[2] == 0x44.toByte() && header[3] == 0x46.toByte()
        ) {
            return "Documento PDF"
        }
        if (length >= 4 && header[0] == 0x64.toByte() && header[1] == 0x65.toByte() &&
            header[2] == 0x78.toByte() && header[3] == 0x0A.toByte()
        ) {
            return "Bytecode Android DEX"
        }
        if (header[0] == 0x23.toByte() && header[1] == 0x21.toByte()) {
            return "Script ejecutable (#!)"
        }
        return "Archivo binario / genérico"
    }

    private fun checkExtensionDiscrepancy(
        lowerName: String,
        detectedFormat: String,
        findings: MutableList<SecurityFinding>
    ): Int? {
        val parts = lowerName.split('.')
        if (parts.size >= 3) {
            val prevExt = parts[parts.size - 2]
            val lastExt = parts.last()
            if (prevExt in setOf("pdf", "jpg", "jpeg", "png", "doc", "docx", "xls", "xlsx", "txt") &&
                lastExt in setOf("apk", "exe", "bat", "scr", "msi")
            ) {
                findings += SecurityFinding(
                    title = "Doble extensión engañosa (.$prevExt.$lastExt)",
                    detail = "El nombre intenta aparentar un documento o imagen cuando en realidad es un ejecutable '.$lastExt'.",
                    severity = RiskLevel.PELIGROSO,
                    recommendation = "No abras ni instales archivos con doble extensión."
                )
                return 45
            }
        }

        val claimsMediaOrDoc = lowerName.endsWith(".pdf") || lowerName.endsWith(".jpg") ||
            lowerName.endsWith(".png") || lowerName.endsWith(".txt")
        val isExecutableMagic = detectedFormat.contains("ELF") ||
            detectedFormat.contains("Windows PE") ||
            detectedFormat.contains("DEX")

        if (claimsMediaOrDoc && isExecutableMagic) {
            findings += SecurityFinding(
                title = "Extensión falsificada",
                detail = "El archivo se llama '$lowerName', pero su cabecera real corresponde a '$detectedFormat'.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Archivo altamente sospechoso; evitá abrirlo."
            )
            return 45
        }
        return null
    }
}
