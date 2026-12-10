package com.zerovirus.app.domain.analyzer

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.domain.model.FileScanResult
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding
import com.zerovirus.app.domain.model.SensitivePermissionMatch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream

class FileApkScanner(private val context: Context) {

    companion object {
        // Buffer fijo de 64 KB para soportar archivos de cualquier tamaño sin saturar RAM
        private const val STREAM_BUFFER_SIZE = 64 * 1024
        private const val PROGRESS_STEP_BYTES = 512 * 1024L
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

        // 1. Verificar firma SHA-256 en base local offline
        val threatMatch = KnownThreatsRepository.findThreatBySha256(sha256)
        if (threatMatch != null) {
            score += 90
            findings += SecurityFinding(
                title = "Amenaza conocida detectada: ${threatMatch.familyName}",
                detail = "${threatMatch.category}. ${threatMatch.description}",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Eliminá este archivo de inmediato y no lo ejecutes ni lo instales."
            )
        }

        // 2. Verificar doble extensión o suplantación de tipo real vs extensión
        checkExtensionDiscrepancy(lowerName, detectedFormat, findings)?.let { penalty ->
            score += penalty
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
        val sensitiveMatches = mutableListOf<SensitivePermissionMatch>()

        // 4. Si es APK, inspeccionar metadatos, firma y permisos mediante copia temporal por bloques (si entra en caché segura)
        if (isApk) {
            val apkDetails = inspectApkWithStreamingTempFile(uri, actualSize)
            if (apkDetails != null) {
                packageName = apkDetails.packageName
                versionName = apkDetails.versionName
                versionCode = apkDetails.versionCode
                minSdk = apkDetails.minSdk
                targetSdk = apkDetails.targetSdk
                certificateSha256 = apkDetails.certificateSha256
                sensitiveMatches.addAll(apkDetails.sensitivePermissions)

                val permissionScore = evaluateApkHeuristics(
                    apkDetails = apkDetails,
                    dexCount = dexCount,
                    findings = findings
                )
                score += permissionScore
            } else {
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
            riskScore = finalScore,
            riskLevel = riskLevel,
            findings = findings,
            scanDurationMs = duration
        )
    }

    private data class ApkMetadata(
        val packageName: String?,
        val versionName: String?,
        val versionCode: Long?,
        val minSdk: Int?,
        val targetSdk: Int?,
        val certificateSha256: String?,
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

            val certHash = extractSigningCertSha256(pkgInfo)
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

        // Combinación clásica de troyano bancario / dropper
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

    private fun extractSigningCertSha256(pkgInfo: PackageInfo): String? {
        return runCatching {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures
            }
            val certBytes = signatures?.firstOrNull()?.toByteArray() ?: return null
            MessageDigest.getInstance("SHA-256")
                .digest(certBytes)
                .joinToString(":") { "%02X".format(it) }
        }.getOrNull()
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
