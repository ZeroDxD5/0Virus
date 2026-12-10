package com.zerovirus.app.updater

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.core.content.FileProvider
import com.zerovirus.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class ReleaseInfo(
    val tagName: String,
    val normalizedVersion: String,
    val releaseTitle: String,
    val releaseNotes: String,
    val publishedAt: String,
    val apkDownloadUrl: String,
    val apkFileName: String,
    val apkSizeBytes: Long,
    val isUpdateAvailable: Boolean
)

class AppUpdater(private val context: Context) {

    suspend fun checkForUpdate(): ReleaseInfo = withContext(Dispatchers.IO) {
        val releaseUrl = BuildConfig.APP_RELEASE_URL.trim()
        require(releaseUrl.startsWith("https://")) {
            "APP_RELEASE_URL debe usar HTTPS."
        }

        val conn = (URL(releaseUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 20_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "0Virus-Android-App")
            val token = BuildConfig.APP_UPDATE_TOKEN.trim()
            if (token.isNotBlank()) {
                setRequestProperty("Authorization", "Bearer $token")
            }
        }

        val responseBody = try {
            val code = conn.responseCode
            val stream = if (code == HttpURLConnection.HTTP_OK) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code != HttpURLConnection.HTTP_OK) {
                val brief = extractBriefErrorMessage(text)
                val suffix = if (brief.isNotBlank()) ": $brief" else ""
                throw IllegalStateException("GitHub Releases respondió HTTP $code$suffix")
            }
            text
        } finally {
            conn.disconnect()
        }

        val json = JSONObject(responseBody)
        val tagName = json.optString("tag_name", "").trim()
        require(tagName.isNotBlank()) { "El release no contiene tag_name válido." }

        val assets = json.optJSONArray("assets")
            ?: throw IllegalStateException("El release no contiene assets disponibles.")
        if (assets.length() == 0) {
            throw IllegalStateException("El release no tiene ningún archivo .apk adjunto.")
        }

        // Priorizar assets[0].browser_download_url según especificación (o el primer .apk si hay varios)
        val firstAsset = assets.getJSONObject(0)
        var chosenAsset = firstAsset
        if (!firstAsset.optString("name").endsWith(".apk", ignoreCase = true)) {
            for (i in 0 until assets.length()) {
                val candidate = assets.getJSONObject(i)
                if (candidate.optString("name").endsWith(".apk", ignoreCase = true)) {
                    chosenAsset = candidate
                    break
                }
            }
        }

        val downloadUrl = chosenAsset.optString("browser_download_url", "").trim()
        require(downloadUrl.startsWith("https://")) {
            "El asset no posee una URL de descarga válida."
        }

        val remoteClean = normalizeVersion(tagName)
        val localClean = normalizeVersion(BuildConfig.APP_VERSION_NAME)
        val updateAvailable = isRemoteNewer(remoteClean, localClean)

        ReleaseInfo(
            tagName = tagName,
            normalizedVersion = remoteClean,
            releaseTitle = json.optString("name", tagName).ifBlank { tagName },
            releaseNotes = json.optString("body", "Sin notas de versión."),
            publishedAt = json.optString("published_at", ""),
            apkDownloadUrl = downloadUrl,
            apkFileName = chosenAsset.optString("name", "0Virus-$remoteClean.apk"),
            apkSizeBytes = chosenAsset.optLong("size", 0L),
            isUpdateAvailable = updateAvailable
        )
    }

    suspend fun downloadApk(
        downloadUrl: String,
        expectedSize: Long,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        updatesDir.listFiles()?.forEach { old -> runCatching { old.delete() } }
        val targetFile = File(updatesDir, "0Virus-update.apk")

        var currentUrl = URL(downloadUrl)
        var hops = 0
        var activeConn: HttpURLConnection? = null

        try {
            while (hops < 6) {
                val conn = (currentUrl.openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "GET"
                    connectTimeout = 20_000
                    readTimeout = 60_000
                    setRequestProperty("Accept", "application/octet-stream")
                    setRequestProperty("User-Agent", "0Virus-Android-App")
                    val token = BuildConfig.APP_UPDATE_TOKEN.trim()
                    // Solo enviar token al host original de GitHub/API, nunca a S3 redirigido
                    if (token.isNotBlank() &&
                        currentUrl.host.contains("github.com", ignoreCase = true)
                    ) {
                        setRequestProperty("Authorization", "Bearer $token")
                    }
                }
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val location = conn.getHeaderField("Location")
                    conn.disconnect()
                    require(!location.isNullOrBlank()) { "Redirección sin destino válido." }
                    currentUrl = URL(currentUrl, location)
                    hops++
                    continue
                }
                if (code !in 200..299) {
                    val errText = conn.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
                    val brief = extractBriefErrorMessage(errText)
                    val suffix = if (brief.isNotBlank()) ": $brief" else ""
                    conn.disconnect()
                    throw IllegalStateException("Error al descargar el APK (HTTP $code$suffix)")
                }
                activeConn = conn
                break
            }

            val conn = activeConn ?: throw IllegalStateException("Demasiadas redirecciones al descargar el APK.")
            val contentLength = conn.contentLengthLong.takeIf { it > 0 } ?: expectedSize

            val buffer = ByteArray(64 * 1024)
            var totalRead = 0L
            BufferedInputStream(conn.inputStream, buffer.size).use { input ->
                FileOutputStream(targetFile).use { output ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        output.write(buffer, 0, read)
                        totalRead += read
                        onProgress(totalRead, contentLength.coerceAtLeast(totalRead))
                    }
                    output.flush()
                }
            }
            targetFile
        } finally {
            activeConn?.disconnect()
        }
    }

    fun canRequestPackageInstalls(): Boolean =
        context.packageManager.canRequestPackageInstalls()

    fun openInstallUnknownAppsSettings() {
        val intent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${context.packageName}")
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    fun launchApkInstaller(apkFile: File) {
        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(installIntent)
    }

    companion object {
        fun extractBriefErrorMessage(rawBody: String): String {
            if (rawBody.isBlank()) return ""
            val jsonMessage = runCatching {
                JSONObject(rawBody).optString("message", "").trim()
            }.getOrNull()
            val candidate = if (!jsonMessage.isNullOrBlank()) jsonMessage else rawBody.trim()
            return candidate.replace('\n', ' ').take(160)
        }

        fun normalizeVersion(version: String): String =
            version.trim().removePrefix("v").removePrefix("V").substringBefore('-')

        fun isRemoteNewer(remote: String, local: String): Boolean {
            val remoteParts = remote.split('.').map { it.toIntOrNull() ?: 0 }
            val localParts = local.split('.').map { it.toIntOrNull() ?: 0 }
            val maxLen = maxOf(remoteParts.size, localParts.size)
            for (i in 0 until maxLen) {
                val r = remoteParts.getOrElse(i) { 0 }
                val l = localParts.getOrElse(i) { 0 }
                if (r > l) return true
                if (r < l) return false
            }
            return false
        }
    }
}
