package com.zerovirus.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.EngineFilter
import com.zerovirus.app.domain.model.FileScanResult
import com.zerovirus.app.ui.FileScanProgress
import com.zerovirus.app.ui.MainViewModel
import com.zerovirus.app.ui.components.EngineFilterBar
import com.zerovirus.app.ui.components.EngineVerdictCard
import com.zerovirus.app.ui.components.FindingItemCard
import com.zerovirus.app.ui.components.VirusTotalSummaryHeader
import com.zerovirus.app.ui.components.riskColors

@Composable
fun FileScannerScreen(
    progress: FileScanProgress,
    result: FileScanResult?,
    errorMessage: String?,
    lastHistoryRecord: ScanHistoryEntity?,
    themeMode: ThemeMode,
    onPickFile: (Uri) -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onPickFile(uri)
        }
    }

    var selectedFilter by remember(result?.scannedAtMillis) { mutableStateOf(EngineFilter.ALL) }
    val filteredEngines = remember(result, selectedFilter) {
        val list = result?.engineVerdicts.orEmpty()
        when (selectedFilter) {
            EngineFilter.ALL -> list
            EngineFilter.DETECTED -> list.filter { it.isDetected }
            EngineFilter.CLEAN -> list.filter { !it.isDetected }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "Escáner de archivos y APKs",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Calcula el hash SHA-256 por bloques de 64 KB sin cargar archivos completos en RAM y evalúa con 14 motores locales.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            Button(
                onClick = { filePickerLauncher.launch(arrayOf("*/*")) },
                enabled = !progress.isScanning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.FolderOpen, contentDescription = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (progress.isScanning) "Escaneando en streaming..." else "Seleccionar archivo o APK")
            }
        }

        if (progress.isScanning) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Calculando SHA-256 por bloques...",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        if (progress.totalBytes > 0L) {
                            val ratio = (progress.bytesRead.toFloat() / progress.totalBytes.toFloat()).coerceIn(0f, 1f)
                            LinearProgressIndicator(
                                progress = { ratio },
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text(
                                text = "${MainViewModel.formatBytes(progress.bytesRead)} / ${MainViewModel.formatBytes(progress.totalBytes)}",
                                style = MaterialTheme.typography.labelMedium
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }
        }

        if (errorMessage != null) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        }

        if (result != null) {
            item {
                VirusTotalSummaryHeader(
                    riskLevel = result.riskLevel,
                    riskScore = result.riskScore,
                    detectedCount = result.detectedEnginesCount,
                    totalCount = result.totalEnginesCount,
                    targetTitle = result.fileName,
                    subtitle = "${MainViewModel.formatBytes(result.fileSizeBytes)} · ${result.detectedFormat} · ${result.scanDurationMs} ms",
                    themeMode = themeMode
                )
            }

            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Hash SHA-256",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = { clipboard.setText(AnnotatedString(result.sha256)) }
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copiar SHA-256")
                            }
                        }
                        Text(
                            text = result.sha256,
                            style = MaterialTheme.typography.labelMedium
                        )

                        if (result.isApk) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Metadatos del paquete APK",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Paquete: ${result.packageName ?: "No disponible"}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = "Versión: ${result.versionName ?: "-"} (code ${result.versionCode ?: "-"}) · SDK ${result.minSdk ?: "-"} -> ${result.targetSdk ?: "-"}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            if (result.dexCount > 0 || result.nativeArchs.isNotEmpty()) {
                                Text(
                                    text = "DEX: ${result.dexCount} · Librerías nativas: ${result.nativeArchs.ifEmpty { listOf("ninguna") }.joinToString(", ")}",
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                            result.certificateSha256?.let { cert ->
                                Text(
                                    text = "Certificado firma: $cert",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Motores de análisis (${result.totalEnginesCount})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            item {
                EngineFilterBar(
                    verdicts = result.engineVerdicts,
                    selectedFilter = selectedFilter,
                    onSelectFilter = { selectedFilter = it }
                )
            }

            if (filteredEngines.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = "Ningún motor coincide con el filtro seleccionado.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            } else {
                items(filteredEngines, key = { it.engineName }) { verdict ->
                    EngineVerdictCard(verdict = verdict, themeMode = themeMode)
                }
            }

            if (result.sensitivePermissions.isNotEmpty()) {
                item {
                    Text(
                        text = "Permisos sensibles detectados (${result.sensitivePermissions.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                items(result.sensitivePermissions) { perm ->
                    val (accent, _) = riskColors(perm.severity, themeMode)
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = perm.label,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = perm.severity.label,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = accent,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = perm.permission,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = perm.description,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Hallazgos del escaneo",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }
            items(result.findings) { finding ->
                FindingItemCard(finding = finding, themeMode = themeMode)
            }

            if (lastHistoryRecord != null) {
                item {
                    FilledTonalButton(
                        onClick = { onExportRecord(lastHistoryRecord) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Exportar PDF / Compartir por WhatsApp")
                    }
                }
            }
        }
    }
}
