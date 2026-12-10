package com.zerovirus.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.CreateNewFolder
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.AllowlistMatcher
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.data.local.TrustedItemEntity
import com.zerovirus.app.data.local.TrustedItemType
import com.zerovirus.app.domain.model.EngineFilter
import com.zerovirus.app.domain.model.FileScanResult
import com.zerovirus.app.domain.model.FolderBatchScanState
import com.zerovirus.app.domain.model.PermissionGrouper
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.ui.FileScanProgress
import com.zerovirus.app.ui.MainViewModel
import com.zerovirus.app.ui.components.EngineFilterBar
import com.zerovirus.app.ui.components.EngineVerdictCard
import com.zerovirus.app.ui.components.FindingItemCard
import com.zerovirus.app.ui.components.TrustedAllowlistBanner
import com.zerovirus.app.ui.components.VirusTotalSummaryHeader
import com.zerovirus.app.ui.components.riskColors

@Composable
fun FileScannerScreen(
    progress: FileScanProgress,
    result: FileScanResult?,
    errorMessage: String?,
    folderScanState: FolderBatchScanState,
    lastHistoryRecord: ScanHistoryEntity?,
    trustedItems: List<TrustedItemEntity>,
    themeMode: ThemeMode,
    onPickFile: (Uri) -> Unit,
    onPickFolder: (Uri) -> Unit,
    onCancelFolderScan: () -> Unit,
    onInspectBatchFile: (FileScanResult) -> Unit,
    onAddToAllowlist: (TrustedItemType, String, String, String) -> Unit,
    onRemoveFromAllowlist: (String) -> Unit,
    onNavigateAllowlist: () -> Unit,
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

    val folderPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        if (treeUri != null) {
            onPickFolder(treeUri)
        }
    }

    var selectedFilter by remember(result?.scannedAtMillis) { mutableStateOf(EngineFilter.ALL) }
    var showAllowlistDialog by remember { mutableStateOf(false) }

    val trustedMatch = remember(result, trustedItems) {
        if (result == null) null
        else AllowlistMatcher.matchFileOrApk(result.sha256, result.packageName, trustedItems)
    }

    val groupedPermissions = remember(result?.sensitivePermissions) {
        PermissionGrouper.groupPermissions(result?.sensitivePermissions.orEmpty())
    }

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
                text = "Escáner de archivos, APKs y carpetas",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Calcula SHA-256 por bloques de 64 KB sin saturar la RAM, inspecciona paquetes APK al detalle y escanea carpetas completas en lote.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { filePickerLauncher.launch(arrayOf("*/*")) },
                    enabled = !progress.isScanning && !folderScanState.isScanning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.FolderOpen, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(if (progress.isScanning) "Escaneando en streaming..." else "Seleccionar archivo o APK")
                }

                FilledTonalButton(
                    onClick = { folderPickerLauncher.launch(null) },
                    enabled = !progress.isScanning && !folderScanState.isScanning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.CreateNewFolder, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        if (folderScanState.isScanning) "Escaneando carpeta..."
                        else "Escanear carpeta (ej. Download)"
                    )
                }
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

        if (folderScanState.isScanning || folderScanState.totalCount > 0 || folderScanState.errorMessage != null || folderScanState.wasCancelled) {
            item {
                FolderBatchScanCard(
                    state = folderScanState,
                    trustedItems = trustedItems,
                    themeMode = themeMode,
                    onCancel = onCancelFolderScan,
                    onSelectResult = onInspectBatchFile
                )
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

            if (trustedMatch != null) {
                item {
                    TrustedAllowlistBanner(
                        trustedItem = trustedMatch,
                        themeMode = themeMode,
                        onRemove = { onRemoveFromAllowlist(trustedMatch.key) }
                    )
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (trustedMatch == null) {
                        FilledTonalButton(
                            onClick = { showAllowlistDialog = true },
                            modifier = Modifier.weight(1.3f)
                        ) {
                            Icon(Icons.Rounded.VerifiedUser, contentDescription = null)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Confiar / Agregar a lista blanca")
                        }
                    }
                    OutlinedButton(
                        onClick = onNavigateAllowlist,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Lista blanca (${trustedItems.size})")
                    }
                }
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
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = "Inspector detallado de APK",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Paquete: ${result.packageName ?: "No disponible"}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Versión: ${result.versionName ?: "-"} (code ${result.versionCode ?: "-"}) · minSdk ${result.minSdk ?: "-"} / targetSdk ${result.targetSdk ?: "-"}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                text = "Componentes declarados: ${result.activitiesCount} actividades · ${result.servicesCount} servicios · ${result.receiversCount} receptores",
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
                                    text = "Certificado SHA-256: $cert",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            result.signerSubject?.let { subject ->
                                Text(
                                    text = "Firmante X.509: $subject",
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

            if (groupedPermissions.isNotEmpty()) {
                item {
                    Text(
                        text = "Permisos sensibles agrupados (${result.sensitivePermissions.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }

                groupedPermissions.forEach { section ->
                    item(key = "perm_header_${section.title}") {
                        Text(
                            text = "${section.title} (${section.permissions.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }

                    items(section.permissions, key = { "${section.title}_${it.permission}" }) { perm ->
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
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.weight(1f)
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

    if (showAllowlistDialog && result != null) {
        FileAllowlistDialog(
            result = result,
            onDismiss = { showAllowlistDialog = false },
            onConfirm = { type, value, label, note ->
                onAddToAllowlist(type, value, label, note)
                showAllowlistDialog = false
            }
        )
    }
}

@Composable
private fun FolderBatchScanCard(
    state: FolderBatchScanState,
    trustedItems: List<TrustedItemEntity>,
    themeMode: ThemeMode,
    onCancel: () -> Unit,
    onSelectResult: (FileScanResult) -> Unit
) {
    val (safeAccent, safeContainer) = riskColors(RiskLevel.SEGURO, themeMode)
    val (warnAccent, warnContainer) = riskColors(RiskLevel.PRECAUCION, themeMode)
    val (dangerAccent, dangerContainer) = riskColors(RiskLevel.PELIGROSO, themeMode)

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Escaneo por lote: ${state.folderName.ifBlank { "Carpeta" }}",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    val statusText = when {
                        state.isScanning -> "Analizando ${state.scannedCount} / ${state.totalCount} archivos..."
                        state.wasCancelled -> "Cancelado en ${state.scannedCount} / ${state.totalCount} archivos"
                        state.errorMessage != null -> state.errorMessage
                        else -> "Completado: ${state.scannedCount} archivos revisados"
                    }
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                if (state.isScanning) {
                    OutlinedButton(onClick = onCancel) {
                        Icon(Icons.Rounded.Cancel, contentDescription = null)
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Cancelar")
                    }
                }
            }

            if (state.isScanning) {
                if (state.totalCount > 0) {
                    val progressRatio = (state.scannedCount.toFloat() / state.totalCount.toFloat()).coerceIn(0f, 1f)
                    LinearProgressIndicator(
                        progress = { progressRatio },
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                if (state.currentFileName.isNotBlank()) {
                    Text(
                        text = "Archivo actual: ${state.currentFileName}",
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (state.scannedCount > 0 || state.totalCount > 0) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    RiskCounterPill(
                        label = "Limpios",
                        count = state.cleanCount,
                        accent = safeAccent,
                        container = safeContainer,
                        modifier = Modifier.weight(1f)
                    )
                    RiskCounterPill(
                        label = "Sospechosos",
                        count = state.suspiciousCount,
                        accent = warnAccent,
                        container = warnContainer,
                        modifier = Modifier.weight(1f)
                    )
                    RiskCounterPill(
                        label = "Alto riesgo",
                        count = state.highRiskCount,
                        accent = dangerAccent,
                        container = dangerContainer,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            if (state.results.isNotEmpty()) {
                Text(
                    text = "Resultados de la carpeta (tocá uno para inspeccionar al detalle):",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.results.take(25).forEach { fileRes ->
                        val trusted = AllowlistMatcher.matchFileOrApk(
                            fileRes.sha256,
                            fileRes.packageName,
                            trustedItems
                        )
                        val (itemAccent, itemBg) = riskColors(fileRes.riskLevel, themeMode)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                                .clickable { onSelectResult(fileRes) }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = fileRes.fileName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = if (trusted != null) {
                                        "Confiable (Lista Blanca) · ${fileRes.detectedEnginesCount}/${fileRes.totalEnginesCount} motores"
                                    } else {
                                        "${fileRes.detectedEnginesCount}/${fileRes.totalEnginesCount} motores · ${MainViewModel.formatBytes(fileRes.fileSizeBytes)}"
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (trusted != null) safeAccent else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(itemBg)
                                    .padding(horizontal = 8.dp, vertical = 4.dp)
                            ) {
                                Text(
                                    text = fileRes.riskLevel.label,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = itemAccent
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RiskCounterPill(
    label: String,
    count: Int,
    accent: androidx.compose.ui.graphics.Color,
    container: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(container)
            .padding(vertical = 8.dp, horizontal = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "$count",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = accent
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = accent,
            maxLines = 1
        )
    }
}

@Composable
private fun FileAllowlistDialog(
    result: FileScanResult,
    onDismiss: () -> Unit,
    onConfirm: (TrustedItemType, String, String, String) -> Unit
) {
    val hasPackage = !result.packageName.isNullOrBlank()
    var selectedType by remember {
        mutableStateOf(if (hasPackage) TrustedItemType.PACKAGE_NAME else TrustedItemType.SHA256_HASH)
    }
    var note by remember { mutableStateOf("") }

    val targetValue = if (selectedType == TrustedItemType.PACKAGE_NAME && hasPackage) {
        result.packageName.orEmpty()
    } else {
        result.sha256
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Confiar en este archivo / APK", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (hasPackage) {
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        item {
                            FilterChip(
                                selected = selectedType == TrustedItemType.PACKAGE_NAME,
                                onClick = { selectedType = TrustedItemType.PACKAGE_NAME },
                                label = { Text("Paquete APK") }
                            )
                        }
                        item {
                            FilterChip(
                                selected = selectedType == TrustedItemType.SHA256_HASH,
                                onClick = { selectedType = TrustedItemType.SHA256_HASH },
                                label = { Text("Hash SHA-256") }
                            )
                        }
                    }
                }
                Text(
                    text = "${selectedType.label}: $targetValue",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Nota opcional") },
                    placeholder = { Text("Ej: Instalador oficial verificado") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(selectedType, targetValue, result.fileName, note) }) {
                Text("Confiar y guardar")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancelar")
            }
        }
    )
}
