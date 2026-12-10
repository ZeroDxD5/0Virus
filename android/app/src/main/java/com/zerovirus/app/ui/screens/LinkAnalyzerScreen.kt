package com.zerovirus.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.AllowlistMatcher
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.data.local.TrustedItemEntity
import com.zerovirus.app.data.local.TrustedItemType
import com.zerovirus.app.domain.model.EngineFilter
import com.zerovirus.app.domain.model.LinkAnalysisResult
import com.zerovirus.app.ui.components.AddToAllowlistDialog
import com.zerovirus.app.ui.components.EngineFilterBar
import com.zerovirus.app.ui.components.EngineVerdictCard
import com.zerovirus.app.ui.components.FindingItemCard
import com.zerovirus.app.ui.components.TrustedAllowlistBanner
import com.zerovirus.app.ui.components.VirusTotalSummaryHeader

@Composable
fun LinkAnalyzerScreen(
    input: String,
    result: LinkAnalysisResult?,
    lastHistoryRecord: ScanHistoryEntity?,
    trustedItems: List<TrustedItemEntity>,
    themeMode: ThemeMode,
    onInputChange: (String) -> Unit,
    onAnalyze: () -> Unit,
    onAddToAllowlist: (TrustedItemType, String, String, String) -> Unit,
    onRemoveFromAllowlist: (String) -> Unit,
    onNavigateAllowlist: () -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    val clipboardManager = LocalClipboardManager.current
    var selectedFilter by remember(result?.analyzedAtMillis) { mutableStateOf(EngineFilter.ALL) }
    var showAllowlistDialog by remember { mutableStateOf(false) }

    val trustedMatch = remember(result, trustedItems) {
        if (result == null) null
        else AllowlistMatcher.matchLink(result.normalizedUrl, result.host, trustedItems)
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
                text = "Analizador de enlaces sospechosos",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Pegá un enlace o compartilo directamente desde WhatsApp o el navegador hacia 0Virus para inspeccionarlo con 14 motores locales y detectar acortadores, '@' o Punycode.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            OutlinedTextField(
                value = input,
                onValueChange = onInputChange,
                label = { Text("URL o mensaje con enlace") },
                placeholder = { Text("https://ejemplo.com/login") },
                trailingIcon = {
                    if (input.isNotEmpty()) {
                        IconButton(onClick = { onInputChange("") }) {
                            Icon(Icons.Rounded.Clear, contentDescription = "Limpiar")
                        }
                    }
                },
                maxLines = 4,
                modifier = Modifier.fillMaxWidth()
            )
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val text = clipboardManager.getText()?.text.orEmpty()
                        if (text.isNotBlank()) {
                            onInputChange(text)
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Pegar")
                }

                Button(
                    onClick = onAnalyze,
                    enabled = input.isNotBlank(),
                    modifier = Modifier.weight(1.3f)
                ) {
                    Icon(Icons.Rounded.Search, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Analizar")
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
                    targetTitle = result.host,
                    subtitle = "Esquema: ${result.scheme.ifBlank { "sin definir" }} · Análisis 100% offline",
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
                    if (trustedMatch == null && result.host != "(sin host)") {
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
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "URL normalizada",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = result.normalizedUrl.ifBlank { result.rawInput },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold
                        )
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

            item {
                Text(
                    text = "Resumen de hallazgos",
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
        val target = result.host.takeIf { it.isNotBlank() && it != "(sin host)" } ?: result.normalizedUrl
        AddToAllowlistDialog(
            title = "Confiar en este dominio",
            targetValue = target,
            onDismiss = { showAllowlistDialog = false },
            onConfirm = { note ->
                onAddToAllowlist(TrustedItemType.DOMAIN_URL, target, target, note)
                showAllowlistDialog = false
            }
        )
    }
}
