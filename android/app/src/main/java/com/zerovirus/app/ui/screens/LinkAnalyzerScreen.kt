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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.LinkAnalysisResult
import com.zerovirus.app.ui.components.FindingItemCard
import com.zerovirus.app.ui.components.RiskStatusBanner

@Composable
fun LinkAnalyzerScreen(
    input: String,
    result: LinkAnalysisResult?,
    lastHistoryRecord: ScanHistoryEntity?,
    themeMode: ThemeMode,
    onInputChange: (String) -> Unit,
    onAnalyze: () -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    val clipboardManager = LocalClipboardManager.current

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
                text = "Pegá un enlace o compartilo directamente desde WhatsApp o el navegador hacia 0Virus para inspeccionarlo sin abrirlo.",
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
                RiskStatusBanner(
                    riskLevel = result.riskLevel,
                    title = "Evaluación: ${result.riskLevel.label}",
                    subtitle = "Host: ${result.host} · Esquema: ${result.scheme.ifBlank { "sin definir" }}",
                    scoreText = "Riesgo ${result.riskScore}/100",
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
