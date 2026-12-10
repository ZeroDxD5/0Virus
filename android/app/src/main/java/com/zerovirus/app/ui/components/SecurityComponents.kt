package com.zerovirus.app.ui.components

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerovirus.app.core.theme.RiskCaution
import com.zerovirus.app.core.theme.RiskCautionContainerDark
import com.zerovirus.app.core.theme.RiskCautionContainerLight
import com.zerovirus.app.core.theme.RiskDanger
import com.zerovirus.app.core.theme.RiskDangerContainerDark
import com.zerovirus.app.core.theme.RiskDangerContainerLight
import com.zerovirus.app.core.theme.ShieldEmerald
import com.zerovirus.app.core.theme.ShieldEmeraldContainerDark
import com.zerovirus.app.core.theme.ShieldEmeraldContainerLight
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.EngineFilter
import com.zerovirus.app.domain.model.EngineVerdict
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding

@Composable
fun riskColors(riskLevel: RiskLevel, themeMode: ThemeMode = ThemeMode.SYSTEM): Pair<Color, Color> {
    val isDark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    return when (riskLevel) {
        RiskLevel.SEGURO -> ShieldEmerald to if (isDark) ShieldEmeraldContainerDark else ShieldEmeraldContainerLight
        RiskLevel.PRECAUCION -> RiskCaution to if (isDark) RiskCautionContainerDark else RiskCautionContainerLight
        RiskLevel.PELIGROSO -> RiskDanger to if (isDark) RiskDangerContainerDark else RiskDangerContainerLight
    }
}

@Composable
fun RiskStatusBanner(
    riskLevel: RiskLevel,
    title: String,
    subtitle: String,
    scoreText: String,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val (accent, container) = riskColors(riskLevel, themeMode)
    val icon = when (riskLevel) {
        RiskLevel.SEGURO -> Icons.Rounded.CheckCircle
        RiskLevel.PRECAUCION -> Icons.Rounded.Warning
        RiskLevel.PELIGROSO -> Icons.Rounded.Error
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container),
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = riskLevel.label,
                tint = accent,
                modifier = Modifier.size(36.dp)
            )
            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = 0.16f))
                    .padding(horizontal = 10.dp, vertical = 6.dp)
            ) {
                Text(
                    text = scoreText,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = accent
                )
            }
        }
    }
}

@Composable
fun VirusTotalSummaryHeader(
    riskLevel: RiskLevel,
    riskScore: Int,
    detectedCount: Int,
    totalCount: Int,
    targetTitle: String,
    subtitle: String,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val (accent, container) = riskColors(riskLevel, themeMode)
    val trackColor = accent.copy(alpha = 0.22f)
    val detectionTitle = "$detectedCount / $totalCount motores detectaron amenazas"

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container),
        shape = RoundedCornerShape(18.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                // Indicador circular estilo VirusTotal (motores detectados / total)
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.size(74.dp)
                ) {
                    val sweep = if (totalCount > 0) {
                        ((detectedCount.toFloat() / totalCount.toFloat()) * 360f).coerceIn(
                            if (detectedCount > 0) 24f else 0f,
                            360f
                        )
                    } else {
                        0f
                    }
                    Canvas(modifier = Modifier.size(70.dp)) {
                        drawArc(
                            color = trackColor,
                            startAngle = 0f,
                            sweepAngle = 360f,
                            useCenter = false,
                            style = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
                        )
                        if (detectedCount == 0) {
                            drawArc(
                                color = accent,
                                startAngle = -90f,
                                sweepAngle = 360f,
                                useCenter = false,
                                style = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
                            )
                        } else {
                            drawArc(
                                color = accent,
                                startAngle = -90f,
                                sweepAngle = sweep,
                                useCenter = false,
                                style = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
                            )
                        }
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = "$detectedCount/$totalCount",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = accent
                        )
                        Text(
                            text = if (detectedCount == 0) "LIMPIO" else riskLevel.label.uppercase(),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = accent
                        )
                    }
                }

                Spacer(modifier = Modifier.width(14.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = detectionTitle,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = targetTitle,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Puntaje de riesgo local",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "$riskScore / 100 · ${riskLevel.label}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent
                    )
                }
                LinearProgressIndicator(
                    progress = { (riskScore / 100f).coerceIn(0f, 1f) },
                    color = accent,
                    trackColor = trackColor,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(7.dp)
                        .clip(RoundedCornerShape(99.dp))
                )
            }
        }
    }
}

@Composable
fun EngineFilterBar(
    verdicts: List<EngineVerdict>,
    selectedFilter: EngineFilter,
    onSelectFilter: (EngineFilter) -> Unit,
    modifier: Modifier = Modifier
) {
    val detectedCount = verdicts.count { it.isDetected }
    val cleanCount = verdicts.size - detectedCount

    LazyRow(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(EngineFilter.entries) { filter ->
            val count = when (filter) {
                EngineFilter.ALL -> verdicts.size
                EngineFilter.DETECTED -> detectedCount
                EngineFilter.CLEAN -> cleanCount
            }
            FilterChip(
                selected = selectedFilter == filter,
                onClick = { onSelectFilter(filter) },
                label = { Text("${filter.label} ($count)") }
            )
        }
    }
}

@Composable
fun EngineVerdictCard(
    verdict: EngineVerdict,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val effectiveRisk = if (verdict.isDetected) verdict.severity else RiskLevel.SEGURO
    val (accent, _) = riskColors(effectiveRisk, themeMode)
    val icon = when {
        !verdict.isDetected -> Icons.Rounded.CheckCircle
        verdict.severity == RiskLevel.PELIGROSO -> Icons.Rounded.Error
        else -> Icons.Rounded.Warning
    }

    var expanded by rememberSaveable(verdict.engineName, verdict.verdictLabel) {
        mutableStateOf(verdict.isDetected)
    }

    Card(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize()
            .clickable { expanded = !expanded },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = verdict.engineName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = verdict.category,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.width(8.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(accent.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 5.dp)
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = verdict.verdictLabel,
                        tint = accent,
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(modifier = Modifier.width(5.dp))
                    Text(
                        text = verdict.verdictLabel,
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = if (verdict.isDetected) FontFamily.Monospace else FontFamily.SansSerif,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                        maxLines = 1
                    )
                }

                Spacer(modifier = Modifier.width(4.dp))

                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = if (expanded) "Ocultar detalle" else "Ver detalle",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }

            if (expanded) {
                Spacer(modifier = Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = verdict.detail,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (verdict.isDetected) {
                        MaterialTheme.colorScheme.onSurface
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    }
                )
            }
        }
    }
}

@Composable
fun FindingItemCard(
    finding: SecurityFinding,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    modifier: Modifier = Modifier
) {
    val (accent, _) = riskColors(finding.severity, themeMode)
    val icon = when (finding.severity) {
        RiskLevel.SEGURO -> Icons.Rounded.CheckCircle
        RiskLevel.PRECAUCION -> Icons.Rounded.Warning
        RiskLevel.PELIGROSO -> Icons.Rounded.Error
    }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = finding.detail,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (finding.recommendation.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Recomendación: ${finding.recommendation}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = accent
                )
            }
        }
    }
}

@Composable
fun TrustedAllowlistBanner(
    trustedItem: com.zerovirus.app.data.local.TrustedItemEntity,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    onRemove: () -> Unit,
    modifier: Modifier = Modifier
) {
    val (accent, container) = riskColors(RiskLevel.SEGURO, themeMode)
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container),
        shape = RoundedCornerShape(14.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = "Confiable (Lista Blanca)",
                tint = accent,
                modifier = Modifier.size(28.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Confiable (Lista Blanca)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = accent
                )
                Text(
                    text = "${trustedItem.typeEnum().label}: ${trustedItem.value}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (trustedItem.note.isNotBlank()) {
                    Text(
                        text = "Nota: ${trustedItem.note}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            androidx.compose.material3.TextButton(onClick = onRemove) {
                Text("Quitar", color = accent, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
fun AddToAllowlistDialog(
    title: String,
    targetValue: String,
    onDismiss: () -> Unit,
    onConfirm: (note: String) -> Unit
) {
    var note by remember { mutableStateOf("") }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title, fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Elemento: $targetValue",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Se marcará como Confiable (Lista Blanca) en tu dispositivo para futuras revisiones offline.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                androidx.compose.material3.OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Nota opcional") },
                    placeholder = { Text("Ej: Sitio oficial o herramienta verificada") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            androidx.compose.material3.Button(onClick = { onConfirm(note) }) {
                Text("Confiar y guardar")
            }
        },
        dismissButton = {
            androidx.compose.material3.TextButton(onClick = onDismiss) {
                Text("Cancelar")
            }
        }
    )
}

