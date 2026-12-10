package com.zerovirus.app.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerovirus.app.BuildConfig
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.DeviceAuditResult
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.ui.components.RiskStatusBanner
import com.zerovirus.app.ui.components.riskColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    themeMode: ThemeMode,
    onThemeModeChange: (ThemeMode) -> Unit,
    latestAudit: DeviceAuditResult?,
    recentHistory: List<ScanHistoryEntity>,
    trustedCount: Int,
    threatSignatureCount: Int,
    onNavigateLinks: () -> Unit,
    onNavigateFiles: () -> Unit,
    onNavigateDeviceAudit: () -> Unit,
    onNavigateWifi: () -> Unit,
    onNavigateHistory: () -> Unit,
    onNavigateAllowlist: () -> Unit,
    onNavigateUpdate: () -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer
                ),
                shape = RoundedCornerShape(20.dp)
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(34.dp)
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "0Virus Antivirus Local",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Motor offline · v${BuildConfig.VERSION_NAME} (código ${BuildConfig.APP_VERSION_CODE})",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.85f)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    if (latestAudit != null) {
                        RiskStatusBanner(
                            riskLevel = latestAudit.riskLevel,
                            title = "Estado del dispositivo: ${latestAudit.riskLevel.label}",
                            subtitle = "${latestAudit.flaggedAppsCount} apps con permisos sensibles · Parche ${latestAudit.securityPatch}",
                            scoreText = "${latestAudit.securityScore}/100",
                            themeMode = themeMode
                        )
                    } else {
                        FilledTonalButton(
                            onClick = onNavigateDeviceAudit,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Rounded.PhoneAndroid, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Ejecutar primer diagnóstico del teléfono")
                        }
                    }
                }
            }
        }

        item {
            Text(
                text = "Herramientas de análisis",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                ActionModuleCard(
                    title = "Analizar enlace",
                    subtitle = "Phishing, IP, Punycode y acortadores",
                    icon = Icons.Rounded.Link,
                    onClick = onNavigateLinks,
                    modifier = Modifier.weight(1f)
                )
                ActionModuleCard(
                    title = "Archivos / APK",
                    subtitle = "SHA-256 por bloques sin límite de peso",
                    icon = Icons.Rounded.FolderOpen,
                    onClick = onNavigateFiles,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                ActionModuleCard(
                    title = "Diagnóstico",
                    subtitle = "Permisos de apps y ajustes",
                    icon = Icons.Rounded.PhoneAndroid,
                    onClick = onNavigateDeviceAudit,
                    modifier = Modifier.weight(1f)
                )
                ActionModuleCard(
                    title = "Wi-Fi y Red",
                    subtitle = "Banda, canal, señal, IP y cifrado",
                    icon = Icons.Rounded.Wifi,
                    onClick = onNavigateWifi,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                ActionModuleCard(
                    title = "Historial local",
                    subtitle = "Reportes PDF y análisis offline",
                    icon = Icons.Rounded.History,
                    onClick = onNavigateHistory,
                    modifier = Modifier.weight(1f)
                )
                ActionModuleCard(
                    title = "Actualizador",
                    subtitle = "GitHub Releases APK interno",
                    icon = Icons.Rounded.SystemUpdate,
                    onClick = onNavigateUpdate,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        item {
            ActionModuleCard(
                title = "Lista Blanca y Firmas Locales",
                subtitle = "$trustedCount confiables guardados · $threatSignatureCount firmas de amenaza offline en Room",
                icon = Icons.Rounded.VerifiedUser,
                onClick = onNavigateAllowlist,
                modifier = Modifier.fillMaxWidth()
            )
        }

        item {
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
                    Text(
                        text = "Apariencia de la aplicación",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        val modes = ThemeMode.entries
                        modes.forEachIndexed { index, mode ->
                            SegmentedButton(
                                selected = themeMode == mode,
                                onClick = { onThemeModeChange(mode) },
                                shape = SegmentedButtonDefaults.itemShape(
                                    index = index,
                                    count = modes.size
                                )
                            ) {
                                Text(
                                    text = when (mode) {
                                        ThemeMode.SYSTEM -> "Auto"
                                        ThemeMode.DARK -> "Oscuro"
                                        ThemeMode.LIGHT -> "Claro"
                                    },
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Actividad reciente (${recentHistory.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                if (recentHistory.isNotEmpty()) {
                    Text(
                        text = "Ver todo",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable(onClick = onNavigateHistory)
                    )
                }
            }
        }

        if (recentHistory.isEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.History,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(
                            text = "Todavía no hay análisis guardados. Todo se almacena localmente en tu dispositivo.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(recentHistory.take(4), key = { it.id }) { item ->
                val (accent, _) = riskColors(item.riskLevelEnum(), themeMode)
                val dateStr = SimpleDateFormat("dd/MM HH:mm", Locale.getDefault())
                    .format(Date(item.timestampMillis))

                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onExportRecord(item) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${item.categoryEnum().label} · $dateStr",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = item.riskLevelEnum().label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = accent
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = item.title,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = item.summary,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ActionModuleCard(
    title: String,
    subtitle: String,
    icon: ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier.clickable(onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(28.dp)
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
