package com.zerovirus.app.ui.screens

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiFind
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.WifiNetworkAuditResult
import com.zerovirus.app.domain.model.WifiSignalQuality
import com.zerovirus.app.ui.components.FindingItemCard
import com.zerovirus.app.ui.components.RiskStatusBanner
import com.zerovirus.app.ui.components.riskColors

@Composable
fun WifiNetworkScreen(
    isLoading: Boolean,
    result: WifiNetworkAuditResult?,
    lastHistoryRecord: ScanHistoryEntity?,
    themeMode: ThemeMode,
    onRunAudit: (saveToHistory: Boolean) -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    val context = LocalContext.current

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) {
        onRunAudit(false)
    }

    LaunchedEffect(Unit) {
        if (result == null && !isLoading) {
            onRunAudit(false)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "Wi-Fi y Red",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Inspección 100% local de banda, canal, señal, cifrado, puerta de enlace y DNS mediante las APIs del sistema.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = { onRunAudit(true) },
                    enabled = !isLoading,
                    modifier = Modifier.weight(1f)
                ) {
                    if (isLoading) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            modifier = Modifier.size(18.dp),
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Analizando...")
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Analizar red")
                    }
                }

                OutlinedButton(
                    onClick = {
                        runCatching {
                            context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
                        }
                    }
                ) {
                    Icon(Icons.Rounded.Wifi, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Ajustes Wi-Fi")
                }
            }
        }

        if (result != null) {
            val perms = result.permissionStatus

            if (!perms.hasAnyLocationPermission) {
                item {
                    val (cautionAccent, cautionContainer) = riskColors(RiskLevel.PRECAUCION, themeMode)
                    Card(
                        colors = CardDefaults.cardColors(containerColor = cautionContainer),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.LocationOn,
                                    contentDescription = null,
                                    tint = cautionAccent
                                )
                                Text(
                                    text = "Permiso de ubicación necesario",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = "Android requiere permiso de ubicación para revelar el nombre de la red (SSID), BSSID y detalles locales de escaneo Wi-Fi.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        permissionLauncher.launch(
                                            arrayOf(
                                                Manifest.permission.ACCESS_FINE_LOCATION,
                                                Manifest.permission.ACCESS_COARSE_LOCATION
                                            )
                                        )
                                    }
                                ) {
                                    Text("Conceder permiso")
                                }
                                OutlinedButton(
                                    onClick = {
                                        runCatching {
                                            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                            context.startActivity(intent)
                                        }
                                    }
                                ) {
                                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Ajustes de app")
                                }
                            }
                        }
                    }
                }
            } else if (!perms.isLocationServiceEnabled) {
                item {
                    val (cautionAccent, cautionContainer) = riskColors(RiskLevel.PRECAUCION, themeMode)
                    Card(
                        colors = CardDefaults.cardColors(containerColor = cautionContainer),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.LocationOn,
                                    contentDescription = null,
                                    tint = cautionAccent
                                )
                                Text(
                                    text = "Ubicación del sistema desactivada",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = "Activa la ubicación / GPS del dispositivo para leer SSID, BSSID y tipo de cifrado en esta versión de Android.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
                                    }
                                }
                            ) {
                                Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Activar ubicación")
                            }
                        }
                    }
                }
            }

            item {
                val networkName = result.ssid ?: when {
                    !result.isConnected -> "Sin conexión activa"
                    result.transportType == NetworkTransportType.WIFI -> "Red Wi-Fi (SSID protegido)"
                    else -> result.transportType.label
                }
                val subtitle = if (result.transportType == NetworkTransportType.WIFI) {
                    buildList {
                        add(result.securityType.label)
                        result.channel?.let { add("Canal $it") }
                        if (result.band.label != "Desconocida") add(result.band.label)
                    }.joinToString(" · ")
                } else {
                    "Transporte: ${result.transportType.label}"
                }

                RiskStatusBanner(
                    riskLevel = result.riskLevel,
                    title = "$networkName · ${result.riskLevel.label}",
                    subtitle = subtitle,
                    scoreText = "Riesgo ${result.riskScore}/100",
                    themeMode = themeMode
                )
            }

            if (lastHistoryRecord != null) {
                item {
                    FilledTonalButton(
                        onClick = { onExportRecord(lastHistoryRecord) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Exportar auditoría de red en PDF / WhatsApp")
                    }
                }
            }

            item {
                WifiSignalAndBandCard(result = result, themeMode = themeMode)
            }

            item {
                NetworkParametersCard(
                    result = result,
                    onOpenWifiSettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) }
                    },
                    onOpenNetworkSettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                    }
                )
            }

            item {
                Text(
                    text = "Auditoría rápida de seguridad (${result.findings.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            items(result.findings) { finding ->
                FindingItemCard(finding = finding, themeMode = themeMode)
            }

            if (result.recommendations.isNotEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Recomendaciones prácticas",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            result.recommendations.forEachIndexed { index, rec ->
                                Text(
                                    text = "${index + 1}. $rec",
                                    style = MaterialTheme.typography.bodyMedium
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
private fun WifiSignalAndBandCard(
    result: WifiNetworkAuditResult,
    themeMode: ThemeMode
) {
    val signalRisk = when (result.signalQuality) {
        WifiSignalQuality.EXCELENTE, WifiSignalQuality.BUENA -> RiskLevel.SEGURO
        WifiSignalQuality.REGULAR -> RiskLevel.PRECAUCION
        WifiSignalQuality.DEBIL -> RiskLevel.PELIGROSO
        WifiSignalQuality.DESCONOCIDA -> RiskLevel.PRECAUCION
    }
    val (signalAccent, _) = riskColors(signalRisk, themeMode)
    val (secAccent, secContainer) = riskColors(result.securityType.severity, themeMode)

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.WifiFind,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Canal, banda y señal Wi-Fi",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            InfoRow(
                label = "Estado Wi-Fi / Red",
                value = when {
                    !result.wifiEnabled -> "Adaptador Wi-Fi apagado"
                    result.transportType == NetworkTransportType.WIFI -> "Conectado vía Wi-Fi"
                    result.isConnected -> "Activo por ${result.transportType.label}"
                    else -> "Desconectado"
                }
            )

            InfoRow(
                label = "Nombre de red (SSID)",
                value = result.ssid ?: if (result.transportType == NetworkTransportType.WIFI) {
                    "Oculto por permisos/ubicación"
                } else {
                    "No aplica"
                }
            )

            result.bssid?.let {
                InfoRow(label = "Punto de acceso (BSSID)", value = it, monospace = true)
            }

            if (result.transportType == NetworkTransportType.WIFI) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Cifrado / Seguridad",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(secContainer)
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = result.securityType.label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = secAccent
                        )
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

            InfoRow(
                label = "Banda y frecuencia",
                value = if (result.frequencyMhz != null) {
                    "${result.band.label} · ${result.frequencyMhz} MHz"
                } else {
                    "No disponible"
                }
            )

            InfoRow(
                label = "Canal Wi-Fi",
                value = result.channel?.let { "Canal $it" } ?: "No disponible"
            )

            result.wifiStandardLabel?.let {
                InfoRow(label = "Estándar inalámbrico", value = it)
            }

            if (result.rssiDbm != null) {
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Intensidad de señal",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "${result.rssiDbm} dBm · ${result.signalQuality.label}" +
                                (result.signalPercent?.let { " ($it%)" } ?: ""),
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold,
                            color = signalAccent
                        )
                    }
                    LinearProgressIndicator(
                        progress = { ((result.signalPercent ?: 0) / 100f).coerceIn(0f, 1f) },
                        color = signalAccent,
                        trackColor = signalAccent.copy(alpha = 0.18f),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(7.dp)
                            .clip(RoundedCornerShape(99.dp))
                    )
                }
            } else {
                InfoRow(label = "Intensidad de señal", value = "No disponible")
            }

            val speedLabel = when {
                result.rxLinkSpeedMbps != null && result.txLinkSpeedMbps != null ->
                    "${result.linkSpeedMbps ?: result.rxLinkSpeedMbps} Mbps (Rx ${result.rxLinkSpeedMbps} / Tx ${result.txLinkSpeedMbps} Mbps)"
                result.linkSpeedMbps != null -> "${result.linkSpeedMbps} Mbps"
                else -> "No disponible"
            }
            InfoRow(label = "Velocidad de enlace", value = speedLabel)
        }
    }
}

@Composable
private fun NetworkParametersCard(
    result: WifiNetworkAuditResult,
    onOpenWifiSettings: () -> Unit,
    onOpenNetworkSettings: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Router,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Parámetros de red (IP, Gateway y DNS)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            InfoRow(
                label = "IP local (IPv4)",
                value = result.localIpv4 ?: "No asignada",
                monospace = result.localIpv4 != null
            )

            result.localIpv6?.let {
                InfoRow(label = "IP local (IPv6)", value = it, monospace = true)
            }

            InfoRow(
                label = "Puerta de enlace (Router)",
                value = result.gatewayIp ?: "No detectada",
                monospace = result.gatewayIp != null
            )

            InfoRow(
                label = "Servidores DNS",
                value = if (result.dnsServers.isEmpty()) "Ninguno detectado" else result.dnsServers.joinToString("\n"),
                monospace = result.dnsServers.isNotEmpty()
            )

            InfoRow(
                label = "Validación / Túnel",
                value = buildList {
                    if (result.hasInternetValidation) add("Internet validado") else add("Sin validación")
                    if (result.isCaptivePortal) add("Portal cautivo")
                    if (result.isVpnActive) add("VPN activa")
                }.joinToString(" · ")
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onOpenWifiSettings,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Wifi, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Wi-Fi", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onOpenNetworkSettings,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Red e Internet", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun InfoRow(
    label: String,
    value: String,
    monospace: Boolean = false
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.45f)
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.SansSerif,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(0.55f)
        )
    }
}
