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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CellTower
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.SettingsInputAntenna
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiFind
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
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
import com.zerovirus.app.domain.analyzer.WifiCalculations
import com.zerovirus.app.domain.model.ChannelCongestionInfo
import com.zerovirus.app.domain.model.ChannelRecommendation
import com.zerovirus.app.domain.model.ChannelTrafficLevel
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.WifiBand
import com.zerovirus.app.domain.model.WifiBandFilter
import com.zerovirus.app.domain.model.WifiNetworkAuditResult
import com.zerovirus.app.domain.model.WifiScanStatus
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

    var selectedBandFilter by rememberSaveable(result?.auditedAtMillis) {
        mutableStateOf(
            when (result?.band) {
                WifiBand.BAND_2_4_GHZ -> WifiBandFilter.BAND_2_4
                WifiBand.BAND_5_GHZ -> WifiBandFilter.BAND_5
                else -> WifiBandFilter.ALL
            }
        )
    }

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

    val filteredChannels = remember(result, selectedBandFilter) {
        val all = result?.channelCongestion.orEmpty()
        when (selectedBandFilter) {
            WifiBandFilter.BAND_2_4 -> all.filter { it.band == WifiBand.BAND_2_4_GHZ }
            WifiBandFilter.BAND_5 -> all.filter { it.band == WifiBand.BAND_5_GHZ }
            WifiBandFilter.ALL -> all
        }
    }

    val displayedRecommendation = remember(result, selectedBandFilter) {
        if (result == null) return@remember null
        when (selectedBandFilter) {
            WifiBandFilter.BAND_2_4 -> WifiCalculations.recommendChannel(
                aps = result.visibleAps,
                targetBand = WifiBand.BAND_2_4_GHZ,
                currentChannel = result.channel.takeIf { result.band == WifiBand.BAND_2_4_GHZ }
            )
            WifiBandFilter.BAND_5 -> WifiCalculations.recommendChannel(
                aps = result.visibleAps,
                targetBand = WifiBand.BAND_5_GHZ,
                currentChannel = result.channel.takeIf { result.band == WifiBand.BAND_5_GHZ }
            )
            WifiBandFilter.ALL -> result.channelRecommendation
        }
    }

    val routerUrls = remember(result?.gatewayIp) {
        WifiCalculations.resolveRouterUrls(result?.gatewayIp)
    }

    fun openUrlInBrowser(url: String) {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        val launched = runCatching { context.startActivity(intent) }.isSuccess
        if (!launched) {
            runCatching {
                context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
            }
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
                text = "Inspección 100% local de banda, canal, saturación por canal, señal, cifrado, puerta de enlace y DNS.",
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
                    Text("Ajustes de Wi-Fi")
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
                                    text = "Permiso de ubicación necesario para escaneo Wi-Fi",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = "Android requiere permiso de ubicación para revelar el SSID y escanear las redes vecinas por canal.",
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
                                text = "Activa la ubicación / GPS del dispositivo para leer SSID, redes cercanas y saturación por canal en Android.",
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
                                Text("Abrir ajustes de Ubicación")
                            }
                        }
                    }
                }
            }

            if (displayedRecommendation != null) {
                item {
                    ChannelRecommendationCard(
                        recommendation = displayedRecommendation,
                        gatewayIp = result.gatewayIp,
                        routerUrls = routerUrls,
                        themeMode = themeMode,
                        onOpenRouter = { openUrlInBrowser(routerUrls.first()) },
                        onOpenWifiSettings = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) }
                        }
                    )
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
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Tráfico y saturación por canal",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${result.visibleAps.size} APs visibles",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(WifiBandFilter.entries) { filter ->
                            val countInFilter = when (filter) {
                                WifiBandFilter.BAND_2_4 -> result.visibleAps.count { it.band == WifiBand.BAND_2_4_GHZ }
                                WifiBandFilter.BAND_5 -> result.visibleAps.count { it.band == WifiBand.BAND_5_GHZ }
                                WifiBandFilter.ALL -> result.visibleAps.size
                            }
                            FilterChip(
                                selected = selectedBandFilter == filter,
                                onClick = { selectedBandFilter = filter },
                                label = { Text("${filter.label} ($countInFilter)") }
                            )
                        }
                    }
                }
            }

            if (result.wifiScanStatus == WifiScanStatus.EMPTY_OR_THROTTLED) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Info,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = "Android limita la frecuencia de escaneo Wi-Fi en primer plano (máx. 4 cada 2 min). Se muestra tu conexión actual o el caché más reciente del sistema.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else if (result.wifiScanStatus == WifiScanStatus.WIFI_DISABLED) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "El adaptador Wi-Fi está apagado. Actívalo para medir redes cercanas y saturación por canal.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedButton(
                                onClick = {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) }
                                }
                            ) {
                                Text("Abrir Ajustes de Wi-Fi")
                            }
                        }
                    }
                }
            }

            if (filteredChannels.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text(
                            text = "No se detectaron puntos de acceso en la banda '${selectedBandFilter.label}'.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            } else {
                items(
                    filteredChannels,
                    key = { "${it.band.name}_${it.channel}" }
                ) { channelInfo ->
                    ChannelCongestionCard(
                        info = channelInfo,
                        isRecommended = displayedRecommendation?.band == channelInfo.band &&
                            displayedRecommendation.recommendedChannel == channelInfo.channel,
                        themeMode = themeMode
                    )
                }
            }

            item {
                WifiSignalAndBandCard(result = result, themeMode = themeMode)
            }

            item {
                NetworkParametersCard(
                    result = result,
                    routerUrls = routerUrls,
                    onOpenRouterUrl = { url -> openUrlInBrowser(url) },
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
private fun ChannelRecommendationCard(
    recommendation: ChannelRecommendation,
    gatewayIp: String?,
    routerUrls: List<String>,
    themeMode: ThemeMode,
    onOpenRouter: () -> Unit,
    onOpenWifiSettings: () -> Unit
) {
    val riskColor = if (recommendation.isCurrentOptimal) RiskLevel.SEGURO else RiskLevel.PRECAUCION
    val (accent, container) = riskColors(riskColor, themeMode)

    Card(
        colors = CardDefaults.cardColors(containerColor = container),
        shape = RoundedCornerShape(18.dp)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.AutoAwesome,
                        contentDescription = null,
                        tint = accent
                    )
                    Column {
                        Text(
                            text = "Canal recomendado (${recommendation.band.label})",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "Canal ${recommendation.recommendedChannel}",
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.Bold,
                            color = accent
                        )
                    }
                }

                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(accent.copy(alpha = 0.16f))
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = if (recommendation.isCurrentOptimal) "Óptimo" else "Sugerido",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent
                    )
                }
            }

            Text(
                text = recommendation.reason,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = onOpenRouter,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.SettingsInputAntenna, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "Configurar canal en el router",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                OutlinedButton(onClick = onOpenWifiSettings) {
                    Icon(Icons.Rounded.Wifi, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Ajustes de Wi-Fi", maxLines = 1)
                }
            }

            val gatewayLabel = gatewayIp?.let { "Puerta de enlace detectada: $it" }
                ?: "Sin gateway detectado; respaldo: ${routerUrls.joinToString(" o ")}"
            Text(
                text = "$gatewayLabel. El cambio de canal se realiza en el panel del router; la app muestra el canal recomendado y el acceso directo.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ChannelCongestionCard(
    info: ChannelCongestionInfo,
    isRecommended: Boolean,
    themeMode: ThemeMode
) {
    val (accent, container) = riskColors(info.trafficLevel.severity, themeMode)
    val (recAccent, recContainer) = riskColors(RiskLevel.SEGURO, themeMode)

    val loadProgress = when (info.trafficLevel) {
        ChannelTrafficLevel.BAJO -> (0.18f + info.apCount * 0.08f).coerceIn(0.12f, 0.36f)
        ChannelTrafficLevel.MODERADO -> (0.45f + info.apCount * 0.07f).coerceIn(0.45f, 0.72f)
        ChannelTrafficLevel.ALTO -> (0.78f + info.apCount * 0.04f).coerceIn(0.78f, 1.0f)
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CellTower,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(20.dp)
                    )
                    Column {
                        Text(
                            text = "Canal ${info.channel} · ${info.band.label}",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${info.frequencyMhz} MHz",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (info.isCurrentChannel) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(MaterialTheme.colorScheme.primaryContainer)
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = "Actual",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                    if (isRecommended) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(recContainer)
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = "Recomendado",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = recAccent
                            )
                        }
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(container)
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = "Tráfico ${info.trafficLevel.label}",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = accent
                        )
                    }
                }
            }

            LinearProgressIndicator(
                progress = { loadProgress },
                color = accent,
                trackColor = accent.copy(alpha = 0.16f),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(99.dp))
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                val apText = if (info.band == WifiBand.BAND_2_4_GHZ && info.overlappingCount > info.apCount) {
                    "${info.apCount} directas (${info.overlappingCount} solapadas)"
                } else {
                    "${info.apCount} ${if (info.apCount == 1) "red detectada" else "redes detectadas"}"
                }
                Text(
                    text = apText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                val rssiSummary = when {
                    info.strongestRssiDbm != null && info.averageRssiDbm != null && info.apCount > 1 ->
                        "Máx ${info.strongestRssiDbm} dBm · Prom ${info.averageRssiDbm} dBm"
                    info.strongestRssiDbm != null ->
                        "Señal ${info.strongestRssiDbm} dBm"
                    else -> "Sin APs ocupando el canal"
                }
                Text(
                    text = rssiSummary,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )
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
                    text = "Canal, banda y señal actual",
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
    routerUrls: List<String>,
    onOpenRouterUrl: (String) -> Unit,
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
                    onClick = { onOpenRouterUrl(routerUrls.first()) },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Router, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Panel router", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                OutlinedButton(
                    onClick = onOpenWifiSettings,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Wifi, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Wi-Fi", maxLines = 1)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onOpenNetworkSettings,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Red e Internet", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                if (result.gatewayIp == null && routerUrls.size > 1) {
                    OutlinedButton(
                        onClick = { onOpenRouterUrl(routerUrls[1]) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("192.168.1.1", maxLines = 1)
                    }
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
