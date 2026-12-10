package com.zerovirus.app.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.TrendingDown
import androidx.compose.material.icons.rounded.TrendingFlat
import androidx.compose.material.icons.rounded.TrendingUp
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerovirus.app.data.local.AllowlistMatcher
import com.zerovirus.app.data.local.DeviceHealthHistoryEntity
import com.zerovirus.app.data.local.DeviceHealthTrendCalculator
import com.zerovirus.app.data.local.HealthTrendDirection
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.data.local.ThemeMode
import com.zerovirus.app.data.local.TrustedItemEntity
import com.zerovirus.app.data.local.TrustedItemType
import com.zerovirus.app.domain.model.AppAuditFilter
import com.zerovirus.app.domain.model.AppAuditOrganizer
import com.zerovirus.app.domain.model.AppAuditSort
import com.zerovirus.app.domain.model.DeviceAuditResult
import com.zerovirus.app.domain.model.InstalledAppAudit
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.ui.components.AddToAllowlistDialog
import com.zerovirus.app.ui.components.RiskStatusBanner
import com.zerovirus.app.ui.components.riskColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DeviceAuditScreen(
    isLoading: Boolean,
    result: DeviceAuditResult?,
    healthHistory: List<DeviceHealthHistoryEntity>,
    lastHistoryRecord: ScanHistoryEntity?,
    trustedItems: List<TrustedItemEntity>,
    themeMode: ThemeMode,
    onRunAudit: () -> Unit,
    onAddToAllowlist: (TrustedItemType, String, String, String) -> Unit,
    onRemoveFromAllowlist: (String) -> Unit,
    onNavigateAllowlist: () -> Unit,
    onExportRecord: (ScanHistoryEntity) -> Unit
) {
    val context = LocalContext.current
    var selectedFilter by rememberSaveable(result?.auditedAtMillis) {
        mutableStateOf(AppAuditFilter.ALL)
    }
    var selectedSort by rememberSaveable { mutableStateOf(AppAuditSort.HIGHEST_RISK) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var appPendingTrust by remember { mutableStateOf<InstalledAppAudit?>(null) }

    val categoryCounts = remember(result) {
        AppAuditOrganizer.countByFilter(result?.flaggedApps.orEmpty())
    }
    val filteredAndSortedApps = remember(result, selectedFilter, searchQuery, selectedSort) {
        AppAuditOrganizer.filterAndSortApps(
            apps = result?.flaggedApps.orEmpty(),
            filter = selectedFilter,
            query = searchQuery,
            sort = selectedSort
        )
    }
    val groupedApps = remember(filteredAndSortedApps, selectedSort) {
        if (selectedSort == AppAuditSort.HIGHEST_RISK) {
            AppAuditOrganizer.groupApps(filteredAndSortedApps)
        } else {
            emptyList()
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "Diagnóstico del celular",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Audita permisos sensibles en aplicaciones instaladas y revisa la configuración visible de seguridad del dispositivo.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item {
            Button(
                onClick = onRunAudit,
                enabled = !isLoading,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (isLoading) {
                    CircularProgressIndicator(
                        strokeWidth = 2.dp,
                        modifier = Modifier
                            .width(18.dp)
                            .height(18.dp),
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Auditando aplicaciones y ajustes...")
                } else {
                    Icon(Icons.Rounded.PhoneAndroid, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(if (result == null) "Iniciar diagnóstico del dispositivo" else "Volver a diagnosticar")
                }
            }
        }

        if (healthHistory.isNotEmpty()) {
            item {
                DeviceHealthHistoryCard(
                    history = healthHistory,
                    themeMode = themeMode
                )
            }
        }

        if (result != null) {
            item {
                RiskStatusBanner(
                    riskLevel = result.riskLevel,
                    title = "${result.deviceModel} · ${result.riskLevel.label}",
                    subtitle = "${result.totalAppsScanned} apps revisadas · ${result.flaggedAppsCount} con permisos sensibles",
                    scoreText = "${result.securityScore}/100",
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
                        Text("Exportar diagnóstico en PDF / WhatsApp")
                    }
                }
            }

            item {
                Text(
                    text = "Ajustes de seguridad del sistema",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            items(result.settingChecks, key = { it.id }) { check ->
                val (accent, _) = riskColors(check.severity, themeMode)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = check.title,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = check.severity.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = accent
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = check.currentValue,
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = check.recommendation,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (!check.isSecure && check.settingsAction != null) {
                            Spacer(modifier = Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        val intent = Intent(check.settingsAction).apply {
                                            if (check.settingsAction == Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES) {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                        }
                                        context.startActivity(intent)
                                    }
                                }
                            ) {
                                Icon(Icons.Rounded.OpenInNew, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Abrir ajuste")
                            }
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Pasos recomendados",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }

            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        result.recommendedSteps.forEachIndexed { index, step ->
                            Text(
                                text = "${index + 1}. $step",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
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
                            text = "Apps instaladas con permisos sensibles (${result.flaggedApps.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = onNavigateAllowlist) {
                            Text("Lista blanca (${trustedItems.size})")
                        }
                    }

                    if (result.flaggedApps.isNotEmpty()) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            label = { Text("Buscar por nombre de app o paquete") },
                            placeholder = { Text("ej. whatsapp o com.ejemplo") },
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(Icons.Rounded.Clear, contentDescription = "Limpiar búsqueda")
                                    }
                                }
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )

                        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            items(AppAuditFilter.entries) { filter ->
                                val count = categoryCounts[filter] ?: 0
                                FilterChip(
                                    selected = selectedFilter == filter,
                                    onClick = { selectedFilter = filter },
                                    label = { Text("${filter.label} ($count)") }
                                )
                            }
                        }

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Orden:",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(AppAuditSort.entries) { sortOption ->
                                    FilterChip(
                                        selected = selectedSort == sortOption,
                                        onClick = { selectedSort = sortOption },
                                        label = { Text(sortOption.label) }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (result.flaggedApps.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text(
                            text = "No se detectaron aplicaciones de usuario con combinaciones de permisos críticos.",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            } else if (filteredAndSortedApps.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text(
                            text = if (searchQuery.isNotBlank()) {
                                "Ninguna aplicación coincide con '$searchQuery' en '${selectedFilter.label}'."
                            } else {
                                "No hay aplicaciones en la categoría '${selectedFilter.label}'."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            } else if (selectedSort == AppAuditSort.HIGHEST_RISK) {
                groupedApps.forEach { group ->
                    item(key = "header_${group.id}") {
                        val (groupAccent, groupContainer) = riskColors(group.severity, themeMode)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 6.dp, bottom = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(groupAccent)
                                )
                                Text(
                                    text = group.title,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = groupAccent
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(groupContainer)
                                    .padding(horizontal = 8.dp, vertical = 3.dp)
                            ) {
                                Text(
                                    text = "${group.apps.size}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = groupAccent
                                )
                            }
                        }
                    }

                    items(group.apps, key = { "${group.id}_${it.packageName}" }) { appAudit ->
                        val trustedMatch = AllowlistMatcher.matchApp(appAudit.packageName, trustedItems)
                        AuditedAppCard(
                            appAudit = appAudit,
                            trustedMatch = trustedMatch,
                            themeMode = themeMode,
                            onInspectPermissions = {
                                runCatching {
                                    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                        data = Uri.parse("package:${appAudit.packageName}")
                                    }
                                    context.startActivity(intent)
                                }
                            },
                            onTrustApp = { appPendingTrust = appAudit },
                            onRemoveTrust = {
                                if (trustedMatch != null) onRemoveFromAllowlist(trustedMatch.key)
                            }
                        )
                    }
                }
            } else {
                item(key = "sorted_summary_header") {
                    Text(
                        text = "${filteredAndSortedApps.size} apps · ordenadas por ${selectedSort.label}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                items(filteredAndSortedApps, key = { "sorted_${it.packageName}" }) { appAudit ->
                    val trustedMatch = AllowlistMatcher.matchApp(appAudit.packageName, trustedItems)
                    AuditedAppCard(
                        appAudit = appAudit,
                        trustedMatch = trustedMatch,
                        themeMode = themeMode,
                        onInspectPermissions = {
                            runCatching {
                                val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                    data = Uri.parse("package:${appAudit.packageName}")
                                }
                                context.startActivity(intent)
                            }
                        },
                        onTrustApp = { appPendingTrust = appAudit },
                        onRemoveTrust = {
                            if (trustedMatch != null) onRemoveFromAllowlist(trustedMatch.key)
                        }
                    )
                }
            }
        }
    }

    appPendingTrust?.let { targetApp ->
        AddToAllowlistDialog(
            title = "Confiar en ${targetApp.appName}",
            targetValue = targetApp.packageName,
            onDismiss = { appPendingTrust = null },
            onConfirm = { note ->
                onAddToAllowlist(
                    TrustedItemType.PACKAGE_NAME,
                    targetApp.packageName,
                    targetApp.appName,
                    note
                )
                appPendingTrust = null
            }
        )
    }
}

@Composable
private fun DeviceHealthHistoryCard(
    history: List<DeviceHealthHistoryEntity>,
    themeMode: ThemeMode
) {
    val latest = history.first()
    val previous = history.getOrNull(1)
    val comparison = remember(latest, previous) {
        DeviceHealthTrendCalculator.compare(latest, previous)
    }

    val trendRiskLevel = when (comparison.direction) {
        HealthTrendDirection.IMPROVED -> RiskLevel.SEGURO
        HealthTrendDirection.WORSENED -> RiskLevel.PELIGROSO
        HealthTrendDirection.UNCHANGED -> RiskLevel.PRECAUCION
        HealthTrendDirection.FIRST -> RiskLevel.SEGURO
    }
    val (trendAccent, trendBg) = riskColors(trendRiskLevel, themeMode)
    val trendIcon = when (comparison.direction) {
        HealthTrendDirection.IMPROVED -> Icons.Rounded.TrendingUp
        HealthTrendDirection.WORSENED -> Icons.Rounded.TrendingDown
        HealthTrendDirection.UNCHANGED, HealthTrendDirection.FIRST -> Icons.Rounded.TrendingFlat
    }
    val dateFormat = remember { SimpleDateFormat("dd/MM HH:mm", Locale.getDefault()) }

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
                Text(
                    text = "Historial de salud del equipo",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(trendBg)
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Icon(
                        imageVector = trendIcon,
                        contentDescription = null,
                        tint = trendAccent,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = comparison.direction.label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = trendAccent
                    )
                }
            }

            Text(
                text = comparison.summaryText,
                style = MaterialTheme.typography.bodyMedium,
                color = trendAccent,
                fontWeight = FontWeight.Medium
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                history.take(5).forEachIndexed { index, entry ->
                    val entryLevel = when {
                        entry.securityScore >= 82 -> RiskLevel.SEGURO
                        entry.securityScore >= 55 -> RiskLevel.PRECAUCION
                        else -> RiskLevel.PELIGROSO
                    }
                    val (scoreAccent, scoreBg) = riskColors(entryLevel, themeMode)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${if (index == 0) "Actual · " else ""}${dateFormat.format(Date(entry.timestampMillis))}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (index == 0) FontWeight.SemiBold else FontWeight.Normal
                            )
                            Text(
                                text = "${entry.highRiskAppsCount} alto riesgo · ${entry.networkStatusLabel}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(scoreBg)
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = "${entry.securityScore}/100",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = scoreAccent
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AuditedAppCard(
    appAudit: InstalledAppAudit,
    trustedMatch: TrustedItemEntity?,
    themeMode: ThemeMode,
    onInspectPermissions: () -> Unit,
    onTrustApp: () -> Unit,
    onRemoveTrust: () -> Unit
) {
    val (accent, container) = riskColors(appAudit.riskLevel, themeMode)
    val (safeAccent, safeContainer) = riskColors(RiskLevel.SEGURO, themeMode)
    val originLabel = if (appAudit.isSystemApp) "Sistema / Preinstalada" else "App de usuario"

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = appAudit.appName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "${appAudit.packageName} · v${appAudit.versionName}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(container)
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = "${appAudit.riskLevel.label} (${appAudit.riskScore})",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = originLabel,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (trustedMatch != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(safeContainer)
                            .padding(horizontal = 8.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = "Confiable (Lista Blanca)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = safeAccent
                        )
                    }
                }
            }

            if (trustedMatch != null && trustedMatch.note.isNotBlank()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Nota lista blanca: ${trustedMatch.note}",
                    style = MaterialTheme.typography.labelMedium,
                    color = safeAccent
                )
            }

            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Permisos (${appAudit.sensitivePermissions.size}): ${appAudit.sensitivePermissions.joinToString(", ") { it.label }}",
                style = MaterialTheme.typography.bodyMedium
            )

            if (appAudit.heuristicNotes.isNotEmpty()) {
                Spacer(modifier = Modifier.height(4.dp))
                appAudit.heuristicNotes.forEach { note ->
                    Text(
                        text = "• $note",
                        style = MaterialTheme.typography.bodyMedium,
                        color = accent
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onInspectPermissions,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Revisar permisos de la app")
                }

                if (trustedMatch == null) {
                    FilledTonalButton(onClick = onTrustApp) {
                        Icon(Icons.Rounded.VerifiedUser, contentDescription = null)
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Confiar")
                    }
                } else {
                    TextButton(onClick = onRemoveTrust) {
                        Text("Quitar confianza")
                    }
                }
            }
        }
    }
}
