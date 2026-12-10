package com.zerovirus.app.ui.navigation

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.zerovirus.app.BuildConfig
import com.zerovirus.app.data.local.ReleaseNotesCatalog
import com.zerovirus.app.ui.MainViewModel
import com.zerovirus.app.ui.components.ExportReportSheet
import com.zerovirus.app.ui.screens.AllowlistScreen
import com.zerovirus.app.ui.screens.DashboardScreen
import com.zerovirus.app.ui.screens.DeviceAuditScreen
import com.zerovirus.app.ui.screens.FileScannerScreen
import com.zerovirus.app.ui.screens.HistoryScreen
import com.zerovirus.app.ui.screens.LinkAnalyzerScreen
import com.zerovirus.app.ui.screens.UpdateScreen
import com.zerovirus.app.ui.screens.WifiNetworkScreen

enum class ZeroVirusRoute(val route: String, val label: String, val icon: ImageVector) {
    Dashboard("dashboard", "Inicio", Icons.Rounded.Shield),
    Links("links", "Enlaces", Icons.Rounded.Link),
    Files("files", "Archivos", Icons.Rounded.FolderOpen),
    Device("device", "Equipo", Icons.Rounded.PhoneAndroid),
    WifiNetwork("wifi", "Wi-Fi", Icons.Rounded.Wifi),
    History("history", "Historial", Icons.Rounded.History),
    Allowlist("allowlist", "Lista Blanca", Icons.Rounded.VerifiedUser),
    Update("update", "Actualizar", Icons.Rounded.SystemUpdate)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ZeroVirusAppScaffold(
    viewModel: MainViewModel,
    incomingLinkEvent: String?
) {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
    val showWhatsNew by viewModel.showWhatsNew.collectAsStateWithLifecycle()
    val history by viewModel.history.collectAsStateWithLifecycle()
    val deviceHealthHistory by viewModel.deviceHealthHistory.collectAsStateWithLifecycle()
    val trustedItems by viewModel.trustedItems.collectAsStateWithLifecycle()
    val threatSignatureCount by viewModel.threatSignatureCount.collectAsStateWithLifecycle()
    val linkInput by viewModel.linkInput.collectAsStateWithLifecycle()
    val linkResult by viewModel.linkResult.collectAsStateWithLifecycle()
    val lastLinkRecord by viewModel.lastLinkHistoryRecord.collectAsStateWithLifecycle()
    val fileProgress by viewModel.fileProgress.collectAsStateWithLifecycle()
    val fileResult by viewModel.fileResult.collectAsStateWithLifecycle()
    val fileError by viewModel.fileError.collectAsStateWithLifecycle()
    val folderScanState by viewModel.folderScanState.collectAsStateWithLifecycle()
    val lastFileRecord by viewModel.lastFileHistoryRecord.collectAsStateWithLifecycle()
    val deviceLoading by viewModel.deviceAuditLoading.collectAsStateWithLifecycle()
    val deviceResult by viewModel.deviceAuditResult.collectAsStateWithLifecycle()
    val lastAuditRecord by viewModel.lastAuditHistoryRecord.collectAsStateWithLifecycle()
    val wifiLoading by viewModel.wifiLoading.collectAsStateWithLifecycle()
    val wifiResult by viewModel.wifiResult.collectAsStateWithLifecycle()
    val lastWifiRecord by viewModel.lastWifiHistoryRecord.collectAsStateWithLifecycle()
    val savedWifiNetworks by viewModel.savedWifiNetworks.collectAsStateWithLifecycle()
    val dnsTesting by viewModel.dnsTesting.collectAsStateWithLifecycle()
    val dnsResults by viewModel.dnsResults.collectAsStateWithLifecycle()
    val updateState by viewModel.updateState.collectAsStateWithLifecycle()
    val exportTarget by viewModel.exportTarget.collectAsStateWithLifecycle()

    fun navigateTo(route: String) {
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    LaunchedEffect(incomingLinkEvent) {
        if (!incomingLinkEvent.isNullOrBlank()) {
            viewModel.analyzeLink(incomingLinkEvent)
            navigateTo(ZeroVirusRoute.Links.route)
        }
    }

    val bottomItems = listOf(
        ZeroVirusRoute.Dashboard,
        ZeroVirusRoute.Links,
        ZeroVirusRoute.Files,
        ZeroVirusRoute.Device,
        ZeroVirusRoute.WifiNetwork,
        ZeroVirusRoute.History
    )

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "0Virus",
                        fontWeight = FontWeight.Bold
                    )
                },
                actions = {
                    IconButton(onClick = { navigateTo(ZeroVirusRoute.Allowlist.route) }) {
                        Icon(
                            imageVector = Icons.Rounded.VerifiedUser,
                            contentDescription = "Lista blanca y firmas locales"
                        )
                    }
                    IconButton(onClick = { navigateTo(ZeroVirusRoute.Update.route) }) {
                        Icon(
                            imageVector = Icons.Rounded.SystemUpdate,
                            contentDescription = "Buscar actualizaciones"
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                bottomItems.forEach { item ->
                    NavigationBarItem(
                        selected = currentRoute == item.route,
                        onClick = { navigateTo(item.route) },
                        icon = { Icon(item.icon, contentDescription = item.label) },
                        label = {
                            Text(
                                text = item.label,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = ZeroVirusRoute.Dashboard.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(ZeroVirusRoute.Dashboard.route) {
                DashboardScreen(
                    themeMode = themeMode,
                    onThemeModeChange = viewModel::setThemeMode,
                    latestAudit = deviceResult,
                    recentHistory = history,
                    trustedCount = trustedItems.size,
                    threatSignatureCount = threatSignatureCount,
                    onNavigateLinks = { navigateTo(ZeroVirusRoute.Links.route) },
                    onNavigateFiles = { navigateTo(ZeroVirusRoute.Files.route) },
                    onNavigateDeviceAudit = { navigateTo(ZeroVirusRoute.Device.route) },
                    onNavigateWifi = { navigateTo(ZeroVirusRoute.WifiNetwork.route) },
                    onNavigateHistory = { navigateTo(ZeroVirusRoute.History.route) },
                    onNavigateAllowlist = { navigateTo(ZeroVirusRoute.Allowlist.route) },
                    onNavigateUpdate = { navigateTo(ZeroVirusRoute.Update.route) },
                    onExportRecord = viewModel::openExportSheet
                )
            }
            composable(ZeroVirusRoute.Links.route) {
                LinkAnalyzerScreen(
                    input = linkInput,
                    result = linkResult,
                    lastHistoryRecord = lastLinkRecord,
                    trustedItems = trustedItems,
                    themeMode = themeMode,
                    onInputChange = viewModel::updateLinkInput,
                    onAnalyze = { viewModel.analyzeLink() },
                    onAddToAllowlist = viewModel::addToAllowlist,
                    onRemoveFromAllowlist = viewModel::removeFromAllowlist,
                    onNavigateAllowlist = { navigateTo(ZeroVirusRoute.Allowlist.route) },
                    onExportRecord = viewModel::openExportSheet
                )
            }
            composable(ZeroVirusRoute.Files.route) {
                FileScannerScreen(
                    progress = fileProgress,
                    result = fileResult,
                    errorMessage = fileError,
                    folderScanState = folderScanState,
                    lastHistoryRecord = lastFileRecord,
                    trustedItems = trustedItems,
                    themeMode = themeMode,
                    onPickFile = viewModel::scanFile,
                    onPickFolder = viewModel::scanFolder,
                    onCancelFolderScan = viewModel::cancelFolderScan,
                    onInspectBatchFile = viewModel::inspectBatchFileResult,
                    onAddToAllowlist = viewModel::addToAllowlist,
                    onRemoveFromAllowlist = viewModel::removeFromAllowlist,
                    onNavigateAllowlist = { navigateTo(ZeroVirusRoute.Allowlist.route) },
                    onExportRecord = viewModel::openExportSheet
                )
            }
            composable(ZeroVirusRoute.Device.route) {
                DeviceAuditScreen(
                    isLoading = deviceLoading,
                    result = deviceResult,
                    healthHistory = deviceHealthHistory,
                    lastHistoryRecord = lastAuditRecord,
                    trustedItems = trustedItems,
                    themeMode = themeMode,
                    onRunAudit = viewModel::runDeviceAudit,
                    onAddToAllowlist = viewModel::addToAllowlist,
                    onRemoveFromAllowlist = viewModel::removeFromAllowlist,
                    onNavigateAllowlist = { navigateTo(ZeroVirusRoute.Allowlist.route) },
                    onExportRecord = viewModel::openExportSheet
                )
            }
            composable(ZeroVirusRoute.WifiNetwork.route) {
                WifiNetworkScreen(
                    isLoading = wifiLoading,
                    result = wifiResult,
                    lastHistoryRecord = lastWifiRecord,
                    savedNetworks = savedWifiNetworks,
                    dnsTesting = dnsTesting,
                    dnsResults = dnsResults,
                    themeMode = themeMode,
                    onRunAudit = viewModel::runWifiAudit,
                    onSaveWifiNetwork = viewModel::saveOrUpdateWifiNetwork,
                    onClearWifiCredentials = viewModel::clearWifiCredentials,
                    onDeleteWifiNetwork = viewModel::deleteWifiNetwork,
                    onRunDnsLatencyTest = viewModel::runDnsLatencyTest,
                    onExportRecord = viewModel::openExportSheet
                )
            }
            composable(ZeroVirusRoute.History.route) {
                HistoryScreen(
                    history = history,
                    themeMode = themeMode,
                    onExportRecord = viewModel::openExportSheet,
                    onDeleteItem = viewModel::deleteHistoryItem,
                    onClearAll = viewModel::clearHistory
                )
            }
            composable(ZeroVirusRoute.Allowlist.route) {
                AllowlistScreen(
                    trustedItems = trustedItems,
                    threatSignatureCount = threatSignatureCount,
                    themeMode = themeMode,
                    onAddItem = viewModel::addToAllowlist,
                    onRemoveItem = viewModel::removeFromAllowlist,
                    onClearAll = viewModel::clearAllowlist
                )
            }
            composable(ZeroVirusRoute.Update.route) {
                UpdateScreen(
                    state = updateState,
                    canInstallPackages = viewModel.canInstallApkUpdates(),
                    onCheckUpdates = viewModel::checkForUpdates,
                    onDownloadAndInstall = viewModel::downloadAndInstallUpdate,
                    onOpenInstallPermissionSettings = viewModel::openInstallUnknownAppsSettings,
                    onInstallApk = viewModel::installDownloadedApk
                )
            }
        }
    }

    exportTarget?.let { record ->
        ExportReportSheet(
            record = record,
            onDismiss = viewModel::closeExportSheet
        )
    }

    if (showWhatsNew) {
        val version = BuildConfig.APP_VERSION_NAME
        val highlights = ReleaseNotesCatalog.highlightsForVersion(version)
        AlertDialog(
            onDismissRequest = viewModel::dismissWhatsNew,
            icon = {
                Icon(
                    imageVector = Icons.Rounded.NewReleases,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
            },
            title = {
                Text(
                    text = "Novedades en 0Virus v$version",
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    highlights.forEach { note ->
                        Row(verticalAlignment = Alignment.Top) {
                            Text(
                                text = "•",
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = note,
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = viewModel::dismissWhatsNew) {
                    Text("Entendido")
                }
            }
        )
    }
}
