package com.zerovirus.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.InstallMobile
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerovirus.app.BuildConfig
import com.zerovirus.app.ui.MainViewModel
import com.zerovirus.app.ui.UpdateUiState
import com.zerovirus.app.updater.ReleaseInfo
import java.io.File

@Composable
fun UpdateScreen(
    state: UpdateUiState,
    canInstallPackages: Boolean,
    onCheckUpdates: () -> Unit,
    onDownloadAndInstall: (ReleaseInfo) -> Unit,
    onOpenInstallPermissionSettings: () -> Unit,
    onInstallApk: (File) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "Auto-actualizador interno",
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                text = "Consulta BuildConfig.APP_RELEASE_URL con GitHub Releases API, compara tag_name contra la versión instalada y descarga el APK firmado con debug.keystore para actualizar encima sin desinstalar.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp)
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
                    Text(
                        text = "Configuración actual (BuildConfig)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Versión instalada: ${BuildConfig.APP_VERSION_NAME} (código ${BuildConfig.APP_VERSION_CODE})",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "Endpoint: ${BuildConfig.APP_RELEASE_URL}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "Token de actualización: ${if (BuildConfig.APP_UPDATE_TOKEN.isNotBlank()) "Configurado" else "No configurado (repositorio público)"}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        item {
            Button(
                onClick = onCheckUpdates,
                enabled = state !is UpdateUiState.Checking && state !is UpdateUiState.Downloading,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (state is UpdateUiState.Checking) {
                    CircularProgressIndicator(
                        strokeWidth = 2.dp,
                        modifier = Modifier
                            .width(18.dp)
                            .height(18.dp),
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Consultando GitHub Releases...")
                } else {
                    Icon(Icons.Rounded.Refresh, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Buscar actualización ahora")
                }
            }
        }

        when (state) {
            is UpdateUiState.Idle -> Unit

            is UpdateUiState.Checking -> Unit

            is UpdateUiState.UpToDate -> {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = "Tenés la última versión (${state.currentVersion})",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Último tag publicado: ${state.release.tagName}",
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }

            is UpdateUiState.UpdateAvailable -> {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Nueva versión disponible: ${state.release.tagName}",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = "Archivo: ${state.release.apkFileName} (${MainViewModel.formatBytes(state.release.apkSizeBytes)})",
                                style = MaterialTheme.typography.labelMedium
                            )
                            Text(
                                text = state.release.releaseNotes,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (!canInstallPackages) {
                                Text(
                                    text = "Para instalar la actualización directamente, habilitá el permiso de 'Instalar apps desconocidas' para 0Virus.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.error
                                )
                                OutlinedButton(
                                    onClick = onOpenInstallPermissionSettings,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Permitir instalación desde 0Virus")
                                }
                            }
                            Button(
                                onClick = { onDownloadAndInstall(state.release) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.Download, contentDescription = null)
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Descargar e instalar APK")
                            }
                        }
                    }
                }
            }

            is UpdateUiState.Downloading -> {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Descargando ${state.release.apkFileName}...",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            if (state.totalBytes > 0L) {
                                val ratio = (state.bytesDownloaded.toFloat() / state.totalBytes.toFloat()).coerceIn(0f, 1f)
                                LinearProgressIndicator(
                                    progress = { ratio },
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Text(
                                    text = "${MainViewModel.formatBytes(state.bytesDownloaded)} / ${MainViewModel.formatBytes(state.totalBytes)}",
                                    style = MaterialTheme.typography.labelMedium
                                )
                            } else {
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            }
                        }
                    }
                }
            }

            is UpdateUiState.ReadyToInstall -> {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "APK descargado (${state.release.tagName})",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            if (!canInstallPackages) {
                                Text(
                                    text = "Habilitá el permiso de instalación para completar la actualización.",
                                    style = MaterialTheme.typography.bodyMedium
                                )
                                OutlinedButton(
                                    onClick = onOpenInstallPermissionSettings,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Abrir permiso de instalación")
                                }
                            }
                            Button(
                                onClick = { onInstallApk(state.apkFile) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.InstallMobile, contentDescription = null)
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Instalar actualización mediante FileProvider")
                            }
                        }
                    }
                }
            }

            is UpdateUiState.Error -> {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text(
                            text = state.message,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            }
        }
    }
}
