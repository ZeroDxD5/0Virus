package com.zerovirus.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.zerovirus.app.core.util.ArgentinaPhoneFormatter
import com.zerovirus.app.core.util.ShareAndPdfExporter
import com.zerovirus.app.data.local.ScanHistoryEntity

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ExportReportSheet(
    record: ScanHistoryEntity,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var phoneInput by remember { mutableStateOf("") }
    var statusMessage by remember { mutableStateOf<String?>(null) }

    val normalizedPreview = remember(phoneInput) {
        if (phoneInput.isBlank()) null else ArgentinaPhoneFormatter.formatForWhatsApp(phoneInput)
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Exportar y compartir reporte",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = record.title,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Button(
                    onClick = {
                        runCatching {
                            val pdfUri = ShareAndPdfExporter.generateReportPdf(context, record)
                            ShareAndPdfExporter.sharePdfViaIntent(context, pdfUri, targetWhatsAppOnly = false)
                        }.onFailure {
                            statusMessage = "No se pudo generar el PDF: ${it.message}"
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.PictureAsPdf, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Exportar PDF")
                }

                FilledTonalButton(
                    onClick = {
                        runCatching {
                            val pdfUri = ShareAndPdfExporter.generateReportPdf(context, record)
                            ShareAndPdfExporter.sharePdfViaIntent(context, pdfUri, targetWhatsAppOnly = true)
                        }.onFailure {
                            statusMessage = "No se pudo compartir por WhatsApp: ${it.message}"
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.Share, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("PDF a WhatsApp")
                }
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            Text(
                text = "Enviar resumen por WhatsApp (Argentina 549)",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )

            OutlinedTextField(
                value = phoneInput,
                onValueChange = {
                    phoneInput = it
                    statusMessage = null
                },
                label = { Text("Número opcional (ej. 11 5555-1234 o 0351 15...)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                supportingText = {
                    when {
                        phoneInput.isBlank() -> Text("Si lo dejás vacío podés elegir el contacto dentro de WhatsApp.")
                        normalizedPreview != null -> Text("Formato WhatsApp AR: +$normalizedPreview")
                        else -> Text("Ingresá un número móvil argentino válido (10 dígitos con código de área).")
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val summary = ShareAndPdfExporter.buildShareSummaryText(record)
                        ShareAndPdfExporter.shareTextToWhatsAppChooser(context, summary)
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Elegir contacto")
                }

                Button(
                    onClick = {
                        val summary = ShareAndPdfExporter.buildShareSummaryText(record)
                        val sent = ShareAndPdfExporter.shareMessageToWhatsAppNumber(
                            context = context,
                            rawPhoneInput = phoneInput,
                            message = summary
                        )
                        if (!sent) {
                            statusMessage = "Ingresá un número argentino válido para aplicar el prefijo 549."
                        }
                    },
                    enabled = normalizedPreview != null,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Enviar a 549...")
                }
            }

            if (statusMessage != null) {
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = statusMessage.orEmpty(),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}
