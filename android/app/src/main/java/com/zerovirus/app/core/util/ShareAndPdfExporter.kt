package com.zerovirus.app.core.util

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import androidx.core.content.FileProvider
import com.zerovirus.app.BuildConfig
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.domain.model.RiskLevel
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ShareAndPdfExporter {

    private const val PAGE_WIDTH = 595 // A4 en puntos (72 dpi)
    private const val PAGE_HEIGHT = 842
    private const val MARGIN = 42f

    fun generateReportPdf(context: Context, record: ScanHistoryEntity): Uri {
        val reportsDir = File(context.cacheDir, "reports").apply { mkdirs() }
        val safeStamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date(record.timestampMillis))
        val pdfFile = File(reportsDir, "0Virus_Reporte_${record.id}_$safeStamp.pdf")

        val document = PdfDocument()
        val titlePaint = Paint().apply {
            color = Color.parseColor("#0F172A")
            textSize = 20f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val subtitlePaint = Paint().apply {
            color = Color.parseColor("#475569")
            textSize = 10.5f
            isAntiAlias = true
        }
        val sectionPaint = Paint().apply {
            color = Color.parseColor("#0F172A")
            textSize = 13f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val bodyPaint = Paint().apply {
            color = Color.parseColor("#1E293B")
            textSize = 10.5f
            isAntiAlias = true
        }
        val badgeColor = when (record.riskLevelEnum()) {
            RiskLevel.SEGURO -> Color.parseColor("#059669")
            RiskLevel.PRECAUCION -> Color.parseColor("#D97706")
            RiskLevel.PELIGROSO -> Color.parseColor("#DC2626")
        }
        val badgePaint = Paint().apply {
            color = badgeColor
            style = Paint.Style.FILL
            isAntiAlias = true
        }
        val badgeTextPaint = Paint().apply {
            color = Color.WHITE
            textSize = 11f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val dividerPaint = Paint().apply {
            color = Color.parseColor("#CBD5E1")
            strokeWidth = 1f
        }

        var pageNum = 1
        var page = document.startPage(PdfDocument.PageInfo.Builder(PAGE_WIDTH, PAGE_HEIGHT, pageNum).create())
        var canvas = page.canvas
        var y = MARGIN + 10f

        fun newPage() {
            document.finishPage(page)
            pageNum++
            page = document.startPage(PdfDocument.PageInfo.Builder(PAGE_WIDTH, PAGE_HEIGHT, pageNum).create())
            canvas = page.canvas
            y = MARGIN + 10f
        }

        fun ensureSpace(needed: Float) {
            if (y + needed > PAGE_HEIGHT - MARGIN) {
                newPage()
            }
        }

        fun drawWrappedText(text: String, paint: Paint, maxWidth: Float, lineHeight: Float = 15f) {
            val paragraphs = text.split('\n')
            for (paragraph in paragraphs) {
                if (paragraph.isBlank()) {
                    y += lineHeight * 0.6f
                    continue
                }
                val words = paragraph.split(' ')
                var line = StringBuilder()
                for (word in words) {
                    val candidate = if (line.isEmpty()) word else "$line $word"
                    if (paint.measureText(candidate) <= maxWidth) {
                        line = StringBuilder(candidate)
                    } else {
                        ensureSpace(lineHeight)
                        canvas.drawText(line.toString(), MARGIN, y, paint)
                        y += lineHeight
                        // Cortar palabras largas (ej. hashes SHA-256 o URLs)
                        if (paint.measureText(word) > maxWidth) {
                            var chunkStart = 0
                            while (chunkStart < word.length) {
                                val count = paint.breakText(word, chunkStart, word.length, true, maxWidth, null)
                                ensureSpace(lineHeight)
                                canvas.drawText(word.substring(chunkStart, chunkStart + count), MARGIN, y, paint)
                                y += lineHeight
                                chunkStart += count.coerceAtLeast(1)
                            }
                            line = StringBuilder()
                        } else {
                            line = StringBuilder(word)
                        }
                    }
                }
                if (line.isNotEmpty()) {
                    ensureSpace(lineHeight)
                    canvas.drawText(line.toString(), MARGIN, y, paint)
                    y += lineHeight
                }
            }
        }

        val maxContentWidth = PAGE_WIDTH - (MARGIN * 2)
        val formattedDate = formatExactDateTime(record.timestampMillis)
        val sha256 = extractSha256(record)

        // Encabezado
        canvas.drawText("0Virus — Reporte de Seguridad Móvil", MARGIN, y, titlePaint)
        y += 18f
        canvas.drawText(
            "Versión 0Virus: v${BuildConfig.APP_VERSION_NAME} · Fecha exacta: $formattedDate (100% offline)",
            MARGIN,
            y,
            subtitlePaint
        )
        y += 14f
        canvas.drawLine(MARGIN, y, PAGE_WIDTH - MARGIN, y, dividerPaint)
        y += 22f

        // Badge de nivel de riesgo
        val badgeLabel = "${record.riskLevelEnum().label.uppercase()} · Puntaje de riesgo ${record.riskScore}/100"
        val badgeWidth = badgeTextPaint.measureText(badgeLabel) + 24f
        canvas.drawRoundRect(MARGIN, y - 15f, MARGIN + badgeWidth, y + 7f, 6f, 6f, badgePaint)
        canvas.drawText(badgeLabel, MARGIN + 12f, y, badgeTextPaint)
        y += 26f

        // Resumen principal
        canvas.drawText("Categoría: ${record.categoryEnum().label}", MARGIN, y, sectionPaint)
        y += 18f
        drawWrappedText("Título: ${record.title}", bodyPaint, maxContentWidth)
        drawWrappedText("Fecha y hora exacta: $formattedDate", bodyPaint, maxContentWidth)
        drawWrappedText("Versión de 0Virus: v${BuildConfig.APP_VERSION_NAME}", bodyPaint, maxContentWidth)
        drawWrappedText("Objetivo analizado: ${record.target}", bodyPaint, maxContentWidth)
        if (sha256 != null) {
            drawWrappedText("Hash SHA-256 completo: $sha256", bodyPaint, maxContentWidth)
        }
        drawWrappedText("Puntaje de riesgo: ${record.riskScore}/100 (${record.riskLevelEnum().label})", bodyPaint, maxContentWidth)
        drawWrappedText("Resumen: ${record.summary}", bodyPaint, maxContentWidth)
        y += 10f
        canvas.drawLine(MARGIN, y, PAGE_WIDTH - MARGIN, y, dividerPaint)
        y += 20f

        // Detalle completo (motores y hallazgos)
        ensureSpace(24f)
        canvas.drawText("Motores de análisis y detalle técnico completo", MARGIN, y, sectionPaint)
        y += 18f
        drawWrappedText(record.detailsText, bodyPaint, maxContentWidth)

        document.finishPage(page)

        FileOutputStream(pdfFile).use { out ->
            document.writeTo(out)
        }
        document.close()

        return FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            pdfFile
        )
    }

    fun formatExactDateTime(timestampMillis: Long): String =
        SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault()).format(Date(timestampMillis))

    fun extractSha256(record: ScanHistoryEntity): String? {
        val shaRegex = Regex("""\b([a-fA-F0-9]{64})\b""")
        val fromTarget = shaRegex.find(record.target)?.groupValues?.getOrNull(1)
        if (fromTarget != null) return fromTarget.lowercase(Locale.ROOT)
        return shaRegex.find(record.detailsText)?.groupValues?.getOrNull(1)?.lowercase(Locale.ROOT)
    }

    fun buildShareSummaryText(
        record: ScanHistoryEntity,
        appVersion: String = BuildConfig.APP_VERSION_NAME
    ): String {
        val dateStr = formatExactDateTime(record.timestampMillis)
        val sha256 = extractSha256(record)
        return buildString {
            appendLine("*0Virus v$appVersion — Reporte de Seguridad*")
            appendLine("Fecha y hora: $dateStr")
            appendLine("Categoría: ${record.categoryEnum().label}")
            appendLine("Resultado: *${record.riskLevelEnum().label}* (Puntaje de riesgo: ${record.riskScore}/100)")
            appendLine("Objetivo analizado: ${record.target}")
            if (sha256 != null) {
                appendLine("SHA-256: $sha256")
            }
            appendLine("Resumen: ${record.summary}")
            appendLine()
            append(record.detailsText.trim())
        }
    }

    fun sharePdfViaIntent(context: Context, pdfUri: Uri, targetWhatsAppOnly: Boolean) {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/pdf"
            putExtra(Intent.EXTRA_STREAM, pdfUri)
            putExtra(Intent.EXTRA_SUBJECT, "Reporte de seguridad 0Virus")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            if (targetWhatsAppOnly) {
                setPackage("com.whatsapp")
            }
        }
        val chooser = if (targetWhatsAppOnly && sendIntent.resolveActivity(context.packageManager) != null) {
            sendIntent
        } else {
            Intent.createChooser(
                Intent(sendIntent).apply { `package` = null },
                "Compartir reporte PDF"
            )
        }
        context.startActivity(chooser)
    }

    fun shareMessageToWhatsAppNumber(
        context: Context,
        rawPhoneInput: String,
        message: String
    ): Boolean {
        val formatted = ArgentinaPhoneFormatter.formatForWhatsApp(rawPhoneInput) ?: return false
        val encodedText = Uri.encode(message)
        val waUri = Uri.parse("https://wa.me/$formatted?text=$encodedText")
        val intent = Intent(Intent.ACTION_VIEW, waUri)
        context.startActivity(intent)
        return true
    }

    fun shareTextToWhatsAppChooser(context: Context, message: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, message)
            setPackage("com.whatsapp")
        }
        if (intent.resolveActivity(context.packageManager) != null) {
            context.startActivity(intent)
        } else {
            val fallback = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, message)
            }
            context.startActivity(Intent.createChooser(fallback, "Compartir reporte"))
        }
    }
}
