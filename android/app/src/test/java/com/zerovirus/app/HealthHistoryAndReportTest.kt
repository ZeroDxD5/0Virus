package com.zerovirus.app

import com.zerovirus.app.core.util.ShareAndPdfExporter
import com.zerovirus.app.data.local.DeviceHealthHistoryEntity
import com.zerovirus.app.data.local.DeviceHealthTrendCalculator
import com.zerovirus.app.data.local.HealthTrendDirection
import com.zerovirus.app.data.local.ReleaseNotesCatalog
import com.zerovirus.app.data.local.ScanHistoryEntity
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.ScanCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HealthHistoryAndReportTest {

    @Test
    fun `calculates device health trend accurately between measurements`() {
        val baseline = DeviceHealthHistoryEntity(
            id = 1L,
            timestampMillis = 1000L,
            securityScore = 72,
            highRiskAppsCount = 2,
            flaggedAppsCount = 5,
            networkStatusLabel = "Wi-Fi (WPA2-PSK)",
            networkRiskLevel = RiskLevel.SEGURO.name
        )

        val firstCompare = DeviceHealthTrendCalculator.compare(baseline, null)
        assertEquals(HealthTrendDirection.FIRST, firstCompare.direction)

        val improved = baseline.copy(id = 2L, timestampMillis = 2000L, securityScore = 86, highRiskAppsCount = 1)
        val improvedCompare = DeviceHealthTrendCalculator.compare(improved, baseline)
        assertEquals(HealthTrendDirection.IMPROVED, improvedCompare.direction)
        assertEquals(14, improvedCompare.scoreDelta)

        val worsened = baseline.copy(id = 3L, timestampMillis = 3000L, securityScore = 60, highRiskAppsCount = 3)
        val worsenedCompare = DeviceHealthTrendCalculator.compare(worsened, baseline)
        assertEquals(HealthTrendDirection.WORSENED, worsenedCompare.direction)
        assertEquals(-12, worsenedCompare.scoreDelta)

        val unchanged = baseline.copy(id = 4L, timestampMillis = 4000L)
        val unchangedCompare = DeviceHealthTrendCalculator.compare(unchanged, baseline)
        assertEquals(HealthTrendDirection.UNCHANGED, unchangedCompare.direction)
    }

    @Test
    fun `enriched share summary includes version sha256 exact date score and all engines`() {
        val sampleSha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        val longEngineDetails = buildString {
            appendLine("Archivo: factura_urgente.apk")
            appendLine("SHA-256: $sampleSha")
            appendLine("Desglose de motores locales:")
            (1..14).forEach { idx ->
                appendLine("• Motor-Local-$idx: [Veredicto-$idx] — Detalle técnico completo del motor número $idx para verificar que no se recorte el texto.")
            }
        }
        val record = ScanHistoryEntity(
            id = 10L,
            category = ScanCategory.FILE_APK.name,
            title = "Escaneo APK: factura_urgente.apk",
            target = "factura_urgente.apk · SHA-256: $sampleSha",
            riskLevel = RiskLevel.PELIGROSO.name,
            riskScore = 92,
            summary = "4/14 motores · 2.40 MB",
            detailsText = longEngineDetails,
            timestampMillis = 1735689600000L
        )

        val extracted = ShareAndPdfExporter.extractSha256(record)
        assertEquals(sampleSha, extracted)

        val summary = ShareAndPdfExporter.buildShareSummaryText(record, appVersion = "2.1.0")
        assertTrue(summary.contains("0Virus v2.1.0"))
        assertTrue(summary.contains(sampleSha))
        assertTrue(summary.contains("92/100"))
        assertTrue(summary.contains("Motor-Local-1"))
        assertTrue(summary.contains("Motor-Local-14"))
    }

    @Test
    fun `release notes catalog returns non-empty highlights referencing version`() {
        val notes = ReleaseNotesCatalog.highlightsForVersion("2.1.0")
        assertTrue(notes.size >= 3)
        assertTrue(notes.any { it.contains("v2.1.0") })
    }
}
