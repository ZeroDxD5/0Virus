package com.zerovirus.app

import com.zerovirus.app.domain.analyzer.LinkAnalyzer
import com.zerovirus.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkAnalyzerTest {

    @Test
    fun `detects direct ip and phishing keywords as dangerous`() {
        val result = LinkAnalyzer.analyze("http://192.168.1.50/login/verify-account")
        assertEquals(RiskLevel.PELIGROSO, result.riskLevel)
        assertTrue(result.riskScore >= 45)
        assertEquals(14, result.totalEnginesCount)
        assertTrue(result.detectedEnginesCount >= 3)
        // Motores detectados deben aparecer antes que los limpios
        val firstCleanIndex = result.engineVerdicts.indexOfFirst { !it.isDetected }
        val lastDetectedIndex = result.engineVerdicts.indexOfLast { it.isDetected }
        if (firstCleanIndex != -1) {
            assertTrue(lastDetectedIndex < firstCleanIndex)
        }
    }

    @Test
    fun `detects brand impersonation in subdomain`() {
        val result = LinkAnalyzer.analyze("https://mercadopago.com.seguridad-validar.xyz/clave")
        assertEquals(RiskLevel.PELIGROSO, result.riskLevel)
        assertTrue(result.engineVerdicts.any { it.engineName == "Brand-ImpersonationGuard" && it.isDetected })
    }

    @Test
    fun `detects url shortener as caution or higher`() {
        val result = LinkAnalyzer.analyze("https://bit.ly/3xYzAbc")
        assertTrue(result.riskLevel != RiskLevel.SEGURO)
        assertTrue(result.engineVerdicts.any { it.engineName == "Redirect-ShortenerScan" && it.isDetected })
    }

    @Test
    fun `recognizes clean official https link as safe`() {
        val result = LinkAnalyzer.analyze("https://www.mercadopago.com.ar/ayuda")
        assertEquals(RiskLevel.SEGURO, result.riskLevel)
        assertEquals(0, result.riskScore)
        assertEquals(14, result.totalEnginesCount)
        assertEquals(0, result.detectedEnginesCount)
        assertFalse(result.engineVerdicts.any { it.isDetected })

        val subdomainOfficial = LinkAnalyzer.analyze("https://ayuda.mercadopago.com.ar/tarifas")
        assertEquals(RiskLevel.SEGURO, subdomainOfficial.riskLevel)
        assertEquals(0, subdomainOfficial.detectedEnginesCount)

        val bankOfficial = LinkAnalyzer.analyze("https://www.bna.com.ar/Personas")
        assertEquals(RiskLevel.SEGURO, bankOfficial.riskLevel)
        assertEquals(0, bankOfficial.detectedEnginesCount)
    }

    @Test
    fun `detects excessive chained subdomains as caution`() {
        val result = LinkAnalyzer.analyze("https://seguridad.portal.clientes.ejemplo-desconocido.com/inicio")
        assertEquals(RiskLevel.PRECAUCION, result.riskLevel)
        assertTrue(result.engineVerdicts.any { it.engineName == "Domain-EntropyCheck" && it.isDetected })
    }
}
