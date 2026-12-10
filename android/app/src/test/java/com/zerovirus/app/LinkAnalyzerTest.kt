package com.zerovirus.app

import com.zerovirus.app.domain.analyzer.LinkAnalyzer
import com.zerovirus.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkAnalyzerTest {

    @Test
    fun `detects direct ip and phishing keywords as dangerous`() {
        val result = LinkAnalyzer.analyze("http://192.168.1.50/login/verify-account")
        assertEquals(RiskLevel.PELIGROSO, result.riskLevel)
        assertTrue(result.riskScore >= 45)
    }

    @Test
    fun `detects brand impersonation in subdomain`() {
        val result = LinkAnalyzer.analyze("https://mercadopago.com.seguridad-validar.xyz/clave")
        assertEquals(RiskLevel.PELIGROSO, result.riskLevel)
    }

    @Test
    fun `detects url shortener as caution or higher`() {
        val result = LinkAnalyzer.analyze("https://bit.ly/3xYzAbc")
        assertTrue(result.riskLevel != RiskLevel.SEGURO)
    }

    @Test
    fun `recognizes clean official https link as safe`() {
        val result = LinkAnalyzer.analyze("https://www.mercadopago.com.ar/ayuda")
        assertEquals(RiskLevel.SEGURO, result.riskLevel)
    }
}
