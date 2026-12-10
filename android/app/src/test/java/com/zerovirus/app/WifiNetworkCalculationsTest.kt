package com.zerovirus.app

import com.zerovirus.app.domain.analyzer.WifiCalculations
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.WifiBand
import com.zerovirus.app.domain.model.WifiPermissionStatus
import com.zerovirus.app.domain.model.WifiSecurityType
import com.zerovirus.app.domain.model.WifiSignalQuality
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiNetworkCalculationsTest {

    @Test
    fun `maps 2_4 GHz, 5 GHz and 6 GHz frequencies to accurate bands and channels`() {
        assertEquals(WifiBand.BAND_2_4_GHZ, WifiCalculations.frequencyToBand(2412))
        assertEquals(1, WifiCalculations.frequencyToChannel(2412))
        assertEquals(6, WifiCalculations.frequencyToChannel(2437))
        assertEquals(11, WifiCalculations.frequencyToChannel(2462))
        assertEquals(14, WifiCalculations.frequencyToChannel(2484))

        assertEquals(WifiBand.BAND_5_GHZ, WifiCalculations.frequencyToBand(5180))
        assertEquals(36, WifiCalculations.frequencyToChannel(5180))
        assertEquals(149, WifiCalculations.frequencyToChannel(5745))

        assertEquals(WifiBand.BAND_6_GHZ, WifiCalculations.frequencyToBand(5955))
        assertEquals(1, WifiCalculations.frequencyToChannel(5955))
        assertEquals(2, WifiCalculations.frequencyToChannel(5935))

        assertEquals(WifiBand.UNKNOWN, WifiCalculations.frequencyToBand(null))
        assertNull(WifiCalculations.frequencyToChannel(-1))
    }

    @Test
    fun `classifies rssi signal strength and cleans ssid or bssid placeholders`() {
        assertEquals(WifiSignalQuality.EXCELENTE, WifiCalculations.classifySignalStrength(-48))
        assertEquals(WifiSignalQuality.BUENA, WifiCalculations.classifySignalStrength(-62))
        assertEquals(WifiSignalQuality.REGULAR, WifiCalculations.classifySignalStrength(-72))
        assertEquals(WifiSignalQuality.DEBIL, WifiCalculations.classifySignalStrength(-84))
        assertEquals(WifiSignalQuality.DESCONOCIDA, WifiCalculations.classifySignalStrength(-127))

        assertEquals("MiRedCasa", WifiCalculations.cleanSsid("\"MiRedCasa\""))
        assertNull(WifiCalculations.cleanSsid("<unknown ssid>"))
        assertNull(WifiCalculations.cleanBssid("02:00:00:00:00:00"))
        assertEquals("AA:BB:CC:DD:EE:FF", WifiCalculations.cleanBssid("AA:BB:CC:DD:EE:FF"))
    }

    @Test
    fun `parses scan capabilities and evaluates open vs encrypted wifi security risks`() {
        assertEquals(WifiSecurityType.WPA3_SAE, WifiCalculations.parseCapabilitiesString("[WPA2-SAE-CCMP][ESS]"))
        assertEquals(WifiSecurityType.WPA_PSK, WifiCalculations.parseCapabilitiesString("[WPA2-PSK-CCMP][ESS]"))
        assertEquals(WifiSecurityType.WEP, WifiCalculations.parseCapabilitiesString("[WEP][ESS]"))
        assertEquals(WifiSecurityType.OPEN, WifiCalculations.parseCapabilitiesString("[ESS]"))

        val fullPerms = WifiPermissionStatus(
            hasFineLocation = true,
            hasCoarseLocation = true,
            isLocationServiceEnabled = true
        )

        val openEval = WifiCalculations.evaluateNetworkSecurity(
            isConnected = true,
            transportType = NetworkTransportType.WIFI,
            isCaptivePortal = false,
            hasInternetValidation = true,
            isVpnActive = false,
            securityType = WifiSecurityType.OPEN,
            signalQuality = WifiSignalQuality.BUENA,
            rssiDbm = -60,
            dnsServers = listOf("192.168.1.1"),
            band = WifiBand.BAND_5_GHZ,
            permissionStatus = fullPerms
        )
        assertEquals(RiskLevel.PELIGROSO, openEval.riskLevel)
        assertTrue(openEval.riskScore >= 55)

        val wpa3Eval = WifiCalculations.evaluateNetworkSecurity(
            isConnected = true,
            transportType = NetworkTransportType.WIFI,
            isCaptivePortal = false,
            hasInternetValidation = true,
            isVpnActive = false,
            securityType = WifiSecurityType.WPA3_SAE,
            signalQuality = WifiSignalQuality.EXCELENTE,
            rssiDbm = -50,
            dnsServers = listOf("1.1.1.1"),
            band = WifiBand.BAND_5_GHZ,
            permissionStatus = fullPerms
        )
        assertEquals(RiskLevel.SEGURO, wpa3Eval.riskLevel)
        assertEquals(0, wpa3Eval.riskScore)

        val weakMissingPermsEval = WifiCalculations.evaluateNetworkSecurity(
            isConnected = true,
            transportType = NetworkTransportType.WIFI,
            isCaptivePortal = false,
            hasInternetValidation = true,
            isVpnActive = false,
            securityType = WifiSecurityType.UNKNOWN,
            signalQuality = WifiSignalQuality.DEBIL,
            rssiDbm = -82,
            dnsServers = listOf("192.168.1.1"),
            band = WifiBand.BAND_2_4_GHZ,
            permissionStatus = WifiPermissionStatus(
                hasFineLocation = false,
                hasCoarseLocation = false,
                isLocationServiceEnabled = false
            )
        )
        assertEquals(RiskLevel.PRECAUCION, weakMissingPermsEval.riskLevel)
    }
}
