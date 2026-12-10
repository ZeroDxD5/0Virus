package com.zerovirus.app

import com.zerovirus.app.domain.analyzer.WifiCalculations
import com.zerovirus.app.domain.model.ChannelTrafficLevel
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.VisibleWifiAp
import com.zerovirus.app.domain.model.WifiBand
import com.zerovirus.app.domain.model.WifiPermissionStatus
import com.zerovirus.app.domain.model.WifiSecurityType
import com.zerovirus.app.domain.model.WifiSignalQuality
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

    @Test
    fun `analyzes channel saturation and prioritizes clean 1, 6 or 11 channel in 2_4 GHz`() {
        val aps = listOf(
            VisibleWifiAp("MiRouter", "00:11:22:33:44:01", 2437, WifiBand.BAND_2_4_GHZ, 6, -45, isCurrentConnection = true),
            VisibleWifiAp("Vecino1", "00:11:22:33:44:02", 2437, WifiBand.BAND_2_4_GHZ, 6, -55),
            VisibleWifiAp("Vecino2", "00:11:22:33:44:03", 2437, WifiBand.BAND_2_4_GHZ, 6, -60),
            VisibleWifiAp("Vecino3", "00:11:22:33:44:04", 2437, WifiBand.BAND_2_4_GHZ, 6, -65),
            VisibleWifiAp("Vecino4", "00:11:22:33:44:05", 2412, WifiBand.BAND_2_4_GHZ, 1, -58),
            VisibleWifiAp("Vecino5", "00:11:22:33:44:06", 2412, WifiBand.BAND_2_4_GHZ, 1, -62)
        )

        val congestion = WifiCalculations.analyzeChannelCongestion(
            aps = aps,
            currentBand = WifiBand.BAND_2_4_GHZ,
            currentChannel = 6
        )
        val ch6 = congestion.first { it.channel == 6 }
        val ch1 = congestion.first { it.channel == 1 }
        val ch11 = congestion.first { it.channel == 11 }

        assertEquals(4, ch6.apCount)
        assertEquals(ChannelTrafficLevel.ALTO, ch6.trafficLevel)
        assertEquals(-45, ch6.strongestRssiDbm)
        assertTrue(ch6.isCurrentChannel)

        assertEquals(2, ch1.apCount)
        assertEquals(ChannelTrafficLevel.MODERADO, ch1.trafficLevel)

        assertEquals(0, ch11.apCount)
        assertEquals(ChannelTrafficLevel.BAJO, ch11.trafficLevel)

        val rec = WifiCalculations.recommendChannel(
            aps = aps,
            targetBand = WifiBand.BAND_2_4_GHZ,
            currentChannel = 6
        )
        assertNotNull(rec)
        assertEquals(11, rec!!.recommendedChannel)
        assertFalse(rec.isCurrentOptimal)
        assertTrue(rec.reason.contains("0 redes"))
    }

    @Test
    fun `recommends cleaner 5 GHz channel or marks current optimal and resolves router fallback urls`() {
        val aps5 = listOf(
            VisibleWifiAp("MiRed5G", "11:22:33:44:55:01", 5180, WifiBand.BAND_5_GHZ, 36, -50, isCurrentConnection = true),
            VisibleWifiAp("Vecino5G_A", "11:22:33:44:55:02", 5180, WifiBand.BAND_5_GHZ, 36, -62),
            VisibleWifiAp("Vecino5G_B", "11:22:33:44:55:03", 5180, WifiBand.BAND_5_GHZ, 36, -64)
        )

        val rec5 = WifiCalculations.recommendChannel(
            aps = aps5,
            targetBand = WifiBand.BAND_5_GHZ,
            currentChannel = 36
        )
        assertNotNull(rec5)
        assertFalse(rec5!!.isCurrentOptimal)
        assertEquals(40, rec5.recommendedChannel)

        val cleanAps5 = listOf(
            VisibleWifiAp("MiRed5G", "11:22:33:44:55:01", 5745, WifiBand.BAND_5_GHZ, 149, -50, isCurrentConnection = true)
        )
        val optimalRec = WifiCalculations.recommendChannel(
            aps = cleanAps5,
            targetBand = WifiBand.BAND_5_GHZ,
            currentChannel = 149
        )
        assertNotNull(optimalRec)
        assertTrue(optimalRec!!.isCurrentOptimal)
        assertEquals(149, optimalRec.recommendedChannel)

        assertEquals(
            listOf("http://192.168.100.1", "http://192.168.0.1", "http://192.168.1.1"),
            WifiCalculations.resolveRouterUrls("192.168.100.1")
        )
        assertEquals(
            listOf("http://192.168.0.1", "http://192.168.1.1"),
            WifiCalculations.resolveRouterUrls(null)
        )
    }
}
