package com.zerovirus.app.domain.analyzer

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import com.zerovirus.app.data.local.WifiNetworkEntity
import com.zerovirus.app.domain.model.ChannelCongestionInfo
import com.zerovirus.app.domain.model.ChannelRecommendation
import com.zerovirus.app.domain.model.ChannelTrafficLevel
import com.zerovirus.app.domain.model.DnsLatencyResult
import com.zerovirus.app.domain.model.DnsProfile
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding
import com.zerovirus.app.domain.model.VisibleWifiAp
import com.zerovirus.app.domain.model.WifiBand
import com.zerovirus.app.domain.model.WifiNetworkAuditResult
import com.zerovirus.app.domain.model.WifiPermissionStatus
import com.zerovirus.app.domain.model.WifiScanStatus
import com.zerovirus.app.domain.model.WifiSecurityType
import com.zerovirus.app.domain.model.WifiSignalQuality
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.math.abs
import kotlin.math.roundToInt

data class WifiAuditEvaluation(
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<SecurityFinding>,
    val recommendations: List<String>
)

object WifiCalculations {

    private val PRIORITY_24_CHANNELS = listOf(1, 6, 11)
    private val ALL_24_CHANNELS = (1..13).toList()
    private val STANDARD_5_CHANNELS = listOf(36, 40, 44, 48, 149, 153, 157, 161, 165)
    private val STANDARD_6_CHANNELS = listOf(1, 5, 21, 37, 53, 69, 85, 101)

    val DEFAULT_DNS_PROFILES: List<DnsProfile> = listOf(
        DnsProfile(
            id = "cloudflare",
            name = "Cloudflare",
            description = "Alta velocidad y privacidad sin registro de consultas",
            primaryIp = "1.1.1.1",
            secondaryIp = "1.0.0.1",
            privateDnsHostname = "one.one.one.one"
        ),
        DnsProfile(
            id = "google",
            name = "Google",
            description = "Resolución global estable y baja latencia",
            primaryIp = "8.8.8.8",
            secondaryIp = "8.8.4.4",
            privateDnsHostname = "dns.google"
        ),
        DnsProfile(
            id = "adguard",
            name = "AdGuard",
            description = "Bloqueo de anuncios, rastreadores y dominios maliciosos",
            primaryIp = "94.140.14.14",
            secondaryIp = "94.140.15.15",
            privateDnsHostname = "dns.adguard-dns.com"
        )
    )

    private val IPV4_REGEX = Regex("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$")
    private val HOSTNAME_REGEX = Regex("^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$")

    fun isValidIpAddress(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return false
        if (IPV4_REGEX.matches(trimmed)) return true
        return trimmed.contains(':') && trimmed.none { it.isWhitespace() }
    }

    fun isValidDnsHostname(raw: String): Boolean {
        val trimmed = raw.trim()
        return HOSTNAME_REGEX.matches(trimmed)
    }

    fun filterSavedWifiNetworks(
        networks: List<WifiNetworkEntity>,
        query: String
    ): List<WifiNetworkEntity> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return networks
        return networks.filter { net ->
            net.ssid.lowercase().contains(q) ||
                net.note.lowercase().contains(q) ||
                net.band.lowercase().contains(q) ||
                net.securityType.lowercase().contains(q)
        }
    }

    fun pickFastestDnsResult(results: List<DnsLatencyResult>): DnsLatencyResult? {
        return results
            .filter { it.isReachable && it.latencyMs != null }
            .minByOrNull { it.latencyMs ?: Long.MAX_VALUE }
    }

    fun buildMinimalDnsQueryPacket(domain: String = "example.com"): ByteArray {
        val out = ByteArrayOutputStream()
        // Header RFC 1035: ID=0x1234, Flags=0x0100 (RD), QDCOUNT=1, AN/NS/AR=0
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        domain.trim('.').split('.').filter { it.isNotEmpty() }.forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size and 0x3F)
            out.write(bytes)
        }
        out.write(0x00) // Fin del QNAME
        out.write(byteArrayOf(0x00, 0x01)) // QTYPE = A
        out.write(byteArrayOf(0x00, 0x01)) // QCLASS = IN
        return out.toByteArray()
    }

    fun frequencyToBand(freqMhz: Int?): WifiBand {
        if (freqMhz == null || freqMhz <= 0) return WifiBand.UNKNOWN
        return when (freqMhz) {
            in 2400..2500 -> WifiBand.BAND_2_4_GHZ
            in 4900..5900 -> WifiBand.BAND_5_GHZ
            in 5925..7125 -> WifiBand.BAND_6_GHZ
            else -> WifiBand.UNKNOWN
        }
    }

    fun frequencyToChannel(freqMhz: Int?): Int? {
        if (freqMhz == null || freqMhz <= 0) return null
        return when {
            freqMhz == 2484 -> 14
            freqMhz in 2412..2472 && (freqMhz - 2407) % 5 == 0 -> (freqMhz - 2407) / 5
            freqMhz in 5160..5885 && (freqMhz - 5000) % 5 == 0 -> (freqMhz - 5000) / 5
            freqMhz == 5935 -> 2
            freqMhz in 5955..7115 && (freqMhz - 5950) % 5 == 0 -> (freqMhz - 5950) / 5
            else -> null
        }
    }

    fun channelToFrequencyMhz(band: WifiBand, channel: Int): Int {
        return when (band) {
            WifiBand.BAND_2_4_GHZ -> if (channel == 14) 2484 else 2407 + channel * 5
            WifiBand.BAND_5_GHZ -> 5000 + channel * 5
            WifiBand.BAND_6_GHZ -> if (channel == 2) 5935 else 5950 + channel * 5
            WifiBand.UNKNOWN -> 0
        }
    }

    fun classifySignalStrength(rssiDbm: Int?): WifiSignalQuality {
        if (rssiDbm == null || rssiDbm <= -127) return WifiSignalQuality.DESCONOCIDA
        return when {
            rssiDbm >= -55 -> WifiSignalQuality.EXCELENTE
            rssiDbm >= -67 -> WifiSignalQuality.BUENA
            rssiDbm >= -75 -> WifiSignalQuality.REGULAR
            else -> WifiSignalQuality.DEBIL
        }
    }

    fun rssiToPercent(rssiDbm: Int?): Int? {
        if (rssiDbm == null || rssiDbm <= -127) return null
        return (2 * (rssiDbm + 100)).coerceIn(0, 100)
    }

    fun cleanSsid(rawSsid: String?): String? {
        if (rawSsid.isNullOrBlank()) return null
        val trimmed = rawSsid.trim().removeSurrounding("\"")
        if (trimmed.isBlank() || trimmed.equals("<unknown ssid>", ignoreCase = true)) {
            return null
        }
        return trimmed
    }

    fun cleanBssid(rawBssid: String?): String? {
        if (rawBssid.isNullOrBlank()) return null
        val trimmed = rawBssid.trim()
        if (trimmed.equals("02:00:00:00:00:00", ignoreCase = true)) {
            return null
        }
        return trimmed
    }

    fun resolveRouterUrls(gatewayIp: String?): List<String> {
        val cleaned = gatewayIp?.trim()?.takeIf { it.isNotBlank() }
        val primary = cleaned?.let { ip ->
            val host = if (':' in ip) "[$ip]" else ip
            "http://$host"
        }
        return listOfNotNull(primary, "http://192.168.0.1", "http://192.168.1.1").distinct()
    }

    fun evaluateSingleChannelCongestion(
        aps: List<VisibleWifiAp>,
        band: WifiBand,
        channel: Int,
        currentBand: WifiBand = WifiBand.UNKNOWN,
        currentChannel: Int? = null
    ): ChannelCongestionInfo {
        val bandAps = aps.filter { it.band == band }
        val directAps = bandAps.filter { it.channel == channel }
        val overlappingAps = if (band == WifiBand.BAND_2_4_GHZ) {
            bandAps.filter { abs(it.channel - channel) <= 4 }
        } else {
            directAps
        }

        val hasCurrentMarker = aps.any { it.isCurrentConnection }
        val neighborBandAps = if (hasCurrentMarker) bandAps.filter { !it.isCurrentConnection } else bandAps
        val neighborDirectCount = neighborBandAps.count { it.channel == channel }
        val neighborOverlappingCount = if (band == WifiBand.BAND_2_4_GHZ) {
            neighborBandAps.count { abs(it.channel - channel) <= 4 }
        } else {
            neighborDirectCount
        }

        var interferenceScore = 0.0
        neighborBandAps.forEach { ap ->
            val diff = abs(ap.channel - channel)
            val rssiWeight = ((ap.rssiDbm + 100).coerceIn(10, 75)) / 75.0
            if (band == WifiBand.BAND_2_4_GHZ) {
                if (diff == 0) {
                    interferenceScore += 1.0 + rssiWeight * 0.8
                } else if (diff in 1..4) {
                    interferenceScore += ((5 - diff) / 5.0) * (0.65 + rssiWeight * 0.5)
                }
            } else if (diff == 0) {
                interferenceScore += 1.0 + rssiWeight * 0.8
            }
        }

        val trafficLevel = if (band == WifiBand.BAND_2_4_GHZ) {
            when {
                directAps.size >= 4 || neighborOverlappingCount >= 5 || interferenceScore >= 4.5 ->
                    ChannelTrafficLevel.ALTO
                directAps.size >= 2 || neighborOverlappingCount >= 2 || interferenceScore >= 1.8 ->
                    ChannelTrafficLevel.MODERADO
                else -> ChannelTrafficLevel.BAJO
            }
        } else {
            when {
                directAps.size >= 4 || interferenceScore >= 4.2 -> ChannelTrafficLevel.ALTO
                directAps.size >= 2 || interferenceScore >= 1.6 -> ChannelTrafficLevel.MODERADO
                else -> ChannelTrafficLevel.BAJO
            }
        }

        val strongest = directAps.maxOfOrNull { it.rssiDbm }
        val average = if (directAps.isNotEmpty()) {
            directAps.map { it.rssiDbm }.average().roundToInt()
        } else {
            null
        }

        return ChannelCongestionInfo(
            band = band,
            channel = channel,
            frequencyMhz = directAps.firstOrNull()?.frequencyMhz ?: channelToFrequencyMhz(band, channel),
            apCount = directAps.size,
            overlappingCount = overlappingAps.size,
            strongestRssiDbm = strongest,
            averageRssiDbm = average,
            trafficLevel = trafficLevel,
            isCurrentChannel = (band == currentBand && channel == currentChannel),
            interferenceScore = interferenceScore
        )
    }

    fun recommendChannel(
        aps: List<VisibleWifiAp>,
        targetBand: WifiBand,
        currentChannel: Int?
    ): ChannelRecommendation? {
        if (targetBand == WifiBand.UNKNOWN) return null

        val observedInBand = aps.filter { it.band == targetBand }.map { it.channel }.distinct()
        val hasCurrentInBand = currentChannel != null && (aps.any {
            it.isCurrentConnection && it.band == targetBand && it.channel == currentChannel
        } || observedInBand.isNotEmpty() || targetBand != WifiBand.UNKNOWN)

        val candidates: List<Int> = when (targetBand) {
            WifiBand.BAND_2_4_GHZ -> {
                val hasSaturation = aps.count { it.band == WifiBand.BAND_2_4_GHZ } > 0
                if (hasSaturation) {
                    // En 2.4 GHz prioriza 1, 6 y 11 para evitar solapamiento entre canales adyacentes
                    PRIORITY_24_CHANNELS
                } else {
                    (PRIORITY_24_CHANNELS + ALL_24_CHANNELS).distinct()
                }
            }
            WifiBand.BAND_5_GHZ -> (STANDARD_5_CHANNELS + observedInBand + listOfNotNull(currentChannel)).distinct()
            WifiBand.BAND_6_GHZ -> (STANDARD_6_CHANNELS + observedInBand + listOfNotNull(currentChannel)).distinct()
            WifiBand.UNKNOWN -> emptyList()
        }

        if (candidates.isEmpty()) return null

        val evaluated = candidates.map { ch ->
            evaluateSingleChannelCongestion(
                aps = aps,
                band = targetBand,
                channel = ch,
                currentBand = targetBand,
                currentChannel = currentChannel
            )
        }

        val currentStats = if (hasCurrentInBand && currentChannel != null) {
            evaluateSingleChannelCongestion(
                aps = aps,
                band = targetBand,
                channel = currentChannel,
                currentBand = targetBand,
                currentChannel = currentChannel
            )
        } else {
            null
        }

        val best = evaluated.minWithOrNull(
            compareBy<ChannelCongestionInfo> { it.interferenceScore }
                .thenBy { it.overlappingCount }
                .thenBy { it.apCount }
                .thenBy { if (targetBand == WifiBand.BAND_2_4_GHZ && it.channel in PRIORITY_24_CHANNELS) 0 else 1 }
                .thenBy { if (it.channel == currentChannel) 0 else 1 }
                .thenBy { it.channel }
        ) ?: return null

        val isCurrentOptimal = currentChannel != null && (
            best.channel == currentChannel ||
                (currentStats != null &&
                    currentStats.interferenceScore <= best.interferenceScore + 0.05 &&
                    (targetBand != WifiBand.BAND_2_4_GHZ || currentChannel in PRIORITY_24_CHANNELS))
            )

        val finalChannel = if (isCurrentOptimal && currentChannel != null) currentChannel else best.channel
        val finalStats = if (isCurrentOptimal && currentStats != null) currentStats else best

        val hasNeighbors = aps.any { it.band == targetBand && !it.isCurrentConnection }
        val neighborCountOnFinal = aps.count { it.band == targetBand && !it.isCurrentConnection && it.channel == finalChannel }

        val reason = when {
            !hasNeighbors && aps.none { it.band == targetBand } ->
                "0 redes detectadas en ${targetBand.label}; canal limpio recomendado."
            finalStats.overlappingCount == 0 && neighborCountOnFinal == 0 ->
                "0 redes detectadas en el canal $finalChannel; libre de interferencias."
            isCurrentOptimal && currentChannel != null ->
                "Tu canal actual ($currentChannel) ya ofrece la menor interferencia en ${targetBand.label}."
            currentChannel != null && currentStats != null -> {
                val base = "Menor interferencia que el canal actual ($currentChannel): $neighborCountOnFinal ${
                    if (neighborCountOnFinal == 1) "red vecina" else "redes vecinas"
                }."
                if (targetBand == WifiBand.BAND_2_4_GHZ && finalChannel in PRIORITY_24_CHANNELS) {
                    "$base Priorizado entre 1, 6 y 11 sin solapamiento."
                } else {
                    base
                }
            }
            else ->
                "Canal menos saturado en ${targetBand.label} ($neighborCountOnFinal ${
                    if (neighborCountOnFinal == 1) "red vecina" else "redes vecinas"
                })."
        }

        return ChannelRecommendation(
            band = targetBand,
            recommendedChannel = finalChannel,
            currentChannel = currentChannel,
            reason = reason,
            isCurrentOptimal = isCurrentOptimal
        )
    }

    fun analyzeChannelCongestion(
        aps: List<VisibleWifiAp>,
        currentBand: WifiBand,
        currentChannel: Int?
    ): List<ChannelCongestionInfo> {
        val result = mutableListOf<ChannelCongestionInfo>()

        val has24 = aps.any { it.band == WifiBand.BAND_2_4_GHZ } || currentBand == WifiBand.BAND_2_4_GHZ
        if (has24) {
            val occupied24 = aps.filter { it.band == WifiBand.BAND_2_4_GHZ }.map { it.channel }
            val channels24 = (PRIORITY_24_CHANNELS + occupied24 + listOfNotNull(
                currentChannel.takeIf { currentBand == WifiBand.BAND_2_4_GHZ }
            )).distinct().sorted()
            channels24.forEach { ch ->
                result += evaluateSingleChannelCongestion(aps, WifiBand.BAND_2_4_GHZ, ch, currentBand, currentChannel)
            }
        }

        val has5 = aps.any { it.band == WifiBand.BAND_5_GHZ } || currentBand == WifiBand.BAND_5_GHZ
        if (has5) {
            val occupied5 = aps.filter { it.band == WifiBand.BAND_5_GHZ }.map { it.channel }
            val rec5 = recommendChannel(aps, WifiBand.BAND_5_GHZ, currentChannel.takeIf { currentBand == WifiBand.BAND_5_GHZ })
            val channels5 = (occupied5 + listOfNotNull(
                currentChannel.takeIf { currentBand == WifiBand.BAND_5_GHZ },
                rec5?.recommendedChannel
            )).distinct().sorted()
            channels5.forEach { ch ->
                result += evaluateSingleChannelCongestion(aps, WifiBand.BAND_5_GHZ, ch, currentBand, currentChannel)
            }
        }

        val occupied6 = aps.filter { it.band == WifiBand.BAND_6_GHZ }.map { it.channel }
        if (occupied6.isNotEmpty() || currentBand == WifiBand.BAND_6_GHZ) {
            val rec6 = recommendChannel(aps, WifiBand.BAND_6_GHZ, currentChannel.takeIf { currentBand == WifiBand.BAND_6_GHZ })
            val channels6 = (occupied6 + listOfNotNull(
                currentChannel.takeIf { currentBand == WifiBand.BAND_6_GHZ },
                rec6?.recommendedChannel
            )).distinct().sorted()
            channels6.forEach { ch ->
                result += evaluateSingleChannelCongestion(aps, WifiBand.BAND_6_GHZ, ch, currentBand, currentChannel)
            }
        }

        return result
    }

    fun mapSecurityTypeCode(securityCode: Int): WifiSecurityType {
        return when (securityCode) {
            0 -> WifiSecurityType.OPEN
            1 -> WifiSecurityType.WEP
            2, 7 -> WifiSecurityType.WPA_PSK
            3, 5, 8, 9, 10, 11, 12 -> WifiSecurityType.ENTERPRISE
            4 -> WifiSecurityType.WPA3_SAE
            6 -> WifiSecurityType.OWE
            else -> WifiSecurityType.UNKNOWN
        }
    }

    fun mapWifiStandardLabel(standardCode: Int): String? {
        return when (standardCode) {
            1 -> "802.11a/b/g"
            4 -> "Wi-Fi 4 (802.11n)"
            5 -> "Wi-Fi 5 (802.11ac)"
            6 -> "Wi-Fi 6 (802.11ax)"
            8 -> "Wi-Fi 7 (802.11be)"
            else -> null
        }
    }

    fun parseCapabilitiesString(capabilities: String?): WifiSecurityType {
        if (capabilities == null) return WifiSecurityType.UNKNOWN
        val upper = capabilities.uppercase()
        return when {
            "SAE" in upper -> WifiSecurityType.WPA3_SAE
            "EAP" in upper || "8021X" in upper || "SUITE_B" in upper -> WifiSecurityType.ENTERPRISE
            "OWE" in upper -> WifiSecurityType.OWE
            "WPA" in upper || "PSK" in upper || "RSN" in upper -> WifiSecurityType.WPA_PSK
            "WEP" in upper -> WifiSecurityType.WEP
            upper.isBlank() || "[ESS]" in upper || "[IBSS]" in upper -> WifiSecurityType.OPEN
            else -> WifiSecurityType.UNKNOWN
        }
    }

    fun evaluateNetworkSecurity(
        isConnected: Boolean,
        transportType: NetworkTransportType,
        isCaptivePortal: Boolean,
        hasInternetValidation: Boolean,
        isVpnActive: Boolean,
        securityType: WifiSecurityType,
        signalQuality: WifiSignalQuality,
        rssiDbm: Int?,
        dnsServers: List<String>,
        band: WifiBand,
        permissionStatus: WifiPermissionStatus
    ): WifiAuditEvaluation {
        val findings = mutableListOf<SecurityFinding>()
        val recommendations = mutableListOf<String>()
        var riskScore = 0

        if (!isConnected) {
            findings += SecurityFinding(
                title = "Sin conexión de red activa",
                detail = "El dispositivo no reporta una red activa en ConnectivityManager.",
                severity = RiskLevel.PRECAUCION,
                recommendation = "Activa el Wi-Fi o los datos móviles desde Ajustes para auditar tu conexión."
            )
            recommendations += "Conéctate a una red Wi-Fi cifrada (WPA2 o WPA3) para ejecutar la auditoría completa."
            return WifiAuditEvaluation(
                riskScore = 15,
                riskLevel = RiskLevel.PRECAUCION,
                findings = findings,
                recommendations = recommendations
            )
        }

        if (transportType == NetworkTransportType.WIFI) {
            when (securityType) {
                WifiSecurityType.OPEN -> {
                    riskScore += 65
                    findings += SecurityFinding(
                        title = "Red Wi-Fi abierta sin cifrado",
                        detail = "Los datos que no usen HTTPS/TLS estricto pueden ser observados o manipulados por terceros en la misma red.",
                        severity = RiskLevel.PELIGROSO,
                        recommendation = "Evita ingresar contraseñas bancarias, usa una VPN o cambia a una red con WPA2/WPA3."
                    )
                    recommendations += "Desconéctate de redes abiertas para operaciones sensibles o activa una VPN de confianza."
                }
                WifiSecurityType.WEP -> {
                    riskScore += 60
                    findings += SecurityFinding(
                        title = "Cifrado WEP obsoleto e inseguro",
                        detail = "El protocolo WEP tiene fallas criptográficas conocidas que permiten recuperar la clave en minutos.",
                        severity = RiskLevel.PELIGROSO,
                        recommendation = "Actualiza la configuración del router a WPA2-PSK (AES) o WPA3-SAE."
                    )
                    recommendations += "Cambia la seguridad del router de WEP a WPA2/WPA3 cuanto antes."
                }
                WifiSecurityType.UNKNOWN -> {
                    riskScore += 15
                    val reason = if (!permissionStatus.canReadFullWifiDetails) {
                        "Android oculta detalles de la red Wi-Fi cuando falta el permiso de ubicación o el servicio de ubicación está desactivado."
                    } else {
                        "El sistema no expuso el tipo de cifrado exacto de esta red en la API actual."
                    }
                    findings += SecurityFinding(
                        title = "Cifrado Wi-Fi no verificado",
                        detail = reason,
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Verifica en Ajustes de Wi-Fi que la red muestre candado WPA2 o WPA3."
                    )
                    if (!permissionStatus.canReadFullWifiDetails) {
                        recommendations += "Concede ubicación o verifica manualmente el tipo de seguridad en Ajustes de Wi-Fi."
                    }
                }
                WifiSecurityType.WPA_PSK,
                WifiSecurityType.WPA3_SAE,
                WifiSecurityType.ENTERPRISE,
                WifiSecurityType.OWE -> {
                    findings += SecurityFinding(
                        title = "Cifrado Wi-Fi robusto (${securityType.label})",
                        detail = "La capa inalámbrica cifra el tráfico entre tu teléfono y el punto de acceso.",
                        severity = RiskLevel.SEGURO
                    )
                }
            }

            if (isCaptivePortal) {
                riskScore += 25
                findings += SecurityFinding(
                    title = "Portal cautivo detectado",
                    detail = "La red intercepta peticiones iniciales para exigir inicio de sesión o aceptación de términos.",
                    severity = RiskLevel.PRECAUCION,
                    recommendation = "Suele ocurrir en hoteles, aeropuertos o cafeterías; evita transacciones sensibles sin VPN."
                )
                recommendations += "Considera esta red como pública y limita accesos bancarios mientras estés conectado."
            } else if (!hasInternetValidation) {
                riskScore += 12
                findings += SecurityFinding(
                    title = "Conectividad sin validación de Internet",
                    detail = "La interfaz Wi-Fi está asociada pero Android aún no confirma salida válida hacia Internet.",
                    severity = RiskLevel.PRECAUCION,
                    recommendation = "Revisa la puerta de enlace del router o la configuración DNS si no puedes navegar."
                )
            }

            when (signalQuality) {
                WifiSignalQuality.DEBIL -> {
                    riskScore += 15
                    findings += SecurityFinding(
                        title = "Señal Wi-Fi débil (${rssiDbm ?: "-"} dBm)",
                        detail = "Una señal baja provoca pérdida de paquetes, latencia elevada y reconexiones constantes.",
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Acércate al router o usa la banda de 2.4 GHz para atravesar paredes con mejor alcance."
                    )
                    recommendations += "Mejora la recepción acercándote al punto de acceso para evitar cortes."
                }
                WifiSignalQuality.REGULAR -> {
                    riskScore += 5
                    findings += SecurityFinding(
                        title = "Señal Wi-Fi moderada (${rssiDbm ?: "-"} dBm)",
                        detail = "La conexión es utilizable, aunque la velocidad puede fluctuar bajo interferencia.",
                        severity = RiskLevel.PRECAUCION
                    )
                }
                WifiSignalQuality.EXCELENTE,
                WifiSignalQuality.BUENA -> {
                    findings += SecurityFinding(
                        title = "Intensidad de señal ${signalQuality.label.lowercase()} (${rssiDbm ?: "-"} dBm)",
                        detail = "Buen margen de señal para transferencia estable y baja tasa de reintentos.",
                        severity = RiskLevel.SEGURO
                    )
                }
                WifiSignalQuality.DESCONOCIDA -> Unit
            }

            if (band == WifiBand.BAND_2_4_GHZ) {
                findings += SecurityFinding(
                    title = "Conectado en banda 2.4 GHz",
                    detail = "Ofrece mayor cobertura pero comparte espectro con Bluetooth y otros routers cercanos.",
                    severity = RiskLevel.SEGURO,
                    recommendation = "Si estás cerca del router y soporta 5 GHz o 6 GHz, obtendrás menos congestión."
                )
            }
        } else {
            findings += SecurityFinding(
                title = "Conexión activa mediante ${transportType.label}",
                detail = if (hasInternetValidation) {
                    "La red cuenta con validación de salida a Internet."
                } else {
                    "La interfaz está activa pero sin validación completa de Internet."
                },
                severity = if (hasInternetValidation) RiskLevel.SEGURO else RiskLevel.PRECAUCION
            )
            if (!hasInternetValidation) {
                riskScore += 15
            }
        }

        if (dnsServers.isEmpty()) {
            riskScore += 10
            findings += SecurityFinding(
                title = "Sin servidores DNS detectados",
                detail = "LinkProperties no reportó direcciones DNS configuradas en la interfaz activa.",
                severity = RiskLevel.PRECAUCION,
                recommendation = "Revisa el DHCP del router o configura DNS privado en Ajustes de red."
            )
        } else {
            findings += SecurityFinding(
                title = "Servidores DNS configurados (${dnsServers.size})",
                detail = "Resolución activa vía: ${dnsServers.joinToString(", ")}",
                severity = RiskLevel.SEGURO
            )
        }

        if (isVpnActive) {
            findings += SecurityFinding(
                title = "Túnel VPN activo",
                detail = "El sistema enruta el tráfico a través de una interfaz VPN cifrada.",
                severity = RiskLevel.SEGURO
            )
        }

        if (recommendations.isEmpty()) {
            recommendations += "La red actual presenta parámetros saludables. Mantén el DNS privado de Android activado para mayor privacidad."
        }

        val clamped = riskScore.coerceIn(0, 100)
        val level = when {
            clamped >= 55 -> RiskLevel.PELIGROSO
            clamped >= 20 -> RiskLevel.PRECAUCION
            else -> RiskLevel.SEGURO
        }

        return WifiAuditEvaluation(
            riskScore = clamped,
            riskLevel = level,
            findings = findings,
            recommendations = recommendations
        )
    }
}

class WifiNetworkAuditor(private val context: Context) {

    @Suppress("DEPRECATION")
    suspend fun inspectCurrentNetwork(): WifiNetworkAuditResult = withContext(Dispatchers.IO) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager

        val permissionStatus = readPermissionStatus(lm)
        val wifiEnabled = runCatching { wm?.isWifiEnabled == true }.getOrDefault(false)

        val activeNetwork = runCatching { cm?.activeNetwork }.getOrNull()
        val capabilities = runCatching {
            activeNetwork?.let { cm?.getNetworkCapabilities(it) }
        }.getOrNull()
        val linkProperties = runCatching {
            activeNetwork?.let { cm?.getLinkProperties(it) }
        }.getOrNull()

        val isConnected = activeNetwork != null && capabilities != null
        val isVpnActive = capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val hasInternetValidation = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val isCaptivePortal = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true

        val transportType = detectTransportType(capabilities, isConnected)
        val wifiInfo = extractBestWifiInfo(capabilities, wm)

        val ssid = WifiCalculations.cleanSsid(runCatching { wifiInfo?.ssid }.getOrNull())
        val bssid = WifiCalculations.cleanBssid(runCatching { wifiInfo?.bssid }.getOrNull())
        val frequencyMhz = runCatching { wifiInfo?.frequency }.getOrNull()?.takeIf { it > 0 }
        val band = WifiCalculations.frequencyToBand(frequencyMhz)
        val channel = WifiCalculations.frequencyToChannel(frequencyMhz)

        val rawRssi = runCatching { wifiInfo?.rssi }.getOrNull()?.takeIf { it > -127 && it <= 0 }
        val signalQuality = if (transportType == NetworkTransportType.WIFI) {
            WifiCalculations.classifySignalStrength(rawRssi)
        } else {
            WifiSignalQuality.DESCONOCIDA
        }
        val signalPercent = if (transportType == NetworkTransportType.WIFI) {
            WifiCalculations.rssiToPercent(rawRssi)
        } else {
            null
        }

        val linkSpeedMbps = runCatching { wifiInfo?.linkSpeed }.getOrNull()?.takeIf { it > 0 }
        val rxLinkSpeedMbps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { wifiInfo?.rxLinkSpeedMbps }.getOrNull()?.takeIf { it > 0 }
        } else {
            null
        }
        val txLinkSpeedMbps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { wifiInfo?.txLinkSpeedMbps }.getOrNull()?.takeIf { it > 0 }
        } else {
            null
        }

        val wifiStandardLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { wifiInfo?.wifiStandard }
                .getOrNull()
                ?.let { WifiCalculations.mapWifiStandardLabel(it) }
        } else {
            null
        }

        val (scanStatus, visibleAps) = collectVisibleAps(
            wifiManager = wm,
            wifiEnabled = wifiEnabled,
            permissionStatus = permissionStatus,
            currentSsid = ssid,
            currentBssid = bssid,
            currentFreqMhz = frequencyMhz,
            currentBand = band,
            currentChannel = channel,
            currentRssi = rawRssi,
            isWifiConnected = transportType == NetworkTransportType.WIFI
        )

        val securityType = if (transportType == NetworkTransportType.WIFI) {
            detectWifiSecurityType(wifiInfo, wm, ssid, bssid, permissionStatus)
        } else {
            WifiSecurityType.UNKNOWN
        }

        val (localIpv4, localIpv6) = extractLocalIps(linkProperties)
        val gatewayIp = extractGatewayIp(linkProperties)
        val dnsServers = extractDnsServers(linkProperties)

        val effectiveBand = when {
            band != WifiBand.UNKNOWN -> band
            visibleAps.any { it.band == WifiBand.BAND_2_4_GHZ } -> WifiBand.BAND_2_4_GHZ
            visibleAps.any { it.band == WifiBand.BAND_5_GHZ } -> WifiBand.BAND_5_GHZ
            visibleAps.any { it.band == WifiBand.BAND_6_GHZ } -> WifiBand.BAND_6_GHZ
            else -> WifiBand.BAND_2_4_GHZ
        }

        val channelCongestion = WifiCalculations.analyzeChannelCongestion(
            aps = visibleAps,
            currentBand = band,
            currentChannel = channel
        )
        val channelRecommendation = WifiCalculations.recommendChannel(
            aps = visibleAps,
            targetBand = effectiveBand,
            currentChannel = channel.takeIf { band == effectiveBand }
        )

        val evaluation = WifiCalculations.evaluateNetworkSecurity(
            isConnected = isConnected,
            transportType = transportType,
            isCaptivePortal = isCaptivePortal,
            hasInternetValidation = hasInternetValidation,
            isVpnActive = isVpnActive,
            securityType = securityType,
            signalQuality = signalQuality,
            rssiDbm = rawRssi,
            dnsServers = dnsServers,
            band = band,
            permissionStatus = permissionStatus
        )

        WifiNetworkAuditResult(
            isConnected = isConnected,
            wifiEnabled = wifiEnabled,
            transportType = transportType,
            hasInternetValidation = hasInternetValidation,
            isCaptivePortal = isCaptivePortal,
            isVpnActive = isVpnActive,
            ssid = ssid,
            bssid = bssid,
            frequencyMhz = frequencyMhz,
            band = band,
            channel = channel,
            rssiDbm = rawRssi,
            signalPercent = signalPercent,
            signalQuality = signalQuality,
            linkSpeedMbps = linkSpeedMbps,
            rxLinkSpeedMbps = rxLinkSpeedMbps,
            txLinkSpeedMbps = txLinkSpeedMbps,
            wifiStandardLabel = wifiStandardLabel,
            localIpv4 = localIpv4,
            localIpv6 = localIpv6,
            gatewayIp = gatewayIp,
            dnsServers = dnsServers,
            securityType = securityType,
            permissionStatus = permissionStatus,
            wifiScanStatus = scanStatus,
            visibleAps = visibleAps,
            channelCongestion = channelCongestion,
            channelRecommendation = channelRecommendation,
            riskScore = evaluation.riskScore,
            riskLevel = evaluation.riskLevel,
            findings = evaluation.findings,
            recommendations = evaluation.recommendations
        )
    }

    @Suppress("DEPRECATION")
    private fun collectVisibleAps(
        wifiManager: WifiManager?,
        wifiEnabled: Boolean,
        permissionStatus: WifiPermissionStatus,
        currentSsid: String?,
        currentBssid: String?,
        currentFreqMhz: Int?,
        currentBand: WifiBand,
        currentChannel: Int?,
        currentRssi: Int?,
        isWifiConnected: Boolean
    ): Pair<WifiScanStatus, List<VisibleWifiAp>> {
        if (!wifiEnabled) {
            return WifiScanStatus.WIFI_DISABLED to emptyList()
        }
        if (!permissionStatus.hasAnyLocationPermission) {
            val currentOnly = buildCurrentApEntry(
                isWifiConnected, currentSsid, currentBssid, currentFreqMhz, currentBand, currentChannel, currentRssi
            )
            return WifiScanStatus.MISSING_PERMISSION to listOfNotNull(currentOnly)
        }
        if (!permissionStatus.isLocationServiceEnabled) {
            val currentOnly = buildCurrentApEntry(
                isWifiConnected, currentSsid, currentBssid, currentFreqMhz, currentBand, currentChannel, currentRssi
            )
            return WifiScanStatus.LOCATION_DISABLED to listOfNotNull(currentOnly)
        }

        // Mejor esfuerzo para refrescar caché local; Android 9+ aplica límite de frecuencia (throttling)
        runCatching { wifiManager?.startScan() }

        val rawResults = runCatching { wifiManager?.scanResults.orEmpty() }.getOrDefault(emptyList())
        val mapped = LinkedHashMap<String, VisibleWifiAp>()

        rawResults.forEach { sr ->
            val apBand = WifiCalculations.frequencyToBand(sr.frequency)
            val apChannel = WifiCalculations.frequencyToChannel(sr.frequency)
            if (apBand != WifiBand.UNKNOWN && apChannel != null) {
                val cleanApBssid = WifiCalculations.cleanBssid(sr.BSSID)
                val cleanApSsid = sr.SSID?.takeIf { it.isNotBlank() }
                val isCurrent = isWifiConnected && (
                    (!currentBssid.isNullOrBlank() && cleanApBssid.equals(currentBssid, ignoreCase = true)) ||
                        (!currentSsid.isNullOrBlank() && cleanApSsid == currentSsid && apChannel == currentChannel && apBand == currentBand)
                    )
                val key = cleanApBssid?.lowercase() ?: "${apBand.name}:$apChannel:${cleanApSsid ?: sr.hashCode()}"
                val existing = mapped[key]
                val candidate = VisibleWifiAp(
                    ssid = cleanApSsid,
                    bssid = cleanApBssid,
                    frequencyMhz = sr.frequency,
                    band = apBand,
                    channel = apChannel,
                    rssiDbm = sr.level,
                    isCurrentConnection = isCurrent
                )
                if (existing == null || candidate.rssiDbm > existing.rssiDbm || candidate.isCurrentConnection) {
                    mapped[key] = candidate
                }
            }
        }

        if (mapped.values.none { it.isCurrentConnection }) {
            buildCurrentApEntry(
                isWifiConnected, currentSsid, currentBssid, currentFreqMhz, currentBand, currentChannel, currentRssi
            )?.let { currentAp ->
                val key = currentAp.bssid?.lowercase() ?: "current_${currentAp.band.name}_${currentAp.channel}"
                mapped[key] = currentAp
            }
        }

        val status = if (rawResults.isEmpty()) WifiScanStatus.EMPTY_OR_THROTTLED else WifiScanStatus.SUCCESS
        return status to mapped.values.toList()
    }

    private fun buildCurrentApEntry(
        isWifiConnected: Boolean,
        ssid: String?,
        bssid: String?,
        freqMhz: Int?,
        band: WifiBand,
        channel: Int?,
        rssi: Int?
    ): VisibleWifiAp? {
        if (!isWifiConnected || freqMhz == null || channel == null || band == WifiBand.UNKNOWN) {
            return null
        }
        return VisibleWifiAp(
            ssid = ssid,
            bssid = bssid,
            frequencyMhz = freqMhz,
            band = band,
            channel = channel,
            rssiDbm = rssi ?: -65,
            isCurrentConnection = true
        )
    }

    private fun readPermissionStatus(locationManager: LocationManager?): WifiPermissionStatus {
        val fine = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val coarse = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_COARSE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val locationEnabled = locationManager?.let {
            runCatching { LocationManagerCompat.isLocationEnabled(it) }.getOrDefault(false)
        } ?: false

        return WifiPermissionStatus(
            hasFineLocation = fine,
            hasCoarseLocation = coarse,
            isLocationServiceEnabled = locationEnabled
        )
    }

    private fun detectTransportType(
        capabilities: NetworkCapabilities?,
        isConnected: Boolean
    ): NetworkTransportType {
        if (!isConnected || capabilities == null) return NetworkTransportType.NONE
        return when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkTransportType.WIFI
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransportType.CELLULAR
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkTransportType.ETHERNET
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> NetworkTransportType.VPN
            else -> NetworkTransportType.OTHER
        }
    }

    @Suppress("DEPRECATION")
    private fun extractBestWifiInfo(
        capabilities: NetworkCapabilities?,
        wifiManager: WifiManager?
    ): WifiInfo? {
        val fromCapabilities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { capabilities?.transportInfo as? WifiInfo }.getOrNull()
        } else {
            null
        }
        val fromManager = runCatching { wifiManager?.connectionInfo }.getOrNull()

        val capHasSsid = WifiCalculations.cleanSsid(fromCapabilities?.ssid) != null
        val mgrHasSsid = WifiCalculations.cleanSsid(fromManager?.ssid) != null

        return when {
            capHasSsid -> fromCapabilities
            mgrHasSsid -> fromManager
            fromCapabilities != null -> fromCapabilities
            else -> fromManager
        }
    }

    @Suppress("DEPRECATION")
    private fun detectWifiSecurityType(
        wifiInfo: WifiInfo?,
        wifiManager: WifiManager?,
        ssid: String?,
        bssid: String?,
        permissionStatus: WifiPermissionStatus
    ): WifiSecurityType {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && wifiInfo != null) {
            val code = runCatching { wifiInfo.currentSecurityType }.getOrNull()
            if (code != null && code >= 0) {
                val mapped = WifiCalculations.mapSecurityTypeCode(code)
                if (mapped != WifiSecurityType.UNKNOWN) return mapped
            }
        }

        if (wifiManager != null && permissionStatus.canReadFullWifiDetails) {
            val scanMatch = runCatching {
                wifiManager.scanResults?.firstOrNull { sr ->
                    val bssidMatch = !bssid.isNullOrBlank() && sr.BSSID.equals(bssid, ignoreCase = true)
                    val srSsid = sr.SSID?.takeIf { it.isNotBlank() }
                    val ssidMatch = !ssid.isNullOrBlank() && srSsid == ssid
                    bssidMatch || ssidMatch
                }
            }.getOrNull()

            if (scanMatch != null) {
                val parsed = WifiCalculations.parseCapabilitiesString(scanMatch.capabilities)
                if (parsed != WifiSecurityType.UNKNOWN) return parsed
            }
        }

        return WifiSecurityType.UNKNOWN
    }

    private fun extractLocalIps(linkProperties: LinkProperties?): Pair<String?, String?> {
        val addresses = linkProperties?.linkAddresses.orEmpty().mapNotNull { it.address }
        val ipv4 = addresses.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }?.hostAddress
        val ipv6 = addresses.firstOrNull {
            it is Inet6Address && !it.isLoopbackAddress && !it.isLinkLocalAddress
        }?.hostAddress?.substringBefore('%')
            ?: addresses.firstOrNull {
                it is Inet6Address && !it.isLoopbackAddress
            }?.hostAddress?.substringBefore('%')
        return ipv4 to ipv6
    }

    private fun extractGatewayIp(linkProperties: LinkProperties?): String? {
        val routes = linkProperties?.routes.orEmpty()
        val defaultIpv4 = routes.firstOrNull {
            it.hasGateway() && it.destination.prefixLength == 0 && it.gateway is Inet4Address
        }?.gateway?.hostAddress
        if (defaultIpv4 != null) return defaultIpv4

        val defaultAny = routes.firstOrNull {
            it.hasGateway() && it.destination.prefixLength == 0
        }?.gateway?.hostAddress?.substringBefore('%')
        if (defaultAny != null) return defaultAny

        return routes.firstOrNull { it.hasGateway() }?.gateway?.hostAddress?.substringBefore('%')
    }

    private fun extractDnsServers(linkProperties: LinkProperties?): List<String> {
        return linkProperties?.dnsServers.orEmpty()
            .mapNotNull { it.hostAddress?.substringBefore('%') }
            .filter { it.isNotBlank() }
            .distinct()
    }

    suspend fun measureDnsLatency(profiles: List<DnsProfile>): List<DnsLatencyResult> = withContext(Dispatchers.IO) {
        coroutineScope {
            profiles.map { profile ->
                async { probeSingleDnsProfile(profile) }
            }.awaitAll()
        }
    }

    private fun probeSingleDnsProfile(profile: DnsProfile): DnsLatencyResult {
        val primaryIp = profile.primaryIp.trim()
        val secondaryIp = profile.secondaryIp.trim()
        val hostname = profile.privateDnsHostname.trim()
        val candidatesIp = listOf(primaryIp, secondaryIp).filter { WifiCalculations.isValidIpAddress(it) }

        for (ip in candidatesIp) {
            val udpMs = measureUdpDnsQueryMs(ip)
            if (udpMs != null) {
                return DnsLatencyResult(
                    profileId = profile.id,
                    profileName = profile.name,
                    targetTested = "$ip:53",
                    isReachable = true,
                    latencyMs = udpMs,
                    methodLabel = "UDP DNS"
                )
            }
            val tcpDotMs = measureTcpConnectMs(ip, 853)
            if (tcpDotMs != null) {
                return DnsLatencyResult(
                    profileId = profile.id,
                    profileName = profile.name,
                    targetTested = "$ip:853",
                    isReachable = true,
                    latencyMs = tcpDotMs,
                    methodLabel = "TCP DoT"
                )
            }
            val tcpDnsMs = measureTcpConnectMs(ip, 53)
            if (tcpDnsMs != null) {
                return DnsLatencyResult(
                    profileId = profile.id,
                    profileName = profile.name,
                    targetTested = "$ip:53",
                    isReachable = true,
                    latencyMs = tcpDnsMs,
                    methodLabel = "TCP DNS"
                )
            }
        }

        if (WifiCalculations.isValidDnsHostname(hostname)) {
            val hostMs = measureTcpConnectMs(hostname, 853)
            if (hostMs != null) {
                return DnsLatencyResult(
                    profileId = profile.id,
                    profileName = profile.name,
                    targetTested = "$hostname:853",
                    isReachable = true,
                    latencyMs = hostMs,
                    methodLabel = "DoT Hostname"
                )
            }
        }

        val targetDesc = primaryIp.ifBlank { hostname.ifBlank { "Sin destino" } }
        return DnsLatencyResult(
            profileId = profile.id,
            profileName = profile.name,
            targetTested = targetDesc,
            isReachable = false,
            latencyMs = null,
            methodLabel = "Sin respuesta",
            errorMessage = "Sin respuesta o bloqueado por la red actual"
        )
    }

    private fun measureUdpDnsQueryMs(ip: String): Long? {
        return runCatching {
            val queryBytes = WifiCalculations.buildMinimalDnsQueryPacket("example.com")
            val address = InetAddress.getByName(ip)
            DatagramSocket().use { socket ->
                socket.soTimeout = 1600
                val sendPacket = DatagramPacket(queryBytes, queryBytes.size, address, 53)
                val recvBuf = ByteArray(512)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                val startNs = System.nanoTime()
                socket.send(sendPacket)
                socket.receive(recvPacket)
                val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                if (recvPacket.length >= 12) elapsedMs else null
            }
        }.getOrNull()
    }

    private fun measureTcpConnectMs(hostOrIp: String, port: Int): Long? {
        return runCatching {
            Socket().use { socket ->
                val startNs = System.nanoTime()
                socket.connect(InetSocketAddress(hostOrIp, port), 1600)
                ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            }
        }.getOrNull()
    }
}
