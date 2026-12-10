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
import com.zerovirus.app.domain.model.NetworkTransportType
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding
import com.zerovirus.app.domain.model.WifiBand
import com.zerovirus.app.domain.model.WifiNetworkAuditResult
import com.zerovirus.app.domain.model.WifiPermissionStatus
import com.zerovirus.app.domain.model.WifiSecurityType
import com.zerovirus.app.domain.model.WifiSignalQuality
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.Inet6Address

data class WifiAuditEvaluation(
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<SecurityFinding>,
    val recommendations: List<String>
)

object WifiCalculations {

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

    fun mapSecurityTypeCode(securityCode: Int): WifiSecurityType {
        // Valores de android.net.wifi.WifiInfo.SECURITY_TYPE_* (API 31+)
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

        val securityType = if (transportType == NetworkTransportType.WIFI) {
            detectWifiSecurityType(wifiInfo, wm, ssid, bssid, permissionStatus)
        } else {
            WifiSecurityType.UNKNOWN
        }

        val (localIpv4, localIpv6) = extractLocalIps(linkProperties)
        val gatewayIp = extractGatewayIp(linkProperties)
        val dnsServers = extractDnsServers(linkProperties)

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
            riskScore = evaluation.riskScore,
            riskLevel = evaluation.riskLevel,
            findings = evaluation.findings,
            recommendations = evaluation.recommendations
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
}
