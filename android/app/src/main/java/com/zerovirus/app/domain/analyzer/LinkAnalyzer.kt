package com.zerovirus.app.domain.analyzer

import com.zerovirus.app.domain.model.LinkAnalysisResult
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SecurityFinding
import java.net.URI
import java.util.Locale

object LinkAnalyzer {

    private val urlShorteners = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
        "t.ly", "s.id", "v.gd", "clck.ru", "u.to", "qr.ae", "bitly.com",
        "short.io", "lnk.to", "soo.gd", "mcaf.ee", "x.co"
    )

    private val riskyTlds = setOf(
        "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
        "icu", "loan", "buzz", "work", "cam", "rest", "cfd", "monster", "quest",
        "sbs", "vip", "fit", "hair"
    )

    private data class BrandRule(
        val keyword: String,
        val officialDomains: Set<String>
    )

    private val protectedBrands = listOf(
        BrandRule("mercadopago", setOf("mercadopago.com", "mercadopago.com.ar", "mercadopago.com.mx", "mercadopago.com.br")),
        BrandRule("mercadolibre", setOf("mercadolibre.com", "mercadolibre.com.ar", "mercadolibre.com.mx", "mercadolivre.com.br")),
        BrandRule("galicia", setOf("bancogalicia.com", "galicia.ar", "bancogalicia.com.ar")),
        BrandRule("santander", setOf("santander.com.ar", "santander.com", "santander.es")),
        BrandRule("bbva", setOf("bbva.com.ar", "bbva.com", "bbva.es")),
        BrandRule("banconacion", setOf("bna.com.ar")),
        BrandRule("bna", setOf("bna.com.ar")),
        BrandRule("macro", setOf("macro.com.ar")),
        BrandRule("uala", setOf("uala.com.ar", "uala.com.mx")),
        BrandRule("brubank", setOf("brubank.com")),
        BrandRule("naranjax", setOf("naranjax.com", "naranja.com")),
        BrandRule("afip", setOf("afip.gob.ar", "arca.gob.ar")),
        BrandRule("arca", setOf("arca.gob.ar", "afip.gob.ar")),
        BrandRule("anses", setOf("anses.gob.ar")),
        BrandRule("correoargentino", setOf("correoargentino.com.ar")),
        BrandRule("andreani", setOf("andreani.com")),
        BrandRule("whatsapp", setOf("whatsapp.com", "wa.me")),
        BrandRule("instagram", setOf("instagram.com")),
        BrandRule("facebook", setOf("facebook.com", "fb.com")),
        BrandRule("google", setOf("google.com", "google.com.ar", "accounts.google.com")),
        BrandRule("microsoft", setOf("microsoft.com", "live.com", "office.com", "outlook.com")),
        BrandRule("apple", setOf("apple.com", "icloud.com")),
        BrandRule("netflix", setOf("netflix.com")),
        BrandRule("paypal", setOf("paypal.com")),
        BrandRule("amazon", setOf("amazon.com", "amazon.es")),
        BrandRule("binance", setOf("binance.com")),
        BrandRule("metamask", setOf("metamask.io"))
    )

    private val phishingTokens = listOf(
        "login", "signin", "verify", "verifica", "verificacion", "actualizar", "actualiza",
        "bloqueada", "suspendida", "desbloquear", "clave", "password", "contrasena",
        "pin", "cvv", "cbu", "alias", "token", "seed", "recovery", "wallet", "kyc", "otp",
        "premio", "ganaste", "reclamar", "bono", "subsidio", "factura", "multa", "embargo",
        "soporte", "seguridad", "reembolso", "confirmar"
    )

    private val redirectParams = listOf(
        "redirect=", "next=", "url=", "return_to=", "dest=", "target=", "continue=", "goto="
    )

    private val executableExtensions = listOf(".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".ps1")

    private val twoPartPublicSuffixes = setOf(
        "com.ar", "gob.ar", "gov.ar", "net.ar", "org.ar", "edu.ar", "tur.ar", "mil.ar",
        "com.br", "org.br", "gov.br", "net.br",
        "com.mx", "gob.mx", "org.mx",
        "com.co", "gov.co", "com.pe", "gob.pe", "com.cl", "gob.cl", "com.uy", "gub.uy",
        "com.es", "gob.es", "org.es",
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "co.jp", "co.za"
    )

    private val urlRegex = Regex("""(?i)\b(?:https?://|www\.)[^\s<>"'\)\]]+""")

    fun extractFirstUrl(text: String): String {
        val trimmed = text.trim()
        val match = urlRegex.find(trimmed)
        return (match?.value ?: trimmed).trimEnd('.', ',', ';', ')', ']', '!', '?')
    }

    fun analyze(rawInput: String): LinkAnalysisResult {
        val extracted = extractFirstUrl(rawInput)
        val findings = mutableListOf<SecurityFinding>()
        var score = 0

        if (extracted.isBlank()) {
            return LinkAnalysisResult(
                rawInput = rawInput,
                normalizedUrl = "",
                scheme = "",
                host = "",
                riskScore = 0,
                riskLevel = RiskLevel.PRECAUCION,
                findings = listOf(
                    SecurityFinding(
                        title = "Enlace vacío",
                        detail = "No se detectó una dirección URL válida en el texto ingresado.",
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Pegá un enlace completo (por ejemplo, https://ejemplo.com)."
                    )
                )
            )
        }

        val lowerRaw = extracted.lowercase(Locale.ROOT)
        var missingScheme = false
        val normalizedForUri = when {
            lowerRaw.startsWith("http://") || lowerRaw.startsWith("https://") -> extracted
            lowerRaw.startsWith("javascript:") || lowerRaw.startsWith("data:") ||
                lowerRaw.startsWith("file:") || lowerRaw.startsWith("intent:") -> extracted
            else -> {
                missingScheme = true
                "http://$extracted"
            }
        }

        val parsedUri = runCatching { URI(normalizedForUri) }.getOrNull()
        val scheme = parsedUri?.scheme?.lowercase(Locale.ROOT) ?: if (missingScheme) "desconocido" else ""
        val rawAuthority = parsedUri?.rawAuthority ?: ""
        val host = extractHost(parsedUri, normalizedForUri).lowercase(Locale.ROOT)
        val port = parsedUri?.port ?: -1
        val path = (parsedUri?.rawPath ?: "").lowercase(Locale.ROOT)
        val query = (parsedUri?.rawQuery ?: "").lowercase(Locale.ROOT)

        // 1. Esquema de transporte
        when (scheme) {
            "javascript", "data", "file", "intent" -> {
                score += 70
                findings += SecurityFinding(
                    title = "Esquema peligroso ($scheme:)",
                    detail = "Este tipo de enlace puede ejecutar código local, abrir componentes internos o eludir controles del navegador.",
                    severity = RiskLevel.PELIGROSO,
                    recommendation = "No abras este enlace bajo ninguna circunstancia."
                )
            }
            "http" -> {
                if (missingScheme) {
                    score += 10
                    findings += SecurityFinding(
                        title = "Esquema omitido",
                        detail = "El enlace no especificaba http:// ni https://, por lo que no se puede garantizar cifrado.",
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Verificá que el sitio oficial utilice HTTPS."
                    )
                } else {
                    score += 20
                    findings += SecurityFinding(
                        title = "Conexión sin cifrado (HTTP)",
                        detail = "El enlace usa HTTP plano en lugar de HTTPS. Los datos enviados pueden ser interceptados.",
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Nunca ingreses contraseñas ni datos bancarios en sitios HTTP."
                    )
                }
            }
            "https" -> {
                findings += SecurityFinding(
                    title = "Transporte cifrado (HTTPS)",
                    detail = "El enlace declara HTTPS (el tráfico viaja cifrado, aunque un sitio falso también puede tener certificado SSL).",
                    severity = RiskLevel.SEGURO
                )
            }
            else -> {
                score += 25
                findings += SecurityFinding(
                    title = "Esquema inusual ($scheme)",
                    detail = "El enlace utiliza un protocolo distinto a HTTPS estándar.",
                    severity = RiskLevel.PRECAUCION
                )
            }
        }

        // 2. Truco de credenciales / @ en autoridad (https://banco.com@malicioso.xyz)
        if (rawAuthority.contains("@") || parsedUri?.rawUserInfo != null) {
            score += 45
            findings += SecurityFinding(
                title = "Ofuscación de dominio con '@'",
                detail = "La URL incluye credenciales o '@' antes del servidor real ($host). Los atacantes lo usan para ocultar el destino verdadero.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "No abras enlaces con '@' en la dirección web."
            )
        }

        // 3. IP directa u ofuscada en lugar de dominio
        if (host.isNotBlank() && isIpAddressOrObfuscatedIp(host)) {
            score += 45
            findings += SecurityFinding(
                title = "Dirección IP directa en lugar de dominio",
                detail = "El host '$host' apunta a una IP directa o codificada en lugar de un dominio legítimo registrado.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Los servicios legítimos usan dominios oficiales, nunca IPs directas."
            )
        }

        // 4. Acortadores de enlaces
        val baseHost = host.removePrefix("www.")
        if (urlShorteners.any { baseHost == it || baseHost.endsWith(".$it") }) {
            score += 25
            findings += SecurityFinding(
                title = "Enlace acortado ($baseHost)",
                detail = "Oculta la dirección real de destino hasta que se abre en el navegador.",
                severity = RiskLevel.PRECAUCION,
                recommendation = "Desconfiá de enlaces acortados enviados por mensajes no solicitados."
            )
        }

        // 5. Punycode (xn--) y homóglifos Unicode
        if (host.contains("xn--") || extracted.lowercase(Locale.ROOT).contains("xn--")) {
            score += 40
            findings += SecurityFinding(
                title = "Dominio Punycode detectado (xn--)",
                detail = "Contiene codificación internacional que suele usarse en ataques homógrafos para imitar letras latinas.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Verificá cada carácter del dominio antes de confiar."
            )
        }

        val nonAsciiInHost = host.any { it.code > 127 }
        if (nonAsciiInHost) {
            val hasLatin = host.any { it in 'a'..'z' }
            val hasCyrillicOrGreek = host.any {
                it.code in 0x0400..0x04FF || it.code in 0x0370..0x03FF
            }
            if (hasCyrillicOrGreek || hasLatin) {
                score += 45
                findings += SecurityFinding(
                    title = "Caracteres sospechosos / Homóglifos en el dominio",
                    detail = "El dominio mezcla caracteres no ASCII o alfabetos distintos para simular una marca conocida.",
                    severity = RiskLevel.PELIGROSO,
                    recommendation = "Posible ataque homógrafo de phishing. Evitá abrirlo."
                )
            }
        }

        // 6. Subdominios engañosos / Suplantación de marca
        if (host.isNotBlank()) {
            val matchedBrand = protectedBrands.firstOrNull { rule ->
                val containsKeyword = if (rule.keyword.length <= 5) {
                    Regex("""\b${Regex.escape(rule.keyword)}\b""").containsMatchIn(host)
                } else {
                    host.contains(rule.keyword)
                }
                val isOfficial = rule.officialDomains.any { official ->
                    baseHost == official || baseHost.endsWith(".$official")
                }
                containsKeyword && !isOfficial
            }
            if (matchedBrand != null) {
                score += 48
                findings += SecurityFinding(
                    title = "Posible suplantación de marca (${matchedBrand.keyword})",
                    detail = "El dominio '$host' menciona '${matchedBrand.keyword}' pero no pertenece a los dominios oficiales (${matchedBrand.officialDomains.joinToString(", ")}).",
                    severity = RiskLevel.PELIGROSO,
                    recommendation = "Ingresá manualmente desde la app oficial o escribiendo la dirección real."
                )
            }

            // Subdominios excesivos (ignorando 'www.' y sufijos públicos de dos niveles como .com.ar)
            val labels = baseHost.split('.').filter { it.isNotBlank() }
            val hasTwoPartSuffix = labels.size >= 3 &&
                "${labels[labels.size - 2]}.${labels.last()}" in twoPartPublicSuffixes
            val registrableLabelCount = if (hasTwoPartSuffix) 3 else 2
            val extraSubdomainCount = (labels.size - registrableLabelCount).coerceAtLeast(0)
            if (extraSubdomainCount >= 2) {
                score += 18
                findings += SecurityFinding(
                    title = "Subdominios encadenados ($extraSubdomainCount niveles extra)",
                    detail = "Múltiples subdominios ($host) pueden usarse para empujar el dominio real fuera de la vista en pantallas móviles.",
                    severity = RiskLevel.PRECAUCION
                )
            }
            val hyphenCount = host.count { it == '-' }
            if (hyphenCount >= 3) {
                score += 15
                findings += SecurityFinding(
                    title = "Uso excesivo de guiones en el dominio",
                    detail = "El host contiene $hyphenCount guiones, un patrón común en dominios descartables de phishing.",
                    severity = RiskLevel.PRECAUCION
                )
            }

            // TLD de alto riesgo
            val tld = labels.lastOrNull().orEmpty()
            if (tld in riskyTlds) {
                score += 22
                findings += SecurityFinding(
                    title = "Extensión de dominio de alto abuso (.$tld)",
                    detail = "El TLD '.$tld' presenta alta incidencia de campañas temporales de phishing y estafas.",
                    severity = RiskLevel.PRECAUCION
                )
            }
        } else if (scheme == "http" || scheme == "https") {
            score += 35
            findings += SecurityFinding(
                title = "No se pudo identificar el dominio",
                detail = "La estructura de la URL es malformada o ambigua.",
                severity = RiskLevel.PELIGROSO
            )
        }

        // 7. Puerto no estándar
        if (port != -1 && port != 80 && port != 443) {
            score += 20
            findings += SecurityFinding(
                title = "Puerto de red no estándar (:$port)",
                detail = "Los sitios web legítimos operan en los puertos 80 o 443. Puertos alternativos suelen alojar paneles de C2 o servidores temporales.",
                severity = RiskLevel.PRECAUCION
            )
        }

        // 8. Palabras clave de phishing y redirecciones abiertas en ruta/parámetros
        val pathAndQuery = "$path?$query"
        val foundTokens = phishingTokens.filter { token ->
            val pattern = Regex("""\b${Regex.escape(token)}\b""")
            pattern.containsMatchIn(pathAndQuery) || pattern.containsMatchIn(host)
        }.distinct()

        if (foundTokens.isNotEmpty()) {
            val weight = if (foundTokens.size >= 2) 25 else 14
            score += weight
            findings += SecurityFinding(
                title = "Términos típicos de phishing detectados",
                detail = "Se hallaron palabras de urgencia o captura de datos: ${foundTokens.take(5).joinToString(", ")}.",
                severity = if (foundTokens.size >= 2) RiskLevel.PELIGROSO else RiskLevel.PRECAUCION,
                recommendation = "Verificá la autenticidad del remitente antes de completar formularios."
            )
        }

        val foundRedirect = redirectParams.firstOrNull { query.contains(it) }
        if (foundRedirect != null) {
            score += 18
            findings += SecurityFinding(
                title = "Parámetro de redirección ($foundRedirect)",
                detail = "La URL puede redirigir automáticamente hacia otro sitio externo tras el primer clic.",
                severity = RiskLevel.PRECAUCION
            )
        }

        // 9. Descarga directa de ejecutables o APKs
        val execExt = executableExtensions.firstOrNull { path.endsWith(it) || query.contains(it) }
        if (execExt != null) {
            score += 35
            findings += SecurityFinding(
                title = "Enlace directo a archivo ejecutable ($execExt)",
                detail = "El enlace apunta directamente a un paquete instalable o ejecutable.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Si descargás el archivo, escanealo primero con el módulo de Archivos/APKs de 0Virus."
            )
        }

        // Control de espacio o caracteres de control
        if (extracted.any { it.isWhitespace() || it.code < 32 }) {
            score += 20
            findings += SecurityFinding(
                title = "Caracteres ocultos o espacios en la URL",
                detail = "Contiene caracteres no estándar que pueden alterar la interpretación de la dirección.",
                severity = RiskLevel.PRECAUCION
            )
        }

        val clampedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            clampedScore >= 45 || findings.any { it.severity == RiskLevel.PELIGROSO } -> RiskLevel.PELIGROSO
            clampedScore >= 18 || findings.any { it.severity == RiskLevel.PRECAUCION } -> RiskLevel.PRECAUCION
            else -> RiskLevel.SEGURO
        }

        if (findings.none { it.severity != RiskLevel.SEGURO }) {
            findings += SecurityFinding(
                title = "Sin indicadores heurísticos maliciosos",
                detail = "No se detectaron IPs directas, acortadores, punycode, suplantación de marcas ni parámetros de phishing conocidos.",
                severity = RiskLevel.SEGURO,
                recommendation = "Mantené precaución habitual si el mensaje provino de un remitente desconocido."
            )
        }

        return LinkAnalysisResult(
            rawInput = rawInput,
            normalizedUrl = normalizedForUri,
            scheme = scheme,
            host = host.ifBlank { "(sin host)" },
            riskScore = clampedScore,
            riskLevel = riskLevel,
            findings = findings
        )
    }

    private fun extractHost(uri: URI?, fallbackUrl: String): String {
        val fromUri = uri?.host
        if (!fromUri.isNullOrBlank()) return fromUri.trim('[', ']')
        val authority = uri?.rawAuthority
        if (!authority.isNullOrBlank()) {
            val afterAt = authority.substringAfterLast('@')
            if (afterAt.startsWith("[")) {
                return afterAt.substringAfter('[').substringBefore(']')
            }
            return afterAt.substringBefore(':')
        }
        val withoutScheme = fallbackUrl.substringAfter("://")
        return withoutScheme.substringBefore('/').substringBefore('?').substringAfterLast('@').substringBefore(':')
    }

    private fun isIpAddressOrObfuscatedIp(host: String): Boolean {
        val ipv4 = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
        if (ipv4.matches(host)) {
            val octets = host.split('.').mapNotNull { it.toIntOrNull() }
            if (octets.size == 4 && octets.all { it in 0..255 }) return true
        }
        // IPv6 literal
        if (host.contains(':') && host.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) {
            return true
        }
        // Hex/octal/integer obfuscated IP (ej. 0x7f000001 o 2130706433)
        if (host.startsWith("0x") || host.all { it.isDigit() }) {
            return true
        }
        val hexOctets = Regex("""^(0x[0-9a-f]+|0[0-7]+|\d+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$""")
        return hexOctets.matches(host)
    }
}
