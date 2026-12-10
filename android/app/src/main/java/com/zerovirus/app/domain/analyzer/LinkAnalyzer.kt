package com.zerovirus.app.domain.analyzer

import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.data.local.ThreatSignatureEntity
import com.zerovirus.app.domain.model.EngineVerdict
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

    fun analyze(
        rawInput: String,
        urlSignatures: List<ThreatSignatureEntity> = KnownThreatsRepository.defaultUrlSignatures()
    ): LinkAnalysisResult {
        val extracted = extractFirstUrl(rawInput)
        val findings = mutableListOf<SecurityFinding>()
        var score = 0

        if (extracted.isBlank()) {
            val emptyVerdicts = buildEmptyUrlVerdicts()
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
                ),
                engineVerdicts = emptyVerdicts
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

        // Flags por motor independiente
        var dangerousSchemeHit = false
        var cleartextHttpHit = false
        var missingOrOddSchemeHit = false

        // 1. Esquema de transporte
        when (scheme) {
            "javascript", "data", "file", "intent" -> {
                dangerousSchemeHit = true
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
                    missingOrOddSchemeHit = true
                    score += 10
                    findings += SecurityFinding(
                        title = "Esquema omitido",
                        detail = "El enlace no especificaba http:// ni https://, por lo que no se puede garantizar cifrado.",
                        severity = RiskLevel.PRECAUCION,
                        recommendation = "Verificá que el sitio oficial utilice HTTPS."
                    )
                } else {
                    cleartextHttpHit = true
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
                missingOrOddSchemeHit = true
                score += 25
                findings += SecurityFinding(
                    title = "Esquema inusual ($scheme)",
                    detail = "El enlace utiliza un protocolo distinto a HTTPS estándar.",
                    severity = RiskLevel.PRECAUCION
                )
            }
        }

        // 2. Truco de credenciales / @ en autoridad
        val fallbackAuthority = normalizedForUri.substringAfter("://", "").substringBefore('/').substringBefore('?')
        val hasCredentialUserinfo = rawAuthority.contains("@") ||
            parsedUri?.rawUserInfo != null ||
            fallbackAuthority.contains("@")
        if (hasCredentialUserinfo) {
            score += 45
            findings += SecurityFinding(
                title = "Ofuscación de dominio con '@'",
                detail = "La URL incluye credenciales o '@' antes del servidor real ($host). Los atacantes lo usan para ocultar el destino verdadero.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "No abras enlaces con '@' en la dirección web."
            )
        }

        // 3. IP directa u ofuscada en lugar de dominio
        val hasDirectIp = host.isNotBlank() && isIpAddressOrObfuscatedIp(host)
        if (hasDirectIp) {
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
        val isShortener = urlShorteners.any { baseHost == it || baseHost.endsWith(".$it") }
        if (isShortener) {
            score += 25
            findings += SecurityFinding(
                title = "Enlace acortado ($baseHost)",
                detail = "Oculta la dirección real de destino hasta que se abre en el navegador.",
                severity = RiskLevel.PRECAUCION,
                recommendation = "Desconfiá de enlaces acortados enviados por mensajes no solicitados."
            )
        }

        // 5. Punycode (xn--) y homóglifos Unicode
        val hasPunycode = host.contains("xn--") || extracted.lowercase(Locale.ROOT).contains("xn--")
        if (hasPunycode) {
            score += 40
            findings += SecurityFinding(
                title = "Dominio Punycode detectado (xn--)",
                detail = "Contiene codificación internacional que suele usarse en ataques homógrafos para imitar letras latinas.",
                severity = RiskLevel.PELIGROSO,
                recommendation = "Verificá cada carácter del dominio antes de confiar."
            )
        }

        val nonAsciiInHost = host.any { it.code > 127 }
        var hasHomoglyph = false
        if (nonAsciiInHost) {
            val hasLatin = host.any { it in 'a'..'z' }
            val hasCyrillicOrGreek = host.any {
                it.code in 0x0400..0x04FF || it.code in 0x0370..0x03FF
            }
            if (hasCyrillicOrGreek || hasLatin) {
                hasHomoglyph = true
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
        var matchedBrandName: String? = null
        var extraSubdomainCount = 0
        var hyphenCount = 0
        var detectedRiskyTld: String? = null
        var missingHostHit = false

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
                matchedBrandName = matchedBrand.keyword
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
            extraSubdomainCount = (labels.size - registrableLabelCount).coerceAtLeast(0)
            if (extraSubdomainCount >= 2) {
                score += 18
                findings += SecurityFinding(
                    title = "Subdominios encadenados ($extraSubdomainCount niveles extra)",
                    detail = "Múltiples subdominios ($host) pueden usarse para empujar el dominio real fuera de la vista en pantallas móviles.",
                    severity = RiskLevel.PRECAUCION
                )
            }

            hyphenCount = host.count { it == '-' }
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
                detectedRiskyTld = tld
                score += 22
                findings += SecurityFinding(
                    title = "Extensión de dominio de alto abuso (.$tld)",
                    detail = "El TLD '.$tld' presenta alta incidencia de campañas temporales de phishing y estafas.",
                    severity = RiskLevel.PRECAUCION
                )
            }
        } else if (scheme == "http" || scheme == "https") {
            missingHostHit = true
            score += 35
            findings += SecurityFinding(
                title = "No se pudo identificar el dominio",
                detail = "La estructura de la URL es malformada o ambigua.",
                severity = RiskLevel.PELIGROSO
            )
        }

        // 7. Puerto no estándar
        val hasNonStandardPort = port != -1 && port != 80 && port != 443
        if (hasNonStandardPort) {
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

        // 10. Control de espacio o caracteres de control
        val hasControlOrSpace = extracted.any { it.isWhitespace() || it.code < 32 }
        if (hasControlOrSpace) {
            score += 20
            findings += SecurityFinding(
                title = "Caracteres ocultos o espacios en la URL",
                detail = "Contiene caracteres no estándar que pueden alterar la interpretación de la dirección.",
                severity = RiskLevel.PRECAUCION
            )
        }

        // 11. Consulta a la base local ampliada de firmas URL en Room
        val matchedUrlSignature = KnownThreatsRepository.matchUrlPattern(normalizedForUri, urlSignatures)
        if (matchedUrlSignature != null) {
            score += 55
            findings += SecurityFinding(
                title = "Firma maliciosa local: ${matchedUrlSignature.familyName}",
                detail = "${matchedUrlSignature.category}. ${matchedUrlSignature.description}",
                severity = matchedUrlSignature.severityEnum(),
                recommendation = "Evitá abrir este enlace; coincide con la base local de patrones de riesgo."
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

        val phishingGuardHit = foundTokens.isNotEmpty() || matchedUrlSignature != null
        // Construir los 14 motores especializados independientes ordenados (detectados primero)
        val baseVerdicts = listOf(
            EngineVerdict(
                engineName = "URL-PhishingGuard",
                category = "Tokens y firmas locales de phishing",
                isDetected = phishingGuardHit,
                severity = when {
                    matchedUrlSignature != null -> matchedUrlSignature.severityEnum()
                    foundTokens.size >= 2 -> RiskLevel.PELIGROSO
                    foundTokens.isNotEmpty() -> RiskLevel.PRECAUCION
                    else -> RiskLevel.SEGURO
                },
                verdictLabel = when {
                    matchedUrlSignature != null -> matchedUrlSignature.familyName
                    foundTokens.size >= 2 -> "Phishing.Heur.MultiToken"
                    foundTokens.isNotEmpty() -> "Phishing.Heur.SuspiciousTokens"
                    else -> "Limpio"
                },
                detail = when {
                    matchedUrlSignature != null -> "Coincidencia con base local de firmas ('${matchedUrlSignature.pattern}'): ${matchedUrlSignature.description}"
                    foundTokens.isNotEmpty() -> "Detectó palabras típicas de captura de credenciales o urgencia: ${foundTokens.take(5).joinToString(", ")}."
                    else -> "No se detectaron palabras de ingeniería social ni patrones en la base local."
                }
            ),
            EngineVerdict(
                engineName = "SSL-TransportCheck",
                category = "Seguridad del protocolo de transporte",
                isDetected = dangerousSchemeHit || cleartextHttpHit,
                severity = when {
                    dangerousSchemeHit -> RiskLevel.PELIGROSO
                    cleartextHttpHit -> RiskLevel.PRECAUCION
                    else -> RiskLevel.SEGURO
                },
                verdictLabel = when {
                    dangerousSchemeHit -> "Exploit.Scheme.DangerousUri"
                    cleartextHttpHit -> "Protocol.Insecure.CleartextHTTP"
                    else -> "Limpio"
                },
                detail = when {
                    dangerousSchemeHit -> "Esquema riesgoso '$scheme:' capaz de invocar código local o intents."
                    cleartextHttpHit -> "Tráfico HTTP sin cifrado TLS; vulnerable a intercepción."
                    else -> "Transporte cifrado mediante HTTPS verificado en la URL."
                }
            ),
            EngineVerdict(
                engineName = "Punycode-Homograph",
                category = "Codificación IDN y homóglifos",
                isDetected = hasPunycode || hasHomoglyph,
                severity = if (hasPunycode || hasHomoglyph) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = when {
                    hasPunycode -> "Heuristic.Punycode.Spoof"
                    hasHomoglyph -> "Heuristic.Unicode.Homoglyph"
                    else -> "Limpio"
                },
                detail = when {
                    hasPunycode -> "El dominio usa prefijo internacional 'xn--' frecuente en suplantaciones visuales."
                    hasHomoglyph -> "Mezcla caracteres no ASCII o alfabetos distintos en el nombre de host."
                    else -> "Nombre de dominio ASCII estándar sin homóglifos detectados."
                }
            ),
            EngineVerdict(
                engineName = "Redirect-ShortenerScan",
                category = "Acortadores y redirecciones abiertas",
                isDetected = isShortener || foundRedirect != null,
                severity = if (isShortener || foundRedirect != null) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = when {
                    isShortener -> "Redirect.Shortener.Obfuscated"
                    foundRedirect != null -> "Redirect.Param.OpenRedirect"
                    else -> "Limpio"
                },
                detail = when {
                    isShortener -> "Dominio acortador ($baseHost) que oculta la URL final de destino."
                    foundRedirect != null -> "Incluye parámetro de salto externo '$foundRedirect'."
                    else -> "Sin acortadores ni parámetros de redirección abiertos."
                }
            ),
            EngineVerdict(
                engineName = "Domain-EntropyCheck",
                category = "Estructura de subdominios y guiones",
                isDetected = extraSubdomainCount >= 2 || hyphenCount >= 3,
                severity = if (extraSubdomainCount >= 2 || hyphenCount >= 3) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = when {
                    extraSubdomainCount >= 2 -> "Domain.Heur.ChainedSubdomains"
                    hyphenCount >= 3 -> "Domain.Heur.ExcessiveHyphens"
                    else -> "Limpio"
                },
                detail = when {
                    extraSubdomainCount >= 2 -> "Presenta $extraSubdomainCount subdominios adicionales sobre el dominio base."
                    hyphenCount >= 3 -> "El dominio contiene $hyphenCount guiones, habitual en infraestructura descartable."
                    else -> "Profundidad de dominio y formato de etiquetas normales."
                }
            ),
            EngineVerdict(
                engineName = "Brand-ImpersonationGuard",
                category = "Protección de marcas y banca",
                isDetected = matchedBrandName != null,
                severity = if (matchedBrandName != null) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (matchedBrandName != null) "Phishing.Brand.Impersonation" else "Limpio",
                detail = if (matchedBrandName != null) {
                    "El host invoca '$matchedBrandName' fuera de sus dominios oficiales registrados."
                } else {
                    "No se detectó suplantación de bancos, billeteras ni servicios protegidos."
                }
            ),
            EngineVerdict(
                engineName = "IP-DirectHostDetector",
                category = "Detección de hosts por IP directa",
                isDetected = hasDirectIp,
                severity = if (hasDirectIp) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasDirectIp) "Network.Host.DirectIPAddress" else "Limpio",
                detail = if (hasDirectIp) {
                    "Apunta a la dirección IP directa '$host' en vez de un dominio legible."
                } else {
                    "El destino utiliza un nombre de dominio estándar."
                }
            ),
            EngineVerdict(
                engineName = "Credential-UrlUserinfo",
                category = "Ofuscación mediante '@'",
                isDetected = hasCredentialUserinfo,
                severity = if (hasCredentialUserinfo) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (hasCredentialUserinfo) "Phishing.Heur.CredentialUrl" else "Limpio",
                detail = if (hasCredentialUserinfo) {
                    "Contiene '@' en la autoridad de la URL para disimular el host real ($host)."
                } else {
                    "Sin segmento userinfo ni trucos de '@' en la autoridad."
                }
            ),
            EngineVerdict(
                engineName = "Port-AnomalyScanner",
                category = "Puertos TCP no estándar",
                isDetected = hasNonStandardPort,
                severity = if (hasNonStandardPort) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (hasNonStandardPort) "Network.Port.NonStandard" else "Limpio",
                detail = if (hasNonStandardPort) {
                    "Usa el puerto :$port en lugar de los puertos web estándar 80/443."
                } else {
                    "Puerto de conexión estándar."
                }
            ),
            EngineVerdict(
                engineName = "Payload-ExtensionWatch",
                category = "Descarga directa de ejecutables",
                isDetected = execExt != null,
                severity = if (execExt != null) RiskLevel.PELIGROSO else RiskLevel.SEGURO,
                verdictLabel = if (execExt != null) "Dropper.URL.ExecutableDownload" else "Limpio",
                detail = if (execExt != null) {
                    "Apunta directamente a un archivo descargable de tipo '$execExt'."
                } else {
                    "No solicita descarga directa de binarios ni instaladores APK/EXE."
                }
            ),
            EngineVerdict(
                engineName = "Syntax-ControlCharScan",
                category = "Integridad sintáctica de la URL",
                isDetected = hasControlOrSpace || missingHostHit,
                severity = when {
                    missingHostHit -> RiskLevel.PELIGROSO
                    hasControlOrSpace -> RiskLevel.PRECAUCION
                    else -> RiskLevel.SEGURO
                },
                verdictLabel = when {
                    missingHostHit -> "Syntax.Url.UnresolvedHost"
                    hasControlOrSpace -> "Syntax.Heur.ControlChars"
                    else -> "Limpio"
                },
                detail = when {
                    missingHostHit -> "No se pudo extraer un host válido de la estructura ingresada."
                    hasControlOrSpace -> "Contiene espacios o caracteres de control invisibles."
                    else -> "Sintaxis y autoridad de URL bien formadas."
                }
            ),
            EngineVerdict(
                engineName = "TLD-AbuseReputation",
                category = "Reputación local de extensiones TLD",
                isDetected = detectedRiskyTld != null,
                severity = if (detectedRiskyTld != null) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (detectedRiskyTld != null) "Reputation.TLD.HighAbuse" else "Limpio",
                detail = if (detectedRiskyTld != null) {
                    "La extensión '.$detectedRiskyTld' registra alta frecuencia de dominios descartables de phishing."
                } else {
                    "Extensión TLD convencional sin alertas de abuso."
                }
            ),
            EngineVerdict(
                engineName = "Link-SchemeIntegrity",
                category = "Validación explícita de esquema",
                isDetected = missingOrOddSchemeHit,
                severity = if (missingOrOddSchemeHit) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (missingOrOddSchemeHit) "Protocol.Scheme.Unverified" else "Limpio",
                detail = if (missingOrOddSchemeHit) {
                    "El enlace omitió el protocolo o utiliza un esquema inusual ($scheme)."
                } else {
                    "Esquema explícito y reconocido ($scheme://)."
                }
            )
        )

        val priorDetections = baseVerdicts.count { it.isDetected }
        val behaviorHit = clampedScore >= 45 || priorDetections >= 2
        val behaviorVerdict = EngineVerdict(
            engineName = "Behavior-RiskScorer",
            category = "Correlación heurística compuesta",
            isDetected = behaviorHit,
            severity = when {
                clampedScore >= 45 -> RiskLevel.PELIGROSO
                behaviorHit -> RiskLevel.PRECAUCION
                else -> RiskLevel.SEGURO
            },
            verdictLabel = when {
                clampedScore >= 45 -> "Heuristic.URL.CorrelatedPhishing"
                behaviorHit -> "Heuristic.URL.MultiSignalAlert"
                else -> "Limpio"
            },
            detail = if (behaviorHit) {
                "Correlación positiva de $priorDetections señales independientes (puntaje acumulado $clampedScore/100)."
            } else {
                "Sin correlación de amenazas múltiples (puntaje $clampedScore/100)."
            }
        )

        val sortedVerdicts = (baseVerdicts + behaviorVerdict).sortedWith(
            compareByDescending<EngineVerdict> { it.isDetected }
                .thenByDescending { it.severity.weight }
                .thenBy { it.engineName }
        )

        return LinkAnalysisResult(
            rawInput = rawInput,
            normalizedUrl = normalizedForUri,
            scheme = scheme,
            host = host.ifBlank { "(sin host)" },
            riskScore = clampedScore,
            riskLevel = riskLevel,
            findings = findings,
            engineVerdicts = sortedVerdicts
        )
    }

    private fun buildEmptyUrlVerdicts(): List<EngineVerdict> {
        val engineNames = listOf(
            "URL-PhishingGuard" to "Tokens y señuelos de phishing",
            "SSL-TransportCheck" to "Seguridad del protocolo de transporte",
            "Punycode-Homograph" to "Codificación IDN y homóglifos",
            "Redirect-ShortenerScan" to "Acortadores y redirecciones abiertas",
            "Domain-EntropyCheck" to "Estructura de subdominios y guiones",
            "Brand-ImpersonationGuard" to "Protección de marcas y banca",
            "IP-DirectHostDetector" to "Detección de hosts por IP directa",
            "Credential-UrlUserinfo" to "Ofuscación mediante '@'",
            "Port-AnomalyScanner" to "Puertos TCP no estándar",
            "Payload-ExtensionWatch" to "Descarga directa de ejecutables",
            "Syntax-ControlCharScan" to "Integridad sintáctica de la URL",
            "TLD-AbuseReputation" to "Reputación local de extensiones TLD",
            "Link-SchemeIntegrity" to "Validación explícita de esquema",
            "Behavior-RiskScorer" to "Correlación heurística compuesta"
        )
        return engineNames.map { (name, category) ->
            val isSyntax = name == "Syntax-ControlCharScan"
            EngineVerdict(
                engineName = name,
                category = category,
                isDetected = isSyntax,
                severity = if (isSyntax) RiskLevel.PRECAUCION else RiskLevel.SEGURO,
                verdictLabel = if (isSyntax) "Syntax.Url.EmptyInput" else "Limpio",
                detail = if (isSyntax) "No se ingresó una URL válida." else "Sin datos evaluables."
            )
        }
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
        if (host.contains(':') && host.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) {
            return true
        }
        if (host.startsWith("0x") || host.all { it.isDigit() }) {
            return true
        }
        val hexOctets = Regex("""^(0x[0-9a-f]+|0[0-7]+|\d+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$""")
        return hexOctets.matches(host)
    }
}
