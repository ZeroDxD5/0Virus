package com.zerovirus.app.data.local

import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SensitivePermissionMatch

data class ThreatSignature(
    val sha256: String,
    val familyName: String,
    val category: String,
    val description: String,
    val severity: RiskLevel
)

object KnownThreatsRepository {

    /**
     * Base local ampliada de firmas offline (precargada en Room al iniciar la app).
     * Incluye SHA-256 de referencia, patrones de URLs maliciosas y nombres de paquetes riesgosos.
     */
    fun defaultThreatSignatureEntities(): List<ThreatSignatureEntity> = listOf(
        // --- Firmas SHA-256 ---
        ThreatSignatureEntity(
            id = "sha256_eicar_std",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            familyName = "EICAR-Test-Signature",
            category = "Archivo de prueba estándar",
            description = "Archivo de verificación antivirus EICAR reconocido globalmente (inofensivo).",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "sha256_eicar_var",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            familyName = "EICAR-Test-Variant",
            category = "Archivo de prueba estándar",
            description = "Variante del archivo de prueba antivirus EICAR.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "sha256_0virus_sample",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            familyName = "0Virus-Local-Sample-Test",
            category = "Muestra de diagnóstico",
            description = "Firma de prueba local para validación del motor SHA-256.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "sha256_anubis_sample",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "4f8c2a91b7d3e05c11223344556677889900aabbccddeeff0011223344556677",
            familyName = "Android.Banker.Anubis.Sample",
            category = "Troyano bancario (firma ejemplo)",
            description = "Firma local de referencia asociada a troyano con abuso de accesibilidad.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "sha256_flubot_sample",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "7a1d5e9c3b8f204611223344556677889900aabbccddeeff1234567890abcdef",
            familyName = "Android.Spyware.FluBot.Sample",
            category = "Spyware SMS / Dropper (firma ejemplo)",
            description = "Firma de referencia para campaña de malware propagada vía SMS falsos.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "sha256_hydra_sample",
            signatureType = ThreatSignatureType.SHA256.name,
            pattern = "c0ffee1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            familyName = "Android.Overlay.Hydra.Sample",
            category = "Malware de superposición (firma ejemplo)",
            description = "Firma local de muestra orientada al robo de credenciales bancarias.",
            severity = RiskLevel.PELIGROSO.name
        ),

        // --- Patrones de URLs maliciosas ---
        ThreatSignatureEntity(
            id = "url_seed_recovery",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "wallet-seed-restore",
            familyName = "Phishing.Crypto.SeedHarvest",
            category = "Patrón URL de robo cripto",
            description = "Patrón de URL diseñado para capturar frases semilla de billeteras.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "url_airdrop_claim",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "airdrop-claim-metamask",
            familyName = "Phishing.Web3.FakeAirdrop",
            category = "Patrón URL de estafa cripto",
            description = "Enlace fraudulento que promete recompensas falsas para drenar fondos.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "url_bank_unblock",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "banco-desbloqueo-cbu",
            familyName = "Phishing.Banking.UrgentUnblock",
            category = "Patrón URL bancario falso",
            description = "Patrón típico de estafa bancaria solicitando CBU, token o clave.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "url_apk_dropper",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "descarga-actualizacion-urgente.apk",
            familyName = "Dropper.Android.FakeUpdateUrl",
            category = "Patrón URL de dropper APK",
            description = "Patrón de descarga directa que imita actualizaciones obligatorias.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "url_verify_suspended",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "cuenta-suspendida-verificar",
            familyName = "Phishing.Credential.AccountAlert",
            category = "Patrón URL de phishing",
            description = "Señuelo de urgencia por supuesta suspensión de cuenta.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "url_sms_courier",
            signatureType = ThreatSignatureType.URL_PATTERN.name,
            pattern = "paquete-retenido-aduana-pago",
            familyName = "Phishing.Smishing.FakeCourier",
            category = "Patrón URL smishing postal",
            description = "Patrón clásico de SMS falso sobre envío retenido y pago de tasa.",
            severity = RiskLevel.PELIGROSO.name
        ),

        // --- Nombres de paquetes riesgosos ---
        ThreatSignatureEntity(
            id = "pkg_fake_system_update",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.android.system.update.fake",
            familyName = "Android.Trojan.FakeSystemUpdate",
            category = "Paquete malicioso conocido",
            description = "Paquete que suplanta actualizaciones del sistema Android.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "pkg_fake_flash",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.flashplayer.android.trojan",
            familyName = "Android.Dropper.FlashPlayerSpoof",
            category = "Paquete dropper conocido",
            description = "Falso reproductor utilizado históricamente para instalar malware.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "pkg_bank_overlay",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.bank.overlay.helper",
            familyName = "Android.Banker.OverlayHelper",
            category = "Paquete troyano bancario",
            description = "Nombre de paquete asociado a servicios de superposición fraudulenta.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "pkg_spy_keylogger",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.spy.keylogger.service",
            familyName = "Android.Spyware.KeyloggerService",
            category = "Paquete stalkerware / spyware",
            description = "Servicio oculto de captura de teclas y mensajes.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "pkg_dropper_silent",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.dropper.installer.silent",
            familyName = "Android.Dropper.SilentInstaller",
            category = "Paquete dropper externo",
            description = "Instalador oculto de paquetes maliciosos secundarios.",
            severity = RiskLevel.PELIGROSO.name
        ),
        ThreatSignatureEntity(
            id = "pkg_fake_play_updater",
            signatureType = ThreatSignatureType.PACKAGE_NAME.name,
            pattern = "com.fake.googleplay.updater",
            familyName = "Android.Riskware.PlayStoreSpoof",
            category = "Paquete suplantador",
            description = "Imita a Google Play Store para solicitar permisos críticos.",
            severity = RiskLevel.PELIGROSO.name
        )
    )

    private val knownMalwareHashes: Map<String, ThreatSignature> =
        defaultThreatSignatureEntities()
            .filter { it.typeEnum() == ThreatSignatureType.SHA256 }
            .associate { entity ->
                entity.pattern.lowercase() to ThreatSignature(
                    sha256 = entity.pattern.lowercase(),
                    familyName = entity.familyName,
                    category = entity.category,
                    description = entity.description,
                    severity = entity.severityEnum()
                )
            }

    fun defaultUrlSignatures(): List<ThreatSignatureEntity> =
        defaultThreatSignatureEntities().filter { it.typeEnum() == ThreatSignatureType.URL_PATTERN }

    fun defaultPackageSignatures(): List<ThreatSignatureEntity> =
        defaultThreatSignatureEntities().filter { it.typeEnum() == ThreatSignatureType.PACKAGE_NAME }

    fun findThreatBySha256(sha256: String): ThreatSignature? =
        knownMalwareHashes[sha256.lowercase()]

    fun matchUrlPattern(
        normalizedUrl: String,
        signatures: List<ThreatSignatureEntity> = defaultUrlSignatures()
    ): ThreatSignatureEntity? {
        val lowerUrl = normalizedUrl.lowercase()
        return signatures.firstOrNull { sig ->
            sig.typeEnum() == ThreatSignatureType.URL_PATTERN &&
                sig.pattern.isNotBlank() &&
                lowerUrl.contains(sig.pattern.lowercase())
        }
    }

    fun matchPackageSignature(
        packageName: String?,
        signatures: List<ThreatSignatureEntity> = defaultPackageSignatures()
    ): ThreatSignatureEntity? {
        val lowerPkg = packageName?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        return signatures.firstOrNull { sig ->
            sig.typeEnum() == ThreatSignatureType.PACKAGE_NAME &&
                (lowerPkg == sig.pattern.lowercase() || lowerPkg.startsWith("${sig.pattern.lowercase()}."))
        }
    }

    data class PermissionRule(
        val permission: String,
        val label: String,
        val description: String,
        val severity: RiskLevel,
        val weight: Int
    )

    val sensitivePermissions: List<PermissionRule> = listOf(
        PermissionRule(
            permission = "android.permission.BIND_ACCESSIBILITY_SERVICE",
            label = "Servicio de Accesibilidad",
            description = "Puede leer todo el contenido en pantalla, capturar pulsaciones y simular toques.",
            severity = RiskLevel.PELIGROSO,
            weight = 30
        ),
        PermissionRule(
            permission = "android.permission.BIND_DEVICE_ADMIN",
            label = "Administrador del dispositivo",
            description = "Permite bloquear el equipo, cambiar políticas y dificultar la desinstalación.",
            severity = RiskLevel.PELIGROSO,
            weight = 26
        ),
        PermissionRule(
            permission = "android.permission.SYSTEM_ALERT_WINDOW",
            label = "Superposición sobre otras apps",
            description = "Puede dibujar pantallas falsas sobre bancos o billeteras para robar credenciales.",
            severity = RiskLevel.PELIGROSO,
            weight = 22
        ),
        PermissionRule(
            permission = "android.permission.REQUEST_INSTALL_PACKAGES",
            label = "Instalar paquetes desconocidos",
            description = "Permite descargar e iniciar la instalación de otros APKs (patrón de dropper).",
            severity = RiskLevel.PELIGROSO,
            weight = 20
        ),
        PermissionRule(
            permission = "android.permission.READ_SMS",
            label = "Lectura de SMS",
            description = "Acceso a mensajes SMS, incluyendo códigos OTP y verificaciones bancarias.",
            severity = RiskLevel.PELIGROSO,
            weight = 20
        ),
        PermissionRule(
            permission = "android.permission.RECEIVE_SMS",
            label = "Interceptar SMS entrantes",
            description = "Puede leer mensajes SMS apenas llegan antes de que el usuario los vea.",
            severity = RiskLevel.PELIGROSO,
            weight = 20
        ),
        PermissionRule(
            permission = "android.permission.SEND_SMS",
            label = "Envío de SMS",
            description = "Puede enviar SMS sin intervención visible (suscripciones o propagación).",
            severity = RiskLevel.PRECAUCION,
            weight = 14
        ),
        PermissionRule(
            permission = "android.permission.READ_CALL_LOG",
            label = "Historial de llamadas",
            description = "Accede al registro completo de llamadas entrantes, salientes y perdidas.",
            severity = RiskLevel.PRECAUCION,
            weight = 14
        ),
        PermissionRule(
            permission = "android.permission.PROCESS_OUTGOING_CALLS",
            label = "Interceptar llamadas salientes",
            description = "Puede observar o redirigir llamadas realizadas desde el teléfono.",
            severity = RiskLevel.PRECAUCION,
            weight = 15
        ),
        PermissionRule(
            permission = "android.permission.ACCESS_BACKGROUND_LOCATION",
            label = "Ubicación en segundo plano",
            description = "Rastrea la ubicación GPS de forma continua incluso con la app cerrada.",
            severity = RiskLevel.PRECAUCION,
            weight = 14
        ),
        PermissionRule(
            permission = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            label = "Lector de notificaciones",
            description = "Lee notificaciones de WhatsApp, bancos, correos y códigos de autenticación.",
            severity = RiskLevel.PELIGROSO,
            weight = 22
        ),
        PermissionRule(
            permission = "android.permission.PACKAGE_USAGE_STATS",
            label = "Estadísticas de uso de apps",
            description = "Detecta qué aplicaciones abrís y en qué momento (usado para activar overlays).",
            severity = RiskLevel.PRECAUCION,
            weight = 12
        ),
        PermissionRule(
            permission = "android.permission.READ_PHONE_STATE",
            label = "Estado e identificadores del teléfono",
            description = "Lee número de línea, operador o estado de llamadas activas.",
            severity = RiskLevel.PRECAUCION,
            weight = 8
        ),
        PermissionRule(
            permission = "android.permission.RECORD_AUDIO",
            label = "Grabar micrófono",
            description = "Permite capturar audio ambiental o llamadas si se ejecuta en segundo plano.",
            severity = RiskLevel.PRECAUCION,
            weight = 10
        )
    )

    private val ruleMap: Map<String, PermissionRule> =
        sensitivePermissions.associateBy { it.permission }

    fun matchPermission(permission: String): SensitivePermissionMatch? {
        val rule = ruleMap[permission] ?: return null
        return SensitivePermissionMatch(
            permission = rule.permission,
            label = rule.label,
            description = rule.description,
            severity = rule.severity
        )
    }

    fun weightForPermission(permission: String): Int =
        ruleMap[permission]?.weight ?: 0
}
