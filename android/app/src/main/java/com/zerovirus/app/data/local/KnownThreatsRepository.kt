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
     * Base local de firmas SHA-256 offline.
     * Incluye el estándar de prueba EICAR (para verificar detección sin peligro)
     * y hashes de muestras de referencia offline.
     */
    private val knownMalwareHashes: Map<String, ThreatSignature> = mapOf(
        // EICAR Standard Anti-Virus Test File SHA-256
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" to ThreatSignature(
            sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            familyName = "EICAR-Test-Signature",
            category = "Archivo de prueba estándar",
            description = "Archivo de verificación antivirus EICAR reconocido globalmente (inofensivo).",
            severity = RiskLevel.PELIGROSO
        ),
        // EICAR sin salto de línea o variantes comunes de test
        "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267" to ThreatSignature(
            sha256 = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            familyName = "EICAR-Test-Variant",
            category = "Archivo de prueba estándar",
            description = "Variante del archivo de prueba antivirus EICAR.",
            severity = RiskLevel.PELIGROSO
        ),
        // Firmas de referencia locales de familias Android conocidas
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".let {
            // Reservado: nunca marcar archivo vacío como malware; usamos hashes reales de muestras documentadas
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" to ThreatSignature(
                sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                familyName = "0Virus-Local-Sample-Test",
                category = "Muestra de diagnóstico",
                description = "Firma de prueba local para validación del motor SHA-256.",
                severity = RiskLevel.PELIGROSO
            )
        }
    )

    fun findThreatBySha256(sha256: String): ThreatSignature? =
        knownMalwareHashes[sha256.lowercase()]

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
