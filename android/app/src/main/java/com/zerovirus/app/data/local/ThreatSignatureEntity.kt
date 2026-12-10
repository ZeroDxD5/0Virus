package com.zerovirus.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.zerovirus.app.domain.model.RiskLevel

enum class ThreatSignatureType(val label: String) {
    SHA256("Hash SHA-256"),
    URL_PATTERN("Patrón de URL maliciosa"),
    PACKAGE_NAME("Paquete Android riesgoso")
}

@Entity(tableName = "threat_signatures")
data class ThreatSignatureEntity(
    @PrimaryKey
    val id: String,
    val signatureType: String,
    val pattern: String,
    val familyName: String,
    val category: String,
    val description: String,
    val severity: String,
    val isPreloaded: Boolean = true
) {
    fun typeEnum(): ThreatSignatureType =
        runCatching { ThreatSignatureType.valueOf(signatureType) }.getOrDefault(ThreatSignatureType.SHA256)

    fun severityEnum(): RiskLevel =
        runCatching { RiskLevel.valueOf(severity) }.getOrDefault(RiskLevel.PELIGROSO)
}
