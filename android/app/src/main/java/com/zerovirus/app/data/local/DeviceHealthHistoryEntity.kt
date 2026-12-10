package com.zerovirus.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.zerovirus.app.domain.model.RiskLevel

@Entity(tableName = "device_health_history")
data class DeviceHealthHistoryEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val timestampMillis: Long,
    val securityScore: Int,
    val highRiskAppsCount: Int,
    val flaggedAppsCount: Int,
    val networkStatusLabel: String,
    val networkRiskLevel: String
) {
    fun networkRiskEnum(): RiskLevel =
        runCatching { RiskLevel.valueOf(networkRiskLevel) }.getOrDefault(RiskLevel.PRECAUCION)
}

enum class HealthTrendDirection(val label: String) {
    IMPROVED("Mejoró"),
    UNCHANGED("Igual"),
    WORSENED("Empeoró"),
    FIRST("Primera medición")
}

data class DeviceHealthComparison(
    val direction: HealthTrendDirection,
    val scoreDelta: Int,
    val highRiskAppsDelta: Int,
    val summaryText: String
)

object DeviceHealthTrendCalculator {

    fun compare(
        latest: DeviceHealthHistoryEntity,
        previous: DeviceHealthHistoryEntity?
    ): DeviceHealthComparison {
        if (previous == null) {
            return DeviceHealthComparison(
                direction = HealthTrendDirection.FIRST,
                scoreDelta = 0,
                highRiskAppsDelta = 0,
                summaryText = "Primera medición guardada localmente."
            )
        }

        val scoreDelta = latest.securityScore - previous.securityScore
        val appsDelta = latest.highRiskAppsCount - previous.highRiskAppsCount

        val direction = when {
            scoreDelta > 0 -> HealthTrendDirection.IMPROVED
            scoreDelta < 0 -> HealthTrendDirection.WORSENED
            appsDelta < 0 -> HealthTrendDirection.IMPROVED
            appsDelta > 0 -> HealthTrendDirection.WORSENED
            else -> HealthTrendDirection.UNCHANGED
        }

        val scorePart = when {
            scoreDelta > 0 -> "+$scoreDelta pts en seguridad"
            scoreDelta < 0 -> "$scoreDelta pts en seguridad"
            else -> "mismo puntaje (${latest.securityScore}/100)"
        }
        val appsPart = when {
            appsDelta > 0 -> "+$appsDelta apps de alto riesgo"
            appsDelta < 0 -> "$appsDelta apps de alto riesgo"
            else -> "sin cambios en apps de alto riesgo"
        }

        val summary = when (direction) {
            HealthTrendDirection.IMPROVED -> "Mejoró respecto al análisis anterior: $scorePart ($appsPart)."
            HealthTrendDirection.WORSENED -> "Empeoró respecto al análisis anterior: $scorePart ($appsPart)."
            HealthTrendDirection.UNCHANGED -> "Igual que el análisis anterior ($scorePart, $appsPart)."
            HealthTrendDirection.FIRST -> "Primera medición guardada localmente."
        }

        return DeviceHealthComparison(
            direction = direction,
            scoreDelta = scoreDelta,
            highRiskAppsDelta = appsDelta,
            summaryText = summary
        )
    }
}
