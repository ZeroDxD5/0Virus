package com.zerovirus.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.ScanCategory

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val category: String,
    val title: String,
    val target: String,
    val riskLevel: String,
    val riskScore: Int,
    val summary: String,
    val detailsText: String,
    val timestampMillis: Long
) {
    fun categoryEnum(): ScanCategory =
        runCatching { ScanCategory.valueOf(category) }.getOrDefault(ScanCategory.LINK)

    fun riskLevelEnum(): RiskLevel =
        runCatching { RiskLevel.valueOf(riskLevel) }.getOrDefault(RiskLevel.PRECAUCION)
}
