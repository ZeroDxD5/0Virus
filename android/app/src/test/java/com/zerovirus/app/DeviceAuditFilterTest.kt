package com.zerovirus.app

import com.zerovirus.app.domain.model.AppAuditFilter
import com.zerovirus.app.domain.model.AppAuditOrganizer
import com.zerovirus.app.domain.model.InstalledAppAudit
import com.zerovirus.app.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceAuditFilterTest {

    private val sampleApps = listOf(
        InstalledAppAudit(
            appName = "App Bancaria Sospechosa",
            packageName = "com.example.dropper",
            versionName = "1.0",
            isSystemApp = false,
            installerPackage = null,
            sensitivePermissions = emptyList(),
            riskScore = 75,
            riskLevel = RiskLevel.PELIGROSO,
            heuristicNotes = emptyList()
        ),
        InstalledAppAudit(
            appName = "Servicio Sistema Crítico",
            packageName = "com.oem.telemetry",
            versionName = "2.1",
            isSystemApp = true,
            installerPackage = "com.android.vending",
            sensitivePermissions = emptyList(),
            riskScore = 55,
            riskLevel = RiskLevel.PELIGROSO,
            heuristicNotes = emptyList()
        ),
        InstalledAppAudit(
            appName = "Utilidad de Usuario",
            packageName = "com.example.notes",
            versionName = "3.0",
            isSystemApp = false,
            installerPackage = "com.android.vending",
            sensitivePermissions = emptyList(),
            riskScore = 24,
            riskLevel = RiskLevel.PRECAUCION,
            heuristicNotes = emptyList()
        ),
        InstalledAppAudit(
            appName = "Componente Preinstalado",
            packageName = "com.oem.assistant",
            versionName = "4.0",
            isSystemApp = true,
            installerPackage = null,
            sensitivePermissions = emptyList(),
            riskScore = 15,
            riskLevel = RiskLevel.SEGURO,
            heuristicNotes = emptyList()
        )
    )

    @Test
    fun `counts each app category filter accurately`() {
        val counts = AppAuditOrganizer.countByFilter(sampleApps)
        assertEquals(4, counts[AppAuditFilter.ALL])
        assertEquals(2, counts[AppAuditFilter.HIGH_RISK])
        assertEquals(2, counts[AppAuditFilter.MEDIUM_LOW_RISK])
        assertEquals(2, counts[AppAuditFilter.SYSTEM])
        assertEquals(2, counts[AppAuditFilter.USER])
    }

    @Test
    fun `filters and groups apps by risk level and origin`() {
        val groups = AppAuditOrganizer.groupApps(sampleApps)
        assertEquals(4, groups.size)
        assertEquals("high_user", groups[0].id)
        assertEquals("high_system", groups[1].id)
        assertEquals("med_low_user", groups[2].id)
        assertEquals("med_low_system", groups[3].id)

        val onlyUser = AppAuditOrganizer.filterApps(sampleApps, AppAuditFilter.USER)
        assertEquals(2, onlyUser.size)
        assertEquals(listOf("com.example.dropper", "com.example.notes"), onlyUser.map { it.packageName })

        val onlyHigh = AppAuditOrganizer.filterApps(sampleApps, AppAuditFilter.HIGH_RISK)
        assertEquals(2, onlyHigh.size)
    }
}
