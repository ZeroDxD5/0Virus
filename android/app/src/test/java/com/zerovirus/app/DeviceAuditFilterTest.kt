package com.zerovirus.app

import com.zerovirus.app.domain.model.AppAuditFilter
import com.zerovirus.app.domain.model.AppAuditOrganizer
import com.zerovirus.app.domain.model.AppAuditSort
import com.zerovirus.app.domain.model.InstalledAppAudit
import com.zerovirus.app.domain.model.RiskLevel
import com.zerovirus.app.domain.model.SensitivePermissionMatch
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceAuditFilterTest {

    private fun perm(name: String) = SensitivePermissionMatch(
        permission = "android.permission.$name",
        label = name,
        description = name,
        severity = RiskLevel.PRECAUCION
    )

    private val sampleApps = listOf(
        InstalledAppAudit(
            appName = "Zeta Bancaria Sospechosa",
            packageName = "com.example.dropper",
            versionName = "1.0",
            isSystemApp = false,
            installerPackage = null,
            sensitivePermissions = listOf(perm("A")),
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
            sensitivePermissions = listOf(perm("A"), perm("B")),
            riskScore = 55,
            riskLevel = RiskLevel.PELIGROSO,
            heuristicNotes = emptyList()
        ),
        InstalledAppAudit(
            appName = "Alfa Utilidad de Usuario",
            packageName = "com.example.notes",
            versionName = "3.0",
            isSystemApp = false,
            installerPackage = "com.android.vending",
            sensitivePermissions = listOf(perm("A"), perm("B"), perm("C")),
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

    @Test
    fun `searches by name or package and sorts combined with category filters`() {
        val byPackage = AppAuditOrganizer.filterAndSortApps(
            apps = sampleApps,
            filter = AppAuditFilter.USER,
            query = "com.example.notes",
            sort = AppAuditSort.HIGHEST_RISK
        )
        assertEquals(1, byPackage.size)
        assertEquals("com.example.notes", byPackage.first().packageName)

        val byMostPermissions = AppAuditOrganizer.filterAndSortApps(
            apps = sampleApps,
            filter = AppAuditFilter.ALL,
            query = "",
            sort = AppAuditSort.MOST_PERMISSIONS
        )
        assertEquals(
            listOf("com.example.notes", "com.oem.telemetry", "com.example.dropper", "com.oem.assistant"),
            byMostPermissions.map { it.packageName }
        )

        val alphabeticalUser = AppAuditOrganizer.filterAndSortApps(
            apps = sampleApps,
            filter = AppAuditFilter.USER,
            query = "",
            sort = AppAuditSort.ALPHABETICAL
        )
        assertEquals(
            listOf("Alfa Utilidad de Usuario", "Zeta Bancaria Sospechosa"),
            alphabeticalUser.map { it.appName }
        )
    }
}

