package com.zerovirus.app

import com.zerovirus.app.data.local.AllowlistMatcher
import com.zerovirus.app.data.local.KnownThreatsRepository
import com.zerovirus.app.data.local.ThreatSignatureType
import com.zerovirus.app.data.local.TrustedItemEntity
import com.zerovirus.app.data.local.TrustedItemType
import com.zerovirus.app.domain.model.PermissionGrouper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AllowlistAndSignaturesTest {

    @Test
    fun `allowlist matcher matches domains subdomains packages and sha256 hashes`() {
        val trusted = listOf(
            TrustedItemEntity(
                key = AllowlistMatcher.buildKey(TrustedItemType.DOMAIN_URL, "https://www.bna.com.ar"),
                itemType = TrustedItemType.DOMAIN_URL.name,
                value = AllowlistMatcher.normalizeValue(TrustedItemType.DOMAIN_URL, "https://www.bna.com.ar"),
                displayLabel = "Banco Nación",
                addedAtMillis = 1000L,
                note = "Oficial"
            ),
            TrustedItemEntity(
                key = AllowlistMatcher.buildKey(TrustedItemType.PACKAGE_NAME, "com.miapp.segura"),
                itemType = TrustedItemType.PACKAGE_NAME.name,
                value = "com.miapp.segura",
                displayLabel = "Mi App",
                addedAtMillis = 1001L
            ),
            TrustedItemEntity(
                key = AllowlistMatcher.buildKey(TrustedItemType.SHA256_HASH, "ABCDEF123456"),
                itemType = TrustedItemType.SHA256_HASH.name,
                value = "abcdef123456",
                displayLabel = "instalador.apk",
                addedAtMillis = 1002L
            )
        )

        assertNotNull(AllowlistMatcher.matchLink("https://homebanking.bna.com.ar/login", "homebanking.bna.com.ar", trusted))
        assertNull(AllowlistMatcher.matchLink("https://bna.com.ar.phish.xyz", "bna.com.ar.phish.xyz", trusted))

        assertNotNull(AllowlistMatcher.matchFileOrApk("abcdef123456", null, trusted))
        assertNotNull(AllowlistMatcher.matchFileOrApk("0000", "com.miapp.segura", trusted))
        assertNull(AllowlistMatcher.matchFileOrApk("0000", "com.otro.paquete", trusted))

        assertNotNull(AllowlistMatcher.matchApp("COM.MIAPP.SEGURA", trusted))
        assertNull(AllowlistMatcher.matchApp("com.otro.paquete", trusted))
    }

    @Test
    fun `preloaded threat signatures cover sha256 urls and packages`() {
        val all = KnownThreatsRepository.defaultThreatSignatureEntities()
        assertTrue(all.any { it.typeEnum() == ThreatSignatureType.SHA256 })
        assertTrue(all.any { it.typeEnum() == ThreatSignatureType.URL_PATTERN })
        assertTrue(all.any { it.typeEnum() == ThreatSignatureType.PACKAGE_NAME })

        assertNotNull(KnownThreatsRepository.findThreatBySha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"))
        assertNotNull(KnownThreatsRepository.matchUrlPattern("https://promo.sitio.com/banco-desbloqueo-cbu"))
        assertNotNull(KnownThreatsRepository.matchPackageSignature("com.bank.overlay.helper"))
        assertNull(KnownThreatsRepository.matchPackageSignature("com.whatsapp"))
    }

    @Test
    fun `permission grouper separates control sms and privacy permissions`() {
        val perms = listOfNotNull(
            KnownThreatsRepository.matchPermission("android.permission.REQUEST_INSTALL_PACKAGES"),
            KnownThreatsRepository.matchPermission("android.permission.SYSTEM_ALERT_WINDOW"),
            KnownThreatsRepository.matchPermission("android.permission.BIND_ACCESSIBILITY_SERVICE"),
            KnownThreatsRepository.matchPermission("android.permission.READ_SMS"),
            KnownThreatsRepository.matchPermission("android.permission.ACCESS_BACKGROUND_LOCATION")
        )

        val sections = PermissionGrouper.groupPermissions(perms)
        assertEquals(3, sections.size)
        assertEquals(3, sections[0].permissions.size)
        assertEquals(1, sections[1].permissions.size)
        assertEquals(1, sections[2].permissions.size)
    }
}
