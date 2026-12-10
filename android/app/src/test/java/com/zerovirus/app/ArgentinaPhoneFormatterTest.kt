package com.zerovirus.app

import com.zerovirus.app.core.util.ArgentinaPhoneFormatter
import com.zerovirus.app.updater.AppUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ArgentinaPhoneFormatterTest {

    @Test
    fun `formats AMBA local and 15 numbers with 549 prefix`() {
        assertEquals("5491155551234", ArgentinaPhoneFormatter.formatForWhatsApp("11 5555-1234"))
        assertEquals("5491155551234", ArgentinaPhoneFormatter.formatForWhatsApp("011 15 5555-1234"))
        assertEquals("5491155551234", ArgentinaPhoneFormatter.formatForWhatsApp("+54 11 5555 1234"))
    }

    @Test
    fun `formats interior Argentina area codes with 549 prefix`() {
        assertEquals("5493516123456", ArgentinaPhoneFormatter.formatForWhatsApp("0351 15 6123456"))
        assertEquals("5493516123456", ArgentinaPhoneFormatter.formatForWhatsApp("+54 9 351 6123456"))
    }

    @Test
    fun `rejects incomplete phone numbers`() {
        assertNull(ArgentinaPhoneFormatter.formatForWhatsApp("12345"))
    }

    @Test
    fun `semantic version comparison detects newer tag_name`() {
        assertTrue(AppUpdater.isRemoteNewer("1.2.0", "1.0.0"))
        assertTrue(AppUpdater.isRemoteNewer("1.0.1", "1.0.0"))
        assertFalse(AppUpdater.isRemoteNewer("1.0.0", "1.0.0"))
        assertFalse(AppUpdater.isRemoteNewer("0.9.9", "1.0.0"))
    }
}
