package com.zerovirus.app.core.util

object ArgentinaPhoneFormatter {

    /**
     * Normaliza un número móvil de Argentina al formato internacional E.164 sin '+'
     * requerido por WhatsApp (wa.me): prefijo `549` + código de área + número local.
     *
     * Ejemplos:
     * - "11 1234-5678"      -> "5491112345678"
     * - "011 15 1234-5678"  -> "5491112345678"
     * - "+54 11 1234 5678"  -> "5491112345678"
     * - "0351 15 6123456"   -> "5493516123456"
     * - "+54 9 351 6123456" -> "5493516123456"
     */
    fun formatForWhatsApp(rawInput: String): String? {
        val digits = rawInput.filter { it.isDigit() }
        if (digits.isBlank()) return null

        var national = when {
            digits.startsWith("549") -> digits.removePrefix("549")
            digits.startsWith("54") -> digits.removePrefix("54")
            digits.startsWith("0") -> digits.removePrefix("0")
            else -> digits
        }

        // Quitar prefijo móvil local '15' tras el código de área cuando corresponda
        national = stripLocalMobile15(national)

        // Los números nacionales argentinos tienen 10 dígitos (código de área + abonado)
        if (national.length !in 10..11) {
            return if (digits.startsWith("549") && digits.length >= 12) digits else null
        }

        return "549$national"
    }

    private fun stripLocalMobile15(national: String): String {
        // Caso AMBA (11 + 15 + 8 dígitos = 12 dígitos)
        if (national.startsWith("1115") && national.length == 12) {
            return "11" + national.substring(4)
        }
        // Códigos de área de 3 dígitos (ej. 221, 223, 261, 341, 351, 381) + 15 + 7 dígitos = 12 dígitos
        if (national.length == 12 && national.substring(3, 5) == "15") {
            return national.substring(0, 3) + national.substring(5)
        }
        // Códigos de área de 4 dígitos (ej. 2920, 3492) + 15 + 6 dígitos = 12 dígitos
        if (national.length == 12 && national.substring(4, 6) == "15") {
            return national.substring(0, 4) + national.substring(6)
        }
        return national
    }
}
