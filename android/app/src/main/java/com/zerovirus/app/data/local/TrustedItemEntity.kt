package com.zerovirus.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import java.net.URI
import java.util.Locale

enum class TrustedItemType(val label: String) {
    DOMAIN_URL("Dominio / URL"),
    PACKAGE_NAME("Paquete Android"),
    SHA256_HASH("Hash SHA-256")
}

@Entity(tableName = "trusted_allowlist")
data class TrustedItemEntity(
    @PrimaryKey
    val key: String,
    val itemType: String,
    val value: String,
    val displayLabel: String,
    val addedAtMillis: Long,
    val note: String = ""
) {
    fun typeEnum(): TrustedItemType =
        runCatching { TrustedItemType.valueOf(itemType) }.getOrDefault(TrustedItemType.DOMAIN_URL)
}

object AllowlistMatcher {

    fun normalizeValue(type: TrustedItemType, rawValue: String): String {
        val trimmed = rawValue.trim()
        return when (type) {
            TrustedItemType.DOMAIN_URL -> {
                val withScheme = if (trimmed.contains("://")) trimmed else "https://$trimmed"
                val parsedHost = runCatching { URI(withScheme).host }.getOrNull()
                val base = (parsedHost ?: trimmed.substringBefore('/').substringBefore('?'))
                    .lowercase(Locale.ROOT)
                    .removePrefix("www.")
                base.ifBlank { trimmed.lowercase(Locale.ROOT) }
            }
            TrustedItemType.PACKAGE_NAME -> trimmed.lowercase(Locale.ROOT)
            TrustedItemType.SHA256_HASH -> trimmed.lowercase(Locale.ROOT)
        }
    }

    fun buildKey(type: TrustedItemType, rawValue: String): String =
        "${type.name}:${normalizeValue(type, rawValue)}"

    fun matchLink(
        normalizedUrl: String,
        host: String,
        trustedItems: List<TrustedItemEntity>
    ): TrustedItemEntity? {
        val cleanHost = host.lowercase(Locale.ROOT).removePrefix("www.")
        val cleanUrl = normalizedUrl.lowercase(Locale.ROOT)
        return trustedItems.firstOrNull { item ->
            if (item.typeEnum() != TrustedItemType.DOMAIN_URL) return@firstOrNull false
            val trustedVal = item.value.lowercase(Locale.ROOT).removePrefix("www.")
            if (trustedVal.isBlank()) return@firstOrNull false
            cleanHost == trustedVal ||
                cleanHost.endsWith(".$trustedVal") ||
                cleanUrl == trustedVal
        }
    }

    fun matchFileOrApk(
        sha256: String,
        packageName: String?,
        trustedItems: List<TrustedItemEntity>
    ): TrustedItemEntity? {
        val cleanHash = sha256.lowercase(Locale.ROOT)
        val cleanPkg = packageName?.lowercase(Locale.ROOT)
        return trustedItems.firstOrNull { item ->
            when (item.typeEnum()) {
                TrustedItemType.SHA256_HASH -> item.value.equals(cleanHash, ignoreCase = true)
                TrustedItemType.PACKAGE_NAME -> !cleanPkg.isNullOrBlank() && item.value.equals(cleanPkg, ignoreCase = true)
                TrustedItemType.DOMAIN_URL -> false
            }
        }
    }

    fun matchApp(
        packageName: String,
        trustedItems: List<TrustedItemEntity>
    ): TrustedItemEntity? {
        val cleanPkg = packageName.lowercase(Locale.ROOT)
        return trustedItems.firstOrNull { item ->
            item.typeEnum() == TrustedItemType.PACKAGE_NAME &&
                item.value.equals(cleanPkg, ignoreCase = true)
        }
    }
}
