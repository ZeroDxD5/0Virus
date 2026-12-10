package com.zerovirus.app.data.local

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class ThemeMode(val label: String) {
    SYSTEM("Automático (Sistema)"),
    DARK("Oscuro"),
    LIGHT("Claro")
}

class ThemePreferences(context: Context) {
    private val prefs = context.getSharedPreferences("zerovirus_prefs", Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(loadThemeMode())
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    private fun loadThemeMode(): ThemeMode {
        val raw = prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.name)
        return runCatching { ThemeMode.valueOf(raw ?: ThemeMode.SYSTEM.name) }
            .getOrDefault(ThemeMode.SYSTEM)
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
        _themeMode.value = mode
    }

    fun getLastSeenVersion(): String? = prefs.getString(KEY_LAST_SEEN_VERSION, null)

    fun shouldShowWhatsNew(currentVersion: String): Boolean {
        val clean = currentVersion.trim()
        if (clean.isBlank()) return false
        return getLastSeenVersion() != clean
    }

    fun markVersionSeen(versionName: String) {
        prefs.edit().putString(KEY_LAST_SEEN_VERSION, versionName.trim()).apply()
    }

    companion object {
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_LAST_SEEN_VERSION = "last_seen_version_name"
    }
}

object ReleaseNotesCatalog {
    fun highlightsForVersion(versionName: String): List<String> = listOf(
        "Historial de salud del equipo en Room: seguí la evolución del puntaje de seguridad, apps de alto riesgo y red tras cada diagnóstico.",
        "Búsqueda y ordenamiento en auditoría de apps: filtrá por nombre o paquete y ordená por mayor riesgo, más permisos o alfabético A-Z.",
        "Reportes PDF y texto enriquecidos con fecha y hora exacta, versión v$versionName, objetivo, SHA-256 completo y listado total de motores.",
        "Lista blanca local, base ampliada de firmas offline, inspector detallado de APK y escaneo rápido por lote de carpetas."
    )
}

