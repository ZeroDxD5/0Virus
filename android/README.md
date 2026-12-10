# 0Virus — App Nativa Android (Kotlin + Jetpack Compose)

Aplicación Android 100% nativa y offline-first para seguridad móvil, sin cuentas, sin licencias ni dependencias de backend remoto.

## Características principales

- **Analizador de enlaces**: Inspección heurística local de esquema (`http` vs `https` vs peligrosos), IPs directas/ofuscadas, acortadores, Punycode (`xn--`) y homóglifos, suplantación de marcas, subdominios engañosos y parámetros de phishing. Soporta recibir enlaces compartidos desde WhatsApp o navegadores (`ACTION_SEND` y `ACTION_VIEW`).
- **Escáner de archivos y APKs sin límite práctico de peso**: Cálculo de hash **SHA-256** por bloques de 64 KB en streaming (uso constante de RAM para archivos pesados), detección de cabeceras mágicas y doble extensión, firma local offline (incluye EICAR), e inspección de manifiesto, certificado y permisos sensibles de APKs.
- **Diagnóstico del celular**: Auditoría de apps instaladas con permisos críticos (`BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, SMS, llamadas, ubicación en segundo plano), versión de Android, parche de seguridad, opciones de desarrollador/ADB, bloqueo de pantalla y origen de instalación de APKs.
- **Historial local Room y exportación**: Persistencia local inmediata con Room, exportación a **PDF nativo** (`PdfDocument` + `FileProvider`) y envío por **WhatsApp** con normalización de números móviles argentinos al prefijo `549`.
- **Auto-actualizador interno**: Consulta `BuildConfig.APP_RELEASE_URL` (`Accept: application/vnd.github+json`), compara `tag_name` con `BuildConfig.VERSION_NAME`, descarga `assets[0].browser_download_url` e instala el `.apk` mediante `FileProvider`.

## Compilación y firma

1. Copiá `local.properties.example` a `local.properties` y configurá `sdk.dir` (y opcionalmente `APP_RELEASE_URL` / `APP_UPDATE_TOKEN`).
2. Abrí la carpeta `android/` en **Android Studio Ladybug / Meerkat** o ejecutá Gradle:
   ```bash
   ./gradlew assembleDebug
   ./gradlew assembleRelease
   ```
3. Tanto `debug` como `release` utilizan `app/debug.keystore` (`storePassword=android`, `keyAlias=androiddebugkey`, `keyPassword=android`) para permitir actualizaciones directas encima sin desinstalar la aplicación.
