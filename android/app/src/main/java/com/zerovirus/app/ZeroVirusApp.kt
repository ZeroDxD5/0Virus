package com.zerovirus.app

import android.app.Application
import com.zerovirus.app.data.local.ThemePreferences
import com.zerovirus.app.data.local.ZeroVirusDatabase
import com.zerovirus.app.domain.analyzer.DeviceAuditor
import com.zerovirus.app.domain.analyzer.FileApkScanner
import com.zerovirus.app.domain.analyzer.WifiNetworkAuditor
import com.zerovirus.app.updater.AppUpdater

class ZeroVirusApp : Application() {
    val database: ZeroVirusDatabase by lazy { ZeroVirusDatabase.getInstance(this) }
    val themePreferences: ThemePreferences by lazy { ThemePreferences(this) }
    val fileApkScanner: FileApkScanner by lazy {
        FileApkScanner(this, database.threatSignatureDao())
    }
    val deviceAuditor: DeviceAuditor by lazy {
        DeviceAuditor(this, database.threatSignatureDao())
    }
    val wifiNetworkAuditor: WifiNetworkAuditor by lazy { WifiNetworkAuditor(this) }
    val appUpdater: AppUpdater by lazy { AppUpdater(this) }
}
