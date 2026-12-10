package com.zerovirus.app.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

@Database(
    entities = [
        ScanHistoryEntity::class,
        WifiNetworkEntity::class,
        TrustedItemEntity::class,
        ThreatSignatureEntity::class,
        DeviceHealthHistoryEntity::class
    ],
    version = 4,
    exportSchema = false
)
abstract class ZeroVirusDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun wifiNetworkDao(): WifiNetworkDao
    abstract fun trustedItemDao(): TrustedItemDao
    abstract fun threatSignatureDao(): ThreatSignatureDao
    abstract fun deviceHealthHistoryDao(): DeviceHealthHistoryDao

    companion object {
        @Volatile
        private var INSTANCE: ZeroVirusDatabase? = null

        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `wifi_networks` (
                        `ssid` TEXT NOT NULL,
                        `band` TEXT NOT NULL,
                        `channel` INTEGER,
                        `securityType` TEXT NOT NULL,
                        `lastConnectedAtMillis` INTEGER NOT NULL,
                        `connectionCount` INTEGER NOT NULL,
                        `savedPassword` TEXT NOT NULL,
                        `note` TEXT NOT NULL,
                        PRIMARY KEY(`ssid`)
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `trusted_allowlist` (
                        `key` TEXT NOT NULL,
                        `itemType` TEXT NOT NULL,
                        `value` TEXT NOT NULL,
                        `displayLabel` TEXT NOT NULL,
                        `addedAtMillis` INTEGER NOT NULL,
                        `note` TEXT NOT NULL,
                        PRIMARY KEY(`key`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `threat_signatures` (
                        `id` TEXT NOT NULL,
                        `signatureType` TEXT NOT NULL,
                        `pattern` TEXT NOT NULL,
                        `familyName` TEXT NOT NULL,
                        `category` TEXT NOT NULL,
                        `description` TEXT NOT NULL,
                        `severity` TEXT NOT NULL,
                        `isPreloaded` INTEGER NOT NULL,
                        PRIMARY KEY(`id`)
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `device_health_history` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `timestampMillis` INTEGER NOT NULL,
                        `securityScore` INTEGER NOT NULL,
                        `highRiskAppsCount` INTEGER NOT NULL,
                        `flaggedAppsCount` INTEGER NOT NULL,
                        `networkStatusLabel` TEXT NOT NULL,
                        `networkRiskLevel` TEXT NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        fun getInstance(context: Context): ZeroVirusDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ZeroVirusDatabase::class.java,
                    "zerovirus_local.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .addCallback(object : Callback() {
                        override fun onCreate(db: SupportSQLiteDatabase) {
                            super.onCreate(db)
                            CoroutineScope(Dispatchers.IO).launch {
                                INSTANCE?.threatSignatureDao()
                                    ?.insertAll(KnownThreatsRepository.defaultThreatSignatureEntities())
                            }
                        }

                        override fun onOpen(db: SupportSQLiteDatabase) {
                            super.onOpen(db)
                            CoroutineScope(Dispatchers.IO).launch {
                                INSTANCE?.threatSignatureDao()
                                    ?.insertAll(KnownThreatsRepository.defaultThreatSignatureEntities())
                            }
                        }
                    })
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
