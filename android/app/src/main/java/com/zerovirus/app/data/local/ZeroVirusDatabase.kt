package com.zerovirus.app.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [ScanHistoryEntity::class, WifiNetworkEntity::class],
    version = 2,
    exportSchema = false
)
abstract class ZeroVirusDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun wifiNetworkDao(): WifiNetworkDao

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

        fun getInstance(context: Context): ZeroVirusDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ZeroVirusDatabase::class.java,
                    "zerovirus_local.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .fallbackToDestructiveMigration()
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
