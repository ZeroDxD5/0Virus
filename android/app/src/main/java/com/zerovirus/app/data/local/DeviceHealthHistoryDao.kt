package com.zerovirus.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface DeviceHealthHistoryDao {
    @Query("SELECT * FROM device_health_history ORDER BY timestampMillis DESC LIMIT 20")
    fun observeRecent(): Flow<List<DeviceHealthHistoryEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: DeviceHealthHistoryEntity): Long

    @Query("DELETE FROM device_health_history WHERE id NOT IN (SELECT id FROM device_health_history ORDER BY timestampMillis DESC LIMIT 50)")
    suspend fun trimOld()
}
