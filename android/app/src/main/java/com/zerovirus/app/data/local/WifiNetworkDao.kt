package com.zerovirus.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface WifiNetworkDao {
    @Query("SELECT * FROM wifi_networks ORDER BY lastConnectedAtMillis DESC")
    fun observeAll(): Flow<List<WifiNetworkEntity>>

    @Query("SELECT * FROM wifi_networks WHERE ssid = :ssid LIMIT 1")
    suspend fun getBySsid(ssid: String): WifiNetworkEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: WifiNetworkEntity)

    @Query("UPDATE wifi_networks SET savedPassword = :savedPassword, note = :note WHERE ssid = :ssid")
    suspend fun updateCredentials(ssid: String, savedPassword: String, note: String)

    @Query("DELETE FROM wifi_networks WHERE ssid = :ssid")
    suspend fun deleteBySsid(ssid: String)

    @Query("DELETE FROM wifi_networks")
    suspend fun clearAll()
}
