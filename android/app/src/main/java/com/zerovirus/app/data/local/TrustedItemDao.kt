package com.zerovirus.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TrustedItemDao {
    @Query("SELECT * FROM trusted_allowlist ORDER BY addedAtMillis DESC")
    fun observeAll(): Flow<List<TrustedItemEntity>>

    @Query("SELECT * FROM trusted_allowlist ORDER BY addedAtMillis DESC")
    suspend fun getAllNow(): List<TrustedItemEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: TrustedItemEntity)

    @Query("DELETE FROM trusted_allowlist WHERE `key` = :key")
    suspend fun deleteByKey(key: String)

    @Query("DELETE FROM trusted_allowlist")
    suspend fun clearAll()
}
