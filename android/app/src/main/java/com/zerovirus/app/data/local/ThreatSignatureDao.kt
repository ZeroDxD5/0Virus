package com.zerovirus.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ThreatSignatureDao {
    @Query("SELECT COUNT(*) FROM threat_signatures")
    fun observeCount(): Flow<Int>

    @Query("SELECT * FROM threat_signatures")
    suspend fun getAllNow(): List<ThreatSignatureEntity>

    @Query("SELECT * FROM threat_signatures WHERE signatureType = :type")
    suspend fun getByType(type: String): List<ThreatSignatureEntity>

    @Query("SELECT * FROM threat_signatures WHERE signatureType = 'SHA256' AND pattern = :sha256Lower LIMIT 1")
    suspend fun findBySha256(sha256Lower: String): ThreatSignatureEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(signatures: List<ThreatSignatureEntity>)
}
