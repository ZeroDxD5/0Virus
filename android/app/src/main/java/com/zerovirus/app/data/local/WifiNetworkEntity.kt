package com.zerovirus.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "wifi_networks")
data class WifiNetworkEntity(
    @PrimaryKey
    val ssid: String,
    val band: String,
    val channel: Int?,
    val securityType: String,
    val lastConnectedAtMillis: Long,
    val connectionCount: Int,
    val savedPassword: String = "",
    val note: String = ""
)
