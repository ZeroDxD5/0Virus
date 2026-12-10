package com.zerovirus.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.zerovirus.app.core.theme.ZeroVirusTheme
import com.zerovirus.app.ui.MainViewModel
import com.zerovirus.app.ui.navigation.ZeroVirusAppScaffold

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()
    private var incomingLinkEvent by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIncomingIntent(intent)

        setContent {
            val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
            ZeroVirusTheme(themeMode = themeMode) {
                ZeroVirusAppScaffold(
                    viewModel = viewModel,
                    incomingLinkEvent = incomingLinkEvent
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val extracted = when (intent.action) {
            Intent.ACTION_SEND -> {
                if (intent.type?.startsWith("text/") == true) {
                    intent.getStringExtra(Intent.EXTRA_TEXT)
                } else {
                    null
                }
            }
            Intent.ACTION_VIEW -> intent.dataString
            else -> null
        }
        if (!extracted.isNullOrBlank()) {
            incomingLinkEvent = extracted
        }
    }
}
