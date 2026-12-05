package dev.overseer

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive

/**
 * Overseer — the root-toolkit UI. Bottom-nav shell over the daemon:
 * Status (daemon version + modules), Domains (live wifi/bt/cell/net state),
 * Sessions (apply/restore control). All screens talk to overseerd through
 * [DaemonClient].
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                OverseerApp()
            }
        }
    }
}

@Composable
private fun OverseerApp() {
    var tab by remember { mutableStateOf(0) }
    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0, onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Info, contentDescription = "Status") },
                    label = { Text("Status") },
                )
                NavigationBarItem(
                    selected = tab == 1, onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Domains") },
                    label = { Text("Domains") },
                )
                NavigationBarItem(
                    selected = tab == 2, onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.List, contentDescription = "Sessions") },
                    label = { Text("Sessions") },
                )
                NavigationBarItem(
                    selected = tab == 3, onClick = { tab = 3 },
                    icon = { Icon(Icons.Default.Build, contentDescription = "Controls") },
                    label = { Text("Controls") },
                )
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            when (tab) {
                0 -> StatusScreen()
                1 -> DomainsScreen()
                2 -> SessionsScreen()
                else -> ControlsScreen()
            }
        }
    }
}

@Composable
private fun StatusScreen() {
    var version by remember { mutableStateOf<String?>(null) }
    var modules by remember { mutableStateOf<List<String>>(emptyList()) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request("status") }
            r.onSuccess { obj ->
                val ok = obj["ok"]?.jsonPrimitive?.content == "true"
                if (ok) {
                    // core `status` puts version + modules at the TOP level
                    // (the domain commands nest theirs under "data").
                    version = obj["version"]?.jsonPrimitive?.content
                    modules = obj["modules"]?.jsonArray
                        ?.map { it.jsonPrimitive.content } ?: emptyList()
                    error = null
                } else {
                    error = "daemon returned ok=false"
                }
            }.onFailure { error = "daemon unreachable: ${it.message}" }
        }
    }

    LaunchedEffect(Unit) { load() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp)
            .verticalScroll(rememberScrollState()),
    ) {
        Text("Overseer", style = MaterialTheme.typography.headlineMedium)
        Text("live daemon status", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(20.dp))
        error?.let {
            Text(it, color = MaterialTheme.colorScheme.error)
            Spacer(Modifier.height(12.dp))
        }
        version?.let {
            Text("daemon version: $it",
                style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(12.dp))
        }
        Text("modules (${modules.size}):",
            style = MaterialTheme.typography.titleSmall)
        modules.forEach { m -> Text("  • $m") }
        Spacer(Modifier.height(24.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}