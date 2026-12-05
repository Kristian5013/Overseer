package dev.overseer

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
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
 * Overseer — the root-toolkit UI. First real screen: live daemon status
 * (version + registered modules) via the overseerd socket, with a refresh.
 * The Devices / Rules / Sessions / Telemetry / Domains screens build on
 * this client.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    StatusScreen()
                }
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