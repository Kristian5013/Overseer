package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import kotlinx.serialization.json.jsonPrimitive

/**
 * Active control: fire the daemon's session-gated domain mutations from the
 * UI. Bluetooth adapter on/off, mobile data on/off, and force-RAT presets
 * (the cell network-types bitmask). Mutations need an active session —
 * start one in the Sessions tab; `session.stop` undoes them.
 */
@Composable
fun ControlsScreen() {
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun act(cmd: String, args: String = "{}") {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { obj ->
                result = obj.toString()
                error = if (obj["ok"]?.jsonPrimitive?.content == "true") null
                else obj["error"]?.jsonPrimitive?.content ?: "ok=false"
            }.onFailure { error = it.message }
        }
    }

    Column(
        Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
    ) {
        Text("Controls", style = MaterialTheme.typography.headlineMedium)
        Text("domain mutations (session-gated)",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        error?.let {
            Text(it, color = MaterialTheme.colorScheme.error)
            Spacer(Modifier.height(8.dp))
        }
        result?.let {
            Text(it, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(8.dp))
        }

        Header("Bluetooth adapter")
        Row {
            Button(onClick = { act("bt.adapter", """{"state":"on"}""") }) { Text("On") }
            Spacer(Modifier.width(12.dp))
            Button(onClick = { act("bt.adapter", """{"state":"off"}""") }) { Text("Off") }
        }

        Header("Mobile data")
        Row {
            Button(onClick = { act("cell.data", """{"state":"on"}""") }) { Text("On") }
            Spacer(Modifier.width(12.dp))
            Button(onClick = { act("cell.data", """{"state":"off"}""") }) { Text("Off") }
        }

        Header("Force RAT (cell network-types)")
        Row {
            Button(onClick = {
                act("cell.network-types", """{"mask":"00000001000000000000"}""")
            }) { Text("LTE") }
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                act("cell.network-types", """{"mask":"10000000000000000000"}""")
            }) { Text("NR") }
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                act("cell.network-types", """{"mask":"10001101001110000111"}""")
            }) { Text("Full") }
        }

        Spacer(Modifier.height(16.dp))
        Text("Mutations need an active session — start one in Sessions;\n" +
            "Stop restores the prior state.",
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun Header(t: String) {
    Text(t, style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.padding(top = 12.dp))
}