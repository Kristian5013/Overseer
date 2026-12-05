package dev.overseer

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Bluetooth domain: status / paired / nearby + adapter & BLE control. */
@Composable
fun BtScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var paired by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("bt.status") }
            val p = withContext(Dispatchers.IO) { DaemonClient.request("bt.paired") }
            status = s.getOrNull()?.get("data")?.jsonObject
            paired = p.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && paired == null) "daemon unreachable" else null
        }
    }
    fun act(cmd: String, args: String = "{}") {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState())) {
        Text("Bluetooth", style = MaterialTheme.typography.headlineMedium)
        Text("adapter control; GATT/relay are app-bound",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            SectionHeader("Adapter")
            KV("state", d.s("state"))
            KV("name", d.s("name"))
            KV("address", d.s("address"))
            KV("uptime", d.s("uptime"))
        } ?: DashLine("Adapter")

        paired?.let { d ->
            val arr = d["devices"]?.jsonArray
            SectionHeader("Paired (${arr?.size ?: 0})")
            arr?.take(6)?.forEach { c ->
                val cs = c.jsonObject
                Text("  • ${cs.s("name")} ${cs.s("addr")}",
                    style = MaterialTheme.typography.bodySmall)
            }
        }

        SectionHeader("Controls")
        Row {
            Button(onClick = { act("bt.adapter", """{"state":"on"}""") }) { Text("Adapter on") }
            Button(onClick = { act("bt.adapter", """{"state":"off"}""") }) { Text("Off") }
        }
        Row {
            Button(onClick = { act("bt.ble", """{"state":"on"}""") }) { Text("BLE on") }
            Button(onClick = { act("bt.ble", """{"state":"off"}""") }) { Text("BLE off") }
        }
        Spacer(Modifier.height(8.dp))
        Text("adapter/BLE are session-gated — start a session first.",
            style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}