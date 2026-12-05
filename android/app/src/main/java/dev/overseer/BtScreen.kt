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

/**
 * Bluetooth domain — adapter control + the paired / nearby / profile
 * arsenal. (GATT-MITM / relay / MAC-spoof are app/HAL-bound, not daemon.)
 */
@Composable
fun BtScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var paired by remember { mutableStateOf<JsonObject?>(null) }
    var nearby by remember { mutableStateOf<JsonObject?>(null) }
    var profiles by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("bt.status") }
            val p = withContext(Dispatchers.IO) { DaemonClient.request("bt.paired") }
            val nr = withContext(Dispatchers.IO) { DaemonClient.request("bt.nearby") }
            val pr = withContext(Dispatchers.IO) { DaemonClient.request("bt.profiles") }
            status = s.getOrNull()?.get("data")?.jsonObject
            paired = p.getOrNull()?.get("data")?.jsonObject
            nearby = nr.getOrNull()?.get("data")?.jsonObject
            profiles = pr.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && paired == null) "daemon unreachable" else null
        }
    }
    fun act(cmd: String, args: String = "{}") {
        scope.launch {
            withContext(Dispatchers.IO) { DaemonClient.request("session.start", """{"name":"auto"}""") }
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(Modifier.fillMaxSize().padding(20.dp).verticalScroll(rememberScrollState())) {
        Text("Bluetooth", style = MaterialTheme.typography.headlineMedium)
        Text("adapter, paired / nearby / profiles; GATT/relay app-bound",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            ToolCard("Adapter") {
                KV("state", d.s("state"))
                KV("name", d.s("name"))
                KV("address", d.s("address"))
                KV("uptime", d.s("uptime"))
            }
        } ?: DashLine("Adapter")

        paired?.let { d ->
            val arr = d["devices"]?.jsonArray
            ToolCard("Paired (${arr?.size ?: 0})") {
                arr?.take(8)?.forEach { c ->
                    val cs = c.jsonObject
                    Text("  • ${cs.s("name")}  ${cs.s("addr")}  ${cs.s("class")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        nearby?.let { d ->
            val arr = d["devices"]?.jsonArray
            ToolCard("Nearby (${d.s("count")})") {
                arr?.take(8)?.forEach { c ->
                    val cs = c.jsonObject
                    Text("  • ${cs.s("name")}  ${cs.s("addr")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        profiles?.let { d ->
            val arr = d["profiles"]?.jsonArray
            ToolCard("Profiles (${arr?.size ?: 0})") {
                arr?.take(12)?.forEach { c ->
                    Text("  • ${c.jsonObject.s("profile")}",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        ToolCard("Controls") {
            Row {
                Button(onClick = { act("bt.adapter", """{"state":"on"}""") }) { Text("Adapter on") }
                Button(onClick = { act("bt.adapter", """{"state":"off"}""") }) { Text("Off") }
            }
            Row {
                Button(onClick = { act("bt.ble", """{"state":"on"}""") }) { Text("BLE on") }
                Button(onClick = { act("bt.ble", """{"state":"off"}""") }) { Text("BLE off") }
            }
            Text("adapter/BLE are session-gated — start a session first.",
                style = MaterialTheme.typography.bodySmall)
        }

        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}