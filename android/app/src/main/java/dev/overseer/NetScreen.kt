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
import androidx.compose.material3.OutlinedTextField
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

/** Net/ARP domain: qdisc state + tc root control (throttle), route/spoof. */
@Composable
fun NetScreen() {
    var dev by remember { mutableStateOf("wlan0") }
    var gw by remember { mutableStateOf("192.168.45.1") }
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var tcshow by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) {
                DaemonClient.request("net.status", """{"dev":"$dev"}""")
            }
            val t = withContext(Dispatchers.IO) {
                DaemonClient.request("tc.show", """{"dev":"$dev"}""")
            }
            status = s.getOrNull()?.get("data")?.jsonObject
            tcshow = t.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && tcshow == null) "daemon unreachable" else null
        }
    }
    fun act(cmd: String, args: String) {
        scope.launch {
            val r = withContext(Dispatchers.IO) { DaemonClient.request(cmd, args) }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
        }
    }
    fun spoof() {
        scope.launch {
            // net.gateway needs an active session — start one (best-effort;
            // harmless "already running" if a session is up), then hijack.
            withContext(Dispatchers.IO) {
                DaemonClient.request("session.start", """{"name":"spoof"}""")
            }
            val r = withContext(Dispatchers.IO) {
                DaemonClient.request("net.gateway",
                    """{"dev":"$dev","gw":"$gw"}""")
            }
            r.onSuccess { result = it.toString(); error = null }
                .onFailure { error = it.message }
            load()
        }
    }
    LaunchedEffect(Unit) { load() }

    Column(Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState())) {
        Text("Net / ARP", style = MaterialTheme.typography.headlineMedium)
        Text("qdisc state, tc root control, gateway spoof",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        OutlinedTextField(value = dev, onValueChange = { dev = it },
            label = { Text("interface") }, singleLine = true)
        Spacer(Modifier.height(8.dp))

        status?.let { d ->
            val q = d["qdiscs"]?.jsonArray
            SectionHeader("Qdiscs on $dev (${q?.size ?: 0})")
            q?.take(6)?.forEach { jd ->
                Text("  • ${jd.jsonPrimitive.content}",
                    style = MaterialTheme.typography.bodySmall)
            }
        } ?: DashLine("Qdiscs")

        SectionHeader("Gateway spoof")
        OutlinedTextField(value = gw, onValueChange = { gw = it },
            label = { Text("gateway IP") }, singleLine = true)
        Spacer(Modifier.height(8.dp))
        Button(onClick = { spoof() }) { Text("⚡ Gateway spoof") }
        Text("one tap: neigh pin + default route + GARP arp_spoof — the " +
            "router adopts the phone as gateway. session.stop undoes it.",
            style = MaterialTheme.typography.bodySmall)

        SectionHeader("Controls (session-gated)")
        Row {
            Button(onClick = { act("tc.add", """{"dev":"$dev","kind":"netem"}""") }) { Text("+ netem") }
            Button(onClick = { act("tc.add", """{"dev":"$dev","kind":"tbf"}""") }) { Text("+ tbf") }
            Button(onClick = { act("tc.del", """{"dev":"$dev"}""") }) { Text("- root") }
        }
        Spacer(Modifier.height(8.dp))
        Text("tc root qdisc add/del; netem = throttle base, tbf = shaper.",
            style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}