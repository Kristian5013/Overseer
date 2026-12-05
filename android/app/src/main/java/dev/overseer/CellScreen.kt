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

/** Cell domain: signal map, force RAT, mobile data, SIM. */
@Composable
fun CellScreen() {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var signal by remember { mutableStateOf<JsonObject?>(null) }
    var sms by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { DaemonClient.request("cell.status") }
            val g = withContext(Dispatchers.IO) { DaemonClient.request("cell.signal") }
            val m = withContext(Dispatchers.IO) { DaemonClient.request("cell.sms") }
            status = s.getOrNull()?.get("data")?.jsonObject
            signal = g.getOrNull()?.get("data")?.jsonObject
            sms = m.getOrNull()?.get("data")?.jsonObject
            error = if (status == null && signal == null) "daemon unreachable" else null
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
        Text("Cell", style = MaterialTheme.typography.headlineMedium)
        Text("force RAT, mobile data, signal map",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        status?.let { d ->
            SectionHeader("Service")
            KV("operator", d.s("operator"))
            KV("RAT", "${d.s("rat_voice")} / ${d.s("rat_data")}")
            KV("reg", d.s("voice_reg"))
            KV("mcc/mnc", "${d.s("mcc")}/${d.s("mnc")}")
        } ?: DashLine("Service")

        signal?.let { d ->
            SectionHeader("Signal")
            KV("rssi", d.s("rssi"))
            KV("rsrp", d.s("rsrp"))
            KV("rsrq", d.s("rsrq"))
            KV("level", d.s("level"))
        } ?: DashLine("Signal")

        sms?.let { d ->
            val msgs = d["messages"]?.jsonArray
            SectionHeader("SMS / OTP (${msgs?.size ?: 0})")
            msgs?.take(6)?.forEach { c ->
                val cs = c.jsonObject
                Text("  • ${cs.s("address")}",
                    style = MaterialTheme.typography.bodySmall)
                Text("    ${cs.s("body")}",
                    style = MaterialTheme.typography.bodySmall)
            }
        } ?: DashLine("SMS / OTP")

        SectionHeader("Force RAT")
        Row {
            Button(onClick = {
                act("cell.network-types", """{"mask":"00000001000000000000"}""")
            }) { Text("LTE") }
            Button(onClick = {
                act("cell.network-types", """{"mask":"10000000000000000000"}""")
            }) { Text("NR") }
            Button(onClick = {
                act("cell.network-types", """{"mask":"10001101001110000111"}""")
            }) { Text("Full") }
        }
        SectionHeader("Mobile data")
        Row {
            Button(onClick = { act("cell.data", """{"state":"on"}""") }) { Text("On") }
            Button(onClick = { act("cell.data", """{"state":"off"}""") }) { Text("Off") }
        }
        Spacer(Modifier.height(8.dp))
        Text("network-types / data are session-gated — start a session first.",
            style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}