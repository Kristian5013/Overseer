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

/** sys domain: SELinux / Doze / getprop / LKM loading. */
@Composable
fun SysScreen() {
    var selinux by remember { mutableStateOf<JsonObject?>(null) }
    var doze by remember { mutableStateOf<JsonObject?>(null) }
    var lkm by remember { mutableStateOf<JsonObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun load() {
        scope.launch {
            val se = withContext(Dispatchers.IO) { DaemonClient.request("sys.selinux") }
            val dz = withContext(Dispatchers.IO) { DaemonClient.request("sys.doze") }
            val lk = withContext(Dispatchers.IO) { DaemonClient.request("sys.lkm") }
            selinux = se.getOrNull()?.get("data")?.jsonObject
            doze = dz.getOrNull()?.get("data")?.jsonObject
            lkm = lk.getOrNull()?.get("data")?.jsonObject
            error = if (selinux == null && doze == null) "daemon unreachable" else null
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
        Text("Sys", style = MaterialTheme.typography.headlineMedium)
        Text("SELinux / Doze / setprop / LKM loading",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        selinux?.let { d ->
            SectionHeader("SELinux")
            KV("mode", d.s("mode"))
        } ?: DashLine("SELinux")
        doze?.let { d ->
            SectionHeader("Doze")
            KV("state", d.s("doze_state"))
        } ?: DashLine("Doze")
        lkm?.let { d ->
            SectionHeader("LKM (${d["count"]?.jsonPrimitive?.content})")
            d["modules"]?.jsonArray?.take(8)?.forEach { m ->
                Text("  • ${m.jsonPrimitive.content}",
                    style = MaterialTheme.typography.bodySmall)
            }
        } ?: DashLine("LKM")

        SectionHeader("Controls")
        Row {
            Button(onClick = { act("sys.setenforce", """{"mode":"permissive"}""") }) { Text("Permissive") }
            Button(onClick = { act("sys.setenforce", """{"mode":"enforcing"}""") }) { Text("Enforcing") }
        }
        Row {
            Button(onClick = { act("sys.insmod", """{"path":"/data/local/tmp/overseer.ko"}""") }) { Text("insmod") }
            Button(onClick = { act("sys.rmmod", """{"name":"overseer"}""") }) { Text("rmmod") }
        }
        Spacer(Modifier.height(8.dp))
        Text("setenforce is session-gated — start a session in Sessions first.",
            style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(12.dp))
        Button(onClick = { load() }) { Text("Refresh") }
    }
}