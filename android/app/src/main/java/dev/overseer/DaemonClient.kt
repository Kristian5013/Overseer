package dev.overseer

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.Socket

/**
 * Minimal overseerd client: JSON-lines over the daemon socket. Connects,
 * sends one {"id","cmd","args"} request, reads the one-line response.
 *
 * The daemon runs on the phone at 127.0.0.1:12345 (overseerd --socket
 * tcp:0.0.0.0:12345); the app-launches-daemon path (su -c, detached) lands
 * later — for now the app talks to an already-running daemon.
 */
object DaemonClient {
    private val json = Json { ignoreUnknownKeys = true }
    const val HOST = "127.0.0.1"
    const val PORT = 12345

    /** Send `cmd` with `argsJson`, return the parsed one-line response. */
    fun request(cmd: String, argsJson: String = "{}"): Result<JsonObject> =
        runCatching {
            Socket(HOST, PORT).use { s ->
                // NB: do NOT .use the writer — closing it closes the socket
                // before the response is read ("Socket is closed"). Flush and
                // let the outer Socket.use close everything.
                val w = BufferedWriter(OutputStreamWriter(s.outputStream))
                w.write("""{"id":1,"cmd":"$cmd","args":$argsJson}""")
                w.write("\n")
                w.flush()
                val line = BufferedReader(InputStreamReader(s.inputStream))
                    .use { it.readLine() }
                    ?: error("daemon closed without a response")
                json.parseToJsonElement(line).jsonObject
            }
        }
}