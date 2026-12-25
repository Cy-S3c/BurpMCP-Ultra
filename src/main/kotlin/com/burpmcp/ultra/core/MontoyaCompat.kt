package com.burpmcp.ultra.core

/**
 * Detects a Burp Suite too old for this extension and says so in plain words (GitHub issue #23).
 *
 * Burp supplies the Montoya API at runtime. The JVM links lazily, so on an older Burp the extension
 * loads fine and only the tools that reach a missing method fail — with a [LinkageError], which
 * `catch (e: Exception)` does not catch, leaving the caller a bare method signature as the error.
 */
object MontoyaCompat {

    /** First Burp release whose Montoya API has everything the extension calls. */
    const val MINIMUM_BURP = "2025.10"

    /** Newest API members in use, each with what stops working when it is absent. */
    private val PROBES = listOf(
        Probe("burp.api.montoya.proxy.ProxyHttpRequestResponse", "id", "proxy history"),
        Probe("burp.api.montoya.proxy.ProxyWebSocketMessage", "id", "WebSocket history"),
        Probe("burp.api.montoya.organizer.Organizer", "items", "Organizer listing"),
        Probe("burp.api.montoya.MontoyaApi", "bambda", "Bambda import")
    )

    data class Probe(val className: String, val method: String, val feature: String)

    /** Features the running Burp cannot support; empty on a supported version. */
    fun missingFeatures(probes: List<Probe> = PROBES): List<String> = probes.filterNot { p ->
        try {
            Class.forName(p.className, false, javaClass.classLoader).methods.any { it.name == p.method }
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: LinkageError) {
            false
        }
    }.map { it.feature }

    /** Startup warning for the Extensions error log, or null when nothing is missing. */
    fun startupWarning(missing: List<String> = missingFeatures()): String? =
        if (missing.isEmpty()) null
        else "This version of Burp Suite is too old for BurpMCP-Ultra. Unavailable: ${missing.joinToString()}. " +
            "Update to Burp Suite $MINIMUM_BURP or later."

    /** A message for [t] that a user can act on; only blames the Burp version when the Montoya API is what's missing. */
    fun describe(t: Throwable): String {
        val message = t.message ?: t.javaClass.simpleName
        val montoyaMissing = t is LinkageError &&
            ("burp.api.montoya" in message || "burp/api/montoya" in message)
        return if (montoyaMissing) {
            "This feature needs Burp Suite $MINIMUM_BURP or later; the running version does not provide it. " +
                "Update Burp Suite. (missing: $message)"
        } else message
    }
}
