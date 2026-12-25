package com.burpmcp.ultra.core

import burp.api.montoya.http.HttpService
import java.net.URI

/**
 * Pure derivation of the (host, port, TLS) triple an `HttpService` needs, from a target URL.
 *
 * Evidence attached to a custom issue must be built on a request that carries an `HttpService`:
 * a service-less request has no host for Montoya to resolve, and filing such an issue into the
 * site map throws a `NullPointerException` deep inside Burp (GitHub PR #13, reported and diagnosed
 * by **@aconstantinou-cmd**). Both `sitemap_add_issue` and `scanner_create_issue` therefore derive
 * the service from the issue's own `url`.
 *
 * That derivation lived twice — copy-pasted into each bridge, with the two copies disagreeing on
 * how a malformed URL was reported. It is centralised here so the rule is stated once, fails the
 * same way everywhere, and is unit-testable without a live Montoya API (which is `compileOnly`).
 */
object ServiceParts {

    /** @param host never blank; @param port already defaulted from the scheme when absent. */
    data class Parts(val host: String, val port: Int, val useTls: Boolean) {
        /** e.g. `https://example.com:443`, lower case so it can be compared. */
        fun origin(): String = (if (useTls) "https" else "http") + "://${host.lowercase()}:$port"
    }

    fun of(service: HttpService): Parts = Parts(service.host(), service.port(), service.secure())

    /**
     * Parses [url] into the parts of an `HttpService`.
     *
     * Defaults follow the scheme: anything that is not explicitly `http` is treated as TLS (443),
     * plain `http` as 80. An explicit port always wins.
     *
     * @param what a short label for the value being parsed, used in error messages so the caller
     *   knows *which* input was bad.
     * @throws IllegalArgumentException with an actionable message when [url] is unparseable or
     *   carries no host — never a raw `URISyntaxException` or a `NullPointerException`.
     */
    fun fromUrl(url: String, what: String = "url"): Parts {
        val parsed = try {
            URI(url)
        } catch (e: Exception) {
            throw IllegalArgumentException(
                "Could not parse $what '$url' to derive host/port: ${e.message}. " +
                    "Provide an absolute URL such as https://example.com/path."
            )
        }
        val host = parsed.host
            ?: throw IllegalArgumentException(
                "Could not determine a host from $what '$url'. " +
                    "Provide an absolute URL including the scheme, such as https://example.com/path."
            )
        val useTls = !"http".equals(parsed.scheme, ignoreCase = true)
        val port = if (parsed.port != -1) parsed.port else if (useTls) 443 else 80
        return Parts(host, port, useTls)
    }

    /**
     * Derives the service for a raw HTTP request: explicit arguments win, then the request's own
     * `Host` header. Defaults match `http_send_request`: port 443, and TLS unless the port is 80.
     * An explicit [useTls] with no port anywhere picks that scheme's default port.
     *
     * @throws IllegalArgumentException when there is neither a [host] nor a usable `Host` header.
     */
    fun fromRawRequest(raw: String, host: String?, port: Int?, useTls: Boolean?): Parts {
        val explicitHost = host?.trim()?.ifEmpty { null }
        // One colon means host:port (IPv6 literals have at least two).
        require(explicitHost == null || !(explicitHost.any { it == '/' || it.isWhitespace() } || explicitHost.count { it == ':' } == 1)) {
            "host '$explicitHost' must be a bare hostname or IP address; use 'port' and 'use_tls' for the rest."
        }
        // Only the header block counts: a "Host:" line inside a body is not the target.
        val headerHost = if (explicitHost != null) null else {
            raw.split(HEADER_END, limit = 2).first().lineSequence().drop(1)
                .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                ?.substringAfter(':')?.trim()?.ifEmpty { null }
                ?.let {
                    HOST_HEADER.matchEntire(it)
                        ?: throw IllegalArgumentException("Could not parse the request's Host header '$it'. Provide 'host'.")
                }
                ?: throw IllegalArgumentException(
                    "The request has no Host header, so its target is unknown. Provide 'host' (and 'port' / 'use_tls')."
                )
        }
        val effectivePort = port
            // A port too big for Int must fail the range check, not count as absent.
            ?: headerHost?.groupValues?.get(2)?.ifEmpty { null }?.let { it.toIntOrNull() ?: Int.MAX_VALUE }
            ?: if (useTls == false) 80 else 443
        require(effectivePort in 1..65535) { "Port $effectivePort is out of range (1-65535)." }
        return Parts(explicitHost ?: headerHost!!.groupValues[1], effectivePort, useTls ?: (effectivePort != 80))
    }

    private val HEADER_END = Regex("\\r?\\n\\r?\\n")

    /** `host`, `host:port` or `[ipv6]:port`. */
    private val HOST_HEADER = Regex("""(\[[^\]\s]+]|[^:\s\[\]/]+)(?::(\d+))?""")
}
