package com.burpmcp.ultra.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.internal.MontoyaObjectFactory
import burp.api.montoya.internal.ObjectFactoryLocator
import burp.api.montoya.persistence.Persistence
import burp.api.montoya.persistence.Preferences
import burp.api.montoya.scanner.CrawlConfiguration
import burp.api.montoya.scanner.Scanner
import burp.api.montoya.scanner.audit.Audit
import burp.api.montoya.scope.Scope
import com.burpmcp.ultra.events.EventBus
import com.burpmcp.ultra.state.StateManager
import com.burpmcp.ultra.state.TrafficRule
import com.burpmcp.ultra.tools.scanner.ScannerTools
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import java.util.Base64
import kotlin.test.*

/** GitHub issue #22: scanner_start_audit said "started" while queueing nothing. */
class ScannerStartAuditTest {

    private val state = StateManager()
    private val queued = mutableListOf<HttpRequest>()
    /** Hosts the auth rule covered at the moment each request was queued. */
    private val rulesWhenQueued = mutableListOf<Int>()
    private var auditsStarted = 0
    private var auditsDeleted = 0
    private var scopeMode: String? = null
    private var inScope = true
    private var rejectAll = false
    private var onScopeCheck: () -> Unit = {}
    private var rejectHost: String? = null
    private var linkFailure = false
    private var startFailure: RuntimeException? = null
    private var deleteFailure: RuntimeException? = null
    private var originalFactory: MontoyaObjectFactory? = null

    private fun service(host: String, port: Int, tls: Boolean): HttpService =
        fake(mapOf("host" to { host }, "port" to { port }, "secure" to { tls }))

    private fun request(service: HttpService?, url: String, raw: String = ""): HttpRequest =
        fake(mapOf("httpService" to { service }, "url" to { url }, "toString" to { raw }))

    @BeforeTest fun installFactory() {
        originalFactory = ObjectFactoryLocator.FACTORY
        ObjectFactoryLocator.FACTORY = fake(mapOf(
            "crawlConfiguration" to { fake<CrawlConfiguration>() },
            "httpService" to { a -> service(a[0] as String, a[1] as Int, a[2] as Boolean) },
            "byteArray" to { a -> val text = String(a.single() as ByteArray, Charsets.ISO_8859_1); fake<BurpByteArray>(mapOf("toString" to { text })) },
            "httpRequestFromUrl" to { a ->
                val (scheme, host, port) = Regex("(https?)://([^/:]*)(?::(\\d+))?.*").matchEntire(a[0] as String)!!.destructured
                val tls = scheme == "https"
                request(service(host, port.toIntOrNull() ?: if (tls) 443 else 80, tls), a[0] as String)
            },
            "httpRequest" to { a ->
                val s = a.firstOrNull() as? HttpService
                request(s, if (s == null) "" else "${if (s.secure()) "https" else "http"}://${s.host()}:${s.port()}/", a.last().toString())
            }
        ))
    }

    @AfterTest fun restoreFactory() { ObjectFactoryLocator.FACTORY = originalFactory }

    private val audit: Audit = fake(mapOf(
        "addRequest" to { a ->
            val r = a[0] as HttpRequest
            // What Burp does (stack trace in issue #22).
            if (linkFailure) throw NoSuchMethodError("burp.api.montoya.x")
            requireNotNull(r.httpService()) { "HttpRequest must have an HttpService." }
            require(!rejectAll && r.httpService().host() != rejectHost) { "rejected" }
            queued += r; rulesWhenQueued += state.trafficRules.size
            null
        },
        "delete" to { auditsDeleted++; deleteFailure?.let { throw it }; null }
    ))

    private val api: MontoyaApi = fake(mapOf(
        "scanner" to { fake<Scanner>(mapOf("startAudit" to { startFailure?.let { throw it }; auditsStarted++; audit })) },
        "scope" to { fake<Scope>(mapOf("isInScope" to { onScopeCheck(); inScope })) },
        "persistence" to { fake<Persistence>(mapOf("preferences" to { fake<Preferences>(mapOf("getString" to { scopeMode })) })) }
    ))
    private val bridge = ScannerBridge(api, EventBus(10), state)

    private fun b64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray())
    private val get = b64("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    private fun JsonObject.int(k: String) = this[k]?.jsonPrimitive?.int
    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content

    private fun assertNothingLeftBehind() {
        assertTrue(state.scanTasks.isEmpty(), "scan task left behind")
        assertTrue(state.trafficRules.isEmpty(), "auth rule left behind")
        assertEquals(auditsStarted, auditsDeleted, "audit left running")
    }

    @Test fun `urls are queued`() {
        val r = bridge.startAudit(listOf("https://a.com/x?q=1", "http://b.com:8080/"), null, null)
        assertEquals(2, r.int("requests_added")); assertEquals(0, r.int("requests_failed"))
        assertEquals(listOf("a.com" to 443, "b.com" to 8080), queued.map { it.httpService().host() to it.httpService().port() })
        assertEquals(listOf("https://a.com/x?q=1", "http://b.com:8080/"), queued.map { it.url() })
        assertEquals(r.str("task_id"), state.scanTasks.keys.single())
    }

    @Test fun `raw requests get a service from their Host header`() {
        val r = bridge.startAudit(null, List(25) { get }, "light")
        assertEquals(25, r.int("requests_added"))
        assertTrue(queued.all { it.httpService().host() == "example.com" && it.httpService().secure() })
    }

    @Test fun `explicit host port and tls win for raw requests`() {
        bridge.startAudit(null, listOf(get), null, host = "10.0.0.1", port = 8000, useTls = false)
        val s = queued.single().httpService()
        assertEquals(Triple("10.0.0.1", 8000, false), Triple(s.host(), s.port(), s.secure()))
    }

    @Test fun `bad items are reported and good ones still run`() {
        val r = bridge.startAudit(listOf("https://a.com/", "ftp://a.com/", "a.com"), listOf("!!!"), null)
        assertEquals(1, r.int("requests_added")); assertEquals(3, r.int("requests_failed"))
        assertEquals(listOf("ftp://a.com/", "a.com", "requests[0]"), r["failures"]!!.jsonArray.map { it.jsonObject.str("item") })
    }

    @Test fun `nothing usable is an error and starts no audit`() {
        val r = bridge.startAudit(null, listOf("!!!"), null, "Authorization", "Bearer S")
        assertNotNull(r["error"]); assertNull(r["task_id"]); assertEquals(0, auditsStarted)
        assertNothingLeftBehind()
    }

    @Test fun `every request rejected by Burp is an error and cleans up`() {
        rejectAll = true
        val r = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S")
        assertTrue("rejected" in r.str("error")!!); assertEquals(1, auditsDeleted)
        assertNothingLeftBehind()
    }

    @Test fun `failed starts leave no auth rule`() {
        assertNotNull(bridge.startAudit(listOf("https://a.com/"), null, "typo", "Authorization", "Bearer S")["error"])
        startFailure = UnsupportedOperationException()
        assertTrue("Community" in bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S").str("error")!!)
        assertNothingLeftBehind()
    }

    @Test fun `incomplete or unsafe auth header is refused`() {
        for ((n, v) in listOf("Authorization" to null, null to "x", "A" to "x\r\nB: y", "A:B" to "x", "" to "x"))
            assertNotNull(bridge.startAudit(listOf("https://a.com/"), null, null, n, v)["error"], "$n / $v")
        assertEquals(0, auditsStarted)
    }

    /** Runs the live HTTP handler for a request to [host]; returns its final Authorization values. */
    private fun sentAuth(host: String, vararg existing: String, port: Int = 443, tls: Boolean = true): List<String> {
        val auth = existing.toMutableList()
        fun edited(): HttpRequest = fake(edits(auth) { edited() })
        val req = fake<HttpRequestToBeSent>(edits(auth) { edited() } + mapOf(
            "httpService" to { service(host, port, tls) }, "url" to { "https://$host/" }
        ))
        val handler = HttpBridge(api, EventBus(10), state).createGlobalHttpHandler()
        val factory = ObjectFactoryLocator.FACTORY
        ObjectFactoryLocator.FACTORY = fake(mapOf("requestResult" to { fake<RequestToBeSentAction>() }))
        try { handler.handleHttpRequestToBeSent(req) } finally { ObjectFactoryLocator.FACTORY = factory }
        return auth
    }

    private fun edits(auth: MutableList<String>, next: () -> HttpRequest): Map<String, (List<Any?>) -> Any?> = mapOf(
        "withAddedHeader" to { a -> assertEquals("Authorization", a[0]); auth += a[1] as String; next() },
        "withRemovedHeader" to { a -> assertEquals("Authorization", a[0]); auth.clear(); next() }
    )

    private fun authApplied(host: String) = sentAuth(host).isNotEmpty()

    @Test fun `auth header replaces a stale one instead of duplicating it`() {
        bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer NEW")
        assertEquals(listOf("Bearer NEW"), sentAuth("a.com", "Bearer OLD"))
    }

    @Test fun `auth header stays on the audited scheme and port`() {
        bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S")
        assertEquals(emptyList(), sentAuth("a.com", port = 80, tls = false))
        assertEquals(emptyList(), sentAuth("a.com", port = 443, tls = false))
        assertEquals(emptyList(), sentAuth("a.com", port = 8443))
    }

    @Test fun `a wildcard in a target host is not expanded`() {
        bridge.startAudit(null, listOf(get), null, "Authorization", "Bearer S", host = "foo*.example.com")
        assertFalse(authApplied("foo.example.com")); assertFalse(authApplied("foobar.example.com"))
    }

    @Test fun `a too-old Burp leaves no auth rule behind`() {
        linkFailure = true
        assertFailsWith<LinkageError> { bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S") }
        assertNothingLeftBehind()
    }

    @Test fun `deleting a scan keeps a rule the caller stored under the same id`() {
        val r = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S")
        val own = TrafficRule(r.str("auth_rule_id")!!, "request", modifyAddHeader = "X: 1")
        state.trafficRules.clear(); state.trafficRules.add(own)
        assertNull(bridge.deleteTask(r.str("task_id")!!)["auth_rule_removed"])
        assertEquals(listOf(own), state.trafficRules.toList())
    }

    @Test fun `nothing is queued on a task deleted meanwhile`() {
        val id = bridge.startAudit(listOf("https://a.com/"), null, null).str("task_id")!!
        // The scope check runs after the task lookup, so this deletes the task mid-call.
        onScopeCheck = { onScopeCheck = {}; bridge.deleteTask(id) }
        assertNotNull(bridge.addRequestToTask(id, get, null, null, null)["error"])
        assertEquals(1, queued.size)
    }

    @Test fun `two scans cannot swap identities on one host`() {
        val first = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer A")
        val second = bridge.startAudit(listOf("https://b.com/", "https://A.com/"), null, null, "authorization", "Bearer B")
        assertTrue(first.str("auth_rule_id")!! in second.str("error")!!)
        assertEquals(1, auditsStarted); assertEquals(1, state.trafficRules.size)
        assertNull(bridge.startAudit(listOf("https://b.com/"), null, null, "Authorization", "Bearer B")["error"])
        assertEquals(listOf("Bearer A"), sentAuth("a.com")); assertEquals(listOf("Bearer B"), sentAuth("b.com"))
        bridge.deleteTask(first.str("task_id")!!)
        assertNull(bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer B")["error"])
    }

    @Test fun `a host Burp rejected gets no credential`() {
        rejectHost = "b.com"
        val r = bridge.startAudit(listOf("https://a.com/", "https://b.com/"), null, null, "Authorization", "Bearer S")
        assertEquals(listOf("https://a.com:443"), r["targets"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertTrue(authApplied("a.com")); assertFalse(authApplied("b.com"))
    }

    @Test fun `bare LF headers are repaired and the body is untouched`() {
        bridge.startAudit(null, listOf(b64("POST / HTTP/1.1\nHost: a.com\n\n{\"x\":\"\\n\"}\n")), null)
        assertEquals("POST / HTTP/1.1\r\nHost: a.com\r\n\r\n{\"x\":\"\\n\"}\n", queued.single().toString())
    }

    @Test fun `urls Burp can parse but java URI cannot are accepted`() {
        val r = bridge.startAudit(listOf("https://a_b.example.com/", "https://a.com/?q=a|b", "https:///x"), null, null)
        assertEquals(2, r.int("requests_added")); assertEquals("https:///x", r["failures"]!!.jsonArray.single().jsonObject.str("item"))
    }

    @Test fun `removed auth rule is reported when adding a request`() {
        val id = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S").str("task_id")!!
        state.trafficRules.clear()
        assertNotNull(bridge.addRequestToTask(id, get, "a.com", null, null)["auth_warning"])
    }

    @Test fun `crawl follows the scope policy`() {
        inScope = false; scopeMode = "enforce"
        assertNotNull(bridge.startCrawl(listOf("https://a.com/"), null, false)["out_of_scope"])
        scopeMode = "warn"
        assertEquals(1, bridge.startCrawl(listOf("https://a.com/"), null, false)["warnings"]!!.jsonArray.size)
    }

    @Test fun `auth header reaches audited hosts only and is gone after delete`() {
        val r = bridge.startAudit(listOf("https://a.example.com/", "https://b.com/"), null, null, "Authorization", "Bearer S")
        assertEquals(listOf(1, 1), rulesWhenQueued, "rule must be active before scanning starts")
        assertTrue(authApplied("a.example.com")); assertTrue(authApplied("B.com"))
        for (other in listOf("other.test", "aXexample.com", "x.a.example.com", "b.com.evil.test")) assertFalse(authApplied(other), other)

        assertEquals(r.str("auth_rule_id"), bridge.deleteTask(r.str("task_id")!!).str("auth_rule_removed"))
        assertFalse(authApplied("a.example.com"))
        assertNothingLeftBehind()
    }

    @Test fun `auth rule is removed even if Burp cannot delete the task`() {
        val r = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S")
        deleteFailure = IllegalStateException("Not yet implemented")
        assertNotNull(bridge.deleteTask(r.str("task_id")!!)["error"])
        assertTrue(state.trafficRules.isEmpty())
    }

    @Test fun `scope policy is enforced and warned about`() {
        inScope = false; scopeMode = "enforce"
        assertNotNull(bridge.startAudit(listOf("https://a.com/"), listOf(get), null)["error"]); assertEquals(0, auditsStarted)
        scopeMode = "warn"
        val r = bridge.startAudit(listOf("https://a.com/"), null, null)
        assertEquals(1, r["warnings"]!!.jsonArray.size)
        scopeMode = "enforce"
        assertNotNull(bridge.addRequestToTask(r.str("task_id")!!, get, null, null, null)["out_of_scope"])
        assertEquals(1, queued.size)
    }

    @Test fun `task_add_request falls back to the Host header and flags hosts without auth`() {
        val id = bridge.startAudit(listOf("https://a.com/"), null, null, "Authorization", "Bearer S").str("task_id")!!
        val r = bridge.addRequestToTask(id, get, null, null, null)
        assertEquals("https://example.com:443", r.str("target")); assertNotNull(r["auth_warning"])
        assertNull(bridge.addRequestToTask(id, get, "A.com", null, null)["auth_warning"])
    }

    @Test fun `tool reports errors as errors and names unsupported options`() = runTest {
        val server = Server(Implementation("t", "1"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools(false))))
        ScannerTools.register(server, bridge, state)
        val tool = server.tools.getValue("scanner_start_audit")
        suspend fun call(json: String) = tool.handler(CallToolRequest(CallToolRequestParams("scanner_start_audit", Json.parseToJsonElement(json).jsonObject)))

        assertEquals(true, call("""{"urls":["nope"]}""").isError)
        inScope = false; scopeMode = "enforce"
        val blocked = server.tools.getValue("scanner_start_crawl")
            .handler(CallToolRequest(CallToolRequestParams("scanner_start_crawl", Json.parseToJsonElement("""{"urls":["https://a.com/"]}""").jsonObject)))
        assertEquals(true, blocked.isError)
        inScope = true
        val ok = call("""{"urls":["https://a.com/"],"crawl_first":true,"insertion_point_types":["header"]}""")
        assertNotEquals(true, ok.isError)
        val text = (ok.content.single() as TextContent).text
        assertTrue("crawl_first, insertion_point_types" in text, text)
        assertFalse("unsupported_options" in (call("""{"urls":["https://a.com/"],"crawl_first":false}""").content.single() as TextContent).text)
    }
}
