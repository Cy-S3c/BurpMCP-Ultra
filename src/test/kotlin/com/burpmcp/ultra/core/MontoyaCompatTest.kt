package com.burpmcp.ultra.core

import burp.api.montoya.MontoyaApi
import burp.api.montoya.proxy.Proxy
import com.burpmcp.ultra.bridge.BridgeFactory
import com.burpmcp.ultra.bridge.fake
import com.burpmcp.ultra.events.EventBus
import com.burpmcp.ultra.state.StateManager
import com.burpmcp.ultra.transport.ResourceRegistry
import com.burpmcp.ultra.transport.ToolCallTracker
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.*
import kotlinx.coroutines.test.runTest
import kotlin.test.*

/** GitHub issue #23: on Burp < 2025.10 proxy tools answered with a bare method signature. */
class MontoyaCompatTest {

    private val linkError = NoSuchMethodError("'int burp.api.montoya.proxy.ProxyHttpRequestResponse.id()'")

    @Test fun `the API we compile against has every probed member`() {
        assertEquals(emptyList(), MontoyaCompat.missingFeatures())
        assertNull(MontoyaCompat.startupWarning())
    }

    @Test fun `missing methods and classes are both detected`() {
        val missing = MontoyaCompat.missingFeatures(listOf(
            MontoyaCompat.Probe("burp.api.montoya.proxy.ProxyHttpRequestResponse", "noSuchMethod", "A"),
            MontoyaCompat.Probe("burp.api.montoya.NoSuchClass", "x", "B"),
            MontoyaCompat.Probe("burp.api.montoya.MontoyaApi", "proxy", "C")
        ))
        assertEquals(listOf("A", "B"), missing)
        val warning = MontoyaCompat.startupWarning(missing)!!
        assertTrue("A, B" in warning && MontoyaCompat.MINIMUM_BURP in warning)
    }

    @Test fun `only a missing Montoya API is blamed on the Burp version`() {
        assertTrue("2025.10 or later" in MontoyaCompat.describe(linkError))
        assertTrue("2025.10 or later" in MontoyaCompat.describe(NoClassDefFoundError("burp/api/montoya/organizer/OrganizerItem")))
        assertEquals("com/other/Thing", MontoyaCompat.describe(NoClassDefFoundError("com/other/Thing")))
        assertEquals("boom", MontoyaCompat.describe(IllegalStateException("boom")))
        assertEquals("IllegalStateException", MontoyaCompat.describe(IllegalStateException()))
    }

    private val oldBurp: MontoyaApi = fake(mapOf("proxy" to {
        fake<Proxy>(mapOf("history" to { throw linkError }, "webSocketHistory" to { throw linkError }))
    }))

    @Test fun `resources explain a missing API`() = runTest {
        val server = Server(
            Implementation("t", "1"),
            ServerOptions(ServerCapabilities(resources = ServerCapabilities.Resources(null, null)))
        )
        val state = StateManager(); val bus = EventBus(10)
        ResourceRegistry.registerAll(server, BridgeFactory.createAll(oldBurp, bus, state), bus, state)
        for (uri in listOf("burp://proxy/history", "burp://proxy/websocket/history")) {
            val r = server.resources.getValue(uri).readHandler(ReadResourceRequest(ReadResourceRequestParams(uri)))
            assertTrue("2025.10 or later" in (r.contents.single() as TextResourceContents).text, uri)
        }
    }

    @Test fun `a tool hitting a missing API returns an explained, recorded error`() = runTest {
        val server = Server(Implementation("t", "1"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools(false))))
        server.addTool("proxy_history", "d", ToolSchema()) { throw linkError }
        val state = StateManager()
        ToolCallTracker.wrapAll(server, EventBus(10), state)
        val r = server.tools.getValue("proxy_history").handler(CallToolRequest(CallToolRequestParams("proxy_history")))
        assertEquals(true, r.isError)
        assertTrue("Update Burp Suite" in (r.content.single() as TextContent).text)
        assertTrue(state.mcpActivity.single().isError)
    }
}
