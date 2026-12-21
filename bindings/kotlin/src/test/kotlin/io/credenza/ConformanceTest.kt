// Every conformance case through the Kotlin binding equals the Rust core (m0-bindings task 6.5).
// `target/conformance/expected.jsonl` (`cargo run -p cz-oracle --bin expected`) holds the core's
// answers. Prints `ran=<N> mismatches=0`.
package io.credenza

import java.security.MessageDigest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.credenza_ffi.*

class ContextDocs(private val docs: Map<String, String>) : ContextStore {
    override fun get(url: String): ByteArray? = docs[url]?.toByteArray()
}

private fun sha256Hex(bytes: ByteArray) =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

private val strengths = mapOf("classical" to Strength.CLASSICAL, "postQuantum" to Strength.POST_QUANTUM, "hybrid" to Strength.HYBRID)
private val hosts = mapOf("relay" to Host.RELAY, "core" to Host.CORE)

private fun JsonObject.str(k: String): String? = this[k]?.jsonPrimitive?.contentOrNull
private fun JsonObject.s(k: String): String = str(k) ?: error("missing $k")

private fun oracleAnswer(c: JsonObject): String {
    fun part(k: String) = c.getValue(k).toString()
    val out = when (c.s("kind")) {
        "decide" -> {
            val p = Policy.fromJson(part("policy"))
            val d = decide(State.fromJson(part("state")), p, Message.fromJson(part("message")))
            """{"decision":${d.toJson()},"wf":${policyWf(p)}}"""
        }
        "route" -> {
            val o = route(hosts.getValue(c.s("host")), State.fromJson(part("state")),
                Policy.fromJson(part("policy")), Message.fromJson(part("message")))
            """{"outcome":${o.toJson()}}"""
        }
        "visible" -> {
            val v = visible(State.fromJson(part("state")), Grant.fromJson(part("grant")),
                Record.fromJson(part("record")), c.getValue("at").jsonPrimitive.long.toULong())
            """{"visible":$v}"""
        }
        "accept" -> if ("composite" in c) {
            val comp = c.getValue("composite").jsonObject
            val ed = comp.getValue("ed25519").jsonPrimitive.boolean
            val ml = comp.getValue("mlDsa65").jsonPrimitive.boolean
            """{"accepted":${acceptComposite(ed, ml)}}"""
        } else {
            val inbound = try {
                val s = acceptInbound(strengths.getValue(c.s("required")), part("proofs"))
                """{"ok":"${strengths.entries.first { it.value == s }.key}"}"""
            } catch (e: CredenzaException) {
                val code = errorCode(e)!!
                """{"error":"${code.replaceFirstChar { it.lowercase() }}"}"""
            }
            """{"inbound":$inbound}"""
        }
        else -> error("unknown kind ${c.s("kind")}")
    }
    return jcs(out)
}

private fun jsonldAnswer(line: JsonObject, pins: PinManifest, store: ContextStore): Map<String, String> {
    val limits = defaultLimits()
    val options = ExpandOptions(line.str("base"), line.str("expandContext"),
        line["jsonLd10"]?.jsonPrimitive?.booleanOrNull ?: false)
    return try {
        val ds = expand(line.s("input"), pins, store, limits, options)
        val hash = if (line.str("hash") == "sha384") CanonHash.SHA384 else CanonHash.SHA256
        mapOf("nquadsSha256" to sha256Hex(canonicalize(ds, hash, limits).toByteArray()))
    } catch (e: CredenzaException) {
        mapOf("error" to errorCode(e)!!)
    }
}

class ConformanceTest {
    // @tg: verifies:: [[openspec:language-bindings#Bindings return what the core returns#Corpus through every binding]]
    @Test
    fun conformanceCorpus() {
        val dir = repoRoot.resolve("target/conformance")
        val lines = dir.resolve("expected.jsonl").readLines().filter { it.isNotBlank() }.map { Json.parseToJsonElement(it).jsonObject }
        val ctx = Json.parseToJsonElement(dir.resolve("contexts.json").readText()).jsonObject
        val docs = ctx.keys.associateWith { ctx.s(it) }
        var pins = PinManifest.builtin()
        for ((url, text) in docs) pins = pins.withPin(url, sha256Hex(text.toByteArray()))
        val store = ContextDocs(docs)
        val mismatches = mutableListOf<String>()
        for (line in lines) {
            val ok = if (line.s("suite") == "oracle") {
                oracleAnswer(line.getValue("case").jsonObject) == line.s("expected")
            } else {
                val exp = line.getValue("expected").jsonObject
                jsonldAnswer(line, pins, store) == exp.keys.associateWith { exp.s(it) }
            }
            if (!ok) mismatches += line.s("id")
        }
        println("ran=${lines.size} mismatches=${mismatches.size}")
        assertEquals(emptyList<String>(), mismatches.take(5))
    }
}
