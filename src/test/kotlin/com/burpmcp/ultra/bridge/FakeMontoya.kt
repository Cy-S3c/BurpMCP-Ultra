package com.burpmcp.ultra.bridge

import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * Minimal stand-in for Montoya interfaces (Burp supplies the real ones at runtime): methods listed
 * in [answers] return what their lambda returns, everything else an empty default.
 */
internal inline fun <reified T : Any> fake(answers: Map<String, (List<Any?>) -> Any?> = emptyMap()): T =
    fakeOf(T::class.java, answers) as T

internal fun fakeOf(type: Class<*>, answers: Map<String, (List<Any?>) -> Any?>): Any =
    Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { self, method: Method, args ->
        val answer = answers[method.name]
        when {
            answer != null -> answer(args?.toList() ?: emptyList())
            method.name == "hashCode" -> System.identityHashCode(self)
            method.name == "equals" -> self === args[0]
            method.name == "toString" -> type.simpleName
            method.returnType == Int::class.java -> 0
            method.returnType == Short::class.java -> 0.toShort()
            method.returnType == Boolean::class.java -> false
            method.returnType == String::class.java -> ""
            method.returnType == List::class.java -> emptyList<Any>()
            method.returnType.isEnum -> method.returnType.enumConstants[0]
            method.returnType.isInterface -> fakeOf(method.returnType, emptyMap())
            else -> null
        }
    }
