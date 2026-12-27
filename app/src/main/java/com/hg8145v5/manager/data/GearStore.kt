package com.hg8145v5.manager.data

import android.content.Context
import com.hg8145v5.manager.watch.WatchLogic

/** A switch, access point, controller or other router, managed through its own web page. */
data class Gear(val kind: String, val name: String, val url: String)

class GearStore(context: Context) {
    private val p = context.applicationContext.getSharedPreferences("onu_gear", Context.MODE_PRIVATE)

    fun all(): List<Gear> = decode(p.getString("list", "")!!)
    fun save(l: List<Gear>) = p.edit().putString("list", encode(l)).apply()

    companion object {
        fun encode(l: List<Gear>) = l.joinToString("\n") { "${it.kind}\t${it.url}\t${WatchLogic.cleanName(it.name)}" }
        fun decode(s: String) = s.split('\n').map { it.split('\t') }.filter { it.size == 3 }
            .map { Gear(it[0], it[2], it[1]) }

        /** "10.0.0.5" -> "https://10.0.0.5"; null when it is not a web address. */
        fun cleanUrl(typed: String): String? {
            val t = typed.trim()
            val url = if ("://" in t) t else "https://$t"
            return url.takeIf { Regex("""https?://[A-Za-z0-9.-]+(:\d{1,5})?(/\S*)?""").matches(it) }
        }

        fun hostPort(url: String): Pair<String, Int> {
            val hp = url.substringAfter("://").substringBefore('/')
            val port = hp.substringAfter(':', "").toIntOrNull() ?: if (url.startsWith("https")) 443 else 80
            return hp.substringBefore(':') to port
        }
    }
}
