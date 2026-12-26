package com.hg8145v5.manager.watch

import com.hg8145v5.manager.net.Device

/** A device nobody has named or approved yet. [sameNameAs] = a known device reporting the same name. */
data class Stranger(val device: Device, val sameNameAs: String?)

/** Pure decisions, no Android types, so they can be unit-tested. */
object WatchLogic {
    /** How long before an unanswered stranger is announced again. */
    const val REMIND_MS = 11 * 60 * 60 * 1000L

    /**
     * @param known    MAC -> name the router reported when the device was approved
     * @param labels   MAC -> name the user gave it
     * @param ownIps   this phone's own addresses: it must never be reported (or blocked)
     */
    fun strangers(
        live: List<Device>,
        known: Map<String, String>,
        labels: Map<String, String>,
        blocked: Set<String>,
        ownIps: Set<String>
    ): List<Stranger> = live
        .filter { it.mac !in known && it.mac !in labels && it.mac !in blocked && !isOwn(it, ownIps) }
        .distinctBy { it.mac }
        .map { d ->
            // a phone that changed its random MAC still reports the same name
            val twin = known.entries.firstOrNull { (mac, name) ->
                mac != d.mac && name.equals(d.name, true) && !name.equals(mac, true)
            }
            Stranger(d, twin?.let { labels[it.key] ?: it.value })
        }

    fun isOwn(d: Device, ownIps: Set<String>) = d.ip.isNotBlank() && d.ip in ownIps

    fun shouldNotify(lastMs: Long?, nowMs: Long) =
        lastMs == null || nowMs < lastMs || nowMs - lastMs >= REMIND_MS

    /** Aliases are stored as "MAC=name,MAC=name", so a name must not contain the separators. */
    fun cleanName(s: String) = s.replace(Regex("[,=\\s]+"), " ").trim().take(40)

    fun encode(m: Map<String, String>) = m.entries.joinToString("\n") {
        it.key + "\t" + it.value.replace('\n', ' ').replace('\t', ' ')
    }

    fun decode(s: String): Map<String, String> = s.split('\n').filter { '\t' in it }
        .associate { it.substringBefore('\t') to it.substringAfter('\t') }
}
